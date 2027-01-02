use std::sync::{Arc, OnceLock};

use axum::{
    body::{to_bytes, Body},
    http::{header::CONTENT_TYPE, Request},
    Router,
};
use serde_json::Value;

use crate::{models::Config, router::build_router, state::AppState};

pub fn subscription_store_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub fn runtime_dir_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub async fn write_pool_runtime_plan(epoch: u64) -> crate::services::routing::RoutingPlan {
    let plan = crate::services::routing::RoutingPlan {
        requested: crate::models::TunRouting::Auto,
        effective: crate::services::routing::EffectiveRouting::None,
        reason: None,
        lan_interfaces: Vec::new(),
    };
    crate::services::routing::write_config(&serde_json::json!({"inbounds": []}), &plan, epoch)
        .await
        .expect("write test runtime plan");
    plan
}

pub fn app_state(config: Config) -> Arc<AppState> {
    let config_path = std::env::temp_dir().join(format!(
        "miao-test-config-{}-{}.yaml",
        std::process::id(),
        std::thread::current().name().unwrap_or("unnamed")
    ));
    Arc::new(
        AppState::with_config_path(config, config_path).expect("Failed to create AppState in test"),
    )
}

pub async fn fake_core(state: &AppState) -> u32 {
    let child = tokio::process::Command::new("sleep")
        .arg("120")
        .kill_on_drop(true)
        .spawn()
        .expect("start test child");
    set_child(state, child).await
}

pub async fn controller_listener(state: &mut Arc<AppState>) -> tokio::net::TcpListener {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    Arc::get_mut(state).unwrap().http_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(proxy).unwrap())
        .build()
        .unwrap();
    listener
}

pub async fn set_child(state: &AppState, child: tokio::process::Child) -> u32 {
    let pid = child.id().expect("test child pid");
    *state.sing_process.lock().await = Some(crate::state::SingBoxProcess {
        pid,
        child,
        started_at: std::time::Instant::now(),
        firewall: None,
        routes: None,
        dns: None,
        sub_direct: None,
        output: Arc::default(),
    });
    state
        .initializing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    crate::services::routing::status(
        state,
        crate::services::routing::RuntimePhase::Ready,
        None,
        None,
    );
    pid
}

pub async fn reset_version_cache(state: &Arc<AppState>) {
    state
        .version_cache
        .store(Arc::new(crate::state::VersionCache {
            release: None,
            fetched_at: None,
        }));
}

pub async fn test_app(config: Config) -> Router {
    let state = app_state(config);
    reset_version_cache(&state).await;
    authenticated_router(state).await
}

// Existing management tests exercise authenticated routes through real login,
// without adding any authentication bypass to production code.
pub async fn authenticated_router(state: Arc<AppState>) -> Router {
    use tower::ServiceExt;
    crate::auth::set_password(&state.config_path, "test-panel-password", None).unwrap();
    let app = build_router(state);
    let request = Request::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header("host", "localhost:6161")
        .header("origin", "http://localhost:6161")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"password":"test-panel-password"}"#))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let data = response_json(response).await;
    let csrf = data["data"]["csrf"].as_str().unwrap().to_string();
    app.layer(axum::middleware::from_fn(
        move |mut request: Request<Body>, next: axum::middleware::Next| {
            let cookie = cookie.clone();
            let csrf = csrf.clone();
            async move {
                request
                    .headers_mut()
                    .insert("cookie", cookie.parse().unwrap());
                request
                    .headers_mut()
                    .insert("x-miao-csrf", csrf.parse().unwrap());
                request
                    .headers_mut()
                    .entry("host")
                    .or_insert("localhost:6161".parse().unwrap());
                request
                    .headers_mut()
                    .entry("origin")
                    .or_insert("http://localhost:6161".parse().unwrap());
                next.run(request).await
            }
        },
    ))
}

pub fn empty_request(method: &str, uri: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

pub fn json_request(method: &str, uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

pub async fn response_text(response: axum::response::Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub async fn response_json(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
