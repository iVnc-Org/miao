use axum::{
    body::Body,
    extract::{
        ws::{Message as AxumWsMessage, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{header, Method, Response, StatusCode},
    response::IntoResponse,
};
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use std::{
    future::Future,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio_tungstenite::{connect_async, tungstenite::Message as TungsteniteMessage};
use tracing::warn;

use crate::models::LastProxy;
use crate::services::{
    core_watch::while_responsive,
    failover::{fetch_group, Timings, CONTROLLER_BASE},
    proxy::{load_last_proxy, save_last_proxy},
};
use crate::state::AppState;

const CLASH_WS_BASE: &str = "ws://127.0.0.1:6262";
const REQUEST_LIMIT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
pub struct DelayQuery {
    timeout: Option<u64>,
    url: Option<String>,
}

impl DelayQuery {
    fn test_url(&self) -> &str {
        self.url
            .as_deref()
            .filter(|url| url.starts_with("https://"))
            .unwrap_or("https://www.gstatic.com/generate_204")
    }
}

fn clash_error(status: StatusCode, message: impl Into<String>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "success": false, "message": message.into() }).to_string(),
        ))
        .unwrap()
}

pub(super) fn unresponsive() -> Response<Body> {
    clash_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "sing-box is not responding",
    )
}

async fn bounded_request(
    state: &AppState,
    limit: Duration,
    request: impl Future<Output = Response<Body>>,
) -> Response<Body> {
    match tokio::time::timeout(limit, while_responsive(state, request)).await {
        Ok(None) => unresponsive(),
        Err(_) => clash_error(StatusCode::BAD_GATEWAY, "Timed out waiting for sing-box"),
        Ok(Some(response)) => response,
    }
}

async fn clash_request(
    state: &AppState,
    method: Method,
    url: &str,
    body: Option<serde_json::Value>,
) -> Response<Body> {
    let mut request = state.http_client.request(method, url);
    if let Some(body) = body {
        request = request.json(&body);
    }

    match request.send().await {
        Ok(upstream) => {
            let status = upstream.status();
            let content_type = upstream
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            match upstream.bytes().await {
                Ok(bytes) => Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, content_type)
                    .body(Body::from(bytes))
                    .unwrap(),
                Err(err) => clash_error(
                    StatusCode::BAD_GATEWAY,
                    format!("Failed to read clash response: {err}"),
                ),
            }
        }
        Err(err) => clash_error(
            StatusCode::BAD_GATEWAY,
            format!("Failed to reach clash controller: {err}"),
        ),
    }
}

async fn read_or_close(state: &AppState, method: Method, url: &str) -> Response<Body> {
    bounded_request(
        state,
        REQUEST_LIMIT,
        clash_request(state, method, url, None),
    )
    .await
}

pub async fn get_proxies(State(state): State<Arc<AppState>>) -> Response<Body> {
    read_or_close(&state, Method::GET, &format!("{CONTROLLER_BASE}/proxies")).await
}

pub async fn connections(State(state): State<Arc<AppState>>, method: Method) -> Response<Body> {
    read_or_close(&state, method, &format!("{CONTROLLER_BASE}/connections")).await
}

pub async fn close_connection(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response<Body> {
    if matches!(id.as_str(), "." | "..") {
        return clash_error(StatusCode::BAD_REQUEST, "Invalid connection id");
    }
    let url = format!("{CONTROLLER_BASE}/connections/{}", urlencoding::encode(&id));
    read_or_close(&state, Method::DELETE, &url).await
}

pub async fn switch_proxy(
    State(state): State<Arc<AppState>>,
    Path(group): Path<String>,
    axum::extract::Json(body): axum::extract::Json<serde_json::Value>,
) -> Response<Body> {
    switch_proxy_at(
        &state,
        CONTROLLER_BASE,
        REQUEST_LIMIT,
        group,
        body,
        load_last_proxy(),
        |proxy| async move { save_last_proxy(&proxy).await },
    )
    .await
}

async fn switch_proxy_at<F>(
    state: &AppState,
    base: &str,
    limit: Duration,
    group: String,
    mut body: serde_json::Value,
    saved: impl Future<Output = Option<LastProxy>>,
    save: impl FnOnce(LastProxy) -> F,
) -> Response<Body>
where
    F: Future<Output = crate::error::AppResult<()>>,
{
    let condition = body
        .as_object_mut()
        .and_then(|obj| obj.remove("if_unchanged"));
    let selected_name = selected_proxy_name(&body).map(str::to_string);
    let url = format!("{base}/proxies/{}", urlencoding::encode(&group));
    // Subscription fetches can hold this lock longer than the controller timeout.
    let Some(_config_update) = while_responsive(state, async {
        if condition.is_none() {
            state.startup_cancelled.store(true, Ordering::SeqCst);
        }
        state.config_update.lock().await
    })
    .await
    else {
        return unresponsive();
    };
    let response = bounded_request(state, limit, async {
        if let Some(expected) = &condition {
            let Some(selector) = fetch_group(&state.http_client, &url, &Timings::default()).await
            else {
                return clash_error(StatusCode::BAD_GATEWAY, "Failed to read proxy selector");
            };
            let saved = saved
                .await
                .filter(|proxy| proxy.group == group)
                .map(|proxy| proxy.name);
            if expected.get("now").and_then(|value| value.as_str()) != Some(&selector.now)
                || expected.get("saved") != Some(&json!(saved))
            {
                return clash_error(StatusCode::CONFLICT, "Proxy selection changed");
            }
        }
        clash_request(state, Method::PUT, &url, Some(body)).await
    })
    .await;

    if response.status().is_success() {
        if let Some(name) = selected_name {
            if condition.is_some_and(|expected| expected["now"] != name) {
                state.startup_cancelled.store(true, Ordering::SeqCst);
            }
            if let Err(err) = save(LastProxy { group, name }).await {
                warn!("failed to save selected proxy: {}", err);
            }
        }
    }

    response
}

fn selected_proxy_name(body: &serde_json::Value) -> Option<&str> {
    body.get("name").and_then(|name| name.as_str())
}

pub async fn test_proxy_delay(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> Response<Body> {
    let timeout = query.timeout.unwrap_or(3000);
    let path = format!(
        "{CONTROLLER_BASE}/proxies/{}/delay?timeout={}&url={}",
        urlencoding::encode(&name),
        timeout,
        urlencoding::encode(query.test_url())
    );
    while_responsive(&state, clash_request(&state, Method::GET, &path, None))
        .await
        .unwrap_or_else(unresponsive)
}

pub async fn traffic_ws(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let id = crate::auth::session(&state, &headers)
        .map(|s| s.id)
        .unwrap_or_default();
    ws.on_upgrade(move |socket| {
        authenticated_traffic_ws(socket, state, id, format!("{CLASH_WS_BASE}/traffic"))
    })
}

async fn authenticated_traffic_ws(
    socket: WebSocket,
    state: Arc<AppState>,
    id: String,
    upstream: String,
) {
    tokio::select! {
        _ = proxy_traffic_ws(socket,&upstream) => {},
        _ = async { loop { tokio::time::sleep(std::time::Duration::from_secs(1)).await; if !crate::auth::valid_session(&state,&id) { break; } } } => {},
    }
}

async fn proxy_traffic_ws(client_socket: WebSocket, upstream_url: &str) {
    let upstream = match connect_async(upstream_url).await {
        Ok((stream, _)) => stream,
        Err(_) => return,
    };

    let (mut client_tx, mut client_rx) = client_socket.split();
    let (mut upstream_tx, mut upstream_rx) = upstream.split();

    let client_to_upstream = async {
        while let Some(Ok(msg)) = client_rx.next().await {
            let forwarded = match msg {
                AxumWsMessage::Text(text) => TungsteniteMessage::Text(text.to_string().into()),
                AxumWsMessage::Binary(data) => TungsteniteMessage::Binary(data),
                AxumWsMessage::Ping(data) => TungsteniteMessage::Ping(data),
                AxumWsMessage::Pong(data) => TungsteniteMessage::Pong(data),
                AxumWsMessage::Close(frame) => {
                    let _ = upstream_tx.close().await;
                    let _ = frame;
                    break;
                }
            };
            if upstream_tx.send(forwarded).await.is_err() {
                break;
            }
        }
    };

    let upstream_to_client = async {
        while let Some(Ok(msg)) = upstream_rx.next().await {
            let forwarded = match msg {
                TungsteniteMessage::Text(text) => AxumWsMessage::Text(text.to_string().into()),
                TungsteniteMessage::Binary(data) => AxumWsMessage::Binary(data),
                TungsteniteMessage::Ping(data) => AxumWsMessage::Ping(data),
                TungsteniteMessage::Pong(data) => AxumWsMessage::Pong(data),
                TungsteniteMessage::Close(frame) => {
                    let close_frame = frame.map(|frame| axum::extract::ws::CloseFrame {
                        code: frame.code.into(),
                        reason: frame.reason.to_string().into(),
                    });
                    let _ = client_tx.send(AxumWsMessage::Close(close_frame)).await;
                    break;
                }
                TungsteniteMessage::Frame(_) => continue,
            };
            if client_tx.send(forwarded).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = client_to_upstream => {}
        _ = upstream_to_client => {}
    }
}

#[cfg(test)]
mod tests {
    use super::selected_proxy_name;
    use serde_json::json;

    use axum::{http::StatusCode, routing::get, Json, Router};
    use serde_json::Value;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    #[tokio::test]
    async fn hung_core_rejects_controller_requests_without_contacting_it_or_waiting_for_a_switch() {
        use crate::services::{core_watch::tests::simulate_hang, singbox::running_child};
        use crate::test_support::{
            app_state, authenticated_router, controller_listener, empty_request, fake_core,
            json_request, response_json,
        };
        use futures::FutureExt;
        use tower::ServiceExt;

        let mut state = app_state(Default::default());
        let listener = controller_listener(&mut state).await;
        fake_core(&state).await;
        let app = authenticated_router(state.clone()).await;
        let _busy = state.config_update.lock().await;
        let switch = |body| json_request("PUT", "/api/clash/proxies/proxy", body);
        let conditional = || switch(json!({"name":"b","if_unchanged":{"now":"a","saved":null}}));
        let mut queued = Box::pin(app.clone().oneshot(conditional()));
        assert!(futures::poll!(&mut queued).is_pending());
        simulate_hang(&state, running_child(&state).await);
        let response = queued
            .now_or_never()
            .expect("verdict cancels the lock wait")
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        for request in [
            empty_request("GET", "/api/clash/proxies"),
            empty_request("GET", "/api/clash/connections"),
            empty_request("DELETE", "/api/clash/connections"),
            empty_request("DELETE", "/api/clash/connections/one"),
            switch(json!({"name":"b"})),
            conditional(),
            empty_request("GET", "/api/clash/proxies/a/delay?timeout=3000"),
            empty_request("POST", "/api/delays"),
        ] {
            let response =
                tokio::time::timeout(Duration::from_secs(5), app.clone().oneshot(request))
                    .await
                    .expect("a hung controller must be bypassed")
                    .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                response_json(response).await["message"],
                "sing-box is not responding"
            );
        }
        assert!(listener.accept().now_or_never().is_none());
        assert!(!state.startup_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn silent_controller_is_bounded_even_without_a_verdict() {
        use crate::test_support::{app_state, controller_listener, response_json};
        let mut state = app_state(Default::default());
        let _listener = controller_listener(&mut state).await;
        let request = super::clash_request(
            &state,
            axum::http::Method::GET,
            super::CONTROLLER_BASE,
            None,
        );
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            super::bounded_request(&state, Duration::from_millis(50), request),
        )
        .await
        .expect("controller wait limit");
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            response_json(response).await["message"],
            "Timed out waiting for sing-box"
        );
    }

    #[tokio::test]
    async fn connection_routes_forward_to_the_controller_without_caching() {
        use crate::test_support::{app_state, authenticated_router, empty_request, response_json};
        use axum::http::{Method, Uri};
        use tower::ServiceExt;

        let (tx, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let controller = Router::new().fallback(move |method: Method, uri: Uri| async move {
            tx.send((method.clone(), uri.to_string())).unwrap();
            if method == Method::GET {
                (StatusCode::OK, Json(json!({"connections":[{"id":"one"}]})))
            } else {
                (StatusCode::NO_CONTENT, Json(Value::Null))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, controller).await.unwrap() });
        let mut state = app_state(Default::default());
        std::sync::Arc::get_mut(&mut state).unwrap().http_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(proxy).unwrap())
            .build()
            .unwrap();
        let app = authenticated_router(state).await;
        for (method, suffix) in [
            (Method::GET, ""),
            (Method::DELETE, "/a%2Fb%20%3F%23%25"),
            (Method::DELETE, ""),
        ] {
            let response = app
                .clone()
                .oneshot(empty_request(
                    method.as_str(),
                    &format!("/api/clash/connections{suffix}"),
                ))
                .await
                .unwrap();
            assert_eq!(response.headers()["cache-control"], "no-store");
            let url = format!("{}/connections{suffix}", super::CONTROLLER_BASE);
            assert_eq!(requests.try_recv().unwrap(), (method.clone(), url));
            if method == Method::GET {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response_json(response).await["connections"][0]["id"], "one");
            } else {
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
            }
        }
        server.abort();
    }

    async fn check_switch(body: Value, saved: Option<&str>, expected: StatusCode) {
        let state = crate::test_support::app_state(Default::default());
        let (tx, mut puts) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new().route(
            "/proxies/proxy",
            get(|| async { Json(json!({"now":"a","all":["a","b"]})) }).put(
                move |Json(value): Json<Value>| async move {
                    let valid = value["name"] == "b";
                    tx.send(value).unwrap();
                    if valid {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let conditional = body.get("if_unchanged").is_some();
        let mut persisted = None;
        let response = super::switch_proxy_at(
            &state,
            &base,
            super::REQUEST_LIMIT,
            "proxy".into(),
            body.clone(),
            async {
                assert!(conditional && state.config_update.try_lock().is_err());
                saved.map(|name| crate::models::LastProxy {
                    group: "proxy".into(),
                    name: name.into(),
                })
            },
            |proxy| {
                persisted = Some((proxy.group, proxy.name));
                std::future::ready(Ok(()))
            },
        )
        .await;
        assert_eq!(response.status(), expected);
        if expected != StatusCode::CONFLICT {
            assert_eq!(puts.try_recv().unwrap(), json!({"name":body["name"]}));
        }
        assert!(puts.try_recv().is_err());
        assert_eq!(
            persisted,
            expected.is_success().then(|| ("proxy".into(), "b".into()))
        );
        assert_eq!(
            state.startup_cancelled.load(Ordering::SeqCst),
            !conditional || expected.is_success()
        );
        server.abort();
    }

    #[tokio::test]
    async fn switch_gets_the_full_controller_timeout_after_a_slow_config_update() {
        use crate::test_support::{app_state, controller_listener, fake_core};

        let mut state = app_state(Default::default());
        let listener = controller_listener(&mut state).await;
        fake_core(&state).await;
        let controller = Router::new().route(
            "/proxies/proxy",
            get(|| async { Json(json!({"now":"a","all":["a","b"]})) })
                .put(|| async { StatusCode::NO_CONTENT }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, controller).await.unwrap() });
        let busy = state.config_update.lock().await;
        let limit = Duration::from_secs(1);
        let mut persisted = None;
        let mut switch = Box::pin(super::switch_proxy_at(
            &state,
            super::CONTROLLER_BASE,
            limit,
            "proxy".into(),
            json!({"name":"b","if_unchanged":{"now":"a","saved":null}}),
            std::future::ready(None),
            |proxy| {
                assert!(state.config_update.try_lock().is_err());
                persisted = Some((proxy.group, proxy.name));
                std::future::ready(Ok(()))
            },
        ));
        assert!(
            tokio::time::timeout(limit + Duration::from_millis(100), &mut switch)
                .await
                .is_err()
        );
        drop(busy);
        assert_eq!(switch.await.status(), StatusCode::NO_CONTENT);
        assert_eq!(persisted, Some(("proxy".into(), "b".into())));
        server.abort();
    }

    #[tokio::test]
    async fn switch_still_times_out_on_a_silent_selector_read_or_put() {
        use crate::test_support::{app_state, controller_listener, response_json};

        let mut state = app_state(Default::default());
        let _listener = controller_listener(&mut state).await;
        for body in [
            json!({"name":"b","if_unchanged":{"now":"a","saved":null}}),
            json!({"name":"b"}),
        ] {
            let switch = super::switch_proxy_at(
                &state,
                super::CONTROLLER_BASE,
                Duration::from_millis(50),
                "proxy".into(),
                body,
                std::future::ready(None),
                |_| async { panic!("a timed out switch must not be saved") },
            );
            let response = tokio::time::timeout(Duration::from_secs(5), switch)
                .await
                .expect("controller timeout");
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(
                response_json(response).await["message"],
                "Timed out waiting for sing-box"
            );
            assert!(state.config_update.try_lock().is_ok());
        }
    }

    #[tokio::test]
    async fn matching_selection_switches_and_saves_without_forwarding_condition() {
        check_switch(
            json!({"name":"b","if_unchanged":{"now":"a","saved":null}}),
            None,
            StatusCode::NO_CONTENT,
        )
        .await;
    }

    #[tokio::test]
    async fn changed_current_member_rejects_the_switch() {
        check_switch(
            json!({"name":"b","if_unchanged":{"now":"c","saved":null}}),
            None,
            StatusCode::CONFLICT,
        )
        .await;
    }

    #[tokio::test]
    async fn newly_saved_choice_rejects_the_switch_even_if_now_is_unchanged() {
        check_switch(
            json!({"name":"b","if_unchanged":{"now":"a","saved":null}}),
            Some("a"),
            StatusCode::CONFLICT,
        )
        .await;
    }

    #[tokio::test]
    async fn rejected_conditional_put_does_not_cancel_startup() {
        check_switch(
            json!({"name":"missing","if_unchanged":{"now":"a","saved":"a"}}),
            Some("a"),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    #[tokio::test]
    async fn unconditional_switch_ignores_saved_choice_and_cancels_startup() {
        check_switch(json!({"name":"b"}), Some("a"), StatusCode::NO_CONTENT).await;
        check_switch(json!({"name":"missing"}), None, StatusCode::BAD_REQUEST).await;
    }

    #[test]
    fn delay_tests_only_forward_https_targets() {
        for url in [
            None,
            Some("http://example.org"),
            Some("https://example.org"),
        ] {
            let query = super::DelayQuery {
                timeout: None,
                url: url.map(String::from),
            };
            assert!(query.test_url().starts_with("https://"));
        }
    }

    #[tokio::test]
    async fn password_reset_closes_an_existing_real_websocket() {
        use super::*;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let state = crate::test_support::app_state(Default::default());
        crate::auth::set_password(&state.config_path, "ws-password", None).unwrap();
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!("ws://{}", upstream.local_addr().unwrap());
        let upstream_task = tokio::spawn(async move {
            let (tcp, _) = upstream.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            ws.send(TungsteniteMessage::Text("live".into()))
                .await
                .unwrap();
            let _ = ws.next().await;
        });
        let handler_state = state.clone();
        let app = crate::router::build_router(state.clone())
            .route(
                "/test/traffic",
                axum::routing::get(
                    move |headers: axum::http::HeaderMap, ws: WebSocketUpgrade| {
                        let state = handler_state.clone();
                        let upstream = upstream_url.clone();
                        async move {
                            let id = crate::auth::session(&state, &headers).unwrap().id;
                            ws.on_upgrade(move |socket| {
                                authenticated_traffic_ws(socket, state, id, upstream)
                            })
                        }
                    },
                ),
            )
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::auth::guard,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let origin = format!("http://{address}");
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let response = reqwest::Client::new()
            .post(format!("{origin}/api/auth/login"))
            .header("origin", &origin)
            .json(&serde_json::json!({"password":"ws-password"}))
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success());
        let cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let mut request = format!("ws://{address}/test/traffic")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("cookie", cookie.parse().unwrap());
        request
            .headers_mut()
            .insert("origin", origin.parse().unwrap());
        let (mut socket, _) = connect_async(request).await.unwrap();
        assert_eq!(
            socket.next().await.unwrap().unwrap().into_text().unwrap(),
            "live"
        );
        crate::auth::set_password(&state.config_path, "reset", None).unwrap();
        let closed = tokio::time::timeout(std::time::Duration::from_secs(3), socket.next())
            .await
            .unwrap();
        assert!(!matches!(closed, Some(Ok(TungsteniteMessage::Text(_)))));
        server.abort();
        upstream_task.abort();
        let _ = std::fs::remove_file(crate::auth::auth_path(&state.config_path));
    }
    #[test]
    fn selected_proxy_name_reads_name_from_switch_body() {
        let body = json!({"name": "node-a"});

        assert_eq!(selected_proxy_name(&body), Some("node-a"));
    }

    #[test]
    fn selected_proxy_name_ignores_missing_or_non_string_name() {
        assert_eq!(selected_proxy_name(&json!({})), None);
        assert_eq!(selected_proxy_name(&json!({"name": 123})), None);
    }
}
