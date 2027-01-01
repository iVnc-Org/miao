use std::{collections::HashSet, convert::Infallible, sync::Arc, time::Duration};

use axum::{
    body::{Body, Bytes},
    extract::{rejection::BytesRejection, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use futures::{future, stream, StreamExt};
use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;

use crate::{
    responses::status_error,
    services::{
        core_watch::while_responsive,
        failover::{
            fetch_selector, probe_once, saved_proxy_name, ProbeVerdict, Timings, CONTROLLER_BASE,
            PROBE_URLS,
        },
        proxy::load_last_proxy,
        singbox::sing_box_is_running,
    },
    state::AppState,
};

const LIMIT: usize = 16;
static PROBES: Semaphore = Semaphore::const_new(LIMIT);

fn requested_names(body: &[u8]) -> serde_json::Result<Option<HashSet<String>>> {
    if body.is_empty() {
        return Ok(None);
    }
    let mut request: Map<String, Value> = serde_json::from_slice(body)?;
    request
        .remove("names")
        .map(serde_json::from_value)
        .transpose()
}

pub async fn test_delays(
    State(state): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let Some(names) = body.ok().and_then(|bytes| requested_names(&bytes).ok()) else {
        return status_error::<()>(StatusCode::BAD_REQUEST, "Invalid delay request")
            .into_response();
    };
    if !sing_box_is_running(&state).await {
        return status_error::<()>(StatusCode::CONFLICT, "Proxy service is not running")
            .into_response();
    }
    let hung = state.core_unresponsive.clone().notified_owned();
    let response = while_responsive(&state, async {
        stream_delays(
            state.http_client.clone(),
            CONTROLLER_BASE.into(),
            saved_proxy_name(load_last_proxy().await),
            names,
        )
        .await
    })
    .await;
    match response {
        None => super::clash::unresponsive(),
        // Once headers are sent, ending without "done" tells the panel the batch failed.
        Some(response) if response.status().is_success() => {
            response.map(|body| Body::from_stream(body.into_data_stream().take_until(hung)))
        }
        Some(response) => response,
    }
}

async fn stream_delays(
    client: reqwest::Client,
    base: String,
    saved: Option<String>,
    names: Option<HashSet<String>>,
) -> Response {
    let timings = Timings {
        probe_timeout: Duration::from_millis(3000),
        ..Default::default()
    };
    let Some(mut selector) = fetch_selector(&client, &base, &timings).await else {
        return status_error::<()>(StatusCode::BAD_GATEWAY, "Failed to read proxy selector")
            .into_response();
    };
    let mut remaining = names.unwrap_or_else(|| selector.all.iter().cloned().collect());
    selector.all.retain(|name| remaining.remove(name));
    let first = json!({"total": selector.all.len(), "now": selector.now, "saved": saved});

    // The body owns every probe and permit, so dropping it cancels the whole batch.
    let probes = stream::iter(selector.all)
        .map(move |name| {
            let (client, base, timings) = (client.clone(), base.clone(), timings.clone());
            async move {
                let _permit = PROBES.acquire().await.ok()?;
                let delay = match probe_once(&client, &base, &name, PROBE_URLS[0], &timings).await {
                    ProbeVerdict::Alive { delay_ms } => Some(delay_ms),
                    ProbeVerdict::Dead => None,
                    ProbeVerdict::Inconclusive => {
                        // A missing member can fail while the controller is still healthy.
                        fetch_selector(&client, &base, &timings).await?;
                        None
                    }
                };
                Some(json!({"name": name, "delay": delay}))
            }
        })
        .buffer_unordered(LIMIT);
    let lines = stream::iter([Some(first)])
        .chain(probes)
        .chain(stream::iter([Some(json!({"done": true}))]))
        .scan((), |_, line| future::ready(line))
        .map(|line| Ok::<_, Infallible>(format!("{line}\n")));

    (
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(lines),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{app_state, response_json, response_text};
    use axum::{
        extract::{Path, Query},
        routing::get,
        Json, Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle};

    async fn controller(members: Vec<String>, routes: Router) -> (String, JoinHandle<()>) {
        let app = routes.route(
            "/proxies/proxy",
            get(move || async move { Json(json!({"now": "a", "all": members})) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, server)
    }

    #[tokio::test]
    async fn streams_distinct_members_and_the_original_selection() {
        let special = "方向/😀 node";
        let routes = Router::new().route(
            "/proxies/{name}/delay",
            get(
                |Path(name): Path<String>,
                 Query(query): Query<std::collections::HashMap<String, String>>| async move {
                    assert_eq!(query["timeout"], "3000");
                    assert_eq!(query["url"], "https://www.gstatic.com/generate_204");
                    match name.as_str() {
                        "a" => Json(json!({"delay": 123})).into_response(),
                        "方向/😀 node" => Json(json!({"delay": 42})).into_response(),
                        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                },
            ),
        );
        let members = vec!["a".into(), "dead".into(), special.into(), "a".into()];
        let (base, server) = controller(members, routes).await;
        let response = stream_delays(reqwest::Client::new(), base, Some("dead".into()), None).await;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/x-ndjson"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let text = response_text(response).await;
        let lines: Vec<Value> = text
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert!(text.ends_with('\n'));
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], json!({"total":3, "now":"a", "saved":"dead"}));
        assert!(lines.contains(&json!({"name":"a","delay":123})));
        assert!(lines.contains(&json!({"name":"dead","delay":null})));
        assert!(lines.contains(&json!({"name":special,"delay":42})));
        assert_eq!(lines[4], json!({"done":true}));
        server.abort();
    }

    #[tokio::test]
    async fn requested_names_limit_both_probes_and_total_to_distinct_members() {
        let (tx, mut probes) = mpsc::unbounded_channel();
        let routes = Router::new().route(
            "/proxies/{name}/delay",
            get(move |Path(name): Path<String>| async move {
                tx.send(name).unwrap();
                Json(json!({"delay": 42}))
            }),
        );
        let special = "方向/😀 node";
        let members = vec!["a".into(), special.into(), special.into()];
        let (base, server) = controller(members, routes).await;
        for (body, expected) in [
            ("", vec!["a", special]),
            ("{}", vec!["a", special]),
            (
                r#"{"names":["方向/😀 node","missing","方向/😀 node"]}"#,
                vec![special],
            ),
            (r#"{"names":[]}"#, vec![]),
            (r#"{"names":["missing"]}"#, vec![]),
        ] {
            let names = requested_names(body.as_bytes()).unwrap();
            let response = stream_delays(reqwest::Client::new(), base.clone(), None, names).await;
            let text = response_text(response).await;
            let lines: Vec<Value> = text
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(
                lines[0],
                json!({"total":expected.len(), "now":"a", "saved":null})
            );
            assert_eq!(lines.len(), expected.len() + 2);
            assert_eq!(lines.last(), Some(&json!({"done":true})));
            let mut tested = Vec::new();
            while let Ok(name) = probes.try_recv() {
                tested.push(name);
            }
            tested.sort();
            assert_eq!(tested, expected);
        }
        server.abort();
    }

    #[tokio::test]
    async fn invalid_body_returns_json_before_contacting_the_controller() {
        use tower::ServiceExt;
        let app = crate::test_support::test_app(Default::default()).await;
        for body in [
            "{",
            "[]",
            "null",
            r#"{"names":"a"}"#,
            r#"{"names":null}"#,
            r#"{"names":["a",1]}"#,
        ] {
            let request = axum::http::Request::post("/api/delays")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(response_json(response).await["success"], false);
        }
    }

    #[tokio::test]
    async fn stopped_or_unreachable_controller_returns_json_before_streaming() {
        let response = test_delays(State(app_state(Default::default())), Ok(Bytes::new())).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response_json(response).await["success"], false);

        let (base, server) = controller(Vec::new(), Router::new()).await;
        let assert_gateway_error = || async {
            let response = stream_delays(reqwest::Client::new(), base.clone(), None, None).await;
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(response_json(response).await["success"], false);
        };
        assert_gateway_error().await;
        server.abort();
        let _ = server.await;
        assert_gateway_error().await;
    }

    #[tokio::test]
    async fn lost_controller_ends_without_done() {
        let (base, server) = controller(vec!["a".into()], Router::new()).await;
        let client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let response = stream_delays(client, base, None, None).await;
        let mut body = response.into_body().into_data_stream();
        let first = body.next().await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&first).unwrap(),
            json!({"total":1, "now":"a", "saved":null})
        );
        server.abort();
        let _ = server.await;
        assert!(body.next().await.is_none());
    }

    static GATED_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct Gate {
        entered: mpsc::UnboundedSender<()>,
        release: Semaphore,
        active: AtomicUsize,
        peak: AtomicUsize,
    }

    async fn gated_controller() -> (
        String,
        Arc<Gate>,
        mpsc::UnboundedReceiver<()>,
        JoinHandle<()>,
    ) {
        let (entered, events) = mpsc::unbounded_channel();
        let gate = Arc::new(Gate {
            entered,
            release: Semaphore::new(0),
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        });
        let routes = Router::new()
            .route(
                "/proxies/{name}/delay",
                get(|State(gate): State<Arc<Gate>>| async move {
                    let active = gate.active.fetch_add(1, Ordering::SeqCst) + 1;
                    gate.peak.fetch_max(active, Ordering::SeqCst);
                    let _ = gate.entered.send(());
                    gate.release.acquire().await.unwrap().forget();
                    gate.active.fetch_sub(1, Ordering::SeqCst);
                    Json(json!({"delay":10}))
                }),
            )
            .with_state(gate.clone());
        let (base, server) = controller((0..32).map(|i| i.to_string()).collect(), routes).await;
        (base, gate, events, server)
    }

    #[tokio::test]
    async fn verdict_ends_an_open_delay_stream_without_done() {
        use crate::services::{core_watch::tests::simulate_hang, singbox::running_child};
        use futures::FutureExt;
        let _guard = GATED_TEST.lock().await;
        let (base, gate, mut events, server) = gated_controller().await;
        let mut state = app_state(Default::default());
        Arc::get_mut(&mut state).unwrap().http_client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(base).unwrap())
            .build()
            .unwrap();
        crate::test_support::fake_core(&state).await;
        let response = test_delays(State(state.clone()), Ok(Bytes::new())).await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body().into_data_stream();
        assert!(body.next().await.is_some());
        tokio::select! {
            _ = events.recv() => (),
            _ = body.next() => panic!("probe ended before verdict"),
        };
        simulate_hang(&state, running_child(&state).await);
        assert!(matches!(body.next().now_or_never(), Some(None)));
        gate.release.add_permits(32);
        server.abort();
    }

    #[tokio::test]
    async fn two_streams_share_sixteen_slots() {
        let _guard = GATED_TEST.lock().await;
        let (base, gate, mut events, server) = gated_controller().await;
        let client = reqwest::Client::new();
        let (a, b) = tokio::join!(
            stream_delays(client.clone(), base.clone(), None, None),
            stream_delays(client, base, None, None)
        );
        let (a, b, ()) = tokio::join!(response_text(a), response_text(b), async {
            for _ in 0..16 {
                events.recv().await.unwrap();
            }
            gate.release.add_permits(64);
        });
        assert_eq!(a.lines().count(), 34);
        assert_eq!(b.lines().count(), 34);
        assert_eq!(gate.peak.load(Ordering::SeqCst), 16);
        server.abort();
    }

    #[tokio::test]
    async fn disconnect_drops_the_queue_and_releases_slots() {
        let _guard = GATED_TEST.lock().await;
        let (base, gate, mut events, server) = gated_controller().await;
        let response = stream_delays(reqwest::Client::new(), base, None, None).await;
        let mut body = response.into_body().into_data_stream();
        assert!(body.next().await.is_some());
        tokio::select! {
            _ = events.recv() => (),
            _ = body.next() => panic!("probe ended before release"),
        }
        drop(body);
        gate.release.add_permits(32);
        let _slots = PROBES.acquire_many(16).await.unwrap();
        assert!(events.len() < 16);
        server.abort();
    }
}
