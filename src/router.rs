use std::sync::Arc;

use axum::{
    routing::{delete, get, post, put},
    Router,
};

use crate::handlers::{
    clash::{
        close_connection, connections, get_proxies, switch_proxy, test_proxy_delay, traffic_ws,
    },
    delays::test_delays,
    nodes::{add_node, delete_node, get_node_inventory, get_nodes, update_node},
    proxy::set_last_proxy,
    service::{
        clear_leftover_rules, get_status, restart_service, set_auto_switch, set_mode,
        start_service, stop_service, test_connectivity,
    },
    share::{get_share, get_share_endpoints, set_share, test_share_endpoint},
    static_assets::{serve_favicon, serve_index},
    subs::{
        add_sub, add_sub_content, delete_sub, get_subs, refresh_subs, replace_sub, set_sub_direct,
        set_sub_schedule,
    },
    tun_process::{get_tun_process, set_tun_process},
    version::{get_version, upgrade},
};
use crate::state::AppState;

pub fn build_router(app_state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/auth/status", get(crate::auth::status))
        .route("/api/auth/login", post(crate::auth::login))
        .route("/api/auth/setup", post(crate::auth::setup))
        .route("/api/auth/logout", post(crate::auth::logout))
        .route("/api/auth/password", put(crate::auth::change_password))
        .route("/", get(serve_index))
        .route("/favicon.svg", get(serve_favicon))
        .route("/api/status", get(get_status))
        .route(
            "/api/autostart",
            get(crate::handlers::autostart::get_autostart)
                .put(crate::handlers::autostart::put_autostart),
        )
        .route(
            "/api/tun",
            get(crate::handlers::tun::get).put(crate::handlers::tun::set),
        )
        .route(
            "/api/vps/preflight",
            post(crate::handlers::vps::preflight)
                .layer(axum::middleware::from_fn(crate::handlers::vps::no_store)),
        )
        .route(
            "/api/vps/deployments",
            get(crate::handlers::vps::list)
                .post(crate::handlers::vps::start)
                .layer(axum::middleware::from_fn(crate::handlers::vps::no_store)),
        )
        .route(
            "/api/vps/deployments/{id}",
            get(crate::handlers::vps::get)
                .layer(axum::middleware::from_fn(crate::handlers::vps::no_store)),
        )
        .route("/api/service/start", post(start_service))
        .route("/api/service/stop", post(stop_service))
        .route("/api/service/restart", post(restart_service))
        .route(
            "/api/service/leftover-rules/clear",
            post(clear_leftover_rules),
        )
        .route("/api/mode", post(set_mode))
        .route("/api/auto-switch", put(set_auto_switch))
        .route("/api/tun-process", get(get_tun_process))
        .route("/api/tun-process", post(set_tun_process))
        .route("/api/programs", get(crate::handlers::programs::get))
        .route("/api/share", get(get_share))
        .route("/api/share", post(set_share))
        .route("/api/share/endpoints", get(get_share_endpoints))
        .route("/api/share/test", post(test_share_endpoint))
        .route("/api/connectivity", post(test_connectivity))
        .route("/api/version", get(get_version))
        .route(
            "/api/upgrade",
            get(crate::handlers::version::get_upgrade).post(upgrade),
        )
        .route(
            "/api/upgrade/cancel",
            post(crate::handlers::version::cancel_upgrade),
        )
        .route("/api/subs", get(get_subs))
        .route("/api/subs", post(add_sub))
        .route("/api/subs/content", post(add_sub_content))
        .route("/api/subs", put(replace_sub))
        .route("/api/subs", delete(delete_sub))
        .route("/api/subs/refresh", post(refresh_subs))
        .route("/api/subs/schedule", put(set_sub_schedule))
        .route("/api/subs/direct", put(set_sub_direct))
        .route("/api/nodes", get(get_nodes))
        .route("/api/nodes", post(add_node))
        .route("/api/nodes", put(update_node))
        .route("/api/nodes", delete(delete_node))
        .route("/api/proxies", get(get_node_inventory))
        .route("/api/delays", post(test_delays))
        .route("/api/clash/proxies", get(get_proxies))
        .route("/api/clash/proxies/{group}", put(switch_proxy))
        .route("/api/clash/proxies/{name}/delay", get(test_proxy_delay))
        .route("/api/clash/traffic", get(traffic_ws))
        .route(
            "/api/clash/connections",
            get(connections).delete(connections),
        )
        .route("/api/clash/connections/{id}", delete(close_connection))
        .route("/api/last-proxy", post(set_last_proxy))
        .layer(axum::middleware::from_fn_with_state(
            app_state.clone(),
            crate::auth::guard,
        ))
        .with_state(app_state)
}

#[cfg(test)]
mod tests {
    use axum::http::{header::CONTENT_TYPE, StatusCode};
    use serde_json::json;
    use tower::ServiceExt;

    #[tokio::test]
    async fn routing_preferences_are_readable_and_invalid_interfaces_are_rejected() {
        let mut config = crate::models::Config::default();
        config.tun.lan_interfaces = vec!["br-lan".into()];
        let app = crate::test_support::test_app(config).await;
        let response = app
            .clone()
            .oneshot(crate::test_support::empty_request("GET", "/api/tun"))
            .await
            .unwrap();
        let value = crate::test_support::response_json(response).await;
        assert_eq!(value["data"]["routing"], "auto");
        for legacy in ["nftables", "policy_route"] {
            let response = app
                .clone()
                .oneshot(crate::test_support::json_request(
                    "PUT",
                    "/api/tun",
                    serde_json::json!({"routing":legacy}),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let response = app
                .clone()
                .oneshot(crate::test_support::empty_request("GET", "/api/tun"))
                .await
                .unwrap();
            let value = crate::test_support::response_json(response).await;
            assert_eq!(value["data"]["routing"], "auto");
            assert_eq!(
                value["data"]["lan_interfaces"],
                serde_json::json!(["br-lan"])
            );
        }
        let response = app
            .oneshot(crate::test_support::json_request(
                "PUT",
                "/api/tun",
                serde_json::json!({"routing":"policy_route", "lan_interfaces":["../wan"]}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    }

    use crate::{
        models::Config,
        test_support::{empty_request, json_request, response_json, response_text, test_app},
    };

    #[tokio::test]
    async fn subscription_schedule_validates_persists_and_leaves_the_runtime_alone() {
        use std::sync::atomic::Ordering;
        let state = crate::test_support::app_state(Config {
            auto_switch: true,
            subs: vec!["https://example.com/sub".into()],
            ..Default::default()
        });
        let app = crate::test_support::authenticated_router(state.clone()).await;
        let path = "/api/subs/schedule";
        let initial = response_json(
            app.clone()
                .oneshot(empty_request("GET", "/api/status"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            initial["data"]["sub_update"],
            json!({"hours":null, "next_secs":null, "last":null})
        );
        for invalid in [
            json!({}),
            json!(null),
            json!({"hours":0}),
            json!({"hours":721}),
            json!({"hours":-1}),
            json!({"hours":2.5}),
            json!({"hours":"24"}),
            json!({"hours":true}),
        ] {
            let response = app
                .clone()
                .oneshot(json_request("PUT", path, invalid))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(state.config.read().await.sub_update_hours, None);
        for hours in [Some(1), Some(720), Some(24), None] {
            let response = app
                .clone()
                .oneshot(json_request("PUT", path, json!({"hours": hours})))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let status = response_json(
                app.clone()
                    .oneshot(empty_request("GET", "/api/status"))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(
                status["data"]["sub_update"],
                json!({"hours":hours, "next_secs":null, "last":null})
            );
            let yaml = tokio::fs::read_to_string(&state.config_path).await.unwrap();
            assert_eq!(yaml.contains("sub_update_hours:"), hours.is_some());
            let saved: Config = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(saved.sub_update_hours, hours);
            assert!(saved.auto_switch);
            assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), 0);
            assert!(!state.startup_cancelled.load(Ordering::SeqCst));
            assert!(state.sing_process.lock().await.is_none());
        }
        let _ = tokio::fs::remove_file(&state.config_path).await;
    }

    #[tokio::test]
    async fn direct_downloads_validate_persist_and_leave_an_unconcerned_core_alone() {
        use crate::models::ProxyMode;
        use std::sync::atomic::Ordering;
        let state = crate::test_support::app_state(Config {
            subs: vec!["https://example.com/sub".into()],
            ..Default::default()
        });
        let app = crate::test_support::authenticated_router(state.clone()).await;
        let put = |body| {
            app.clone()
                .oneshot(json_request("PUT", "/api/subs/direct", body))
        };
        for invalid in [
            json!({}),
            json!(null),
            json!({"enabled":"true"}),
            json!({"enabled":1}),
        ] {
            assert_eq!(
                put(invalid).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert!(!state.config.read().await.sub_direct);

        // A stopped core first, then one whose mode does not use the setting.
        for mode in [ProxyMode::Global, ProxyMode::Pool] {
            state.config.write().await.mode = mode;
            let pid = match mode {
                ProxyMode::Pool => Some(crate::test_support::fake_core(&state).await),
                _ => None,
            };
            for enabled in [true, true, false] {
                let response = put(json!({"enabled":enabled})).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let response = app
                    .clone()
                    .oneshot(empty_request("GET", "/api/status"))
                    .await
                    .unwrap();
                let status = response_json(response).await;
                assert_eq!(status["data"]["sub_direct"], enabled);
                let yaml = tokio::fs::read_to_string(&state.config_path).await.unwrap();
                assert_eq!(yaml.contains("sub_direct"), enabled);
                let saved: Config = serde_yaml::from_str(&yaml).unwrap();
                assert_eq!(saved.sub_direct, enabled);
                assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), 0);
                let process = state.sing_process.lock().await;
                assert_eq!(process.as_ref().map(|core| core.pid), pid);
            }
        }

        // The same value does not restart a core that uses the setting.
        state.config.write().await.mode = ProxyMode::Global;
        let before = state.sing_process.lock().await.as_ref().unwrap().pid;
        assert_eq!(
            put(json!({"enabled":false})).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), 0);
        assert_eq!(
            state.sing_process.lock().await.as_ref().unwrap().pid,
            before
        );
        let _ = tokio::fs::remove_file(&state.config_path).await;
    }

    #[tokio::test]
    async fn a_failed_change_of_direct_downloads_keeps_the_setting_and_the_running_core() {
        let _runtime_lock = crate::test_support::runtime_dir_lock().lock().await;
        let _store_lock = crate::test_support::subscription_store_lock().lock().await;
        // The only node is unusable, so that no configuration can be generated.
        let state = crate::test_support::app_state(Config {
            nodes: vec!["{invalid-json".into()],
            ..Default::default()
        });
        let app = crate::test_support::authenticated_router(state.clone()).await;
        let pid = crate::test_support::fake_core(&state).await;
        state.sing_process.lock().await.as_mut().unwrap().sub_direct =
            Some(crate::services::sub_direct::Inbound::for_test(6269, "old"));
        let response = app
            .oneshot(json_request(
                "PUT",
                "/api/subs/direct",
                json!({"enabled":true}),
            ))
            .await
            .unwrap();
        assert!(!response.status().is_success());
        assert!(!state.config.read().await.sub_direct);
        let process = state.sing_process.lock().await;
        let core = process.as_ref().unwrap();
        assert_eq!(core.pid, pid);
        assert!(core.sub_direct.is_some());
        drop(process);
        let _ = tokio::fs::remove_file(&state.config_path).await;
    }

    #[tokio::test]
    async fn auto_switch_route_saves_and_is_reported_in_status() {
        let app = test_app(Config::default()).await;

        let response = app
            .clone()
            .oneshot(json_request(
                "PUT",
                "/api/auto-switch",
                json!({"enabled": true}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let value = response_json(response).await;
        assert_eq!(value["success"], true);

        let response = app
            .oneshot(empty_request("GET", "/api/status"))
            .await
            .unwrap();
        let value = response_json(response).await;
        assert_eq!(value["data"]["node_health"]["auto_switch"], true);
        assert_eq!(value["data"]["node_health"]["state"], "unknown");
    }

    #[tokio::test]
    async fn router_serves_index_page() {
        let app = test_app(Config::default()).await;

        let response = app.oneshot(empty_request("GET", "/")).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response_text(response).await;
        assert!(body.contains("Miao 控制面板"));
    }

    #[tokio::test]
    async fn router_serves_favicon_with_svg_content_type() {
        let app = test_app(Config::default()).await;

        let response = app
            .oneshot(empty_request("GET", "/favicon.svg"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "image/svg+xml"
        );
        let body = response_text(response).await;
        assert!(body.contains("<svg"));
    }

    #[tokio::test]
    async fn router_returns_status_payload() {
        let app = test_app(Config::default()).await;

        let response = app
            .oneshot(empty_request("GET", "/api/status"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = response_json(response).await;
        assert_eq!(json["success"], true);
        assert_eq!(json["message"], "stopped");
        assert_eq!(json["data"]["running"], false);
        assert_eq!(json["data"]["mode"], "global");
    }

    #[tokio::test]
    async fn router_rejects_proxy_pool_tests_outside_pool_mode() {
        let app = test_app(Config::default()).await;

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/share/test",
                json!({"tag": "node-a", "port": 50000}),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert_eq!(json["message"], "Proxy pool mode is not active");
    }

    #[tokio::test]
    async fn router_requires_a_running_service_for_proxy_pool_tests() {
        let app = test_app(Config {
            mode: crate::models::ProxyMode::Pool,
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/share/test",
                json!({"tag": "node-a", "port": 50000}),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert_eq!(json["message"], "Proxy service is not running");
    }

    #[tokio::test]
    async fn router_returns_version_build_info() {
        let app = test_app(Config::default()).await;

        let response = app
            .oneshot(empty_request("GET", "/api/version"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = response_json(response).await;
        assert_eq!(json["success"], true);
        assert!(!json["data"]["current"].as_str().unwrap().is_empty());
        assert!(json["data"].get("commit_short").is_some());
        assert!(json["data"].get("commit_full").is_some());
        assert!(json["data"].get("commit_url").is_some());
    }

    #[tokio::test]
    async fn router_returns_node_list_payload() {
        let app = test_app(Config {
            nodes: vec![ r#"{"type":"hysteria2","tag":"router-node","server":"node.example.com","server_port":443,"password":"secret","up_mbps":40,"down_mbps":350,"tls":{"enabled":true,"server_name":"sni.example.com","insecure":true}}"#.to_string(), ],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(empty_request("GET", "/api/nodes"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = response_json(response).await;
        assert_eq!(json["success"], true);
        assert_eq!(json["message"], "Nodes loaded");
        assert_eq!(json["data"][0]["tag"], "router-node");
        assert_eq!(json["data"][0]["server"], "node.example.com");
        assert_eq!(json["data"][0]["sni"], "sni.example.com");
        assert_eq!(json["data"][0]["outbound"]["password"], "secret");
    }

    #[tokio::test]
    async fn router_returns_persistent_proxy_inventory() {
        let app = test_app(Config {
            nodes: vec![
                r#"{"type":"socks","tag":"inventory-node","server":"127.0.0.1","server_port":1081}"#
                    .to_string(),
            ],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(empty_request("GET", "/api/proxies"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = response_json(response).await;
        assert_eq!(json["success"], true);
        assert_eq!(json["message"], "Proxy inventory loaded");
        assert_eq!(json["data"]["nodes"][0]["tag"], "inventory-node");
    }

    #[tokio::test]
    async fn router_accepts_the_persisted_mode_contract() {
        let app = test_app(Config::default()).await;

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/mode",
                json!({ "mode": "global" }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = response_json(response).await;
        assert_eq!(json["success"], true);
        assert_eq!(json["message"], "Proxy mode unchanged");
    }

    #[tokio::test]
    async fn router_returns_subscription_list_payload() {
        let app = test_app(Config {
            subs: vec!["https://example.com/subscription".to_string()],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(empty_request("GET", "/api/subs"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let json = response_json(response).await;
        assert_eq!(json["success"], true);
        assert_eq!(json["message"], "Subscriptions loaded");
        assert_eq!(json["data"][0]["url"], "https://example.com/subscription");
        assert_eq!(json["data"][0]["local"], false);
        assert_eq!(json["data"][0]["node_count"], 0);
    }

    #[tokio::test]
    async fn router_rejects_empty_pasted_subscription_content() {
        let app = test_app(Config::default()).await;

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/subs/content",
                json!({ "content": "  ", "name": "Local" }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert_eq!(json["message"], "Subscription content cannot be empty");
    }

    #[tokio::test]
    async fn router_rejects_duplicate_subscription_with_bad_request() {
        let app = test_app(Config {
            subs: vec!["https://example.com/subscription".to_string()],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/subs",
                json!({ "url": "https://example.com/subscription" }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert_eq!(json["message"], "Subscription already exists");
    }

    #[tokio::test]
    async fn router_exposes_atomic_subscription_replacement() {
        let app = test_app(Config {
            subs: vec!["https://example.com/subscription".to_string()],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "PUT",
                "/api/subs",
                json!({
                    "old_url": "https://example.com/subscription",
                    "new_url": "ftp://example.com/replacement"
                }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert!(json["message"].as_str().unwrap().contains("HTTP"));
    }

    #[tokio::test]
    async fn router_returns_not_found_when_deleting_missing_subscription() {
        let app = test_app(Config {
            subs: vec!["https://example.com/subscription".to_string()],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "DELETE",
                "/api/subs",
                json!({ "url": "https://example.com/missing" }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert_eq!(json["message"], "Subscription not found");
    }

    #[tokio::test]
    async fn router_rejects_duplicate_node_with_bad_request() {
        let app = test_app(Config {
            nodes: vec![ r#"{"type":"hysteria2","tag":"router-node","server":"node.example.com","server_port":443,"password":"password123","up_mbps":40,"down_mbps":350,"tls":{"enabled":true,"insecure":true}}"#.to_string(), ],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "POST",
                "/api/nodes",
                json!({
                    "tag": "router-node",
                    "server": "node.example.com",
                    "server_port": 443,
                    "password": "password123"
                }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert!(json["message"].as_str().unwrap().contains("重复"));
    }

    #[tokio::test]
    async fn router_returns_not_found_when_updating_missing_node() {
        let app = test_app(Config {
            nodes: vec![
                r#"{"type":"socks","tag":"router-node","server":"127.0.0.1","server_port":1080}"#
                    .to_string(),
            ],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "PUT",
                "/api/nodes",
                json!({
                    "original_tag": "missing-node",
                    "node_type": "socks",
                    "tag": "updated-node",
                    "server": "127.0.0.1",
                    "server_port": 1081
                }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert_eq!(json["message"], "Node not found");
    }

    #[tokio::test]
    async fn router_rejects_node_update_with_duplicate_tag() {
        let app = test_app(Config {
            nodes: vec![
                r#"{"type":"socks","tag":"first-node","server":"127.0.0.1","server_port":1080}"#
                    .to_string(),
                r#"{"type":"socks","tag":"second-node","server":"127.0.0.1","server_port":1081}"#
                    .to_string(),
            ],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "PUT",
                "/api/nodes",
                json!({
                    "original_tag": "first-node",
                    "node_type": "socks",
                    "tag": "SECOND-NODE",
                    "server": "127.0.0.1",
                    "server_port": 1082
                }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert!(json["message"].as_str().unwrap().contains("重复"));
    }

    #[tokio::test]
    async fn router_returns_not_found_when_deleting_missing_node() {
        let app = test_app(Config {
            nodes: vec![ r#"{"type":"hysteria2","tag":"router-node","server":"node.example.com","server_port":443,"password":"secret","up_mbps":40,"down_mbps":350,"tls":{"enabled":true,"insecure":true}}"#.to_string(), ],
            ..Default::default()
        })
        .await;

        let response = app
            .oneshot(json_request(
                "DELETE",
                "/api/nodes",
                json!({ "tag": "missing-node" }),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let json = response_json(response).await;
        assert_eq!(json["success"], false);
        assert_eq!(json["message"], "Node not found");
    }
    #[tokio::test]
    async fn autostart_api_reports_shape_and_refuses_embedded_writes() {
        let state = crate::test_support::app_state(crate::models::Config::default());
        state
            .autostart
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .embedded = true;
        let app = crate::test_support::authenticated_router(state).await;

        let response = app
            .clone()
            .oneshot(crate::test_support::empty_request("GET", "/api/autostart"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = crate::test_support::response_json(response).await;
        let data = &body["data"];
        assert!(data.get("supported").is_some());
        assert!(data.get("init").is_some());
        assert!(data.get("state").is_some());
        assert!(data.get("running_as_service").is_some());
        assert!(data.get("writable_by_others").is_some());
        assert!(data.get("file").is_some());
        assert!(data.get("reason").is_some());
        assert_eq!(data["reason"]["code"], "AUTOSTART_EMBEDDED");

        let response = app
            .oneshot(crate::test_support::json_request(
                "PUT",
                "/api/autostart",
                json!({"enabled": true}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = crate::test_support::response_json(response).await;
        assert_eq!(body["success"], false);
        assert_eq!(body["data"]["code"], "AUTOSTART_EMBEDDED");
    }
}
