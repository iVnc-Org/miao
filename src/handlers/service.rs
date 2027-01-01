use axum::{extract::State, http::StatusCode, response::Json};
use serde::Deserialize;
use std::{future::Future, net::IpAddr, sync::Arc, time::Instant};
use tokio::time::Duration;

use crate::error::AppError;
use crate::handlers::restoring_proxy_suffix;
use crate::models::{
    ApiResponse, ConnectivityResult, LastProxy, ModeRequest, ProxyMode, StatusData,
    DEFAULT_SOCKS_LISTEN, DEFAULT_SOCKS_PORT,
};
use crate::responses::{status_error, success, success_no_data, HandlerResult};
use crate::services::{
    config::{
        apply_persistent_config_change, gen_config, restore_config_from_cache, save_config_cache,
        save_config_to, SubFetchPolicy,
    },
    proxy::{restore_last_proxy, save_last_proxy},
    routing::{self, RuntimePhase},
    runtime,
    singbox::{get_sing_box_home, sing_box_is_running, start_sing_internal, stop_sing_internal},
};
use crate::state::AppState;

pub async fn get_status(State(state): State<Arc<AppState>>) -> Json<ApiResponse<StatusData>> {
    *state
        .status_requested_at
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = Some(Instant::now());
    let alive = sing_box_is_running(&state).await;
    let mut runtime = state
        .runtime_status
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    // Keep the process handle until lifecycle cleanup has removed its owned rules.
    let (running, pid, uptime_secs) = {
        let mut lock = state.sing_process.lock().await;

        if let Some(ref mut proc) = *lock {
            if let Some(dns) = &proc.dns {
                runtime.dns = Some(dns.diagnostic().await);
            }
            if let Some(error) = proc
                .firewall
                .as_ref()
                .and_then(|firewall| firewall.diagnostic())
            {
                runtime.error = Some(error);
            }
            match proc.child.try_wait() {
                Ok(Some(_)) => (false, None, None),
                Ok(None) => {
                    let uptime = proc.started_at.elapsed().as_secs();
                    (
                        alive && runtime.phase == RuntimePhase::Ready,
                        proc.child.id(),
                        Some(uptime),
                    )
                }
                Err(_) => (false, None, None),
            }
        } else {
            (false, None, None)
        }
    }; // sing_process 锁在此处释放

    let initializing = state
        .initializing
        .load(std::sync::atomic::Ordering::Relaxed);
    let warning = state.config_warning.lock().await.clone();
    let config_source = state.config_source.lock().await.clone();
    let (_, recorded_unrecorded) = runtime::wanted_state_details(&state).await;
    let config = state.config.read().await.clone();
    let unrecorded =
        recorded_unrecorded && !running && (!config.nodes.is_empty() || !config.subs.is_empty());
    let recovery = state
        .recovery
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .status(Instant::now(), unrecorded, runtime.phase);
    let mode = config.mode;
    let auto_switch = config.auto_switch;
    let node_health = if running {
        state
            .node_health
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    } else {
        crate::state::NodeHealthRuntime::unknown()
    }
    .api(auto_switch, Instant::now());
    let sub_update =
        crate::services::sub_schedule::status(&state, &config, uptime_secs.filter(|_| running))
            .await;

    success(
        if running { "running" } else { "stopped" },
        StatusData {
            running,
            initializing,
            mode,
            tun: config.tun,
            runtime,
            node_health,
            sub_update,
            pid,
            uptime_secs,
            warning,
            config_source,
            recovery,
        },
    )
}

async fn current_active_proxy(state: &Arc<AppState>) -> Option<String> {
    let response = state
        .http_client
        .get(format!(
            "{}/proxies/proxy",
            crate::services::failover::CONTROLLER_BASE
        ))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    response
        .json::<serde_json::Value>()
        .await
        .ok()?
        .get("now")?
        .as_str()
        .map(str::to_string)
}

#[derive(Deserialize)]
pub(crate) struct AutoSwitchRequest {
    enabled: bool,
}

pub async fn set_auto_switch(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AutoSwitchRequest>,
) -> HandlerResult {
    let active_state = state.clone();
    set_auto_switch_with_saver(
        &state,
        req.enabled,
        move || {
            let state = active_state.clone();
            async move { current_active_proxy(&state).await }
        },
        |selection| {
            let selection = selection.clone();
            async move { save_last_proxy(&selection).await }
        },
    )
    .await
}

async fn set_auto_switch_with_saver<F, Fut, A, AFut>(
    state: &Arc<AppState>,
    enabled: bool,
    active_proxy: A,
    save_selection: F,
) -> HandlerResult
where
    F: FnOnce(&LastProxy) -> Fut,
    Fut: Future<Output = crate::error::AppResult<()>>,
    A: FnOnce() -> AFut,
    AFut: Future<Output = Option<String>>,
{
    let _config_update = state.config_update.lock().await;
    let old_config = state.config.read().await.clone();
    if old_config.auto_switch == enabled {
        return Ok(success_no_data("Auto switch unchanged"));
    }

    let active_to_save = if enabled {
        None
    } else {
        let health = state
            .node_health
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if health.temporary {
            match active_proxy()
                .await
                .or(health.active)
                .filter(|active| !active.is_empty())
            {
                Some(active) => Some(active),
                None => {
                    return Err(status_error(
                        StatusCode::CONFLICT,
                        "Cannot disable auto switch before the active node is known",
                    ))
                }
            }
        } else {
            None
        }
    };

    let mut new_config = old_config.clone();
    new_config.auto_switch = enabled;
    if let Err(error) = save_config_to(&state.config_path, &new_config).await {
        return Err(status_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save auto switch setting: {error}"),
        ));
    }

    if let Some(active) = active_to_save {
        let selection = LastProxy {
            group: "proxy".into(),
            name: active,
        };
        if let Err(error) = save_selection(&selection).await {
            let rollback = save_config_to(&state.config_path, &old_config)
                .await
                .err()
                .map(|rollback| format!("; rollback failed: {rollback}"))
                .unwrap_or_default();
            return Err(status_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to save the active node as the selection: {error}{rollback}"),
            ));
        }
    }

    *state.config.write().await = new_config;
    Ok(success_no_data("Auto switch setting saved"))
}

pub async fn start_service(State(state): State<Arc<AppState>>) -> HandlerResult {
    if sing_box_is_running(&state).await {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "sing-box is already running",
        ));
    }
    routing::retry_nft_rules();
    let epoch = routing::supersede(&state);
    crate::services::supervisor::note_explicit_start_or_stop(&state);
    let mode = state.config.read().await.mode;
    if let Err(error) = routing::prepare_host(&state, mode, epoch).await {
        if routing::is_current(&state, epoch) {
            routing::status(&state, RuntimePhase::Failed, None, Some(error.to_string()));
        }
        return Err(status_error(StatusCode::SERVICE_UNAVAILABLE, error));
    }
    // 与其它会重新生成配置的 handler 共用同一把锁：start 也可能走到 gen_config，
    // 不持锁会和并发的配置变更互相覆盖生成产物与端口分配账本。
    state
        .startup_cancelled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let _config_update = state.config_update.lock().await;
    routing::check_current(&state, epoch).map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let config_path = get_sing_box_home().join("config.json");
    if !config_path.exists() {
        let config = state.config.read().await.clone();
        match restore_config_from_cache(&config, &state).await {
            Ok(_) => {
                *state.config_source.lock().await = Some("cache".to_string());
                *state.config_warning.lock().await =
                    Some("当前使用上次成功生成的缓存配置，订阅未在启动时自动刷新".to_string());
            }
            // 缓存未命中时才生成。只有订阅节点缓存也是空的（首装/用户清了缓存）
            // 才会真的联网抓一次，否则一律复用已存节点。
            Err(cache_err) => {
                match gen_config(&config, &state, SubFetchPolicy::CacheOrBootstrap).await {
                    Ok(outcome) => {
                        *state.config_source.lock().await = Some("generated".to_string());
                        if outcome.has_sub_nodes() || config.subs.is_empty() {
                            save_config_cache(&config).await;
                            *state.config_warning.lock().await = None;
                        } else if !config.subs.is_empty() {
                            *state.config_warning.lock().await =
                                Some("订阅节点缓存为空，请点击刷新订阅".to_string());
                        }
                    }
                    Err(generate_err) => {
                        if routing::is_current(&state, epoch) {
                            routing::status(
                                &state,
                                RuntimePhase::Failed,
                                None,
                                Some(generate_err.to_string()),
                            );
                        }
                        return Err(status_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!(
                                "Failed to prepare sing-box config: cache restore failed: {}; regenerate failed: {}",
                                cache_err, generate_err
                            ),
                        ));
                    }
                }
            }
        }
    }
    let config = state.config.read().await.clone();
    if let Err(error) = routing::prepare_existing(&config, &state).await {
        if routing::is_current(&state, epoch) {
            routing::status(&state, RuntimePhase::Failed, None, Some(error.to_string()));
        }
        return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
    }

    match start_sing_internal(&state).await {
        Ok(_) => {
            routing::check_current(&state, epoch)
                .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
            match runtime::record_running_if_current(&state, epoch).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(status_error(
                        StatusCode::CONFLICT,
                        "START_CANCELLED: service stop superseded startup",
                    ));
                }
                Err(e) => {
                    return Err(status_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to save runtime state: {}", e),
                    ));
                }
            }
            // Restore under the configuration lock so a delayed task cannot
            // overwrite a newer CLI or web node selection.
            restore_last_proxy(&state).await;
            save_config_cache(&config).await;
            Ok(success_no_data("sing-box started successfully"))
        }
        Err(AppError::AlreadyRunning) => Err(status_error(
            StatusCode::BAD_REQUEST,
            "sing-box is already running",
        )),
        Err(e) => {
            if routing::is_current(&state, epoch) {
                let phase = if sing_box_is_running(&state).await {
                    RuntimePhase::Ready
                } else {
                    RuntimePhase::Failed
                };
                routing::status(&state, phase, None, Some(e.to_string()));
            }
            Err(status_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to start: {}", e),
            ))
        }
    }
}

async fn stop_after_recording_user_intent(
    state: &Arc<AppState>,
    stop: impl Future<Output = crate::error::AppResult<()>>,
) -> (Option<AppError>, crate::error::AppResult<()>) {
    let record_error = runtime::record_user_stopped(state).await.err();
    crate::services::supervisor::note_explicit_start_or_stop(state);
    // Cancellation and process termination do not queue behind subscription/package I/O.
    // Even when the state file cannot be written, the in-memory wish is already
    // stopped and the core must still be stopped.
    let stop_result = stop.await;
    (record_error, stop_result)
}

pub async fn stop_service(State(state): State<Arc<AppState>>) -> HandlerResult {
    let epoch = routing::supersede(&state);
    let (record_error, stop_result) =
        stop_after_recording_user_intent(&state, stop_sing_internal(&state)).await;
    if let Err(e) = stop_result {
        return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, e));
    }
    if let Some(e) = record_error {
        return Err(status_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save runtime state: {}", e),
        ));
    }
    state
        .startup_cancelled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let _config_update = state.config_update.lock().await;
    routing::check_current(&state, epoch).map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let runtime = state
        .runtime_status
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if runtime.phase == RuntimePhase::Failed {
        return Err(status_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            runtime
                .error
                .unwrap_or_else(|| "Network cleanup failed".into()),
        ));
    }
    Ok(success_no_data("sing-box stopped"))
}

pub async fn set_mode(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ModeRequest>,
) -> HandlerResult {
    if state.config.read().await.mode == req.mode {
        return Ok(success_no_data("Proxy mode unchanged"));
    }
    let epoch = routing::supersede(&state);
    if sing_box_is_running(&state).await {
        routing::prepare_host(&state, req.mode, epoch)
            .await
            .map_err(|e| status_error(StatusCode::SERVICE_UNAVAILABLE, e))?;
    }
    state
        .startup_cancelled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let _config_update = state.config_update.lock().await;
    routing::check_current(&state, epoch).map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let was_running = sing_box_is_running(&state).await;
    let old_config = state.config.read().await.clone();

    if old_config.mode == req.mode {
        return Ok(success_no_data("Proxy mode unchanged"));
    }

    let mut new_config = old_config.clone();
    new_config.mode = req.mode;
    match req.mode {
        ProxyMode::Global => {}
        ProxyMode::Process => {
            let process_proxy = new_config
                .tun_process
                .normalized()
                .map_err(|error| status_error(StatusCode::BAD_REQUEST, error))?;
            process_proxy
                .validate_active()
                .map_err(|error| status_error(StatusCode::BAD_REQUEST, error))?;
            new_config.tun_process = process_proxy;
        }
        ProxyMode::Pool => {
            let pool = new_config
                .share
                .normalized()
                .map_err(|error| status_error(StatusCode::BAD_REQUEST, error))?;
            new_config.share = pool;
        }
    }

    let result = apply_persistent_config_change(
        &state,
        &old_config,
        &new_config,
        was_running,
        SubFetchPolicy::CacheOnly,
    )
    .await;

    match result {
        Ok(_) if was_running => Ok(success_no_data("Proxy mode updated and sing-box restarted")),
        Ok(_) => Ok(success_no_data(format!(
            "Proxy mode updated{}",
            restoring_proxy_suffix(&state).await
        ))),
        Err(e) => Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

#[derive(Deserialize)]
pub(crate) struct ConnectivityRequest {
    url: String,
}

pub async fn test_connectivity(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ConnectivityRequest>,
) -> Json<ApiResponse<ConnectivityResult>> {
    let start = Instant::now();
    let (socks_listen, socks_port) = {
        let config = state.config.read().await;
        (
            config
                .socks_listen
                .clone()
                .unwrap_or_else(|| DEFAULT_SOCKS_LISTEN.to_string()),
            config.socks_port.unwrap_or(DEFAULT_SOCKS_PORT),
        )
    };
    let proxy_url = socks_proxy_url(&socks_listen, socks_port);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .proxy(reqwest::Proxy::all(proxy_url).expect("valid local socks proxy URL"))
        .build();

    let result = match client {
        Ok(client) => match client.head(&req.url).send().await {
            Ok(_) => ConnectivityResult {
                name: String::new(),
                url: req.url,
                latency_ms: Some(start.elapsed().as_millis() as u64),
                success: true,
            },
            Err(_) => ConnectivityResult {
                name: String::new(),
                url: req.url,
                latency_ms: None,
                success: false,
            },
        },
        Err(_) => ConnectivityResult {
            name: String::new(),
            url: req.url,
            latency_ms: None,
            success: false,
        },
    };

    success("Test completed", result)
}

fn socks_proxy_url(listen: &str, port: u16) -> String {
    let host = if listen == "0.0.0.0" {
        DEFAULT_SOCKS_LISTEN
    } else if listen == "::" {
        "::1"
    } else {
        listen
    };

    if host
        .parse::<IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false)
    {
        format!("socks5h://[{host}]:{port}")
    } else {
        format!("socks5h://{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use axum::extract::State;

    use super::{
        get_status, set_auto_switch, set_auto_switch_with_saver, socks_proxy_url,
        stop_after_recording_user_intent, AutoSwitchRequest,
    };
    use crate::error::AppError;
    use crate::models::{Config, NodeHealthState, ProxyMode};
    use crate::services::runtime;
    use crate::state::NodeHealthRuntime;
    use crate::test_support::app_state;
    use std::sync::Arc;

    #[tokio::test]
    async fn get_status_reports_stopped_when_no_process_exists() {
        let state = app_state(Config::default());

        let axum::response::Json(response) = get_status(State(state)).await;

        assert!(response.success);
        assert_eq!(response.message, "stopped");
        let data = response.data.unwrap();
        assert!(!data.running);
        assert!(data.pid.is_none());
        assert!(data.uptime_secs.is_none());
        let recovery = serde_json::to_value(&data.recovery).unwrap();
        assert_eq!(recovery["state"], "idle");
        assert_eq!(recovery["attempt"], 0);
        assert_eq!(recovery["max_attempts"], 10);
        assert_eq!(recovery["exits"], 0);
        assert_eq!(recovery["unrecorded"], false);
    }

    #[tokio::test]
    async fn recovery_unrecorded_requires_old_state_file_stopped_proxy_and_configured_nodes() {
        let state = app_state(Config {
            subs: vec!["https://example.com/sub".into()],
            ..Default::default()
        });
        state.wanted_state.lock().await.unrecorded = true;

        let axum::response::Json(response) = get_status(State(state)).await;

        assert!(response.data.unwrap().recovery.unrecorded);
    }

    #[tokio::test]
    async fn stop_intent_is_recorded_before_a_failing_core_stop() {
        let state = app_state(Config::default());
        let path = std::env::temp_dir().join(format!(
            "miao-stop-before-failure-{}.json",
            std::process::id()
        ));
        let _ = tokio::fs::remove_file(&path).await;
        runtime::use_test_path(state.as_ref(), path.clone()).await;
        let observed_state = state.clone();
        let (record_error, stop_result) = stop_after_recording_user_intent(&state, async move {
            let wanted = runtime::wanted_state(&observed_state).await;
            assert!(!wanted.running);
            assert!(wanted.user_stopped);
            Err(AppError::message("stop failed"))
        })
        .await;

        assert!(record_error.is_none());
        assert!(stop_result.is_err());
        let wanted = runtime::wanted_state(&state).await;
        assert!(!wanted.running);
        assert!(wanted.user_stopped);
        let disk: serde_json::Value =
            serde_json::from_str(&tokio::fs::read_to_string(&path).await.unwrap()).unwrap();
        assert_eq!(disk["running"], false);
        assert_eq!(disk["user_stopped"], true);
        let _ = tokio::fs::remove_file(path).await;
    }

    #[tokio::test]
    async fn auto_switch_setting_saves_without_restart_and_is_visible_in_status() {
        let state = app_state(Config::default());
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);

        let response = set_auto_switch(
            State(state.clone()),
            axum::response::Json(AutoSwitchRequest { enabled: true }),
        )
        .await;
        assert!(response.is_ok());
        assert!(state.config.read().await.auto_switch);
        assert_eq!(
            state
                .runtime_epoch
                .load(std::sync::atomic::Ordering::SeqCst),
            epoch,
            "changing the failover option must not restart or supersede the core"
        );
        let saved: Config =
            serde_yaml::from_str(&tokio::fs::read_to_string(&state.config_path).await.unwrap())
                .unwrap();
        assert!(saved.auto_switch);

        let axum::response::Json(status) = get_status(State(state)).await;
        assert!(status.data.unwrap().node_health.auto_switch);
    }

    #[tokio::test]
    async fn disabling_auto_switch_with_a_temporary_node_saves_the_active_node() {
        for health_state in [
            NodeHealthState::Switched,
            NodeHealthState::Down,
            NodeHealthState::AllDown,
        ] {
            let state = app_state(Config {
                auto_switch: true,
                ..Default::default()
            });
            *state.node_health.lock().unwrap() = NodeHealthRuntime {
                state: health_state,
                node: Some("chosen".into()),
                active: Some("temporary".into()),
                outage_since: Some(std::time::Instant::now()),
                temporary: true,
            };
            let saved_selection = Arc::new(std::sync::Mutex::new(None));
            let saved_selection_clone = saved_selection.clone();

            let response = set_auto_switch_with_saver(
                &state,
                false,
                || std::future::ready(None),
                move |selection| {
                    *saved_selection_clone.lock().unwrap() = Some(selection.clone());
                    async move { Ok(()) }
                },
            )
            .await;

            assert!(response.is_ok());
            assert!(!state.config.read().await.auto_switch);
            let selection = saved_selection.lock().unwrap().clone().unwrap();
            assert_eq!(selection.group, "proxy");
            assert_eq!(selection.name, "temporary");
        }
    }

    #[tokio::test]
    async fn disabling_auto_switch_without_a_temporary_node_does_not_save_a_selection() {
        let state = app_state(Config {
            auto_switch: true,
            ..Default::default()
        });
        *state.node_health.lock().unwrap() = NodeHealthRuntime {
            state: NodeHealthState::Down,
            node: Some("chosen".into()),
            active: Some("active".into()),
            outage_since: Some(std::time::Instant::now()),
            temporary: false,
        };
        let saved_selection = Arc::new(std::sync::Mutex::new(None));

        let response = set_auto_switch_with_saver(
            &state,
            false,
            || std::future::ready(Some("controller-active".to_string())),
            {
                let saved_selection = saved_selection.clone();
                move |selection| {
                    *saved_selection.lock().unwrap() = Some(selection.clone());
                    async move { Ok(()) }
                }
            },
        )
        .await;

        assert!(response.is_ok());
        assert!(!state.config.read().await.auto_switch);
        assert!(saved_selection.lock().unwrap().is_none());
    }

    #[test]
    fn socks_proxy_url_handles_wildcard_and_ipv6_listeners() {
        assert_eq!(socks_proxy_url("0.0.0.0", 1080), "socks5h://127.0.0.1:1080");
        assert_eq!(socks_proxy_url("::", 1080), "socks5h://[::1]:1080");
        assert_eq!(socks_proxy_url("::1", 1080), "socks5h://[::1]:1080");
    }

    #[tokio::test]
    async fn get_status_reports_persisted_proxy_mode() {
        let state = app_state(Config {
            mode: ProxyMode::Pool,
            ..Default::default()
        });

        let axum::response::Json(response) = get_status(State(state)).await;

        let data = response.data.unwrap();
        assert_eq!(data.mode, ProxyMode::Pool);
    }
}
