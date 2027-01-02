use axum::{extract::State, http::StatusCode, response::Json};
use serde::Deserialize;
use std::{
    future::Future,
    net::IpAddr,
    path::Path,
    sync::{atomic::Ordering, Arc},
    time::Instant,
};
use tokio::time::Duration;

use crate::error::AppError;
use crate::handlers::restoring_proxy_suffix;
use crate::models::{
    ApiResponse, Config, ConnectivityResult, LastProxy, LeftoverRulesRequest, ModeRequest,
    ProxyMode, StatusData, DEFAULT_SOCKS_LISTEN, DEFAULT_SOCKS_PORT,
};
use crate::responses::{status_error, success, success_no_data, HandlerResult};
use crate::services::{
    config::{
        apply_persistent_config_change, gen_config, preflight_restart, restore_config_from_cache,
        save_config_cache, save_config_to, SubFetchPolicy,
    },
    core_watch::{self, while_responsive},
    proxy::{restore_last_proxy, save_last_proxy},
    route_cleanup::{self, LeftoverCore, RouteOwnership},
    route_netlink::{LeftoverProof, LeftoverRemains},
    routing::{self, RuntimePhase},
    runtime,
    singbox::{
        get_sing_box_home, running_child, sing_box_is_running, start_locked, start_sing_internal,
        stop_locked, stop_sing_internal,
    },
};
use crate::state::AppState;

async fn tun_core_running(state: &Arc<AppState>) -> bool {
    let mut slot = state.sing_process.lock().await;
    slot.as_mut().is_some_and(|process| {
        process.routes.is_some() && !matches!(process.child.try_wait(), Ok(Some(_)))
    })
}

/// Runs `scan` without the lifecycle lock: the supervisor, the exit watcher and the
/// automatic restart skip their turn whenever it is taken.
async fn leftovers_while_idle(
    state: &Arc<AppState>,
    scan: impl Future<Output = Option<Vec<String>>>,
) -> Option<Vec<String>> {
    let idle = async || {
        // A separate statement, so that the guard is gone before the next await.
        let free = state.sing_lifecycle.try_lock().is_ok();
        let phase = state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .phase;
        free && !matches!(phase, RuntimePhase::Preparing | RuntimePhase::Starting)
            && !tun_core_running(state).await
    };
    let epoch = state.runtime_epoch.load(Ordering::SeqCst);
    if !idle().await {
        return None;
    }
    let lines = scan.await?;
    (idle().await && routing::is_current(state, epoch)).then_some(lines)
}

pub async fn get_status(State(state): State<Arc<AppState>>) -> Json<ApiResponse<StatusData>> {
    status_in(state, &get_sing_box_home()).await
}

pub(crate) async fn status_in(state: Arc<AppState>, home: &Path) -> Json<ApiResponse<StatusData>> {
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
    let mut core_unresponsive_secs = None;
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
                    let running = alive && runtime.phase == RuntimePhase::Ready;
                    if running {
                        core_unresponsive_secs =
                            core_watch::unresponsive_secs(&state, proc.pid, proc.started_at);
                    }
                    let uptime = proc.started_at.elapsed().as_secs();
                    (running, proc.child.id(), Some(uptime))
                }
                Err(_) => (false, None, None),
            }
        } else {
            (false, None, None)
        }
    }; // sing_process 锁在此处释放
    let leftover_core_pid = if !alive && pid.is_none() && runtime.phase == RuntimePhase::Failed {
        let slot = state.sing_process.lock().await;
        LeftoverCore::find(home, slot.as_ref().map(|proc| proc.pid)).map(|core| core.pid())
    } else {
        None
    };

    let initializing = state
        .initializing
        .load(std::sync::atomic::Ordering::Relaxed);
    let warning = state.config_warning.lock().await.clone();
    let config_source = state.config_source.lock().await.clone();
    let (wanted, recorded_unrecorded) = runtime::wanted_state_details(&state).await;
    let core_restart = core_watch::lock(&state).restarts.status(
        core_watch::now(),
        running,
        core_unresponsive_secs.is_some(),
        wanted.running && !state.upgrading.load(Ordering::SeqCst),
    );
    let config = state.config.read().await.clone();
    let unrecorded =
        recorded_unrecorded && !running && (!config.nodes.is_empty() || !config.subs.is_empty());
    let recovery = state
        .recovery
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .status(Instant::now(), unrecorded, runtime.phase);
    let leftover_rules = if initializing
        || matches!(
            runtime.phase,
            RuntimePhase::Preparing | RuntimePhase::Starting
        )
        || recovery.state == crate::services::supervisor::RecoveryState::Starting
        || matches!(core_restart, Some(core_watch::RestartStatus::Restarting))
    {
        None
    } else {
        leftovers_while_idle(&state, async {
            tokio::time::timeout(
                Duration::from_millis(250),
                route_cleanup::leftover_lines_without_record(home),
            )
            .await
            .ok()
            .flatten()
        })
        .await
    };
    let mode = config.mode;
    let auto_switch = config.auto_switch;
    let node_health = if running
        && core_unresponsive_secs.is_none()
        && !matches!(core_restart, Some(core_watch::RestartStatus::Restarting))
    {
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
            sub_direct: config.sub_direct,
            pid,
            core_unresponsive_secs,
            core_restart,
            leftover_core_pid,
            leftover_rules,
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
            match while_responsive(state, active_proxy())
                .await
                .flatten()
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
    start_or_restart(&state, false, prepare_config, activate).await
}

pub async fn restart_service(State(state): State<Arc<AppState>>) -> HandlerResult {
    start_or_restart(&state, true, prepare_config, activate).await
}

type ServiceError = (StatusCode, Json<ApiResponse<()>>);

async fn record_running(state: &AppState, epoch: u64) -> Result<(), ServiceError> {
    match runtime::record_running_if_current(state, epoch).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(status_error(
            StatusCode::CONFLICT,
            "START_CANCELLED: service stop superseded startup",
        )),
        Err(e) => Err(status_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to save runtime state: {e}"),
        )),
    }
}

async fn report_start_error(state: &Arc<AppState>, epoch: u64, error: &AppError) {
    let running = sing_box_is_running(state).await;
    if routing::is_current(state, epoch) {
        let phase = if running {
            RuntimePhase::Ready
        } else {
            RuntimePhase::Failed
        };
        routing::status(state, phase, None, Some(error.to_string()));
    }
}

async fn start_or_restart(
    state: &Arc<AppState>,
    restart: bool,
    prepare: impl AsyncFnOnce(&Arc<AppState>, u64, bool) -> Result<Config, ServiceError>,
    start: impl AsyncFnOnce(&Arc<AppState>, u64, Config) -> HandlerResult,
) -> HandlerResult {
    // A queued second click must never target the replacement child.
    let _restart = if restart {
        let attempt = {
            let mut watch = core_watch::lock(state);
            state.restart.try_lock().map_err(|_| watch.restarts.join())
        };
        match attempt {
            Ok(guard) => Some(guard),
            // A click racing automatic recovery shares its result, never a second restart.
            Err(Some(joined)) => return joined.await.unwrap_or_else(|_| Err(cancelled())),
            Err(None) => {
                return Err(status_error(
                    StatusCode::CONFLICT,
                    "A restart is already in progress",
                ));
            }
        }
    } else {
        None
    };
    let observed_epoch = state.runtime_epoch.load(Ordering::SeqCst);
    let child = running_child(state).await;
    let leftover = if restart && child.is_none() {
        let slot = state.sing_process.lock().await;
        Some(
            LeftoverCore::find(&get_sing_box_home(), slot.as_ref().map(|proc| proc.pid))
                .ok_or_else(|| status_error(StatusCode::BAD_REQUEST, "No sing-box to restart"))?,
        )
    } else {
        None
    };
    if !restart && child.is_some() {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "sing-box is already running",
        ));
    }
    let conflict = |error| status_error(StatusCode::CONFLICT, error);
    let epoch = if restart {
        routing::supersede_if_current(state, observed_epoch).map_err(conflict)?
    } else {
        routing::supersede(state)
    };
    routing::retry_nft_rules();
    crate::services::supervisor::note_explicit_start_or_stop(state);

    if let Some(core) = leftover {
        let _config_update = state.config_update.lock().await;
        let _lifecycle = state.sing_lifecycle.lock().await;
        routing::check_current(state, epoch).map_err(conflict)?;
        if sing_box_is_running(state).await {
            return Err(status_error(StatusCode::CONFLICT, "sing-box was replaced"));
        }
        record_running(state, epoch).await?;
        if let Err(error) = core.terminate(state, epoch).await {
            report_start_error(state, epoch, &error).await;
            return Err(status_error(StatusCode::CONFLICT, error));
        }
    }

    prepare_host(state, epoch).await?;
    // Configuration generation and restoring the saved selection share the update lock.
    let _config_update = state.config_update.lock().await;
    let result = apply_start(state, epoch, child, false, prepare, start).await;
    if result.is_ok() {
        core_watch::lock(state).restarts = Default::default();
    }
    result
}

fn cancelled() -> ServiceError {
    status_error(
        StatusCode::CONFLICT,
        "START_CANCELLED: automatic restart cancelled",
    )
}

async fn prepare_host(state: &Arc<AppState>, epoch: u64) -> Result<(), ServiceError> {
    let mode = state.config.read().await.mode;
    if let Err(error) = routing::prepare_host(state, mode, epoch).await {
        report_start_error(state, epoch, &error).await;
        return Err(status_error(StatusCode::SERVICE_UNAVAILABLE, error));
    }
    Ok(())
}

async fn automatic_allowed(state: &AppState, epoch: u64, child: Option<(u32, Instant)>) -> bool {
    // Reading the wish can wait for a write. Check the live child and verdict afterwards.
    if !runtime::wanted_state(state).await.running {
        return false;
    }
    if let Some((pid, started_at)) = child {
        if running_child(state).await != child
            || core_watch::unresponsive_secs(state, pid, started_at).is_none()
        {
            return false;
        }
    }
    routing::is_current(state, epoch)
        && !state.initializing.load(Ordering::SeqCst)
        && !state.upgrading.load(Ordering::SeqCst)
}

pub(crate) async fn restart_unresponsive(state: &Arc<AppState>, child: (u32, Instant), epoch: u64) {
    automatic_restart(
        state,
        child,
        epoch,
        prepare_config,
        async |state, epoch, config| {
            let started = start_locked(state, config.mode, epoch).await;
            tokio::select! {
                _ = routing::until_superseded(state, epoch) => Err(cancelled()),
                result = finish_start(state, epoch, config, started, true) => result,
            }
        },
    )
    .await;
}

async fn automatic_restart(
    state: &Arc<AppState>,
    child: (u32, Instant),
    epoch: u64,
    prepare: impl AsyncFnOnce(&Arc<AppState>, u64, bool) -> Result<Config, ServiceError>,
    start: impl AsyncFnOnce(&Arc<AppState>, u64, Config) -> HandlerResult,
) {
    let Ok(_config_update) = state.config_update.try_lock() else {
        return;
    };
    let Ok(_lifecycle) = state.sing_lifecycle.try_lock() else {
        return;
    };
    if !automatic_allowed(state, epoch, Some(child)).await {
        return;
    }
    let restart = {
        let mut watch = core_watch::lock(state);
        let Ok(guard) = state.restart.try_lock() else {
            return;
        };
        if !watch.restarts.begin(core_watch::now(), child.0) {
            return;
        }
        guard
    };
    let result = async {
        prepare_host(state, epoch).await?;
        apply_start(state, epoch, Some(child), true, prepare, start).await
    }
    .await;
    let mut watch = core_watch::lock(state);
    watch.restarts.finish(core_watch::now(), result);
    drop(restart);
}

async fn apply_start(
    state: &Arc<AppState>,
    epoch: u64,
    child: Option<(u32, Instant)>,
    automatic: bool,
    prepare: impl AsyncFnOnce(&Arc<AppState>, u64, bool) -> Result<Config, ServiceError>,
    start: impl AsyncFnOnce(&Arc<AppState>, u64, Config) -> HandlerResult,
) -> HandlerResult {
    let conflict = |error| status_error(StatusCode::CONFLICT, error);
    routing::check_current(state, epoch).map_err(conflict)?;
    let config = tokio::select! {
        result = prepare(state, epoch, child.is_some()) => result?,
        _ = routing::until_superseded(state, epoch), if automatic => return Err(cancelled()),
    };
    if let Some(child) = child {
        // Automatic attempts already hold both locks and must never change the user's wish.
        let _lifecycle = if automatic {
            if !automatic_allowed(state, epoch, Some(child)).await {
                return Err(cancelled());
            }
            None
        } else {
            let guard = state.sing_lifecycle.lock().await;
            routing::check_current(state, epoch).map_err(conflict)?;
            if running_child(state).await != Some(child) {
                return Err(status_error(StatusCode::CONFLICT, "sing-box was replaced"));
            }
            // Persist the running wish before any interruption, even after a failed user stop.
            record_running(state, epoch).await?;
            Some(guard)
        };
        routing::check_current(state, epoch).map_err(conflict)?;
        if let Some(error) = stop_locked(state).await {
            let error = AppError::message(error);
            report_start_error(state, epoch, &error).await;
            return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
        }
    }
    if automatic && !automatic_allowed(state, epoch, None).await {
        return Err(cancelled());
    }
    routing::check_current(state, epoch).map_err(conflict)?;
    start(state, epoch, config).await
}

async fn prepare_config(
    state: &Arc<AppState>,
    epoch: u64,
    validate: bool,
) -> Result<Config, ServiceError> {
    let config_path = get_sing_box_home().join("config.json");
    if !config_path.exists() {
        let config = state.config.read().await.clone();
        match restore_config_from_cache(&config, state).await {
            Ok(_) => {
                *state.config_source.lock().await = Some("cache".to_string());
                *state.config_warning.lock().await =
                    Some("当前使用上次成功生成的缓存配置，订阅未在启动时自动刷新".to_string());
            }
            // 缓存未命中时才生成。只有订阅节点缓存也是空的（首装/用户清了缓存）
            // 才会真的联网抓一次，否则一律复用已存节点。
            Err(cache_err) => {
                match gen_config(&config, state, SubFetchPolicy::CacheOrBootstrap).await {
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
                        report_start_error(state, epoch, &generate_err).await;
                        return Err(status_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to prepare sing-box config: cache restore failed: {cache_err}; regenerate failed: {generate_err}"),
                        ));
                    }
                }
            }
        }
    }
    let config = state.config.read().await.clone();
    routing::check_current(state, epoch).map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let result = match routing::prepare_existing(&config, state).await {
        Ok(()) if validate => preflight_restart(&config, state, epoch).await,
        result => result,
    };
    if let Err(error) = result {
        report_start_error(state, epoch, &error).await;
        return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
    }
    Ok(config)
}

async fn activate(state: &Arc<AppState>, epoch: u64, config: Config) -> HandlerResult {
    let started = start_sing_internal(state, epoch).await;
    finish_start(state, epoch, config, started, false).await
}

async fn finish_start(
    state: &Arc<AppState>,
    epoch: u64,
    config: Config,
    started: crate::error::AppResult<()>,
    automatic: bool,
) -> HandlerResult {
    match started {
        Ok(_) => {
            routing::check_current(state, epoch)
                .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
            if !automatic {
                record_running(state, epoch).await?;
            }
            // Restore under the configuration lock so a delayed task cannot
            // overwrite a newer CLI or web node selection.
            restore_last_proxy(state).await;
            save_config_cache(&config).await;
            Ok(success_no_data("sing-box started successfully"))
        }
        Err(AppError::AlreadyRunning) => Err(status_error(
            StatusCode::BAD_REQUEST,
            "sing-box is already running",
        )),
        Err(e) => {
            report_start_error(state, epoch, &e).await;
            Err(status_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to start: {}", e),
            ))
        }
    }
}

fn leftover_rules_conflict() -> ServiceError {
    status_error(
        StatusCode::CONFLICT,
        "LEFTOVER_RULES_CHANGED: the leftover network rules changed; reload the status and try again",
    )
}

fn confirmed_leftovers(
    proof: LeftoverProof,
    rules: &[String],
) -> Result<LeftoverRemains, ServiceError> {
    match proof {
        LeftoverProof::Owned(remains) if !rules.is_empty() && remains.lines == rules => Ok(remains),
        _ => Err(leftover_rules_conflict()),
    }
}

pub async fn clear_leftover_rules(
    State(state): State<Arc<AppState>>,
    Json(request): Json<LeftoverRulesRequest>,
) -> HandlerResult {
    let _lifecycle = state.sing_lifecycle.lock().await;
    if tun_core_running(&state).await
        || RouteOwnership::has_usable_record(&get_sing_box_home()).await
    {
        return Err(leftover_rules_conflict());
    }
    let proof = route_cleanup::scan_leftovers(9000, 32768, "2022", "sing-tun")
        .await
        .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
    let remains = confirmed_leftovers(proof, &request.rules)?;
    route_cleanup::delete_leftovers(remains, "sing-tun")
        .await
        .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
    Ok(success_no_data("Leftover network rules removed"))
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
    core_watch::lock(&state).restarts = Default::default();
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
    use crate::services::core_watch::{self, tests::simulate_hang, RestartStatus};
    use crate::services::routing::{self, RuntimePhase};
    use crate::services::runtime;
    use crate::state::{AppState, NodeHealthRuntime};
    use crate::test_support::{app_state, fake_core};
    use axum::http::StatusCode;
    use std::sync::{atomic::Ordering, Arc};

    #[test]
    fn clearing_requires_the_exact_list_or_returns_conflict() {
        use super::{confirmed_leftovers, LeftoverProof, LeftoverRemains};

        let lines = vec![
            "9002: from all nop".to_string(),
            "nftables: inet sing-box".into(),
        ];
        let proof = LeftoverProof::Owned(LeftoverRemains {
            rules: Default::default(),
            redirect_routes: Default::default(),
            nft_handle: Some(1),
            lines: lines.clone(),
        });
        assert!(confirmed_leftovers(proof.clone(), &lines).is_ok());
        for changed in [
            vec![],
            lines[..1].to_vec(),
            vec![lines[1].clone(), lines[0].clone()],
            vec![lines[0].clone(), lines[0].clone()],
        ] {
            assert_eq!(
                confirmed_leftovers(proof.clone(), &changed).unwrap_err().0,
                StatusCode::CONFLICT
            );
        }
        for absent in [LeftoverProof::Clean, LeftoverProof::Foreign] {
            assert_eq!(
                confirmed_leftovers(absent, &lines).unwrap_err().0,
                StatusCode::CONFLICT
            );
        }
    }

    #[tokio::test]
    async fn leftover_scan_leaves_the_lifecycle_free_and_is_dropped_when_something_begins() {
        use super::leftovers_while_idle;

        let state = app_state(Config::default());
        let lines = vec!["9002: from all nop".to_string()];
        let found = leftovers_while_idle(&state, async {
            assert!(state.sing_lifecycle.try_lock().is_ok());
            Some(lines.clone())
        })
        .await;
        assert_eq!(found, Some(lines.clone()));
        assert_eq!(leftovers_while_idle(&state, async { None }).await, None);

        let superseded = leftovers_while_idle(&state, async {
            routing::supersede(&state);
            Some(lines.clone())
        });
        assert_eq!(superseded.await, None);

        let mut guard = None;
        let locked = leftovers_while_idle(&state, async {
            guard = Some(state.sing_lifecycle.try_lock().unwrap());
            Some(lines.clone())
        });
        assert_eq!(locked.await, None);
        let skipped = async || {
            leftovers_while_idle(&state, async { panic!("must not scan while busy") }).await
        };
        assert_eq!(skipped().await, None);
        drop(guard);

        let preparing = leftovers_while_idle(&state, async {
            routing::status(&state, RuntimePhase::Preparing, None, None);
            Some(lines.clone())
        });
        assert_eq!(preparing.await, None);
        assert_eq!(skipped().await, None);

        // A running pool core does not hide the lines, one with a TUN does.
        fake_core(&state).await;
        let with_pool = leftovers_while_idle(&state, async { Some(lines.clone()) });
        assert_eq!(with_pool.await, Some(lines.clone()));
        let with_tun = leftovers_while_idle(&state, async {
            let mut slot = state.sing_process.lock().await;
            slot.as_mut().unwrap().routes =
                Some(Arc::new(crate::services::route_cleanup::tests::owner()));
            Some(lines.clone())
        });
        assert_eq!(with_tun.await, None);
        assert_eq!(skipped().await, None);
    }

    async fn restart_state() -> Arc<AppState> {
        let state = app_state(Config {
            mode: ProxyMode::Pool,
            ..Default::default()
        });
        runtime::use_test_path(&state, state.config_path.with_extension("runtime.json")).await;
        fake_core(&state).await;
        state
    }

    async fn prepared(
        state: &Arc<AppState>,
        _: u64,
        validate: bool,
    ) -> Result<Config, super::ServiceError> {
        assert!(validate);
        assert!(super::sing_box_is_running(state).await);
        assert!(state.config_update.try_lock().is_err());
        Ok(state.config.read().await.clone())
    }

    async fn hung_state() -> (Arc<AppState>, (u32, std::time::Instant)) {
        let state = restart_state().await;
        state.wanted_state.lock().await.state.running = true;
        let child = super::running_child(&state).await.unwrap();
        simulate_hang(&state, Some(child));
        (state, child)
    }

    async fn replace(state: &Arc<AppState>, epoch: u64, config: Config) -> super::HandlerResult {
        assert_eq!(config.mode, ProxyMode::Pool);
        assert!(routing::is_current(state, epoch));
        assert!(runtime::wanted_state(state).await.running);
        assert!(super::running_child(state).await.is_none());
        fake_core(state).await;
        Ok(super::success_no_data("started"))
    }

    #[tokio::test]
    async fn only_a_current_hung_child_with_running_intent_restarts_when_all_locks_are_free() {
        let mut state = restart_state().await;
        Arc::get_mut(&mut state).unwrap().embedded = true;
        let child = super::running_child(&state).await.unwrap();
        let skip = || {
            super::automatic_restart(
                &state,
                child,
                0,
                async |_, _, _| panic!("ineligible attempt must not prepare"),
                replace,
            )
        };
        state.wanted_state.lock().await.state.running = true;
        skip().await;
        simulate_hang(&state, Some(child));
        state.wanted_state.lock().await.state.running = false;
        skip().await;
        state.wanted_state.lock().await.state.running = true;
        for flag in [&state.initializing, &state.shutting_down, &state.upgrading] {
            flag.store(true, Ordering::SeqCst);
            skip().await;
            flag.store(false, Ordering::SeqCst);
        }
        routing::status(&state, RuntimePhase::Starting, None, None);
        skip().await;
        routing::status(&state, RuntimePhase::Ready, None, None);
        for lock in [&state.config_update, &state.sing_lifecycle, &state.restart] {
            let _guard = lock.lock().await;
            skip().await;
        }
        let epoch = routing::supersede(&state);
        skip().await;
        assert_eq!(super::running_child(&state).await, Some(child));
        let status = get_status(State(state.clone())).await.0.data.unwrap();
        assert_eq!(status.core_restart, Some(RestartStatus::Restarting));
        crate::services::supervisor::note_unexpected_exit(&state, Some(9), "earlier crash".into());
        super::automatic_restart(&state, child, epoch, prepared, replace).await;
        let replacement = super::running_child(&state).await;
        assert_ne!(replacement, Some(child));
        assert!(routing::is_current(&state, epoch));
        let status = get_status(State(state.clone())).await.0.data.unwrap();
        assert_eq!(status.recovery.exits, 1);
        assert!(matches!(
            status.core_restart,
            Some(RestartStatus::Recovered { count: 1, .. })
        ));
        simulate_hang(&state, replacement);
        super::automatic_restart(&state, replacement.unwrap(), epoch, prepared, replace).await;
        assert_eq!(super::running_child(&state).await, replacement);
        assert!(super::stop_locked(&state).await.is_none());
        super::automatic_restart(&state, child, epoch, prepared, replace).await;
        assert!(super::running_child(&state).await.is_none());
    }

    #[tokio::test]
    async fn bad_preflight_preserves_the_hung_child_and_waits_until_a_manual_restart() {
        let (state, child) = hung_state().await;
        super::automatic_restart(
            &state,
            child,
            0,
            async |state, epoch, validate| {
                prepared(state, epoch, validate).await?;
                Err(super::status_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "bad config",
                ))
            },
            replace,
        )
        .await;
        super::automatic_restart(&state, child, 0, prepared, replace).await;
        assert_eq!(super::running_child(&state).await, Some(child));
        let status = get_status(State(state.clone())).await.0.data.unwrap();
        assert!(matches!(
            status.core_restart,
            Some(RestartStatus::Waiting {
                next_attempt_secs: 1..=60
            })
        ));
        assert!(super::start_or_restart(&state, true, prepared, replace)
            .await
            .is_ok());
        assert!(core_watch::lock(&state).restarts.due(core_watch::now()));
        assert!(super::stop_locked(&state).await.is_none());
        tokio::fs::remove_file(state.config_path.with_extension("runtime.json"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn failed_replacement_leaves_running_intent_and_a_user_start_resets_the_count() {
        let (state, child) = hung_state().await;
        super::automatic_restart(&state, child, 0, prepared, async |state, epoch, config| {
            super::finish_start(state, epoch, config, Err(AppError::message("failed")), true).await
        })
        .await;
        assert!(super::running_child(&state).await.is_none());
        let status = get_status(State(state.clone())).await.0.data.unwrap();
        assert_eq!(status.runtime.phase, RuntimePhase::Failed);
        assert!(status.core_restart.is_none());
        assert!(runtime::wanted_state(&state).await.running);
        assert!(!core_watch::lock(&state).restarts.due(core_watch::now()));
        let result = super::start_or_restart(
            &state,
            false,
            async |state, _, validate| {
                assert!(!validate);
                Ok(state.config.read().await.clone())
            },
            replace,
        )
        .await;
        assert!(result.is_ok());
        assert!(core_watch::lock(&state).restarts.due(core_watch::now()));
        assert!(super::stop_locked(&state).await.is_none());
    }

    #[tokio::test]
    async fn automatic_restart_rechecks_the_child_verdict_and_intent_after_validation() {
        for change in ["identity", "answered", "mode", "upgrade", "wish"] {
            let (state, child) = hung_state().await;
            super::automatic_restart(
                &state,
                child,
                0,
                async |state, epoch, validate| {
                    let config = prepared(state, epoch, validate).await?;
                    match change {
                        "identity" => {
                            state.sing_process.lock().await.as_mut().unwrap().started_at +=
                                std::time::Duration::from_secs(1)
                        }
                        "answered" => core_watch::tests::simulate_answer(state, child),
                        "mode" => {
                            routing::supersede(state);
                        }
                        "upgrade" => state.upgrading.store(true, Ordering::SeqCst),
                        _ => state.wanted_state.lock().await.state.running = false,
                    }
                    Ok(config)
                },
                async |_, _, _| panic!("stale restart after {change}"),
            )
            .await;
            assert_eq!(super::running_child(&state).await.unwrap().0, child.0);
            assert!(super::stop_locked(&state).await.is_none());
        }
    }

    #[tokio::test]
    async fn stop_and_shutdown_cancel_pending_automatic_preparation() {
        for shutdown in [false, true] {
            let (state, child) = hung_state().await;
            let entered = tokio::sync::Notify::new();
            let restart = super::automatic_restart(
                &state,
                child,
                0,
                async |_, _, _| {
                    entered.notify_one();
                    std::future::pending().await
                },
                replace,
            );
            let cancel = async {
                entered.notified().await;
                if shutdown {
                    state.shutting_down.store(true, Ordering::SeqCst);
                } else {
                    assert!(super::stop_service(State(state.clone())).await.is_ok());
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(restart, cancel);
            })
            .await
            .expect("must release the lifecycle and configuration locks");
            if shutdown {
                assert_eq!(super::running_child(&state).await, Some(child));
                assert!(super::stop_locked(&state).await.is_none());
            } else {
                assert!(super::running_child(&state).await.is_none());
                assert!(runtime::wanted_state(&state).await.user_stopped);
                assert!(core_watch::lock(&state).restarts.due(core_watch::now()));
                tokio::fs::remove_file(state.config_path.with_extension("runtime.json"))
                    .await
                    .unwrap();
            }
        }
    }

    #[tokio::test]
    async fn restart_click_in_the_automatic_stop_gap_shares_one_result() {
        let (state, child) = hung_state().await;
        let button = super::start_or_restart(
            &state,
            true,
            async |_, _, _| panic!("button must not start a second restart"),
            replace,
        );
        tokio::pin!(button);
        super::automatic_restart(&state, child, 0, prepared, async |state, epoch, config| {
            let status = get_status(State(state.clone())).await.0.data.unwrap();
            assert!(!status.running);
            assert_eq!(status.core_restart, Some(RestartStatus::Restarting));
            assert!(futures::poll!(button.as_mut()).is_pending());
            replace(state, epoch, config).await
        })
        .await;
        assert!(matches!(button.await, Ok(response) if response.0.message == "started"));
        assert!(core_watch::lock(&state).restarts.due(core_watch::now()));
        assert!(super::stop_locked(&state).await.is_none());
    }

    #[tokio::test]
    async fn restart_without_a_target_is_a_bad_request_with_no_side_effects() {
        use tower::ServiceExt;
        let state = app_state(Config::default());
        let app = crate::test_support::authenticated_router(state.clone()).await;
        let response = app
            .oneshot(crate::test_support::empty_request(
                "POST",
                "/api/service/restart",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), 0);
        assert!(!state.startup_cancelled.load(Ordering::SeqCst));
        assert_eq!(
            runtime::wanted_state(&state).await,
            runtime::RuntimeState::default()
        );
    }

    #[tokio::test]
    async fn restart_rejects_bad_configuration_without_stopping_the_child() {
        async fn assert_unresponsive(state: &Arc<AppState>) {
            let status = get_status(State(state.clone())).await.0.data.unwrap();
            assert!(status.running);
            assert!(status.core_unresponsive_secs.is_some());
        }

        let state = restart_state().await;
        let child = super::running_child(&state).await;
        crate::services::core_watch::tests::simulate_hang(&state, child);
        assert_unresponsive(&state).await;
        let response = super::start_or_restart(
            &state,
            true,
            async |state, epoch, validate| {
                assert!(validate);
                assert_unresponsive(state).await;
                let error = AppError::message("invalid configuration");
                super::report_start_error(state, epoch, &error).await;
                Err(super::status_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error,
                ))
            },
            async |_, _, _| panic!("invalid configuration must not start"),
        )
        .await;
        assert!(matches!(
            response,
            Err((StatusCode::INTERNAL_SERVER_ERROR, _))
        ));
        assert_eq!(child, super::running_child(&state).await);
        assert_unresponsive(&state).await;
        assert_eq!(
            state.runtime_status.lock().unwrap().phase,
            RuntimePhase::Ready
        );
        assert!(super::stop_locked(&state).await.is_none());
    }

    #[tokio::test]
    async fn restart_keeps_running_intent_during_the_gap_and_rejects_a_second_click() {
        let state = restart_state().await;
        let path = state.config_path.with_extension("runtime.json");
        let original = super::running_child(&state).await;
        let result =
            super::start_or_restart(&state, true, prepared, async |state, epoch, config| {
                assert_eq!(config.mode, ProxyMode::Pool);
                assert!(super::running_child(state).await.is_none());
                let status = get_status(State(state.clone())).await.0.data.unwrap();
                assert!(!status.running);
                let wanted = runtime::RuntimeState {
                    running: true,
                    user_stopped: false,
                };
                assert_eq!(runtime::wanted_state(state).await, wanted);
                let disk: runtime::RuntimeState =
                    serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
                assert_eq!(disk, wanted);
                let replacement = fake_core(state).await;
                let second = super::restart_service(State(state.clone())).await;
                assert!(matches!(second, Err((StatusCode::CONFLICT, _))));
                assert!(routing::is_current(state, epoch));
                assert_eq!(super::running_child(state).await.unwrap().0, replacement);
                Ok(super::success_no_data("started"))
            })
            .await;
        assert!(result.is_ok());
        assert_ne!(super::running_child(&state).await, original);
        assert!(super::stop_locked(&state).await.is_none());
        tokio::fs::remove_file(path).await.unwrap();
    }

    #[tokio::test]
    async fn restart_proceeds_while_switch_proxies_and_connections_wait_for_the_core() {
        use crate::services::core_watch::tests::simulate_hang;
        use crate::test_support::{
            authenticated_router, controller_listener, empty_request, json_request,
        };
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tower::ServiceExt;

        let mut state = restart_state().await;
        let listener = controller_listener(&mut state).await;
        let app = authenticated_router(state.clone()).await;
        let original = super::running_child(&state).await;
        let switch = json_request(
            "PUT",
            "/api/clash/proxies/proxy",
            serde_json::json!({"name":"b"}),
        );
        let mut sockets = Vec::new();
        let restart = async {
            for _ in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(socket);
                let mut line = String::new();
                assert!(reader.read_line(&mut line).await.unwrap() > 0);
                sockets.push(reader);
            }
            assert!(state.config_update.try_lock().is_err());
            for path in ["/api/status", "/api/auth/status"] {
                let response = app
                    .clone()
                    .oneshot(empty_request("GET", path))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
            }
            simulate_hang(&state, original);
            super::start_or_restart(&state, true, prepared, async |state, _, _| {
                fake_core(state).await;
                Ok(super::success_no_data("started"))
            })
            .await
        };
        let (switch, proxies, connections, restarted) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(
                    app.clone().oneshot(switch),
                    app.clone()
                        .oneshot(empty_request("GET", "/api/clash/proxies")),
                    app.clone()
                        .oneshot(empty_request("GET", "/api/clash/connections")),
                    restart,
                )
            })
            .await
            .expect("restart must not wait for the controller timeout");
        assert!(restarted.is_ok());
        for response in [switch, proxies, connections] {
            assert_eq!(response.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        assert_ne!(super::running_child(&state).await, original);
        assert!(super::stop_locked(&state).await.is_none());
        tokio::fs::remove_file(state.config_path.with_extension("runtime.json"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn explicit_stop_during_restart_wins_even_while_configuration_is_locked() {
        let state = restart_state().await;
        let path = state.config_path.with_extension("runtime.json");
        runtime::record_running_if_current(&state, 0).await.unwrap();
        let entered = tokio::sync::Notify::new();
        let restart = super::start_or_restart(
            &state,
            true,
            async |state, epoch, validate| {
                let config = prepared(state, epoch, validate).await?;
                entered.notify_one();
                routing::until_superseded(state, epoch).await;
                Ok(config)
            },
            async |_, _, _| panic!("cancelled restart must not start"),
        );
        let stop = async {
            entered.notified().await;
            super::stop_service(State(state.clone())).await
        };
        let (restart, stop) = tokio::join!(restart, stop);
        assert!(matches!(restart, Err((StatusCode::CONFLICT, _))));
        assert!(stop.is_ok());
        assert!(super::running_child(&state).await.is_none());
        let disk: runtime::RuntimeState =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        assert!(disk.user_stopped);
        assert!(!disk.running);
        assert_eq!(runtime::wanted_state(&state).await, disk);
        tokio::fs::remove_file(path).await.unwrap();
    }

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
