use axum::{extract::State, http::StatusCode, response::Json};
use sha2::{Digest, Sha256};
use std::sync::{atomic::Ordering, Arc};

use crate::handlers::restoring_proxy_suffix;
use crate::models::{
    ApiResponse, Config, ContentSubRequest, LastProxy, RefreshFailure, RefreshSubsData,
    ReplaceSubRequest, SubFailure, SubFailureData, SubFailureKind, SubRequest, SubState, SubStatus,
};
use crate::responses::{status_error, status_error_data, success, success_no_data, HandlerResult};
use crate::services::{
    config::{
        answer_is_only_notice_nodes, apply_persistent_config_change,
        apply_persistent_config_change_with_epoch, fetch_subscription_nodes,
        persist_subscription_change_without_runtime, refresh_subscriptions_runtime, save_config_to,
        sing_box_pid, SubFetchPolicy,
    },
    openwrt_dns,
    proxy::load_last_proxy,
    routing::{self, RuntimePhase},
    runtime,
    singbox::sing_box_is_running,
    sub_nodes::{
        hydrate_sub_status, is_local_subscription, load_sub_nodes, save_sub_nodes, unix_seconds,
        StoredNode, SubNodeStore, LOCAL_SUBSCRIPTION_PREFIX,
    },
    subscription::{parse_subscription_text, subscription_host_label},
};
use crate::state::AppState;
use crate::validation::Validator;

async fn subscription_change_should_start(
    state: &Arc<AppState>,
    old_config: &crate::models::Config,
) -> (bool, bool) {
    let was_running = sing_box_is_running(state).await;
    if was_running {
        return (true, true);
    }
    (
        old_config.subs.is_empty()
            && old_config.nodes.is_empty()
            && !runtime::wanted_state(state).await.user_stopped,
        false,
    )
}

async fn record_successful_subscription_start(
    state: &Arc<AppState>,
    epoch: u64,
) -> Result<(), crate::error::AppError> {
    match runtime::record_running_if_current(state, epoch).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(crate::error::AppError::message(
            "START_CANCELLED: service stop superseded startup",
        )),
        Err(error) => Err(error),
    }
}

fn apply_error_status(error: &crate::error::AppError) -> StatusCode {
    if error.to_string().contains("START_CANCELLED") {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

const MAX_PASTED_SUBSCRIPTION_BYTES: usize = 1024 * 1024;
const MAX_SUBSCRIPTION_NAME_CHARS: usize = 80;

pub async fn set_sub_schedule(
    State(state): State<Arc<AppState>>,
    body: Result<Json<serde_json::Value>, axum::extract::rejection::JsonRejection>,
) -> HandlerResult {
    let invalid = || {
        status_error(
            StatusCode::BAD_REQUEST,
            "Expected hours from 1 to 720 or null",
        )
    };
    let Json(body) = body.map_err(|_| invalid())?;
    let hours = match body.get("hours").ok_or_else(invalid)? {
        serde_json::Value::Null => None,
        value => Some(
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (1..=crate::models::config::MAX_SUB_UPDATE_HOURS).contains(n))
                .ok_or_else(invalid)?,
        ),
    };
    let _config_update = state.config_update.lock().await;
    let mut config = state.config.read().await.clone();
    if config.sub_update_hours != hours {
        config.sub_update_hours = hours;
        save_config_to(&state.config_path, &config)
            .await
            .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
        *state.config.write().await = config;
    }
    Ok(success_no_data("Subscription schedule saved"))
}

#[derive(serde::Deserialize)]
pub struct SubDirectRequest {
    enabled: bool,
}

#[derive(serde::Serialize)]
pub struct SubDirectChange {
    /// Saved, but only the next start of the core puts it into effect.
    next_start: bool,
}

pub async fn set_sub_direct(
    State(state): State<Arc<AppState>>,
    body: Result<Json<SubDirectRequest>, axum::extract::rejection::JsonRejection>,
) -> HandlerResult<SubDirectChange> {
    let Json(SubDirectRequest { enabled }) = body.map_err(|_| {
        status_error(
            StatusCode::BAD_REQUEST,
            "Expected enabled to be true or false",
        )
    })?;
    change_sub_direct(&state, enabled, openwrt_dns::backend_answers()).await
}

async fn change_sub_direct(
    state: &Arc<AppState>,
    enabled: bool,
    dns_answers: impl std::future::Future<Output = bool>,
) -> HandlerResult<SubDirectChange> {
    let conflict = |error| status_error(StatusCode::CONFLICT, error);
    // Running refreshes notice this before the restart is done. A failed change lifts it again.
    let _off = (!enabled).then(|| state.sub_direct_off.hold());
    let restarts_core = {
        let config = state.config.read().await;
        config.sub_direct != enabled && config.proxies_subscriptions()
    };
    let ready = state
        .runtime_status
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .phase
        == RuntimePhase::Ready;
    if restarts_core && !ready {
        // A start that is still in progress is waited for, not cancelled.
        drop(state.config_update.lock().await);
    }

    // With the system DNS taken over, a start fails while the node does not answer, and so would
    // the rollback. This is asked first and without a lock, so that the core can be left alone.
    let mut superseded = None;
    let mut unanswered = None;
    if restarts_core {
        let epoch = state.runtime_epoch.load(Ordering::SeqCst);
        if let Some(pid) = dns_core_pid(state).await {
            let answers = routing::cancellable(state, epoch, async { Ok(dns_answers.await) })
                .await
                .map_err(conflict)?;
            unanswered = (!answers).then_some(pid);
            if !answers || !ready {
                superseded = Some(epoch);
            } else {
                // Anything the user did during the probe is newer than this change.
                superseded = Some(routing::supersede_if_current(state, epoch).map_err(conflict)?);
            }
        } else if ready {
            superseded = Some(routing::supersede(state));
        }
    }

    let _config_update = state.config_update.lock().await;
    let epoch = match superseded {
        Some(epoch) => {
            routing::check_current(state, epoch).map_err(conflict)?;
            epoch
        }
        None => state.runtime_epoch.load(Ordering::SeqCst),
    };
    let old_config = state.config.read().await.clone();
    if old_config.sub_direct == enabled {
        return Ok(success_no_data("Direct subscription downloads unchanged"));
    }
    let mut new_config = old_config.clone();
    new_config.sub_direct = enabled;
    let keep_core = unanswered.is_some() && dns_core_pid(state).await == unanswered;
    if keep_core || !new_config.proxies_subscriptions() || !sing_box_is_running(state).await {
        save_config_to(&state.config_path, &new_config)
            .await
            .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
        *state.config.write().await = new_config;
        let process = state.sing_process.lock().await;
        let has_inbound = process
            .as_ref()
            .is_some_and(|core| core.sub_direct.is_some());
        if keep_core && enabled && !has_inbound {
            return Ok(success(
                "Direct subscription downloads saved; it takes effect the next time the proxy starts, because the current node does not answer",
                SubDirectChange { next_start: true },
            ));
        }
        return Ok(success_no_data("Direct subscription downloads saved"));
    }
    apply_persistent_config_change_with_epoch(
        state,
        &old_config,
        &new_config,
        true,
        SubFetchPolicy::CacheOnly,
        epoch,
    )
    .await
    .map_err(|error| status_error(apply_error_status(&error), error))?;
    Ok(success_no_data(
        "Direct subscription downloads saved and sing-box restarted",
    ))
}

/// The core that currently answers the system's DNS queries on OpenWrt.
async fn dns_core_pid(state: &AppState) -> Option<u32> {
    let process = state.sing_process.lock().await;
    process
        .as_ref()
        .filter(|core| core.dns.is_some())
        .map(|core| core.pid)
}

pub async fn get_subs(State(state): State<Arc<AppState>>) -> Json<ApiResponse<Vec<SubStatus>>> {
    let config = state.config.read().await;
    let status_map = state.sub_status.lock().await;
    let now = unix_seconds();
    let subs_with_status = config
        .subs
        .iter()
        .map(|url| {
            let mut status = status_map
                .get(url)
                .cloned()
                .unwrap_or_else(|| SubNodeStore::default().status_for(url));
            if !status.local {
                status.updated_secs = status.fetched_at.and_then(|time| now.checked_sub(time));
            }
            status
        })
        .collect();

    success("Subscriptions loaded", subs_with_status)
}

fn with_http_status(text: &'static str, status: Option<u16>) -> String {
    match status {
        Some(status) => text.replace("{status}", &status.to_string()),
        None => text
            .replace("（HTTP {status}）", "")
            .replace("{status}", ""),
    }
}

fn sub_failure_message(failure: &SubFailure) -> String {
    let mut message = failure_reason(failure);
    if let Some(direct) = &failure.direct {
        let reason = failure_reason(&SubFailure {
            http_status: direct.http_status,
            ..SubFailure::new(direct.kind)
        });
        message.push_str(&format!("；直连也失败：{reason}"));
    }
    message
}

fn failure_reason(failure: &SubFailure) -> String {
    match failure.kind {
        SubFailureKind::LinkGone => with_http_status(
            "服务商答复链接不存在（HTTP {status}），请换新的订阅链接",
            failure.http_status,
        ),
        SubFailureKind::AccessDenied => with_http_status(
            "服务商拒绝访问（HTTP {status}），链接可能已过期",
            failure.http_status,
        ),
        SubFailureKind::RateLimited => with_http_status(
            "请求过于频繁（HTTP {status}），请稍后再刷新",
            failure.http_status,
        ),
        SubFailureKind::ProviderError => with_http_status(
            "服务商服务器出错（HTTP {status}），请稍后再刷新",
            failure.http_status,
        ),
        SubFailureKind::NoNodes => {
            "服务商的答复里没有可用节点，请检查套餐是否到期或流量用完".to_string()
        }
        SubFailureKind::Dns => match &failure.node {
            Some(node) => format!("通过节点「{node}」找不到订阅服务器的地址，可换一个节点再刷新"),
            None => "找不到订阅服务器的地址，请检查链接，或稍后再刷新".to_string(),
        },
        SubFailureKind::Certificate => "订阅服务器的证书无效，已拒绝连接".to_string(),
        SubFailureKind::Connect => match &failure.node {
            Some(node) => format!("通过节点「{node}」连接不到订阅服务器，可换一个节点再刷新"),
            None => "连接不到订阅服务器".to_string(),
        },
        SubFailureKind::Timeout => match &failure.node {
            Some(node) => format!("通过节点「{node}」连接订阅服务器超时，可换一个节点再刷新"),
            None => "订阅服务器没有及时答复".to_string(),
        },
        SubFailureKind::NodeDead => {
            let node = failure.node.as_deref().unwrap_or("当前节点");
            format!("当前节点「{node}」没有响应，请切换节点后再刷新；若所有节点都没有响应，请先停止代理再刷新")
        }
        SubFailureKind::NoNetwork => "当前网络不通，请检查网络连接".to_string(),
        SubFailureKind::Local => "本地订阅内容缺失或不可读".to_string(),
        SubFailureKind::Unknown => "上次刷新没有成功".to_string(),
    }
}

async fn insert_ok_sub_status(state: &AppState, url: &str, store: &SubNodeStore) {
    let mut status = store.status_for(url);
    status.state = SubState::Ok;
    state
        .sub_status
        .lock()
        .await
        .insert(url.to_string(), status);
}

#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum AddSubData {
    Failure(SubFailureData),
    Setup { first_setup: bool },
}

async fn subscription_added(
    state: &Arc<AppState>,
    old_config: &Config,
    (should_start, was_running): (bool, bool),
    epoch: u64,
    label: &str,
    saved: impl std::future::Future<Output = Option<LastProxy>>,
) -> HandlerResult<AddSubData> {
    if !should_start {
        return Ok(success_no_data(format!(
            "{label} added{}",
            restoring_proxy_suffix(state).await
        )));
    }
    record_successful_subscription_start(state, epoch)
        .await
        .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
    if was_running {
        return Ok(success_no_data(format!(
            "{label} added and sing-box restarted"
        )));
    }
    let message = format!("{label} added and sing-box started");
    if old_config.subs.is_empty()
        && old_config.nodes.is_empty()
        && saved.await.is_none()
        && runtime::mark_setup_complete(state).await
    {
        return Ok(success(message, AddSubData::Setup { first_setup: true }));
    }
    Ok(success_no_data(message))
}

pub async fn add_sub(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubRequest>,
) -> HandlerResult<AddSubData> {
    if let Err(e) = Validator::subscription_url(&req.url) {
        return Err(status_error(StatusCode::BAD_REQUEST, e));
    }

    let epoch = crate::services::routing::supersede(&state);
    let _config_update = state.config_update.lock().await;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let old_config = state.config.read().await.clone();

    if old_config.subs.contains(&req.url) {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "Subscription already exists",
        ));
    }

    let fetched_result = crate::services::routing::cancellable(&state, epoch, async {
        Ok(fetch_subscription_nodes(&req.url, &state).await)
    })
    .await
    .map_err(|error| status_error(StatusCode::CONFLICT, error))?;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let fetched = match fetched_result {
        Err(fetch_error) => {
            let data = AddSubData::Failure(SubFailureData {
                failure: fetch_error.failure.clone(),
            });
            let reason = sub_failure_message(&fetch_error.failure);
            if old_config.subs.is_empty() {
                return Err(status_error_data(StatusCode::BAD_REQUEST, reason, data));
            }

            let mut new_config = old_config.clone();
            new_config.subs.push(req.url.clone());
            let mut store = load_sub_nodes().await;
            store.record_failure_reason(
                &req.url,
                fetch_error.diagnostic,
                Some(fetch_error.failure),
            );
            persist_subscription_change_without_runtime(&state, &new_config, &store)
                .await
                .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
            state
                .sub_status
                .lock()
                .await
                .insert(req.url.clone(), store.status_for(&req.url));
            return Ok(success(
                format!("订阅已保存，但没有取到节点：{reason}"),
                data,
            ));
        }
        Ok(fetched) => fetched,
    };

    let previous_store = load_sub_nodes().await;
    let mut staged_store = previous_store.clone();
    staged_store.record_success(&req.url, fetched.nodes, Some(fetched.fetched_at));
    {
        let entry = staged_store
            .subs
            .get_mut(&req.url)
            .expect("staged subscription");
        entry.parse_warning = fetched.parse_warning;
        entry.parse_details = fetched.details;
    }
    save_sub_nodes(&staged_store)
        .await
        .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;

    let mut new_config = old_config.clone();
    new_config.subs.push(req.url.clone());
    let (should_start, was_running) = subscription_change_should_start(&state, &old_config).await;
    // 新链接已在预检时抓取并写入缓存；这里只消费缓存，不重复联网。
    if let Err(apply_error) = apply_persistent_config_change_with_epoch(
        &state,
        &old_config,
        &new_config,
        should_start,
        SubFetchPolicy::CacheOnly,
        epoch,
    )
    .await
    {
        if let Err(restore_error) = save_sub_nodes(&previous_store).await {
            return Err(status_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "Subscription add failed: {}. Cache rollback failed: {}",
                    apply_error, restore_error
                ),
            ));
        }
        hydrate_sub_status(&state, &old_config.subs).await;
        return Err(status_error(apply_error_status(&apply_error), apply_error));
    }

    insert_ok_sub_status(&state, &req.url, &staged_store).await;
    subscription_added(
        &state,
        &old_config,
        (should_start, was_running),
        epoch,
        "Subscription",
        load_last_proxy(),
    )
    .await
}

pub async fn add_sub_content(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ContentSubRequest>,
) -> HandlerResult<AddSubData> {
    let content = req.content.trim().to_string();
    if content.is_empty() {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "Subscription content cannot be empty",
        ));
    }
    if content.len() > MAX_PASTED_SUBSCRIPTION_BYTES {
        return Err(status_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Subscription content exceeds the 1 MiB limit",
        ));
    }

    let name = req
        .name
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty());
    if name
        .as_ref()
        .is_some_and(|name| name.chars().count() > MAX_SUBSCRIPTION_NAME_CHARS)
    {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "Subscription name exceeds 80 characters",
        ));
    }

    let source = format!(
        "{}{}",
        LOCAL_SUBSCRIPTION_PREFIX,
        hex::encode(Sha256::digest(content.as_bytes()))
    );
    let parsed = parse_subscription_text(&source, &content)
        .map_err(|error| status_error(StatusCode::BAD_REQUEST, error))?;
    if parsed.node_names.is_empty() {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            parsed.no_nodes_message(),
        ));
    }

    let parse_warning = parsed.diagnostic_summary();
    let details = parsed.details();
    let nodes: Vec<StoredNode> = parsed
        .node_names
        .into_iter()
        .zip(parsed.outbounds)
        .map(|(name, outbound)| StoredNode { name, outbound })
        .collect();

    let epoch = crate::services::routing::supersede(&state);
    let _config_update = state.config_update.lock().await;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let old_config = state.config.read().await.clone();
    if old_config.subs.contains(&source) {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "Subscription content already exists",
        ));
    }

    let previous_store = load_sub_nodes().await;
    if old_config.subs.iter().any(|url| {
        previous_store
            .subs
            .get(url)
            .is_some_and(|entry| entry.content.as_deref() == Some(content.as_str()))
    }) {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "Subscription content already exists",
        ));
    }
    let mut staged_store = previous_store.clone();
    staged_store.record_local_success(&source, name, content, nodes, None);
    let staged_entry = staged_store
        .subs
        .get_mut(&source)
        .expect("staged local subscription");
    staged_entry.parse_details = details;
    staged_entry.parse_warning = parse_warning;
    save_sub_nodes(&staged_store)
        .await
        .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;

    let mut new_config = old_config.clone();
    new_config.subs.push(source.clone());
    let (should_start, was_running) = subscription_change_should_start(&state, &old_config).await;
    if let Err(apply_error) = apply_persistent_config_change(
        &state,
        &old_config,
        &new_config,
        should_start,
        SubFetchPolicy::CacheOnly,
    )
    .await
    {
        if let Err(restore_error) = save_sub_nodes(&previous_store).await {
            return Err(status_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "Local subscription add failed: {}. Cache rollback failed: {}",
                    apply_error, restore_error
                ),
            ));
        }
        hydrate_sub_status(&state, &old_config.subs).await;
        return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, apply_error));
    }

    insert_ok_sub_status(&state, &source, &staged_store).await;
    subscription_added(
        &state,
        &old_config,
        (should_start, was_running),
        epoch,
        "Local subscription",
        load_last_proxy(),
    )
    .await
}

pub async fn delete_sub(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubRequest>,
) -> HandlerResult {
    let epoch = crate::services::routing::supersede(&state);
    let _config_update = state.config_update.lock().await;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let old_config = state.config.read().await.clone();
    let mut new_config = old_config.clone();

    let original_len = new_config.subs.len();
    new_config.subs.retain(|s| s != &req.url);

    if new_config.subs.len() == original_len {
        return Err(status_error(
            StatusCode::NOT_FOUND,
            "Subscription not found",
        ));
    }

    let (should_start, was_running) = subscription_change_should_start(&state, &old_config).await;
    // 删订阅不需要联网：store.retain_urls 会顺带丢掉它的节点。
    match apply_persistent_config_change(
        &state,
        &old_config,
        &new_config,
        should_start,
        SubFetchPolicy::CacheOnly,
    )
    .await
    {
        Ok(_) if new_config.subs.is_empty() && new_config.nodes.is_empty() => Ok(success_no_data(
            "Subscription deleted; no nodes configured, sing-box stopped",
        )),
        Ok(_) if should_start => {
            if let Err(error) = record_successful_subscription_start(&state, epoch).await {
                return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
            }
            if was_running {
                Ok(success_no_data(
                    "Subscription deleted and sing-box restarted",
                ))
            } else {
                Ok(success_no_data("Subscription deleted and sing-box started"))
            }
        }
        Ok(_) => Ok(success_no_data(format!(
            "Subscription deleted{}",
            restoring_proxy_suffix(&state).await
        ))),
        Err(e) => Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

pub async fn replace_sub(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ReplaceSubRequest>,
) -> HandlerResult<SubFailureData> {
    if let Err(error) = Validator::subscription_url(&req.new_url) {
        return Err(status_error(StatusCode::BAD_REQUEST, error));
    }
    if req.old_url == req.new_url {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "New subscription URL must be different",
        ));
    }

    let epoch = crate::services::routing::supersede(&state);
    let _config_update = state.config_update.lock().await;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let old_config = state.config.read().await.clone();
    let Some(index) = old_config.subs.iter().position(|url| url == &req.old_url) else {
        return Err(status_error(
            StatusCode::NOT_FOUND,
            "Subscription not found",
        ));
    };
    if old_config.subs.iter().any(|url| url == &req.new_url) {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "Subscription already exists",
        ));
    }

    let was_running = sing_box_is_running(&state).await;
    let initial_pid = if was_running {
        sing_box_pid(&state).await
    } else {
        None
    };
    let fetched_result = crate::services::routing::cancellable(&state, epoch, async {
        Ok(fetch_subscription_nodes(&req.new_url, &state).await)
    })
    .await
    .map_err(|error| status_error(StatusCode::CONFLICT, error))?;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let fetched = match fetched_result {
        Err(fetch_error) => {
            return Err(status_error_data(
                StatusCode::BAD_REQUEST,
                sub_failure_message(&fetch_error.failure),
                SubFailureData {
                    failure: fetch_error.failure,
                },
            ));
        }
        Ok(fetched) => fetched,
    };

    let previous_store = load_sub_nodes().await;
    if answer_is_only_notice_nodes(&fetched.nodes, previous_store.subs.get(&req.old_url)) {
        let failure = SubFailure::new(SubFailureKind::NoNodes);
        return Err(status_error_data(
            StatusCode::BAD_REQUEST,
            sub_failure_message(&failure),
            SubFailureData { failure },
        ));
    }
    let mut staged_store = previous_store.clone();
    staged_store.record_success(&req.new_url, fetched.nodes, Some(fetched.fetched_at));
    {
        let entry = staged_store
            .subs
            .get_mut(&req.new_url)
            .expect("staged replacement");
        entry.parse_warning = fetched.parse_warning;
        entry.parse_details = fetched.details;
    }

    let mut new_config = old_config.clone();
    new_config.subs[index] = req.new_url.clone();
    staged_store.retain_urls(&new_config.subs);

    let nodes_changed = previous_store
        .subs
        .get(&req.old_url)
        .map(|entry| &entry.nodes)
        != staged_store
            .subs
            .get(&req.new_url)
            .map(|entry| &entry.nodes);
    let current_pid = if was_running {
        sing_box_pid(&state).await
    } else {
        None
    };
    let core_undisturbed =
        (!was_running || sing_box_is_running(&state).await) && initial_pid == current_pid;
    if !nodes_changed && core_undisturbed {
        if let Err(error) =
            persist_subscription_change_without_runtime(&state, &new_config, &staged_store).await
        {
            hydrate_sub_status(&state, &old_config.subs).await;
            return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
        }
        insert_ok_sub_status(&state, &req.new_url, &staged_store).await;
        return Ok(success_no_data(format!(
            "Subscription replaced{}",
            restoring_proxy_suffix(&state).await
        )));
    }

    let (should_start, was_running) = subscription_change_should_start(&state, &old_config).await;
    save_sub_nodes(&staged_store)
        .await
        .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;
    if let Err(apply_error) = apply_persistent_config_change_with_epoch(
        &state,
        &old_config,
        &new_config,
        should_start,
        SubFetchPolicy::CacheOnly,
        epoch,
    )
    .await
    {
        if let Err(restore_error) = save_sub_nodes(&previous_store).await {
            return Err(status_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "Subscription replacement failed: {}. Cache rollback failed: {}",
                    apply_error, restore_error
                ),
            ));
        }
        hydrate_sub_status(&state, &old_config.subs).await;
        return Err(status_error(apply_error_status(&apply_error), apply_error));
    }

    insert_ok_sub_status(&state, &req.new_url, &staged_store).await;
    if should_start {
        if let Err(error) = record_successful_subscription_start(&state, epoch).await {
            return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
        }
        if was_running {
            return Ok(success_no_data(
                "Subscription replaced and sing-box restarted",
            ));
        }
        return Ok(success_no_data(
            "Subscription replaced and sing-box started",
        ));
    }
    Ok(success_no_data(format!(
        "Subscription replaced{}",
        restoring_proxy_suffix(&state).await
    )))
}

fn same_failure(failures: &[RefreshFailure]) -> Option<SubFailure> {
    let first = failures.first()?.failure.clone();
    failures
        .iter()
        .all(|entry| entry.failure == first)
        .then_some(first)
}

fn refresh_result_message(
    data: &RefreshSubsData,
    retained_nodes: usize,
    was_running: bool,
    restoring: bool,
) -> String {
    let mut message = if data.failed.is_empty() {
        "订阅已刷新".to_string()
    } else if data.total == 1 && data.failed.len() == 1 {
        sub_failure_message(&data.failed[0].failure)
    } else if let Some(failure) = same_failure(&data.failed) {
        format!(
            "{} 个订阅刷新失败：{}",
            data.failed.len(),
            sub_failure_message(&failure)
        )
    } else {
        format!("{} 个订阅刷新失败", data.failed.len())
    };

    if !data.failed.is_empty() && retained_nodes > 0 {
        message.push_str("，已有节点保留");
    }
    if data.nodes_changed {
        message.push_str("，节点已更新");
    } else {
        message.push_str("，节点没有变化");
    }
    if data.core_restarted {
        message.push_str("，sing-box 已重启");
    } else if was_running {
        message.push_str("，sing-box 未重启");
    } else if restoring {
        message.push_str("，代理正在自动恢复");
    } else {
        message.push_str("，代理保持停止");
    }
    if let Some(selection) = &data.selection_lost {
        message.push_str(&format!(
            "；之前选择的「{}」已不存在，已切到「{}」",
            selection.previous, selection.current
        ));
    }
    message
}

async fn refresh_failure_entries(
    config: &crate::models::Config,
    state: &Arc<AppState>,
    failures: &[crate::services::config::SubscriptionFailure],
) -> Vec<RefreshFailure> {
    let status_map = state.sub_status.lock().await;
    failures
        .iter()
        .filter(|failure| config.subs.contains(&failure.url))
        .map(|failure| {
            let host = if is_local_subscription(&failure.url) {
                status_map
                    .get(&failure.url)
                    .and_then(|status| status.name.clone())
                    .unwrap_or_else(|| "本地订阅".to_string())
            } else {
                subscription_host_label(&failure.url)
            };
            RefreshFailure {
                host,
                failure: failure.failure.clone(),
            }
        })
        .collect()
}

pub async fn refresh_subs(State(state): State<Arc<AppState>>) -> HandlerResult<RefreshSubsData> {
    let epoch = crate::services::routing::supersede(&state);
    let _config_update = state.config_update.lock().await;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let config = state.config.read().await;
    let config_clone = config.clone();
    drop(config);

    if config_clone.subs.is_empty() && config_clone.nodes.is_empty() {
        return Err(status_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "No nodes available: all subscriptions failed and no manual nodes configured",
        ));
    }
    // Refreshing subscriptions is not first setup: a stopped core stays stopped.
    let was_running = sing_box_is_running(&state).await;
    // 手动刷新全部订阅。抓不动就继续用缓存里的节点，并把真实原因交给面板。
    let result = refresh_subscriptions_runtime(&config_clone, &state, was_running, epoch).await;
    match result {
        Ok(refresh) => {
            if was_running {
                if let Err(error) = record_successful_subscription_start(&state, epoch).await {
                    return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
                }
            }
            let failed =
                refresh_failure_entries(&config_clone, &state, &refresh.outcome.failures).await;
            let data = RefreshSubsData {
                failed,
                total: config_clone.subs.len(),
                nodes_changed: refresh.outcome.nodes_changed,
                core_restarted: refresh.core_restarted,
                selection_lost: refresh.selection_lost,
            };
            let restoring = !was_running && runtime::wanted_state(&state).await.running;
            let message =
                refresh_result_message(&data, refresh.outcome.sub_nodes, was_running, restoring);
            Ok(success(message, data))
        }
        Err(e) => Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::{Ordering, RuntimePhase};
    use std::sync::Arc;

    use axum::{extract::State, response::Json};

    use super::get_subs;
    use crate::{error::AppError, models::Config, test_support::app_state};

    const ROLLBACK_SUBSCRIPTION: &str = "proxies:\n  - name: rollback-node\n    type: ss\n    server: example.com\n    port: 8388\n    cipher: aes-128-gcm\n    password: rollback-password\n";

    async fn rollback_subscription() -> &'static str {
        ROLLBACK_SUBSCRIPTION
    }

    async fn empty_subscription() -> &'static str {
        ""
    }

    async fn rollback_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route("/sub", axum::routing::get(rollback_subscription))
            .route("/empty", axum::routing::get(empty_subscription));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        address
    }

    fn rollback_nodes() -> Vec<crate::services::sub_nodes::StoredNode> {
        let parsed = crate::services::subscription::parse_subscription_text(
            "content://rollback-test",
            ROLLBACK_SUBSCRIPTION,
        )
        .unwrap();
        parsed
            .node_names
            .into_iter()
            .zip(parsed.outbounds)
            .map(|(name, outbound)| crate::services::sub_nodes::StoredNode { name, outbound })
            .collect()
    }

    async fn unwritable_config_state(
        config: Config,
        label: &str,
        port: u16,
    ) -> (Arc<crate::state::AppState>, std::path::PathBuf) {
        let blocker = std::env::temp_dir().join(format!(
            "miao-{label}-rollback-{}-{port}",
            std::process::id()
        ));
        tokio::fs::write(&blocker, "not a directory")
            .await
            .expect("test config blocker must be written");
        let state = Arc::new(
            crate::state::AppState::with_config_path(config, blocker.join("config.yaml"))
                .expect("test state must be created"),
        );
        (state, blocker)
    }

    async fn remove_store_urls(urls: &[String]) {
        let mut store = crate::services::sub_nodes::load_sub_nodes().await;
        let mut changed = false;
        for url in urls {
            changed |= store.subs.remove(url).is_some();
        }
        if changed {
            crate::services::sub_nodes::save_sub_nodes(&store)
                .await
                .expect("test subscription cache cleanup must succeed");
        }
    }

    #[tokio::test]
    async fn subscription_start_decision_respects_user_stop_and_first_setup() {
        let empty = Config::default();
        for change in ["add-url", "add-content", "delete", "replace"] {
            let state = app_state(Config::default());
            state.wanted_state.lock().await.state = crate::services::runtime::RuntimeState {
                running: false,
                user_stopped: true,
            };
            assert_eq!(
                super::subscription_change_should_start(&state, &empty).await,
                (false, false),
                "{change} must not start after an explicit stop"
            );
        }

        let state = app_state(Config::default());
        state.wanted_state.lock().await.state = crate::services::runtime::RuntimeState {
            running: false,
            user_stopped: false,
        };
        assert_eq!(
            super::subscription_change_should_start(&state, &empty).await,
            (true, false)
        );

        let existing = Config {
            subs: vec!["https://example.com/sub".into()],
            ..Default::default()
        };
        assert_eq!(
            super::subscription_change_should_start(&state, &existing).await,
            (false, false)
        );
    }

    #[test]
    fn refresh_message_reports_change_and_restart_truthfully() {
        let data = crate::models::RefreshSubsData {
            failed: vec![],
            total: 1,
            nodes_changed: false,
            core_restarted: false,
            selection_lost: None,
        };
        assert_eq!(
            super::refresh_result_message(&data, 3, true, false),
            "订阅已刷新，节点没有变化，sing-box 未重启"
        );
        let restarted = crate::models::RefreshSubsData {
            core_restarted: true,
            ..data.clone()
        };
        assert_eq!(
            super::refresh_result_message(&restarted, 3, true, false),
            "订阅已刷新，节点没有变化，sing-box 已重启"
        );
        let failed = crate::models::RefreshSubsData {
            failed: vec![crate::models::RefreshFailure {
                host: "example.com".into(),
                failure: crate::models::SubFailure::http(
                    crate::models::SubFailureKind::LinkGone,
                    404,
                ),
            }],
            total: 1,
            nodes_changed: false,
            core_restarted: false,
            selection_lost: None,
        };
        let message = super::refresh_result_message(&failed, 3, true, false);
        assert!(message.contains("链接不存在"));
        assert!(message.contains("已有节点保留"));
        assert!(!message.contains("已重启"));
    }

    #[tokio::test]
    async fn unchanged_replace_config_failure_restores_old_store_and_status() {
        let _store_lock = crate::test_support::subscription_store_lock().lock().await;
        let address = rollback_server().await;
        let old_url = format!("http://{address}/old");
        let new_url = format!("http://{address}/sub");
        let nodes = rollback_nodes();
        assert_eq!(nodes.len(), 1);

        let mut initial_store = crate::services::sub_nodes::load_sub_nodes().await;
        initial_store.record_success(&old_url, nodes.clone(), None);
        crate::services::sub_nodes::save_sub_nodes(&initial_store)
            .await
            .expect("test subscription cache setup must succeed");

        let old_config = Config {
            subs: vec![old_url.clone()],
            ..Default::default()
        };
        let (state, blocker) =
            unwritable_config_state(old_config.clone(), "replace", address.port()).await;

        let result = super::replace_sub(
            State(state.clone()),
            Json(crate::models::ReplaceSubRequest {
                old_url: old_url.clone(),
                new_url: new_url.clone(),
            }),
        )
        .await;
        let failure = result
            .as_ref()
            .err()
            .map(|(status, Json(body))| (*status, body.message.clone()));
        let config_after = state.config.read().await.clone();
        let store_after = crate::services::sub_nodes::load_sub_nodes().await;
        let old_status = state.sub_status.lock().await.get(&old_url).cloned();

        remove_store_urls(&[old_url.clone(), new_url.clone()]).await;
        let _ = tokio::fs::remove_file(&blocker).await;

        let Some((status, message)) = failure else {
            panic!("unchanged replacement must fail when the config path is unwritable")
        };
        assert_eq!(status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert!(message.contains("Failed to persist subscription change"));
        assert_eq!(
            serde_yaml::to_string(&config_after).unwrap(),
            serde_yaml::to_string(&old_config).unwrap()
        );
        assert_eq!(
            store_after.subs.get(&old_url).map(|entry| &entry.nodes),
            Some(&nodes)
        );
        assert!(!store_after.subs.contains_key(&new_url));
        let old_status = old_status.expect("old subscription status must be restored");
        assert_eq!(old_status.state, crate::models::SubState::Cached);
        assert_eq!(old_status.node_count, nodes.len());
    }

    #[tokio::test]
    async fn no_nodes_add_config_failure_leaves_store_and_config_unchanged() {
        let _store_lock = crate::test_support::subscription_store_lock().lock().await;
        let address = rollback_server().await;
        let old_url = format!("http://{address}/existing");
        let new_url = format!("http://{address}/empty");
        let nodes = rollback_nodes();

        let mut initial_store = crate::services::sub_nodes::load_sub_nodes().await;
        initial_store.record_success(&old_url, nodes.clone(), None);
        crate::services::sub_nodes::save_sub_nodes(&initial_store)
            .await
            .expect("test subscription cache setup must succeed");

        let old_config = Config {
            subs: vec![old_url.clone()],
            ..Default::default()
        };
        let (state, blocker) =
            unwritable_config_state(old_config.clone(), "add", address.port()).await;

        let result = super::add_sub(
            State(state.clone()),
            Json(crate::models::SubRequest {
                url: new_url.clone(),
            }),
        )
        .await;
        let failure = result
            .as_ref()
            .err()
            .map(|(status, Json(body))| (*status, body.message.clone()));
        let config_after = state.config.read().await.clone();
        let store_after = crate::services::sub_nodes::load_sub_nodes().await;

        remove_store_urls(&[old_url.clone(), new_url.clone()]).await;
        let _ = tokio::fs::remove_file(&blocker).await;

        let Some((status, _message)) = failure else {
            panic!("no-node add must fail when the config path is unwritable")
        };
        assert_eq!(status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            serde_yaml::to_string(&config_after).unwrap(),
            serde_yaml::to_string(&old_config).unwrap()
        );
        assert_eq!(
            store_after.subs.get(&old_url).map(|entry| &entry.nodes),
            Some(&nodes)
        );
        assert!(!store_after.subs.contains_key(&new_url));
    }

    #[tokio::test]
    async fn refresh_with_nothing_configured_fails_without_recording_a_start() {
        use axum::response::IntoResponse;
        let state = app_state(Config::default());
        let path =
            std::env::temp_dir().join(format!("miao-refresh-empty-{}.json", std::process::id()));
        let _ = tokio::fs::remove_file(&path).await;
        crate::services::runtime::use_test_path(state.as_ref(), path.clone()).await;

        let response = super::refresh_subs(State(state.clone()))
            .await
            .err()
            .expect("empty refresh must fail")
            .into_response();

        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = crate::test_support::response_json(response).await;
        assert_eq!(
            body["message"].as_str().unwrap(),
            "No nodes available: all subscriptions failed and no manual nodes configured"
        );
        let wanted = crate::services::runtime::wanted_state(&state).await;
        assert!(!wanted.running);
        assert!(!wanted.user_stopped);
        assert!(!path.exists());
    }

    struct SetupDir(std::path::PathBuf);

    impl SetupDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "miao-setup-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap_or("test")
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        async fn state(&self, config: Config) -> Arc<crate::state::AppState> {
            let state = app_state(config);
            crate::services::runtime::use_test_path(&state, self.0.join("runtime.json")).await;
            state
        }

        async fn add(
            &self,
            old: Config,
            start: (bool, bool),
            saved: Option<&str>,
            label: &str,
        ) -> String {
            let state = self.state(old.clone()).await;
            let saved = saved.map(|name| super::LastProxy {
                group: "proxy".into(),
                name: name.into(),
            });
            let Json(response) =
                super::subscription_added(&state, &old, start, 0, label, std::future::ready(saved))
                    .await
                    .unwrap_or_else(|(_, Json(error))| panic!("{}", error.message));
            serde_json::to_string(&response).unwrap()
        }
    }

    impl Drop for SetupDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const STARTED: &str = r#"{"success":true,"message":"Subscription added and sing-box started"}"#;

    #[tokio::test]
    async fn first_setup_is_returned_for_both_kinds_of_subscription() {
        for label in ["Subscription", "Local subscription"] {
            let dir = SetupDir::new();
            let response = dir.add(Config::default(), (true, false), None, label).await;
            let value: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(value["data"], serde_json::json!({"first_setup": true}));
            assert!(dir.0.join("first_setup").is_file());
        }
    }

    #[tokio::test]
    async fn first_setup_excludes_existing_subscriptions() {
        let old = Config {
            subs: vec!["old".into()],
            ..Default::default()
        };
        assert_eq!(
            SetupDir::new()
                .add(old, (true, false), None, "Subscription")
                .await,
            STARTED
        );
    }

    #[tokio::test]
    async fn first_setup_excludes_manual_nodes() {
        let old = Config {
            nodes: vec!["old".into()],
            ..Default::default()
        };
        assert_eq!(
            SetupDir::new()
                .add(old, (true, false), None, "Subscription")
                .await,
            STARTED
        );
    }

    #[tokio::test]
    async fn first_setup_excludes_a_saved_choice() {
        assert_eq!(
            SetupDir::new()
                .add(
                    Config::default(),
                    (true, false),
                    Some("old"),
                    "Subscription"
                )
                .await,
            STARTED
        );
    }

    #[tokio::test]
    async fn first_setup_excludes_restarting_an_already_running_proxy() {
        assert_eq!(
            SetupDir::new()
                .add(Config::default(), (true, true), None, "Subscription")
                .await,
            r#"{"success":true,"message":"Subscription added and sing-box restarted"}"#
        );
    }

    #[tokio::test]
    async fn first_setup_excludes_a_stopped_proxy() {
        assert_eq!(
            SetupDir::new()
                .add(
                    Config::default(),
                    (false, false),
                    None,
                    "Local subscription"
                )
                .await,
            r#"{"success":true,"message":"Local subscription added"}"#
        );
    }

    #[tokio::test]
    async fn first_setup_does_not_repeat_after_deletion_and_restart() {
        let dir = SetupDir::new();
        let response = dir
            .add(Config::default(), (true, false), None, "Local subscription")
            .await;
        assert!(response.contains("first_setup"));
        std::fs::remove_file(dir.0.join("runtime.json")).unwrap();
        assert_eq!(
            dir.add(Config::default(), (true, false), None, "Subscription")
                .await,
            STARTED
        );
    }

    #[tokio::test]
    async fn first_setup_is_not_offered_after_clearing_an_existing_installation() {
        use crate::services::runtime::{initialize_wanted_state, RuntimeStateReport};
        let dir = SetupDir::new();
        let state = dir
            .state(Config {
                nodes: vec!["old".into()],
                ..Default::default()
            })
            .await;
        initialize_wanted_state(
            &state,
            RuntimeStateReport {
                state: Default::default(),
                unrecorded: false,
                warning: None,
            },
        )
        .await;
        assert_eq!(
            dir.add(Config::default(), (true, false), None, "Subscription")
                .await,
            STARTED
        );
    }

    #[tokio::test]
    async fn first_setup_is_omitted_when_the_record_cannot_be_written() {
        let dir = SetupDir::new();
        std::fs::create_dir(dir.0.join("first_setup")).unwrap();
        assert_eq!(
            dir.add(Config::default(), (true, false), None, "Subscription")
                .await,
            STARTED
        );
    }

    #[tokio::test]
    async fn first_setup_start_records_running_intent() {
        let state = app_state(Config::default());
        let path =
            std::env::temp_dir().join(format!("miao-sub-first-start-{}.json", std::process::id()));
        let _ = tokio::fs::remove_file(&path).await;
        crate::services::runtime::use_test_path(state.as_ref(), path.clone()).await;
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);

        super::record_successful_subscription_start(&state, epoch)
            .await
            .unwrap();
        let wanted = crate::services::runtime::wanted_state(&state).await;
        assert!(wanted.running);
        assert!(!wanted.user_stopped);
        let disk: serde_json::Value =
            serde_json::from_str(&tokio::fs::read_to_string(&path).await.unwrap()).unwrap();
        assert_eq!(disk["running"], true);
        assert_eq!(disk["user_stopped"], false);
        let _ = tokio::fs::remove_file(path).await;
    }

    #[tokio::test]
    async fn content_import_reports_unsupported_protocol_without_mutating_config() {
        use axum::response::IntoResponse;
        use base64::Engine as _;
        let state = app_state(Config::default());
        let request: crate::models::ContentSubRequest = serde_json::from_value(serde_json::json!({
            "content": base64::engine::general_purpose::STANDARD.encode("vmess://private-secret\nhttps://example.com/info")
        })).unwrap();
        let response = super::add_sub_content(State(state.clone()), Json(request))
            .await
            .err()
            .expect("unsupported content must fail")
            .into_response();
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        let body = crate::test_support::response_json(response).await;
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("unsupported protocol vmess"));
        assert!(message.contains("1 HTTP(S) links skipped"));
        assert!(!message.contains("private-secret"));
        assert!(state.config.read().await.subs.is_empty());
    }

    #[test]
    fn app_error_context_message_stays_user_visible() {
        let err = AppError::context(
            "Failed to apply config change; rolled back to previous config",
            AppError::message("new config invalid"),
        );

        assert_eq!(
            err.to_string(),
            "Failed to apply config change; rolled back to previous config: new config invalid"
        );
    }

    #[tokio::test]
    async fn get_subs_ages_successful_and_retained_nodes_at_response_time() {
        let urls: Vec<String> = ["a", "b", "unknown", "future", "content://local"]
            .into_iter()
            .map(String::from)
            .collect();
        let state = app_state(Config {
            subs: urls.clone(),
            ..Default::default()
        });
        let mut store = super::SubNodeStore::default();
        for (url, time) in
            urls.iter()
                .zip(["@10", "@20", "invalid", "@18446744073709551615", "@30"])
        {
            store.record_success(url, rollback_nodes(), Some(time.into()));
        }
        store.record_failure_reason(
            "b",
            "timeout".into(),
            Some(crate::models::SubFailure::new(
                crate::models::SubFailureKind::Timeout,
            )),
        );
        for url in &urls {
            state
                .sub_status
                .lock()
                .await
                .insert(url.clone(), store.status_for(url));
        }
        let before = super::unix_seconds();
        let Json(response) = get_subs(State(state)).await;
        let after = super::unix_seconds();
        let rows = serde_json::to_value(response.data.unwrap()).unwrap();
        for (index, time) in [10, 20].into_iter().enumerate() {
            let age = rows[index]["updated_secs"].as_u64().unwrap();
            assert!((before..=after).contains(&(age + time)));
            assert!(rows[index].get("fetched_at").is_none());
        }
        assert_eq!(rows[1]["failure"]["kind"], "timeout");
        assert_eq!(rows[1]["node_count"], 1);
        for index in 2..5 {
            assert!(rows[index].get("updated_secs").is_none());
        }
    }

    #[test]
    fn dead_node_explains_how_to_refresh_if_all_nodes_fail() {
        let mut failure = crate::models::SubFailure::new(crate::models::SubFailureKind::NodeDead);
        failure.node = Some("A".into());
        assert_eq!(
            super::sub_failure_message(&failure),
            "当前节点「A」没有响应，请切换节点后再刷新；若所有节点都没有响应，请先停止代理再刷新"
        );
    }

    #[tokio::test]
    async fn get_subs_returns_default_pending_status_when_status_missing() {
        let state = app_state(Config {
            subs: vec!["https://example.com/sub".to_string()],
            ..Default::default()
        });

        let Json(response) = get_subs(State(state)).await;

        assert!(response.success);
        assert_eq!(response.message, "Subscriptions loaded");
        let subs = response.data.unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].url, "https://example.com/sub");
        // 还没有任何抓取或缓存数据时是 Pending，不是"失败"。
        assert_eq!(subs[0].state, crate::models::SubState::Pending);
        assert_eq!(subs[0].node_count, 0);
        assert!(subs[0].error.is_none());
    }

    #[test]
    fn superseded_apply_maps_to_conflict() {
        assert_eq!(
            super::apply_error_status(&AppError::message("START_CANCELLED: operation superseded")),
            axum::http::StatusCode::CONFLICT
        );
        assert_eq!(
            super::apply_error_status(&AppError::message("ordinary failure")),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// A ready core with the system DNS taken over. Generating a configuration fails, because its
    /// only node is unusable: an attempted restart shows as an error and never starts anything.
    async fn dns_core(sub_direct: bool) -> std::sync::Arc<crate::state::AppState> {
        let state = crate::test_support::app_state(crate::models::Config {
            nodes: vec!["{invalid-json".into()],
            sub_direct,
            ..Default::default()
        });
        crate::test_support::fake_core(&state).await;
        state.sing_process.lock().await.as_mut().unwrap().dns =
            Some(crate::services::openwrt_dns::DnsLease::for_test());
        state
    }

    async fn assert_core_untouched(state: &crate::state::AppState, pid: u32, epoch: u64) {
        let mut process = state.sing_process.lock().await;
        let core = process.as_mut().unwrap();
        assert_eq!(core.pid, pid);
        assert!(core.child.try_wait().unwrap().is_none());
        assert!(core.dns.is_some());
        assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), epoch);
        assert!(!state.startup_cancelled.load(Ordering::SeqCst));
        assert!(state.runtime_status.lock().unwrap().phase == RuntimePhase::Ready);
    }

    #[tokio::test]
    async fn direct_downloads_leave_a_core_alone_whose_restart_would_fail() {
        for (enabled, has_inbound, next_start) in [
            (true, false, true),
            // Switched off and on again while the node is dead: the inbound is still there.
            (true, true, false),
            (false, true, false),
            (false, false, false),
        ] {
            let state = dns_core(!enabled).await;
            let pid = super::dns_core_pid(&state).await.unwrap();
            if has_inbound {
                state.sing_process.lock().await.as_mut().unwrap().sub_direct =
                    Some(crate::services::sub_direct::Inbound::for_test(1, "old"));
            }
            let answer = super::change_sub_direct(&state, enabled, async {
                assert!(state.config_update.try_lock().is_ok());
                false
            })
            .await
            .ok()
            .unwrap()
            .0;
            assert!(answer.success);
            assert_eq!(answer.message.contains("the next time"), next_start);
            assert_eq!(answer.data.is_some_and(|data| data.next_start), next_start);
            assert_core_untouched(&state, pid, 0).await;
            assert_eq!(state.config.read().await.sub_direct, enabled);
            let yaml = tokio::fs::read_to_string(&state.config_path).await.unwrap();
            let saved: crate::models::Config = serde_yaml::from_str(&yaml).unwrap();
            assert_eq!(saved.sub_direct, enabled);
            let _ = tokio::fs::remove_file(&state.config_path).await;
        }
    }

    #[tokio::test]
    async fn direct_downloads_restart_the_core_when_its_dns_answers_or_is_not_needed() {
        let _runtime_lock = crate::test_support::runtime_dir_lock().lock().await;
        let _store_lock = crate::test_support::subscription_store_lock().lock().await;
        for openwrt in [true, false] {
            let state = dns_core(false).await;
            if !openwrt {
                state.sing_process.lock().await.as_mut().unwrap().dns = None;
            }
            let mut probed = false;
            let result = super::change_sub_direct(&state, true, async {
                probed = true;
                true
            })
            .await;
            assert_eq!(probed, openwrt);
            assert!(result.is_err(), "the restart must have been attempted");
            assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), 1);
            let _ = tokio::fs::remove_file(&state.config_path).await;
        }
    }

    #[tokio::test]
    async fn direct_downloads_give_way_to_an_action_started_during_the_dns_check() {
        for answers in [true, false] {
            let state = dns_core(false).await;
            let pid = super::dns_core_pid(&state).await.unwrap();
            let result = super::change_sub_direct(&state, true, async {
                state.runtime_epoch.fetch_add(1, Ordering::SeqCst);
                answers
            })
            .await;
            assert_eq!(result.err().unwrap().0, axum::http::StatusCode::CONFLICT);
            assert!(!state.config.read().await.sub_direct);
            assert_core_untouched(&state, pid, 1).await;
        }
    }

    #[test]
    fn failure_messages_match_panel_text_and_omit_missing_status() {
        let redirect = crate::models::SubFailure::new(crate::models::SubFailureKind::ProviderError);
        assert_eq!(
            super::sub_failure_message(&redirect),
            "服务商服务器出错，请稍后再刷新"
        );
        let denied = crate::models::SubFailure::new(crate::models::SubFailureKind::AccessDenied);
        assert_eq!(
            super::sub_failure_message(&denied),
            "服务商拒绝访问，链接可能已过期"
        );
        assert!(!super::sub_failure_message(&denied).contains("HTTP"));

        let old = r#"{"kind":"access_denied","http_status":403}"#;
        let mut failure: crate::models::SubFailure = serde_json::from_str(old).unwrap();
        assert_eq!(serde_json::to_string(&failure).unwrap(), old);
        failure.direct = Some(crate::models::DirectFailure {
            kind: crate::models::SubFailureKind::ProviderError,
            http_status: Some(503),
        });
        assert_eq!(
            super::sub_failure_message(&failure),
            "服务商拒绝访问（HTTP 403），链接可能已过期；直连也失败：服务商服务器出错（HTTP 503），请稍后再刷新"
        );
        let stored = serde_json::to_value(&failure).unwrap();
        assert_eq!(
            stored["direct"],
            serde_json::json!({"kind":"provider_error","http_status":503})
        );
        assert_eq!(
            serde_json::from_value::<crate::models::SubFailure>(stored).unwrap(),
            failure
        );
    }

    #[test]
    fn refresh_answer_shape_uses_safe_host_and_structured_failure() {
        let data = crate::models::RefreshSubsData {
            failed: vec![crate::models::RefreshFailure {
                host: "example.com:8443".into(),
                failure: crate::models::SubFailure::http(
                    crate::models::SubFailureKind::AccessDenied,
                    403,
                ),
            }],
            total: 2,
            nodes_changed: false,
            core_restarted: false,
            selection_lost: None,
        };
        let response = crate::models::ApiResponse::success("ok", data);
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value["data"]["failed"][0]["host"], "example.com:8443");
        assert_eq!(
            value["data"]["failed"][0]["failure"]["kind"],
            "access_denied"
        );
        assert_eq!(value["data"]["failed"][0]["failure"]["http_status"], 403);
        assert_eq!(value["data"]["nodes_changed"], false);
        assert_eq!(value["data"]["core_restarted"], false);
        assert!(value["data"].get("selection_lost").is_none());
    }
}
