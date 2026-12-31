use axum::{extract::State, http::StatusCode, response::Json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::handlers::restoring_proxy_suffix;
use crate::models::{
    ApiResponse, ContentSubRequest, ReplaceSubRequest, SubRequest, SubState, SubStatus,
};
use crate::responses::{status_error, success, success_no_data, HandlerResult};
use crate::services::{
    config::{apply_persistent_config_change, fetch_subscription_nodes, SubFetchPolicy},
    runtime,
    singbox::sing_box_is_running,
    sub_nodes::{
        hydrate_sub_status, is_local_subscription, load_sub_nodes, save_sub_nodes, StoredNode,
        LOCAL_SUBSCRIPTION_PREFIX,
    },
    subscription::parse_subscription_text,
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

const MAX_PASTED_SUBSCRIPTION_BYTES: usize = 1024 * 1024;
const MAX_SUBSCRIPTION_NAME_CHARS: usize = 80;

pub async fn get_subs(State(state): State<Arc<AppState>>) -> Json<ApiResponse<Vec<SubStatus>>> {
    let config = state.config.read().await;
    let status_map = state.sub_status.lock().await;

    let subs_with_status: Vec<SubStatus> = config
        .subs
        .iter()
        .map(|url| {
            status_map.get(url).cloned().unwrap_or(SubStatus {
                url: url.clone(),
                name: None,
                local: is_local_subscription(url),
                state: SubState::Pending,
                node_count: 0,
                details: vec![],
                error: None,
            })
        })
        .collect();

    success("Subscriptions loaded", subs_with_status)
}

pub async fn add_sub(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SubRequest>,
) -> HandlerResult {
    if let Err(e) = Validator::subscription_url(&req.url) {
        return Err(status_error(StatusCode::BAD_REQUEST, e));
    }

    let epoch = crate::services::routing::supersede(&state);
    let _config_update = state.config_update.lock().await;
    crate::services::routing::check_current(&state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let old_config = state.config.read().await.clone();
    let mut new_config = old_config.clone();

    if new_config.subs.contains(&req.url) {
        return Err(status_error(
            StatusCode::BAD_REQUEST,
            "Subscription already exists",
        ));
    }

    let added = req.url.clone();
    new_config.subs.push(req.url);

    let (should_start, was_running) = subscription_change_should_start(&state, &old_config).await;
    // 首次导入：只抓这一个新链接，别顺手把其它订阅也刷一遍——那些链接多半已经过期。
    match apply_persistent_config_change(
        &state,
        &old_config,
        &new_config,
        should_start,
        SubFetchPolicy::FetchOnly(vec![added]),
    )
    .await
    {
        Ok(_) if should_start => {
            if let Err(error) = record_successful_subscription_start(&state, epoch).await {
                return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
            }
            if was_running {
                Ok(success_no_data("Subscription added and sing-box restarted"))
            } else {
                Ok(success_no_data("Subscription added and sing-box started"))
            }
        }
        Ok(_) => Ok(success_no_data(format!(
            "Subscription added{}",
            restoring_proxy_suffix(&state).await
        ))),
        Err(e) => Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

pub async fn add_sub_content(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ContentSubRequest>,
) -> HandlerResult {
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
    let node_count = nodes.len();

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
    staged_store.record_local_success(&source, name.clone(), content, nodes, None);
    let staged_entry = staged_store
        .subs
        .get_mut(&source)
        .expect("staged local subscription");
    staged_entry.parse_details = details.clone();
    staged_entry.parse_warning = parse_warning.clone();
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

    state.sub_status.lock().await.insert(
        source.clone(),
        SubStatus {
            url: source,
            name,
            local: true,
            state: SubState::Ok,
            node_count,
            error: parse_warning,
            details,
        },
    );
    if should_start {
        if let Err(error) = record_successful_subscription_start(&state, epoch).await {
            return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
        }
        if was_running {
            return Ok(success_no_data(
                "Local subscription added and sing-box restarted",
            ));
        }
        return Ok(success_no_data(
            "Local subscription added and sing-box started",
        ));
    }
    Ok(success_no_data(format!(
        "Local subscription added{}",
        restoring_proxy_suffix(&state).await
    )))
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
) -> HandlerResult {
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

    let fetched = fetch_subscription_nodes(&req.new_url, &state)
        .await
        .map_err(|error| status_error(StatusCode::BAD_REQUEST, error))?;
    let previous_store = load_sub_nodes().await;
    let mut staged_store = previous_store.clone();
    staged_store.record_success(&req.new_url, fetched.nodes, Some(fetched.fetched_at));
    staged_store
        .subs
        .get_mut(&req.new_url)
        .expect("staged replacement")
        .parse_warning = fetched.parse_warning.clone();
    staged_store
        .subs
        .get_mut(&req.new_url)
        .expect("staged replacement")
        .parse_details = fetched.details.clone();
    save_sub_nodes(&staged_store)
        .await
        .map_err(|error| status_error(StatusCode::INTERNAL_SERVER_ERROR, error))?;

    let mut new_config = old_config.clone();
    new_config.subs[index] = req.new_url.clone();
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
                    "Subscription replacement failed: {}. Cache rollback failed: {}",
                    apply_error, restore_error
                ),
            ));
        }
        hydrate_sub_status(&state, &old_config.subs).await;
        return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, apply_error));
    }

    state.sub_status.lock().await.insert(
        req.new_url.clone(),
        SubStatus {
            url: req.new_url,
            name: None,
            local: false,
            state: SubState::Ok,
            node_count: staged_store
                .subs
                .get(&new_config.subs[index])
                .map_or(0, |entry| entry.nodes.len()),
            error: fetched.parse_warning,
            details: fetched.details,
        },
    );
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

fn refresh_success_message(was_running: bool, expired: bool, restoring: bool) -> &'static str {
    match (was_running, expired) {
        (true, true) => "订阅链接已失效，继续使用上次获取的节点，sing-box 已重启",
        (true, false) => "订阅已刷新，sing-box 已重启",
        (false, true) if restoring => "订阅链接已失效，继续使用上次获取的节点，代理正在自动恢复",
        (false, true) => "订阅链接已失效，继续使用上次获取的节点，代理保持停止",
        (false, false) if restoring => "订阅已刷新，代理正在自动恢复",
        (false, false) => "订阅已刷新，代理保持停止",
    }
}

pub async fn refresh_subs(State(state): State<Arc<AppState>>) -> HandlerResult {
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
    // 唯一会全量联网的路径。链接大概率已经过期，那不是错误：
    // 抓不动就继续用缓存里的节点，只是告诉用户链接失效了。
    let result = apply_persistent_config_change(
        &state,
        &config_clone,
        &config_clone,
        was_running,
        SubFetchPolicy::FetchAll,
    )
    .await;
    match result {
        Ok(outcome) => {
            if was_running {
                if let Err(error) = record_successful_subscription_start(&state, epoch).await {
                    return Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, error));
                }
            }
            let expired = outcome.any_expired;
            let restoring = !was_running && runtime::wanted_state(&state).await.running;
            Ok(success_no_data(refresh_success_message(
                was_running,
                expired,
                restoring,
            )))
        }
        Err(e) => Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

#[cfg(test)]
mod tests {
    use axum::{extract::State, response::Json};

    use super::get_subs;
    use crate::{error::AppError, models::Config, test_support::app_state};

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
    fn refresh_message_reflects_running_restoring_and_stopped_states() {
        assert_eq!(
            super::refresh_success_message(false, false, true),
            "订阅已刷新，代理正在自动恢复"
        );
        assert_eq!(
            super::refresh_success_message(false, true, true),
            "订阅链接已失效，继续使用上次获取的节点，代理正在自动恢复"
        );
        assert_eq!(
            super::refresh_success_message(false, false, false),
            "订阅已刷新，代理保持停止"
        );
        assert_eq!(
            super::refresh_success_message(true, false, false),
            "订阅已刷新，sing-box 已重启"
        );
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
}
