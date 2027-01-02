use futures::{stream, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing::{error, info, warn};

use crate::error::{AppError, AppResult};
use crate::models::{
    BypassAction, Config, NodeInfo, ProcessListMode, ProcessMatch, ProcessProxyConfig, ProxyMode,
    DEFAULT_SOCKS_LISTEN, DEFAULT_SOCKS_PORT,
};
use crate::paths::{data_dir, data_file};
use crate::services::{
    proxy::{load_last_proxy, restore_last_proxy},
    share_ports::{
        allocate_share_ports, load_share_port_map, reserved_system_ports, save_share_port_map,
        share_inbound_tag, SharePortGroup, SharePortMap,
    },
    singbox::{
        get_sing_box_home, sing_box_is_running, start_sing_internal, stop_sing_internal,
        validate_sing_box_config,
    },
    sub_nodes::{
        hydrate_sub_status, is_local_subscription, load_sub_nodes, save_sub_nodes, StoredNode,
        SubNodeStore,
    },
    subscription::{fetch_sub_within, parse_subscription_text, SubFetchFailure},
    write_file_atomic,
};
use crate::state::AppState;

const CONFIG_CACHE_FILE: &str = "config.json";
const CONFIG_CACHE_META_FILE: &str = "config.meta.json";
const CONFIG_CACHE_SCHEMA_VERSION: u32 = 13;
const MAX_CONCURRENT_SUBS: usize = 5;

#[derive(Serialize, Deserialize)]
struct ConfigCacheMeta {
    fingerprint: String,
    #[serde(default)]
    effective_routing: Option<super::routing::EffectiveRouting>,
}

pub fn get_config_cache_path() -> PathBuf {
    data_file(CONFIG_CACHE_FILE)
}

fn get_config_cache_meta_path() -> PathBuf {
    data_file(CONFIG_CACHE_META_FILE)
}

fn config_cache_fingerprint(config: &Config) -> AppResult<String> {
    let value = serde_json::json!({
        "schema_version": CONFIG_CACHE_SCHEMA_VERSION,
        "subscription_parser_version": crate::services::sub_nodes::SUBSCRIPTION_PARSER_VERSION,
        "socks_listen": &config.socks_listen,
        "socks_port": config.socks_port,
        "mode": &config.mode,
        "subs": &config.subs,
        "nodes": &config.nodes,
        "custom_rules": &config.custom_rules,
        "tun_process": &config.tun_process,
        "share": &config.share,
        "tun": &config.tun,
        "core_revision": env!("SING_BOX_REVISION"),
    });
    let bytes = serde_json::to_vec(&value)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn normalize_cached_sing_box_config(mut config: serde_json::Value) -> serde_json::Value {
    normalize_runtime_dns(&mut config);
    config
}

fn normalize_runtime_dns(config: &mut serde_json::Value) {
    if config["route"]["default_domain_resolver"] == "cfdns" {
        config["route"]["default_domain_resolver"] = serde_json::Value::String("local".to_string());
    }
    if let Some(servers) = config["dns"]["servers"].as_array_mut() {
        for server in servers {
            if server["tag"] == "cfdns"
                && server["type"] == "udp"
                && server["server"] == "1.1.1.1"
                && server["detour"] == "proxy"
            {
                server["type"] = "tcp".into();
            }
        }
    }
}

pub async fn save_config_to(path: &Path, config: &Config) -> AppResult<()> {
    let yaml = serde_yaml::to_string(config)?;
    if let Ok(existing) = tokio::fs::read_to_string(path).await {
        if existing == yaml {
            info!(config_path = ?path, "Config file already up to date, skipping write");
            return Ok(());
        }
    }

    write_file_atomic(path, &yaml, "config file").await
}

pub async fn save_config_cache(config: &Config) {
    let (mut runtime, plan, _) = match super::routing::read_plan().await {
        Ok(prepared) => prepared,
        Err(error) => {
            error!(%error, "Refusing to cache unprepared runtime config");
            return;
        }
    };
    let config_path = get_sing_box_home().join("config.json");
    let cache_path = get_config_cache_path();
    let meta_path = get_config_cache_meta_path();

    if let Err(e) = tokio::fs::create_dir_all(data_dir()).await {
        error!("Failed to create config cache directory: {}", e);
        return;
    }

    let saved = if super::sub_direct::remove(&mut runtime) {
        write_file_atomic(&cache_path, &runtime.to_string(), "config cache").await
    } else {
        tokio::fs::copy(&config_path, &cache_path)
            .await
            .map(|_| ())
            .map_err(AppError::from)
    };
    if let Err(e) = saved {
        error!("Failed to save config cache: {}", e);
        return;
    }

    let meta = match config_cache_fingerprint(config)
        .map(|fingerprint| ConfigCacheMeta {
            fingerprint,
            effective_routing: Some(plan.effective),
        })
        .and_then(|meta| serde_json::to_string(&meta).map_err(AppError::from))
    {
        Ok(meta) => meta,
        Err(e) => {
            error!("Failed to build config cache metadata: {}", e);
            return;
        }
    };

    if let Err(e) = write_file_atomic(&meta_path, &meta, "config cache meta").await {
        error!("Failed to save config cache metadata: {}", e);
        return;
    }

    info!(cache = ?cache_path, "Config cache saved");
}

async fn clear_generated_config_state() {
    for path in [
        get_sing_box_home().join("config.json"),
        get_sing_box_home().join("routing.json"),
        get_config_cache_path(),
        get_config_cache_meta_path(),
    ] {
        let _ = tokio::fs::remove_file(path).await;
    }
}

async fn restore_no_node_runtime_state(state: &Arc<AppState>) {
    clear_generated_config_state().await;
    state.sub_status.lock().await.clear();
    *state.config_source.lock().await = None;
    *state.config_warning.lock().await = None;
}

async fn restore_subscription_nodes(snapshot: &SubNodeStore) -> AppResult<()> {
    if load_sub_nodes().await != *snapshot {
        save_sub_nodes(snapshot).await?;
    }
    Ok(())
}

async fn apply_no_node_config(
    state: &Arc<AppState>,
    old_config: &Config,
    new_config: Config,
    previous_sub_nodes: &SubNodeStore,
    stop_runtime: bool,
) -> AppResult<()> {
    if !config_has_no_nodes(old_config) {
        super::runtime::mark_setup_complete(state).await;
    }
    let mut retained_sub_nodes = previous_sub_nodes.clone();
    retained_sub_nodes.retain_urls(&new_config.subs);
    if retained_sub_nodes != *previous_sub_nodes {
        save_sub_nodes(&retained_sub_nodes).await?;
    }

    if let Err(save_error) = save_config_to(&state.config_path, &new_config).await {
        let restore_error = restore_subscription_nodes(previous_sub_nodes).await.err();
        hydrate_sub_status(state, &old_config.subs).await;
        return match restore_error {
            None => Err(AppError::context(
                "Failed to persist config change; restored subscription cache",
                save_error,
            )),
            Some(restore_error) => Err(AppError::message(format!(
                "Failed to persist config change: {}. Subscription cache rollback failed: {}",
                save_error, restore_error
            ))),
        };
    }

    if stop_runtime {
        if let Err(stop_error) = stop_sing_internal(state).await {
            let mut failures = Vec::new();
            if let Err(e) = save_config_to(&state.config_path, old_config).await {
                failures.push(e.to_string());
            }
            if let Err(e) = restore_subscription_nodes(previous_sub_nodes).await {
                failures.push(e.to_string());
            }
            return Err(AppError::message(format!(
                "Failed to stop previous runtime: {stop_error}; configuration rollback: {}",
                if failures.is_empty() {
                    "restored".into()
                } else {
                    failures.join("; ")
                }
            )));
        }
    }
    restore_no_node_runtime_state(state).await;
    *state.config.write().await = new_config;
    Ok(())
}

pub async fn restore_config_from_cache(config: &Config, state: &Arc<AppState>) -> AppResult<()> {
    let epoch = state
        .runtime_epoch
        .load(std::sync::atomic::Ordering::SeqCst);
    let cache = get_config_cache_path();
    if !cache.exists() {
        return Err(AppError::message("No cached config available"));
    }

    let meta_path = get_config_cache_meta_path();
    let meta_content = tokio::fs::read_to_string(&meta_path)
        .await
        .map_err(|e| AppError::context("No cache metadata available", e))?;
    let meta: ConfigCacheMeta = serde_json::from_str(&meta_content)
        .map_err(|e| AppError::context("Failed to parse cache metadata", e))?;
    let current_fingerprint = config_cache_fingerprint(config)?;
    if meta.fingerprint != current_fingerprint {
        return Err(AppError::message(
            "Cached config does not match current configuration",
        ));
    }
    let plan = super::routing::resolve(config).await?;
    if meta.effective_routing != Some(plan.effective) {
        return Err(AppError::message(
            "Cached routing strategy differs from host capabilities; regenerate using cached nodes",
        ));
    }

    let cached_config = tokio::fs::read_to_string(&cache)
        .await
        .map_err(|e| AppError::context("Failed to read cached config", e))?;
    let cached_config: serde_json::Value = serde_json::from_str(&cached_config)
        .map_err(|e| AppError::context("Failed to parse cached config", e))?;
    let mut cached_config = normalize_cached_sing_box_config(cached_config);
    apply_runtime_routing(config, &mut cached_config, &plan)?;
    super::proxy::pin_saved_selection(&mut cached_config).await;
    super::routing::check_current(state, epoch)?;
    super::routing::write_config(&cached_config, &plan, epoch).await?;
    validate_sing_box_config()
        .await
        .map_err(|e| AppError::context("Cached config validation failed", e))?;
    super::sub_direct::remove(&mut cached_config);
    write_file_atomic(
        &cache,
        &serde_json::to_string(&cached_config)?,
        "config cache",
    )
    .await
    .map_err(|e| AppError::context("Failed to update normalized config cache", e))?;
    info!(cache = ?cache, "Restored config from cache");
    Ok(())
}

async fn regenerate_and_restart_runtime_with_epoch(
    config: &Config,
    state: &Arc<AppState>,
    policy: SubFetchPolicy,
    epoch: u64,
) -> AppResult<GenOutcome> {
    let outcome = gen_config_with_epoch(config, state, policy, epoch)
        .await
        .map_err(|e| AppError::context("Failed to regenerate config", e))?;
    info!("Config regenerated successfully");
    restart_generated_runtime(config, state, epoch).await?;
    Ok(outcome)
}

pub async fn finalize_started_config(config: &Config, state: &Arc<AppState>, outcome: &GenOutcome) {
    update_config_warning(config, state, outcome).await;

    // Restore under the configuration lock so a delayed task cannot
    // overwrite a newer CLI or web node selection.
    restore_last_proxy(state).await;
}

fn config_warning(config: &Config, outcome: &GenOutcome) -> Option<String> {
    // 只有"一个节点都没有"才是需要用户处理的状态。链接失效但仍有缓存节点
    // 是常态（链接本就只有几分钟有效期），不能报成告警——前端会把 warning
    // 渲染成红色 toast。失效状态只体现在订阅行上。
    if outcome.has_sub_nodes() || config.subs.is_empty() {
        None
    } else {
        Some("订阅节点缓存为空，请点击刷新订阅".to_string())
    }
}

async fn update_config_warning_without_cache(
    config: &Config,
    state: &Arc<AppState>,
    outcome: &GenOutcome,
) {
    *state.config_source.lock().await = Some("generated".to_string());
    *state.config_warning.lock().await = config_warning(config, outcome);
}

async fn update_config_warning(config: &Config, state: &Arc<AppState>, outcome: &GenOutcome) {
    *state.config_source.lock().await = Some("generated".to_string());

    if outcome.has_sub_nodes() || config.subs.is_empty() {
        save_config_cache(config).await;
    }

    *state.config_warning.lock().await = config_warning(config, outcome);
}

async fn regenerate_without_restart_runtime_with_epoch(
    config: &Config,
    state: &Arc<AppState>,
    policy: SubFetchPolicy,
    epoch: u64,
) -> AppResult<GenOutcome> {
    let outcome = gen_config_with_epoch(config, state, policy, epoch)
        .await
        .map_err(|e| AppError::context("Failed to regenerate config", e))?;
    info!("Config regenerated successfully");

    super::routing::cancellable(state, epoch, validate_sing_box_config())
        .await
        .map_err(|e| AppError::context("Config validation failed", e))?;

    Ok(outcome)
}

pub async fn regenerate_without_restart_runtime(
    config: &Config,
    state: &Arc<AppState>,
    policy: SubFetchPolicy,
) -> AppResult<GenOutcome> {
    let epoch = state
        .runtime_epoch
        .load(std::sync::atomic::Ordering::SeqCst);
    regenerate_without_restart_runtime_with_epoch(config, state, policy, epoch).await
}

pub(crate) async fn read_existing_sing_box_config() -> AppResult<serde_json::Value> {
    let config_path = get_sing_box_home().join("config.json");
    let source_path = if config_path.exists() {
        config_path
    } else {
        get_config_cache_path()
    };

    let content = tokio::fs::read_to_string(&source_path)
        .await
        .map_err(|e| AppError::context("Failed to read existing sing-box config", e))?;
    serde_json::from_str(&content)
        .map(normalize_cached_sing_box_config)
        .map_err(|e| AppError::context("Failed to parse existing sing-box config", e))
}

/// 从已生成的 sing-box 配置里读回 (节点 tag, 分享端口)。
///
/// 已部署的配置才是"实际在监听什么"的唯一真相；`SharePortMap` 只是分配账本。
pub(crate) fn extract_share_bindings_from_sing_box(
    sing_box_config: &serde_json::Value,
) -> Vec<(String, u16)> {
    let mut bindings = Vec::new();
    let Some(rules) = sing_box_config["route"]["rules"].as_array() else {
        return bindings;
    };

    for rule in rules {
        let Some(inbounds) = rule.get("inbound").and_then(|v| v.as_array()) else {
            continue;
        };
        if inbounds.len() != 1 {
            continue;
        }
        let Some(inbound) = inbounds[0].as_str() else {
            continue;
        };
        let Some(port_str) = inbound.strip_prefix("share-") else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        let Some(outbound) = rule.get("outbound").and_then(|v| v.as_str()) else {
            continue;
        };
        bindings.push((outbound.to_string(), port));
    }

    bindings
}

fn activation_is_superseded(state: &Arc<AppState>, epoch: u64) -> bool {
    !super::routing::is_current(state, epoch)
}

async fn discard_superseded_activation(state: &Arc<AppState>, epoch: u64) -> bool {
    if !activation_is_superseded(state, epoch) {
        return false;
    }
    for name in ["config.json", "routing.json"] {
        let _ = tokio::fs::remove_file(get_sing_box_home().join(name)).await;
    }
    true
}

pub async fn apply_config_change(
    state: &Arc<AppState>,
    old_config: &Config,
    new_config: &Config,
    policy: SubFetchPolicy,
) -> AppResult<GenOutcome> {
    let epoch = state
        .runtime_epoch
        .load(std::sync::atomic::Ordering::SeqCst);
    apply_config_change_with_epoch(state, old_config, new_config, policy, epoch).await
}

pub(crate) async fn apply_config_change_with_epoch(
    state: &Arc<AppState>,
    old_config: &Config,
    new_config: &Config,
    policy: SubFetchPolicy,
    epoch: u64,
) -> AppResult<GenOutcome> {
    let persisted_new_config = new_config.clone();
    let previous_sub_nodes = load_sub_nodes().await;

    if config_has_no_nodes(new_config) {
        apply_no_node_config(
            state,
            old_config,
            persisted_new_config,
            &previous_sub_nodes,
            true,
        )
        .await?;
        return Ok(GenOutcome {
            sub_nodes: 0,
            nodes_changed: false,
            failures: Vec::new(),
        });
    }

    match regenerate_and_restart_runtime_with_epoch(new_config, state, policy, epoch).await {
        Ok(outcome) => match save_config_to(&state.config_path, &persisted_new_config).await {
            Ok(()) => {
                *state.config.write().await = persisted_new_config;
                finalize_started_config(new_config, state, &outcome).await;
                Ok(outcome)
            }
            Err(save_err) => {
                error!(error = %save_err, "Runtime config applied but persistent config write failed, attempting runtime rollback");
                let store_restore_error = restore_subscription_nodes(&previous_sub_nodes)
                    .await
                    .err()
                    .map(|error| error.to_string());
                if discard_superseded_activation(state, epoch).await {
                    return Err(AppError::context(
                        "Configuration persistence superseded",
                        save_err,
                    ));
                }
                match restart_with_previous_config(old_config, state, epoch).await {
                    Ok(()) if store_restore_error.is_none() => Err(AppError::context(
                        "Failed to persist config change; restored previous runtime config",
                        save_err,
                    )),
                    Ok(()) => Err(AppError::message(format!(
                        "Failed to persist config change: {}. Runtime rollback succeeded, but subscription cache rollback failed: {}",
                        save_err,
                        store_restore_error.unwrap()
                    ))),
                    Err(rollback_err) => Err(AppError::message(format!(
                        "Failed to persist config change: {}. Runtime rollback failed: {}{}",
                        save_err,
                        rollback_err,
                        store_restore_error
                            .map(|error| format!(". Subscription cache rollback failed: {error}"))
                            .unwrap_or_default()
                    ))),
                }
            }
        },
        Err(apply_err) => {
            error!(error = %apply_err, "Failed to apply runtime config change, attempting runtime rollback");
            let store_restore_error = restore_subscription_nodes(&previous_sub_nodes)
                .await
                .err()
                .map(|error| error.to_string());
            if discard_superseded_activation(state, epoch).await {
                return Err(AppError::context(
                    "Configuration activation superseded",
                    apply_err,
                ));
            }
            match restore_previous_running_config(old_config, state, epoch).await {
                Ok(()) if store_restore_error.is_none() => Err(AppError::context(
                    "Failed to apply config change; restored previous runtime config",
                    apply_err,
                )),
                Ok(()) => Err(AppError::message(format!(
                    "Failed to apply config change: {}. Runtime rollback succeeded, but subscription cache rollback failed: {}",
                    apply_err,
                    store_restore_error.unwrap()
                ))),
                Err(rollback_err) => Err(AppError::message(format!(
                    "Failed to apply config change: {}. Runtime rollback failed: {}{}",
                    apply_err,
                    rollback_err,
                    store_restore_error
                        .map(|error| format!(". Subscription cache rollback failed: {error}"))
                        .unwrap_or_default()
                ))),
            }
        }
    }
}

pub async fn apply_persistent_config_change(
    state: &Arc<AppState>,
    old_config: &Config,
    new_config: &Config,
    restart_if_running: bool,
    policy: SubFetchPolicy,
) -> AppResult<GenOutcome> {
    if restart_if_running {
        return apply_config_change(state, old_config, new_config, policy).await;
    }
    apply_stopped_config_change(state, old_config, new_config, policy).await
}

pub(crate) async fn apply_persistent_config_change_with_epoch(
    state: &Arc<AppState>,
    old_config: &Config,
    new_config: &Config,
    restart_if_running: bool,
    policy: SubFetchPolicy,
    epoch: u64,
) -> AppResult<GenOutcome> {
    if restart_if_running {
        return apply_config_change_with_epoch(state, old_config, new_config, policy, epoch).await;
    }
    apply_stopped_config_change_with_epoch(state, old_config, new_config, policy, epoch).await
}

async fn rollback_stopped_config_change(
    old_config: &Config,
    state: &Arc<AppState>,
    previous_sub_nodes: &SubNodeStore,
) -> Option<String> {
    let store_error = restore_subscription_nodes(previous_sub_nodes)
        .await
        .err()
        .map(|error| format!("subscription cache rollback failed: {error}"));
    let config_error = restore_previous_stopped_config(old_config, state)
        .await
        .err()
        .map(|error| format!("generated config rollback failed: {error}"));
    match (store_error, config_error) {
        (None, None) => None,
        (store_error, config_error) => Some(
            [store_error, config_error]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("; "),
        ),
    }
}

pub(crate) async fn apply_stopped_config_change(
    state: &Arc<AppState>,
    old_config: &Config,
    new_config: &Config,
    policy: SubFetchPolicy,
) -> AppResult<GenOutcome> {
    let epoch = state
        .runtime_epoch
        .load(std::sync::atomic::Ordering::SeqCst);
    apply_stopped_config_change_with_epoch(state, old_config, new_config, policy, epoch).await
}

pub(crate) async fn apply_stopped_config_change_with_epoch(
    state: &Arc<AppState>,
    old_config: &Config,
    new_config: &Config,
    policy: SubFetchPolicy,
    epoch: u64,
) -> AppResult<GenOutcome> {
    let persisted_new_config = new_config.clone();
    let previous_sub_nodes = load_sub_nodes().await;

    if config_has_no_nodes(new_config) {
        apply_no_node_config(
            state,
            old_config,
            persisted_new_config,
            &previous_sub_nodes,
            false,
        )
        .await?;
        return Ok(GenOutcome {
            sub_nodes: 0,
            nodes_changed: false,
            failures: Vec::new(),
        });
    }

    match regenerate_without_restart_runtime_with_epoch(new_config, state, policy, epoch).await {
        Ok(outcome) => match save_config_to(&state.config_path, &persisted_new_config).await {
            Ok(()) => {
                *state.config.write().await = persisted_new_config;
                update_config_warning(new_config, state, &outcome).await;
                Ok(outcome)
            }
            Err(save_err) => {
                let rollback_error =
                    rollback_stopped_config_change(old_config, state, &previous_sub_nodes).await;
                match rollback_error {
                    None => Err(AppError::context(
                        "Failed to persist config change; restored previous stopped config",
                        save_err,
                    )),
                    Some(rollback_error) => Err(AppError::message(format!(
                        "Failed to persist config change: {}. {}",
                        save_err, rollback_error
                    ))),
                }
            }
        },
        Err(apply_err) => {
            let rollback_error =
                rollback_stopped_config_change(old_config, state, &previous_sub_nodes).await;
            match rollback_error {
                None => Err(AppError::context(
                    "Failed to apply config change; restored previous stopped config",
                    apply_err,
                )),
                Some(rollback_error) => Err(AppError::message(format!(
                    "Failed to apply config change: {}. {}",
                    apply_err, rollback_error
                ))),
            }
        }
    }
}

fn config_has_no_nodes(config: &Config) -> bool {
    config.subs.is_empty() && config.nodes.is_empty()
}

/// 回滚路径。**故意不接受 policy 参数**：回滚时联网抓订阅是灾难性的——
/// 一次失效期内的失败变更会因为抓不到订阅而彻底恢复不了，最终让 sing-box
/// 停在无配置状态。这三个函数一律只用本地缓存。
async fn restore_previous_running_config(
    old_config: &Config,
    state: &Arc<AppState>,
    epoch: u64,
) -> AppResult<()> {
    if config_has_no_nodes(old_config) {
        stop_sing_internal(state).await?;
        restore_no_node_runtime_state(state).await;
        return Ok(());
    }

    if sing_box_is_running(state).await {
        match restore_config_from_cache(old_config, state).await {
            Ok(()) => {}
            Err(cache_err) => {
                warn!(error = %cache_err, "Failed to restore runtime config from cache while previous sing-box process is still running");
                let outcome = regenerate_without_restart_runtime(
                    old_config,
                    state,
                    SubFetchPolicy::CacheOnly,
                )
                .await?;
                update_config_warning(old_config, state, &outcome).await;
            }
        }
        hydrate_sub_status(state, &old_config.subs).await;
        return Ok(());
    }

    restart_with_previous_config(old_config, state, epoch).await
}

async fn restart_with_previous_config(
    old_config: &Config,
    state: &Arc<AppState>,
    epoch: u64,
) -> AppResult<()> {
    stop_sing_internal(state).await?;

    if config_has_no_nodes(old_config) {
        restore_no_node_runtime_state(state).await;
        return Ok(());
    }

    if let Err(cache_err) = restore_config_from_cache(old_config, state).await {
        warn!(error = %cache_err, "Failed to restore runtime config from cache for rollback; regenerating previous config");
    } else {
        match start_sing_internal(state, epoch).await {
            Ok(()) => {
                let store = load_sub_nodes().await;
                let outcome = gen_outcome_from_store(old_config, &store);
                finalize_started_config(old_config, state, &outcome).await;
                hydrate_sub_status(state, &old_config.subs).await;
                return Ok(());
            }
            Err(start_err) => {
                warn!(error = %start_err, "Failed to restart sing-box from cached config; regenerating previous config");
            }
        }
    }

    let outcome =
        regenerate_without_restart_runtime(old_config, state, SubFetchPolicy::CacheOnly).await?;
    start_sing_internal(state, epoch)
        .await
        .map_err(|e| AppError::context("Failed to restart sing-box with previous config", e))?;
    finalize_started_config(old_config, state, &outcome).await;
    Ok(())
}

async fn restore_previous_stopped_config(
    old_config: &Config,
    state: &Arc<AppState>,
) -> AppResult<()> {
    if config_has_no_nodes(old_config) {
        restore_no_node_runtime_state(state).await;
        return Ok(());
    }

    let outcome =
        regenerate_without_restart_runtime(old_config, state, SubFetchPolicy::CacheOnly).await?;
    update_config_warning(old_config, state, &outcome).await;
    Ok(())
}

/// 什么时候允许联网抓订阅。
///
/// 短时效链接很快就会失效。平时只用本地缓存，启用定时更新后另按链接抓取。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubFetchPolicy {
    /// 永不联网。
    CacheOnly,
    /// 仅当缓存里一个节点都没有时抓一次（首装、用户删了 ~/.miao、缓存 schema 升级）。
    CacheOrBootstrap,
    /// 抓取全部。仅由用户点击"刷新订阅"触发。
    FetchAll,
}

impl SubFetchPolicy {
    fn urls_to_fetch(&self, store: &SubNodeStore, subs: &[String]) -> Vec<String> {
        match self {
            SubFetchPolicy::CacheOnly => Vec::new(),
            SubFetchPolicy::CacheOrBootstrap => {
                if store.is_empty_for(subs) {
                    subs.to_vec()
                } else {
                    subs.iter()
                        .filter(|url| {
                            is_local_subscription(url)
                                && store.node_count(url) == 0
                                && store
                                    .subs
                                    .get(*url)
                                    .and_then(|entry| entry.content.as_ref())
                                    .is_some()
                        })
                        .cloned()
                        .collect()
                }
            }
            SubFetchPolicy::FetchAll => subs.to_vec(),
        }
    }
}

/// 一次配置生成的结果。
pub struct GenOutcome {
    /// 订阅节点总数（含缓存命中的）。
    pub sub_nodes: usize,
    /// 本轮抓取后，订阅节点名称和 outbound 序列是否变化。
    pub nodes_changed: bool,
    /// 本轮联网抓取的结构化失败。
    pub failures: Vec<SubscriptionFailure>,
}

impl GenOutcome {
    pub fn has_sub_nodes(&self) -> bool {
        self.sub_nodes > 0
    }
}

fn gen_outcome_from_store(config: &Config, store: &SubNodeStore) -> GenOutcome {
    GenOutcome {
        sub_nodes: config.subs.iter().map(|url| store.node_count(url)).sum(),
        nodes_changed: false,
        failures: Vec::new(),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SubscriptionFailure {
    pub url: String,
    pub failure: crate::models::SubFailure,
}

fn diagnosis_ended_failure(failure: crate::models::SubFailure) -> SubFetchFailure {
    SubFetchFailure {
        failure,
        diagnostic: "proxy network diagnosis ended the subscription request".to_string(),
        network_unreachable: false,
    }
}

async fn finish_subscription_fetch(
    result: Result<crate::services::subscription::FetchResult, SubFetchFailure>,
    diagnoser: &crate::services::subscription_diagnostics::RefreshDiagnoser,
) -> Result<crate::services::subscription::FetchResult, SubFetchFailure> {
    match result {
        Ok(result) => Ok(result),
        Err(failure) => Err(diagnoser.apply_to(failure).await),
    }
}

async fn fetch_remote_subscription(
    sub: &str,
    client: &reqwest::Client,
    diagnoser: Arc<crate::services::subscription_diagnostics::RefreshDiagnoser>,
) -> Result<crate::services::subscription::FetchResult, SubFetchFailure> {
    let fetch = fetch_sub_within(sub, client, diagnoser.timings().fetch_timeout);
    tokio::pin!(fetch);

    if !diagnoser.through_proxy() {
        let result = fetch.await;
        return finish_subscription_fetch(result, &diagnoser).await;
    }

    let early_check = {
        let diagnoser = diagnoser.clone();
        async move {
            tokio::time::sleep(diagnoser.timings().early_proxy_check).await;
            diagnoser.early_failure().await
        }
    };
    tokio::pin!(early_check);
    let mut early_pending = true;
    let mut decisive = diagnoser.decisive_receiver();

    loop {
        tokio::select! {
            biased;
            result = &mut fetch => return finish_subscription_fetch(result, &diagnoser).await,
            failure = &mut early_check, if early_pending => {
                early_pending = false;
                if let Some(failure) = failure {
                    return Err(diagnosis_ended_failure(failure));
                }
            }
            changed = decisive.changed() => {
                if changed.is_err() {
                    continue;
                }
                if *decisive.borrow() {
                    tokio::select! {
                        biased;
                        result = &mut fetch => return finish_subscription_fetch(result, &diagnoser).await,
                        failure = diagnoser.early_failure() => {
                            if let Some(failure) = failure {
                                return Err(diagnosis_ended_failure(failure));
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RefreshKind {
    Standard,
    Scheduled,
}

async fn fetch_through_proxy_or_directly(
    sub: &str,
    state: &Arc<AppState>,
    diagnoser: Arc<crate::services::subscription_diagnostics::RefreshDiagnoser>,
    kind: RefreshKind,
) -> Result<super::subscription::FetchResult, SubFetchFailure> {
    let first = fetch_remote_subscription(sub, &state.external_client, diagnoser.clone()).await;
    let mut failure = match first {
        Err(failure)
            if diagnoser.through_proxy() && super::sub_direct::may_help(failure.failure.kind) =>
        {
            failure
        }
        result => return result,
    };
    if kind == RefreshKind::Scheduled
        && super::sub_schedule::eligible_pid(state, std::time::Instant::now())
            .await
            .is_none()
    {
        return Err(failure);
    }
    // Checked last, right before the request.
    let Some(inbound) = super::sub_direct::allowed(state).await else {
        return Err(failure);
    };
    match inbound.fetch(sub, diagnoser.timings().fetch_timeout).await {
        Some(Ok(mut result)) => {
            let target = super::subscription::subscription_log_target(sub);
            info!(target = %target, "Subscription downloaded directly after the proxied request failed");
            result.notes.push(super::sub_direct::NOTE.into());
            return Ok(result);
        }
        Some(Err(direct)) => {
            failure.diagnostic = format!("{}; directly: {}", failure.diagnostic, direct.diagnostic);
            failure.failure.direct = Some(crate::models::DirectFailure {
                kind: direct.failure.kind,
                http_status: direct.failure.http_status,
            });
        }
        None => {}
    }
    Err(failure)
}

pub(super) type SubscriptionResults = Vec<(
    String,
    Result<super::subscription::FetchResult, SubFetchFailure>,
)>;

pub(super) async fn fetch_subscriptions_with_diagnoser(
    urls: &[String],
    store: &SubNodeStore,
    state: &Arc<AppState>,
    diagnoser: Arc<crate::services::subscription_diagnostics::RefreshDiagnoser>,
    kind: RefreshKind,
) -> SubscriptionResults {
    let sub_futures: Vec<_> = urls
        .iter()
        .map(|sub| {
            let sub = sub.clone();
            let state = state.clone();
            let local = is_local_subscription(&sub);
            let local_content = store
                .subs
                .get(&sub)
                .and_then(|entry| entry.content.clone());
            let diagnoser = diagnoser.clone();
            async move {
                let result = if local {
                    info!("Parsing local subscription content");
                    match local_content.as_deref() {
                        None => Err(SubFetchFailure::new(
                            crate::models::SubFailureKind::Local,
                            "local subscription content is missing",
                        )),
                        Some(content) => parse_subscription_text(&sub, content).map_err(|error| {
                            SubFetchFailure::new(
                                crate::models::SubFailureKind::Local,
                                error.to_string(),
                            )
                        }),
                    }
                } else {
                    if kind == RefreshKind::Standard {
                        let target = super::subscription::subscription_log_target(&sub);
                        info!(target = %target, "Fetching subscription");
                    } else if super::sub_schedule::eligible_pid(&state, std::time::Instant::now())
                        .await
                        .is_none()
                    {
                        // A stop during an earlier batch must not send queued requests directly.
                        return None;
                    }
                    fetch_through_proxy_or_directly(&sub, &state, diagnoser, kind).await
                };

                if kind == RefreshKind::Scheduled {
                    return Some((sub, result));
                }
                match &result {
                    Ok(fetch_result) => {
                        let valid_count = fetch_result.node_names.len();
                        let total_count = fetch_result.total_count;
                        let error_count = fetch_result.parse_errors.len();
                        let target = crate::services::subscription::subscription_log_target(&sub);

                        if error_count > 0 {
                            warn!(
                                target = %target,
                                valid = valid_count,
                                total = total_count,
                                errors = error_count,
                                "Partial fetch: some nodes failed to parse"
                            );
                        } else {
                            info!(
                                target = %target,
                                nodes = valid_count,
                                "Subscription fetched successfully"
                            );
                        }
                    }
                    Err(error) => {
                        let target = crate::services::subscription::subscription_log_target(&sub);
                        warn!(target = %target, error = %error.diagnostic, "Subscription fetch failed, keeping cached nodes");
                    }
                }
                Some((sub, result))
            }
        })
        .collect();

    // 限制并发，避免同时发起过多请求。
    stream::iter(sub_futures)
        .buffer_unordered(MAX_CONCURRENT_SUBS)
        .filter_map(std::future::ready)
        .collect()
        .await
}

#[cfg(test)]
async fn fetch_subscriptions(
    urls: &[String],
    store: &SubNodeStore,
    state: &Arc<AppState>,
) -> Vec<(
    String,
    Result<crate::services::subscription::FetchResult, SubFetchFailure>,
)> {
    let timings = crate::services::subscription_diagnostics::RefreshDiagnosisTimings::default();
    let diagnoser = crate::services::subscription_diagnostics::RefreshDiagnoser::new(
        false,
        state.http_client.clone(),
        timings,
    );
    fetch_subscriptions_with_diagnoser(urls, store, state, diagnoser, RefreshKind::Standard).await
}

pub(crate) struct FetchedSubscriptionNodes {
    pub nodes: Vec<StoredNode>,
    pub fetched_at: String,
    pub parse_warning: Option<String>,
    pub details: Vec<String>,
}

pub(crate) async fn fetch_subscription_nodes(
    url: &str,
    state: &Arc<AppState>,
) -> Result<FetchedSubscriptionNodes, SubFetchFailure> {
    let empty_store = SubNodeStore::default();
    let config = state.config.read().await.clone();
    let core_running = sing_box_is_running(state).await;
    let diagnoser = refresh_diagnoser_for(&config, state, core_running);
    let mut results = fetch_subscriptions_with_diagnoser(
        &[url.to_string()],
        &empty_store,
        state,
        diagnoser,
        RefreshKind::Standard,
    )
    .await;
    let (_, result) = results.pop().ok_or_else(|| {
        SubFetchFailure::new(
            crate::models::SubFailureKind::Local,
            "subscription fetch returned no result",
        )
    })?;
    let fetch_result = result?;
    if fetch_result.node_names.is_empty() {
        return Err(SubFetchFailure::new(
            crate::models::SubFailureKind::NoNodes,
            fetch_result.no_nodes_message(),
        ));
    }

    let parse_warning = fetch_result.diagnostic_summary();
    let details = fetch_result.details();
    let nodes = fetch_result
        .node_names
        .into_iter()
        .zip(fetch_result.outbounds)
        .map(|(name, outbound)| StoredNode { name, outbound })
        .collect();

    Ok(FetchedSubscriptionNodes {
        nodes,
        fetched_at: now_rfc3339(),
        parse_warning,
        details,
    })
}

fn extract_legacy_subscription_nodes(
    config: &Config,
    sing_box_config: &serde_json::Value,
) -> Vec<StoredNode> {
    let Some(outbounds) = sing_box_config
        .get("outbounds")
        .and_then(|value| value.as_array())
    else {
        return Vec::new();
    };
    let Some(selector) = outbounds.iter().find(|outbound| {
        outbound.get("type").and_then(|value| value.as_str()) == Some("selector")
            && outbound.get("tag").and_then(|value| value.as_str()) == Some("proxy")
    }) else {
        return Vec::new();
    };
    let Some(selector_tags) = selector.get("outbounds").and_then(|value| value.as_array()) else {
        return Vec::new();
    };

    let (manual_outbounds, manual_names) = collect_manual_outbounds(config);
    let (manual_names, _) = normalize_outbound_tags(manual_names, manual_outbounds);
    let selector_names: Vec<&str> = selector_tags
        .iter()
        .filter_map(|tag| tag.as_str())
        .collect();
    if selector_names.len() < manual_names.len()
        || selector_names[..manual_names.len()]
            .iter()
            .copied()
            .ne(manual_names.iter().map(String::as_str))
    {
        warn!("Legacy config cache does not match current manual nodes; skipping subscription node import");
        return Vec::new();
    }

    selector_names[manual_names.len()..]
        .iter()
        .filter_map(|tag| {
            outbounds
                .iter()
                .find(|outbound| outbound.get("tag").and_then(|value| value.as_str()) == Some(*tag))
                .cloned()
                .map(|outbound| StoredNode {
                    name: (*tag).to_string(),
                    outbound,
                })
        })
        .collect()
}

pub async fn migrate_legacy_subscription_nodes(config: &Config) -> AppResult<bool> {
    if config.subs.is_empty() {
        return Ok(false);
    }

    let mut store = load_sub_nodes().await;
    if !store.is_empty_for(&config.subs) {
        return Ok(false);
    }

    let cache_path = get_config_cache_path();
    let cached = match tokio::fs::read_to_string(&cache_path).await {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            warn!(path = ?cache_path, error = %error, "Failed to read legacy config cache for subscription node import");
            return Ok(false);
        }
    };
    let cached: serde_json::Value = match serde_json::from_str(&cached) {
        Ok(value) => value,
        Err(error) => {
            warn!(path = ?cache_path, error = %error, "Failed to parse legacy config cache for subscription node import");
            return Ok(false);
        }
    };
    let nodes = extract_legacy_subscription_nodes(config, &cached);
    if nodes.is_empty() {
        return Ok(false);
    }

    let url = &config.subs[0];
    let node_count = nodes.len();
    store.record_success(url, nodes, None);
    save_sub_nodes(&store).await?;
    info!(target = %crate::services::subscription::subscription_log_target(url), nodes = node_count, "Imported subscription nodes from legacy config cache");
    Ok(true)
}

pub(crate) struct PreparedSubscriptions {
    pub store_before: SubNodeStore,
    pub store: SubNodeStore,
    pub node_list_is_complete: bool,
    pub outcome: GenOutcome,
}

fn stored_node_sequence(store: &SubNodeStore, urls: &[String]) -> Vec<(String, serde_json::Value)> {
    let (names, outbounds) = store.nodes_in_order(urls);
    names.into_iter().zip(outbounds).collect()
}

pub(crate) fn subscription_nodes_changed(
    before: &SubNodeStore,
    after: &SubNodeStore,
    urls: &[String],
) -> bool {
    stored_node_sequence(before, urls) != stored_node_sequence(after, urls)
}

fn placeholder_server(server: &str) -> bool {
    let server = server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if server == "localhost" {
        return true;
    }
    server
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn outbound_uses_placeholder_server(outbound: &serde_json::Value) -> bool {
    outbound
        .get("server")
        .and_then(serde_json::Value::as_str)
        .is_some_and(placeholder_server)
}

pub(crate) fn answer_is_only_notice_nodes(
    nodes: &[StoredNode],
    stored: Option<&crate::services::sub_nodes::StoredSub>,
) -> bool {
    !nodes.is_empty()
        && nodes
            .iter()
            .all(|node| outbound_uses_placeholder_server(&node.outbound))
        && stored.is_some_and(|entry| {
            entry
                .nodes
                .iter()
                .any(|node| !outbound_uses_placeholder_server(&node.outbound))
        })
}

fn record_fetch_failure(
    store: &mut SubNodeStore,
    failures: &mut Vec<SubscriptionFailure>,
    url: &str,
    failure: crate::models::SubFailure,
    diagnostic: String,
) {
    store.record_failure_reason(url, diagnostic.clone(), Some(failure.clone()));
    failures.push(SubscriptionFailure {
        url: url.to_string(),
        failure,
    });
}

pub(crate) fn subscription_requests_use_proxy(config: &Config, core_running: bool) -> bool {
    core_running && config.proxies_subscriptions()
}

pub(super) fn refresh_diagnoser_for(
    config: &Config,
    state: &Arc<AppState>,
    core_running: bool,
) -> Arc<crate::services::subscription_diagnostics::RefreshDiagnoser> {
    crate::services::subscription_diagnostics::RefreshDiagnoser::new(
        subscription_requests_use_proxy(config, core_running),
        state.http_client.clone(),
        crate::services::subscription_diagnostics::RefreshDiagnosisTimings::default(),
    )
}

pub(crate) async fn prepare_subscription_store_with_diagnoser(
    config: &Config,
    state: &Arc<AppState>,
    policy: SubFetchPolicy,
    diagnoser: Arc<crate::services::subscription_diagnostics::RefreshDiagnoser>,
    epoch: u64,
) -> AppResult<PreparedSubscriptions> {
    migrate_legacy_subscription_nodes(config).await?;
    let store = load_sub_nodes().await;
    let to_fetch = policy.urls_to_fetch(&store, &config.subs);
    if to_fetch.is_empty() {
        info!(
            subs = config.subs.len(),
            "Using cached subscription nodes, not fetching"
        );
    }

    let results = super::routing::cancellable(state, epoch, async {
        Ok(fetch_subscriptions_with_diagnoser(
            &to_fetch,
            &store,
            state,
            diagnoser,
            RefreshKind::Standard,
        )
        .await)
    })
    .await?;
    Ok(merge_subscription_results(config, state, store, results, RefreshKind::Standard).await)
}

fn server_counts(nodes: &[StoredNode]) -> HashMap<serde_json::Value, usize> {
    let mut counts = HashMap::new();
    for node in nodes {
        let mut server = node.outbound.clone();
        if let Some(fields) = server.as_object_mut() {
            fields.remove("tag");
        }
        *counts.entry(server).or_default() += 1;
    }
    counts
}

pub(super) async fn merge_subscription_results(
    config: &Config,
    state: &Arc<AppState>,
    store_before: SubNodeStore,
    results: SubscriptionResults,
    kind: RefreshKind,
) -> PreparedSubscriptions {
    let mut store = store_before.clone();
    store.retain_urls(&config.subs);

    // 本轮节点列表是否完整——决定分享端口账本能不能回收失效条目。
    //
    // 判定刻意保守：抓取失败、解析丢节点、以及"订阅返回了 0 个节点"都算不完整。
    // 最后一条是必须的：机场限额/过期时经常返回 HTTP 200 + 一个错误 JSON，
    // 解析得到零节点且零错误，看起来和"订阅确实空了"一模一样。
    // 两种误判的代价不对等——误判成不完整只会让账本多留几条废记录（真装满了
    // 会在分配时明确报错），误判成完整则会把用户已经分发出去的端口收走。
    let mut node_list_is_complete = true;
    let mut fetch_errors: std::collections::HashMap<String, Option<String>> = Default::default();
    let mut failures = Vec::new();

    for (url, result) in results {
        match result {
            Ok(fetch_result) => {
                let details = fetch_result.details();
                let parse_warning = fetch_result.diagnostic_summary();
                let no_nodes_diagnostic = fetch_result.no_nodes_message();
                let has_skipped_nodes = fetch_result.has_skipped_nodes();
                let nodes: Vec<StoredNode> = fetch_result
                    .node_names
                    .into_iter()
                    .zip(fetch_result.outbounds)
                    .map(|(name, outbound)| StoredNode { name, outbound })
                    .collect();
                let count = nodes.len();
                let notice_only = !is_local_subscription(&url)
                    && answer_is_only_notice_nodes(&nodes, store.subs.get(&url));
                if count == 0 || notice_only {
                    // 抓到了但一个可用节点都没有：多半是限额/过期返回的错误页或假节点。
                    // 当成失败处理，保留缓存里的节点。
                    node_list_is_complete = false;
                    let diagnostic = if notice_only {
                        "subscription answer contains only loopback or unspecified servers"
                            .to_string()
                    } else {
                        no_nodes_diagnostic
                    };
                    record_fetch_failure(
                        &mut store,
                        &mut failures,
                        &url,
                        crate::models::SubFailure::new(crate::models::SubFailureKind::NoNodes),
                        diagnostic,
                    );
                    fetch_errors.insert(url, None);
                    continue;
                }

                if has_skipped_nodes {
                    node_list_is_complete = false;
                }
                if kind == RefreshKind::Scheduled {
                    if let Some(previous) = store.subs.get_mut(&url) {
                        // Providers often change quota notices in tags on every request.
                        if previous.nodes == nodes
                            || (previous.nodes.len() == nodes.len()
                                && server_counts(&previous.nodes) == server_counts(&nodes))
                        {
                            previous.fetched_at = Some(now_rfc3339());
                            previous.stale = false;
                            previous.failure = None;
                            previous.last_error = None;
                            let note = super::sub_direct::NOTE;
                            previous.parse_details.retain(|detail| detail != note);
                            if details.iter().any(|detail| detail == note) {
                                previous.parse_details.push(note.into());
                            }
                            fetch_errors.insert(url, previous.parse_warning.clone());
                            continue;
                        }
                    }
                }
                fetch_errors.insert(url.clone(), parse_warning);
                store.record_success(&url, nodes, Some(now_rfc3339()));
                if let Some(entry) = store.subs.get_mut(&url) {
                    entry.parse_details = details;
                    entry.parse_warning = fetch_errors.get(&url).cloned().flatten();
                }
            }
            Err(error) => {
                // 关键：不动已有节点。链接失效不该让用户失去已经拿到的节点。
                node_list_is_complete = false;
                record_fetch_failure(
                    &mut store,
                    &mut failures,
                    &url,
                    error.failure,
                    error.diagnostic,
                );
                fetch_errors.insert(url, None);
            }
        }
    }

    // 任何一个订阅还没有缓存条目，也算列表不完整。
    if config
        .subs
        .iter()
        .any(|url| store.node_count(url) == 0 || store.subs.get(url).is_some_and(|e| e.stale))
    {
        node_list_is_complete = false;
    }

    {
        let mut status_map = state.sub_status.lock().await;
        status_map.retain(|url, _| config.subs.contains(url));
        for url in &config.subs {
            let mut status = store.status_for(url);
            if let Some(err) = fetch_errors.get(url) {
                // 本轮确实抓过：区分"刚抓成功"和"抓失败但有缓存"。
                if !status.state.eq(&crate::models::SubState::Expired) {
                    status.state = crate::models::SubState::Ok;
                }
                status.error = err.clone();
            }
            status_map.insert(url.clone(), status);
        }
    }

    let nodes_changed = subscription_nodes_changed(&store_before, &store, &config.subs);
    let mut outcome = gen_outcome_from_store(config, &store);
    outcome.nodes_changed = nodes_changed;
    outcome.failures = failures;

    PreparedSubscriptions {
        store_before,
        store,
        node_list_is_complete,
        outcome,
    }
}

async fn write_generated_config(
    config: &Config,
    state: &Arc<AppState>,
    routing_plan: &super::routing::RoutingPlan,
    prepared: PreparedSubscriptions,
    epoch: u64,
) -> AppResult<GenOutcome> {
    let (my_outbounds, my_names) = collect_manual_outbounds(config);
    let PreparedSubscriptions {
        store_before,
        store,
        node_list_is_complete,
        outcome,
    } = prepared;

    let subscription_group_sizes = config
        .subs
        .iter()
        .map(|url| (url.clone(), store.node_count(url)))
        .collect();
    let (final_node_names, final_outbounds) = store.nodes_in_order(&config.subs);
    let final_nodes = final_node_names.into_iter().zip(final_outbounds).collect();

    let mut share_map = if config.mode == ProxyMode::Pool {
        load_share_port_map().await
    } else {
        SharePortMap::default()
    };
    let share_map_before = share_map.clone();

    let mut sing_box_config = build_sing_box_config(
        config,
        my_names,
        my_outbounds,
        final_nodes,
        subscription_group_sizes,
        &mut share_map,
        node_list_is_complete,
    )?;

    super::routing::apply(&mut sing_box_config, routing_plan)?;
    super::proxy::pin_saved_selection(&mut sing_box_config).await;
    super::routing::check_current(state, epoch)?;
    super::routing::write_config(&sing_box_config, routing_plan, epoch).await?;

    if config.mode == ProxyMode::Pool && share_map != share_map_before {
        save_share_port_map(&share_map).await?;
    }
    if store != store_before {
        save_sub_nodes(&store).await?;
    }

    Ok(outcome)
}

async fn restart_generated_runtime(
    config: &Config,
    state: &Arc<AppState>,
    epoch: u64,
) -> AppResult<()> {
    preflight_restart(config, state, epoch).await?;
    stop_sing_internal(state).await?;

    super::singbox::start_sing_with_mode(state, config.mode, epoch)
        .await
        .map_err(|e| AppError::context("Failed to restart sing-box", e))?;
    info!("sing-box restarted successfully");
    Ok(())
}

pub(crate) async fn preflight_restart(
    config: &Config,
    state: &Arc<AppState>,
    epoch: u64,
) -> AppResult<()> {
    super::routing::cancellable(state, epoch, validate_sing_box_config())
        .await
        .map_err(|e| AppError::context("Config validation failed, not restarting", e))?;

    let (_, plan, _) = super::routing::read_plan().await?;
    super::routing::cancellable(state, epoch, super::firewall::Fw3Rules::preflight(&plan))
        .await
        .map_err(|e| AppError::context("Firewall preparation failed, not restarting", e))?;

    super::routing::cancellable(state, epoch, super::openwrt_dns::preflight(config)).await?;
    Ok(())
}

async fn gen_config_with_epoch(
    config: &Config,
    state: &Arc<AppState>,
    policy: SubFetchPolicy,
    epoch: u64,
) -> AppResult<GenOutcome> {
    let routing_plan =
        super::routing::cancellable(state, epoch, super::routing::resolve(config)).await?;
    let diagnoser = refresh_diagnoser_for(config, state, sing_box_is_running(state).await);
    let prepared =
        prepare_subscription_store_with_diagnoser(config, state, policy, diagnoser, epoch).await?;
    write_generated_config(config, state, &routing_plan, prepared, epoch).await
}

pub async fn gen_config(
    config: &Config,
    state: &Arc<AppState>,
    policy: SubFetchPolicy,
) -> AppResult<GenOutcome> {
    let epoch = state
        .runtime_epoch
        .load(std::sync::atomic::Ordering::SeqCst);
    gen_config_with_epoch(config, state, policy, epoch).await
}

/// 持久化一次不改变节点内容的订阅变更。调用方必须先确认节点序列相同；
/// 这里故意不生成、校验、停止或启动核心。
pub(crate) async fn persist_subscription_change_without_runtime(
    state: &Arc<AppState>,
    new_config: &Config,
    store: &SubNodeStore,
) -> AppResult<()> {
    let previous_store = load_sub_nodes().await;
    if previous_store != *store {
        save_sub_nodes(store).await?;
    }
    if let Err(save_error) = save_config_to(&state.config_path, new_config).await {
        let rollback_error = restore_subscription_nodes(&previous_store)
            .await
            .err()
            .map(|error| format!("subscription cache rollback failed: {error}"));
        return Err(match rollback_error {
            None => AppError::context("Failed to persist subscription change", save_error),
            Some(rollback_error) => AppError::message(format!(
                "Failed to persist subscription change: {}. {}",
                save_error, rollback_error
            )),
        });
    }
    *state.config.write().await = new_config.clone();
    let outcome = gen_outcome_from_store(new_config, store);
    update_config_warning(new_config, state, &outcome).await;
    Ok(())
}

pub(crate) struct SubscriptionRefreshOutcome {
    pub outcome: GenOutcome,
    pub core_restarted: bool,
    pub selection_lost: Option<crate::models::SelectionLost>,
}

pub(crate) async fn sing_box_pid(state: &Arc<AppState>) -> Option<u32> {
    state
        .sing_process
        .lock()
        .await
        .as_ref()
        .map(|process| process.pid)
}

fn normalized_selector_names(config: &Config, store: &SubNodeStore) -> Vec<String> {
    let (manual_outbounds, manual_names) = collect_manual_outbounds(config);
    let (subscription_names, subscription_outbounds) = store.nodes_in_order(&config.subs);
    let (names, _) = normalize_outbound_tags(
        manual_names.into_iter().chain(subscription_names).collect(),
        manual_outbounds
            .into_iter()
            .chain(subscription_outbounds)
            .collect(),
    );
    names
}

async fn selection_lost_after_refresh(
    config: &Config,
    before: &SubNodeStore,
    after: &SubNodeStore,
) -> Option<crate::models::SelectionLost> {
    let selected = load_last_proxy()
        .await
        .filter(|proxy| proxy.group == "proxy")?;
    let before_names = normalized_selector_names(config, before);
    let after_names = normalized_selector_names(config, after);
    if !before_names.iter().any(|name| name == &selected.name)
        || after_names.iter().any(|name| name == &selected.name)
    {
        return None;
    }
    Some(crate::models::SelectionLost {
        previous: selected.name,
        current: after_names.first().cloned()?,
    })
}

async fn finish_refresh_with_generated_config(
    config: &Config,
    state: &Arc<AppState>,
    was_running: bool,
    prepared: PreparedSubscriptions,
    epoch: u64,
) -> AppResult<GenOutcome> {
    let routing_plan =
        super::routing::cancellable(state, epoch, super::routing::resolve(config)).await?;
    let outcome = write_generated_config(config, state, &routing_plan, prepared, epoch).await?;
    if was_running {
        restart_generated_runtime(config, state, epoch).await?;
    } else {
        validate_sing_box_config()
            .await
            .map_err(|e| AppError::context("Config validation failed", e))?;
    }
    Ok(outcome)
}

fn refresh_core_undisturbed(
    was_running: bool,
    core_running_now: bool,
    initial_pid: Option<u32>,
    current_pid: Option<u32>,
) -> bool {
    !was_running || (core_running_now && initial_pid == current_pid)
}

fn refresh_can_leave_runtime_untouched(nodes_changed: bool, core_undisturbed: bool) -> bool {
    !nodes_changed && core_undisturbed
}

/// 刷新订阅。节点没有变化时只保存缓存和状态，正在运行的核心不被打断。
pub(crate) async fn refresh_subscriptions_runtime(
    config: &Config,
    state: &Arc<AppState>,
    was_running: bool,
    epoch: u64,
) -> AppResult<SubscriptionRefreshOutcome> {
    let initial_pid = if was_running {
        sing_box_pid(state).await
    } else {
        None
    };
    let diagnoser = refresh_diagnoser_for(config, state, sing_box_is_running(state).await);
    let prepared = prepare_subscription_store_with_diagnoser(
        config,
        state,
        SubFetchPolicy::FetchAll,
        diagnoser,
        epoch,
    )
    .await?;
    apply_subscription_refresh(
        config,
        state,
        was_running,
        initial_pid,
        prepared,
        epoch,
        RefreshKind::Standard,
    )
    .await
}

pub(super) async fn apply_subscription_refresh(
    config: &Config,
    state: &Arc<AppState>,
    was_running: bool,
    initial_pid: Option<u32>,
    prepared: PreparedSubscriptions,
    epoch: u64,
    kind: RefreshKind,
) -> AppResult<SubscriptionRefreshOutcome> {
    let selection_lost =
        selection_lost_after_refresh(config, &prepared.store_before, &prepared.store).await;
    let current_pid = if was_running {
        sing_box_pid(state).await
    } else {
        None
    };
    let core_undisturbed = refresh_core_undisturbed(
        was_running,
        sing_box_is_running(state).await,
        initial_pid,
        current_pid,
    );

    if kind == RefreshKind::Scheduled {
        super::routing::check_current(state, epoch)?;
        if !core_undisturbed
            || super::sub_schedule::eligible_pid(state, std::time::Instant::now()).await
                != initial_pid
        {
            return Err(AppError::message("Scheduled refresh no longer applicable"));
        }
    }

    if refresh_can_leave_runtime_untouched(prepared.outcome.nodes_changed, core_undisturbed) {
        if prepared.store != prepared.store_before {
            save_sub_nodes(&prepared.store).await?;
        }
        update_config_warning_without_cache(config, state, &prepared.outcome).await;
        return Ok(SubscriptionRefreshOutcome {
            outcome: prepared.outcome,
            core_restarted: false,
            selection_lost: None,
        });
    }

    let previous_store = prepared.store_before.clone();
    let result =
        finish_refresh_with_generated_config(config, state, was_running, prepared, epoch).await;
    match result {
        Ok(outcome) => {
            if was_running {
                finalize_started_config(config, state, &outcome).await;
            } else {
                update_config_warning(config, state, &outcome).await;
            }
            Ok(SubscriptionRefreshOutcome {
                outcome,
                core_restarted: was_running,
                selection_lost,
            })
        }
        Err(apply_error) => {
            if discard_superseded_activation(state, epoch).await {
                return Err(AppError::context(
                    "Configuration activation superseded",
                    apply_error,
                ));
            }
            let store_error = restore_subscription_nodes(&previous_store)
                .await
                .err()
                .map(|error| format!("subscription cache rollback failed: {error}"));
            let runtime_error = if was_running {
                restore_previous_running_config(config, state, epoch)
                    .await
                    .err()
            } else {
                restore_previous_stopped_config(config, state).await.err()
            }
            .map(|error| format!("runtime rollback failed: {error}"));
            let rollback = [store_error, runtime_error]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            if rollback.is_empty() {
                Err(AppError::context(
                    "Failed to refresh subscriptions; restored previous runtime config",
                    apply_error,
                ))
            } else {
                Err(AppError::message(format!(
                    "Failed to refresh subscriptions: {}. {}",
                    apply_error,
                    rollback.join("; ")
                )))
            }
        }
    }
}

fn now_rfc3339() -> String {
    format!("@{}", super::sub_nodes::unix_seconds())
}

fn collect_manual_outbounds(config: &Config) -> (Vec<serde_json::Value>, Vec<String>) {
    use crate::services::node_parser::parse_node_json;

    let mut my_outbounds = vec![];
    let mut my_names = vec![];

    for (idx, node_str) in config.nodes.iter().enumerate() {
        // 验证节点并获取解析后的 Value
        match parse_node_json(node_str) {
            Ok((info, outbound)) => {
                my_names.push(info.tag);
                my_outbounds.push(outbound);
            }
            Err(e) => {
                warn!("[collect_manual_outbounds] Skipping node #{}: {}", idx, e);
            }
        }
    }

    (my_outbounds, my_names)
}

fn make_unique_tag(tag: &str, used: &mut HashSet<String>) -> String {
    let base = if tag.trim().is_empty() { "node" } else { tag };
    if used.insert(base.to_string()) {
        return base.to_string();
    }

    for index in 2.. {
        let candidate = format!("{base} ({index})");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }

    unreachable!("unbounded duplicate tag search should always find a value")
}

fn normalize_outbound_tags(
    node_names: Vec<String>,
    outbounds: Vec<serde_json::Value>,
) -> (Vec<String>, Vec<serde_json::Value>) {
    let names_len = node_names.len();
    let mut used = HashSet::new();
    // Built-in outbounds from the template already reserve these tags.
    used.insert("proxy".to_string());
    used.insert("direct".to_string());
    let mut unique_names = Vec::with_capacity(outbounds.len());
    let mut unique_outbounds = Vec::with_capacity(outbounds.len());

    for (idx, mut outbound) in outbounds.into_iter().enumerate() {
        let original_name = node_names
            .get(idx)
            .cloned()
            .or_else(|| {
                outbound
                    .get("tag")
                    .and_then(|tag| tag.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| format!("node-{}", idx + 1));
        let unique_name = make_unique_tag(&original_name, &mut used);

        if unique_name != original_name {
            warn!(
                from = %original_name,
                to = %unique_name,
                "Renamed duplicate outbound tag to avoid sing-box conflict"
            );
        }

        if let Some(obj) = outbound.as_object_mut() {
            obj.insert(
                "tag".to_string(),
                serde_json::Value::String(unique_name.clone()),
            );
        } else {
            warn!(tag = %unique_name, "Outbound is not a JSON object; cannot set tag");
        }

        unique_names.push(unique_name);
        unique_outbounds.push(outbound);
    }

    if names_len != unique_outbounds.len() {
        warn!(
            names = names_len,
            outbounds = unique_outbounds.len(),
            "Outbound name count did not match outbound config count"
        );
    }

    (unique_names, unique_outbounds)
}

pub(crate) fn resolve_node_inventory(config: &Config, store: &SubNodeStore) -> Vec<NodeInfo> {
    let (manual_outbounds, manual_names) = collect_manual_outbounds(config);
    let (subscription_names, subscription_outbounds) = store.nodes_in_order(&config.subs);
    let (_, outbounds) = normalize_outbound_tags(
        manual_names.into_iter().chain(subscription_names).collect(),
        manual_outbounds
            .into_iter()
            .chain(subscription_outbounds)
            .collect(),
    );

    outbounds
        .iter()
        .filter_map(|outbound| {
            crate::services::node_parser::node_display_info(outbound)
                .map(|info| NodeInfo {
                    tag: info.tag,
                    server: info.server,
                    server_port: info.server_port,
                    node_type: info.node_type,
                    sni: info.sni,
                })
                .map_err(|error| {
                    warn!(error = %error, "Skipping invalid cached node in inventory");
                })
                .ok()
        })
        .collect()
}

/// 构建 sing-box 配置。纯函数：不碰磁盘。
///
/// `share_map` 是分享端口的分配账本，就地更新；落盘由调用方在构建成功之后完成，
/// 这样一次失败的构建不会留下已经改过的账本。`prune_share_ports` 表示本次传入的
/// 节点列表是否完整（所有订阅都抓取成功），只有完整时才允许回收失效 tag 的端口。
fn build_sing_box_config(
    config: &Config,
    my_names: Vec<String>,
    my_outbounds: Vec<serde_json::Value>,
    final_nodes: Vec<(String, serde_json::Value)>,
    subscription_group_sizes: Vec<(String, usize)>,
    share_map: &mut SharePortMap,
    prune_share_ports: bool,
) -> AppResult<serde_json::Value> {
    let manual_node_count = my_outbounds.len();
    let subscription_node_count = final_nodes.len();
    let total_nodes = my_outbounds.len() + final_nodes.len();
    if total_nodes == 0 {
        return Err(AppError::message(
            "No nodes available: all subscriptions failed and no manual nodes configured",
        ));
    }

    super::openwrt_dns::validate_ports(config)?;
    let socks_port = config.socks_port.unwrap_or(DEFAULT_SOCKS_PORT);
    if socks_port == 0 {
        return Err(AppError::message(
            "Invalid socks_port: must be between 1 and 65535",
        ));
    }

    let socks_listen = config
        .socks_listen
        .as_deref()
        .unwrap_or(DEFAULT_SOCKS_LISTEN);
    if socks_listen.parse::<std::net::IpAddr>().is_err() {
        return Err(AppError::message(
            "Invalid socks_listen: must be an IP address",
        ));
    }

    let (final_node_names, final_outbounds): (Vec<_>, Vec<_>) = final_nodes.into_iter().unzip();
    let (node_names, outbounds) = normalize_outbound_tags(
        my_names.into_iter().chain(final_node_names).collect(),
        my_outbounds.into_iter().chain(final_outbounds).collect(),
    );

    let process_proxy = config.tun_process.normalized().map_err(AppError::message)?;
    let pool = config.share.normalized().map_err(AppError::message)?;
    if config.mode == ProxyMode::Process {
        process_proxy.validate_active().map_err(AppError::message)?;
    }

    let share_bindings = if config.mode == ProxyMode::Pool {
        let grouped_node_count: usize = subscription_group_sizes
            .iter()
            .map(|(_, node_count)| node_count)
            .sum();
        if grouped_node_count != subscription_node_count {
            return Err(AppError::message(format!(
                "Share mode: subscription group sizes describe {grouped_node_count} nodes, but {subscription_node_count} outbounds were provided"
            )));
        }

        let manual_tags = node_names
            .get(..manual_node_count)
            .ok_or_else(|| AppError::message("Share mode: manual node grouping is inconsistent"))?;
        let mut group_start = manual_node_count;
        let mut share_groups = Vec::with_capacity(subscription_group_sizes.len());
        for (source, node_count) in subscription_group_sizes {
            let group_end = group_start
                .checked_add(node_count)
                .ok_or_else(|| AppError::message("Share mode: subscription node count overflow"))?;
            let tags = node_names.get(group_start..group_end).ok_or_else(|| {
                AppError::message(format!(
                    "Share mode: node grouping is inconsistent for subscription {source}"
                ))
            })?;
            share_groups.push(SharePortGroup {
                source,
                tags: tags.to_vec(),
            });
            group_start = group_end;
        }

        let reserved = reserved_system_ports(config.port, Some(socks_port));
        allocate_share_ports(
            share_map,
            manual_tags,
            &share_groups,
            pool.base_port,
            &reserved,
            prune_share_ports,
        )?
    } else {
        Vec::new()
    };

    let mut sing_box_config = get_config_template(
        config.mode,
        &process_proxy,
        &config.custom_rules,
        &share_bindings,
    )?;
    if let Some(inbounds) = sing_box_config["inbounds"].as_array_mut() {
        inbounds.push(serde_json::json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": socks_listen,
            "listen_port": socks_port
        }));
        for (_tag, port) in &share_bindings {
            let mut inbound = serde_json::json!({
                "type": "socks",
                "tag": share_inbound_tag(*port),
                "listen": pool.listen,
                "listen_port": port
            });
            if pool.has_auth() {
                inbound.as_object_mut().unwrap().insert(
                    "users".to_string(),
                    serde_json::json!([{
                        "username": pool.username,
                        "password": pool.password
                    }]),
                );
            }
            inbounds.push(inbound);
        }
    }
    if let Some(selector_outbounds) = sing_box_config["outbounds"][0].get_mut("outbounds") {
        if let Some(arr) = selector_outbounds.as_array_mut() {
            arr.extend(node_names.into_iter().map(serde_json::Value::String));
        }
    }
    if let Some(arr) = sing_box_config["outbounds"].as_array_mut() {
        arr.extend(outbounds);
    }
    super::sub_direct::apply(config, &mut sing_box_config)?;

    Ok(sing_box_config)
}

fn parse_custom_rules(custom_rules: &[String]) -> Vec<serde_json::Value> {
    let mut parsed = Vec::new();
    for rule_str in custom_rules {
        if let Ok(rule_json) = serde_json::from_str::<serde_json::Value>(rule_str) {
            parsed.push(rule_json);
        } else {
            warn!("Failed to parse custom rule: {}", rule_str);
        }
    }
    parsed
}

/// Linux reports a running program whose file was replaced as `path (deleted)`, and the
/// core takes its name from that path. Match both, so an update does not change the exit.
fn with_replaced_files(values: &[String]) -> Vec<String> {
    let mut all = Vec::with_capacity(values.len() * 2);
    for value in values {
        all.push(value.clone());
        let replaced = format!("{value} (deleted)");
        if !value.ends_with(" (deleted)") && !values.contains(&replaced) {
            all.push(replaced);
        }
    }
    all
}

fn process_match_fields(
    process_match: &ProcessMatch,
) -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::new();
    if !process_match.names.is_empty() {
        fields.insert(
            "process_name".to_string(),
            serde_json::json!(with_replaced_files(&process_match.names)),
        );
    }
    if !process_match.paths.is_empty() {
        fields.insert(
            "process_path".to_string(),
            serde_json::json!(with_replaced_files(&process_match.paths)),
        );
    }
    if !process_match.path_regex.is_empty() {
        fields.insert(
            "process_path_regex".to_string(),
            serde_json::json!(process_match.path_regex),
        );
    }
    fields
}

fn process_rule(process_match: &ProcessMatch, extras: serde_json::Value) -> serde_json::Value {
    let mut rule = process_match_fields(process_match);
    if let Some(extras) = extras.as_object() {
        for (key, value) in extras {
            rule.insert(key.clone(), value.clone());
        }
    }
    serde_json::Value::Object(rule)
}

fn socks_in_proxy_rule() -> serde_json::Value {
    serde_json::json!({"inbound": ["socks-in"], "action": "route", "outbound": "proxy"})
}

fn share_inbound_route_rules(share_bindings: &[(String, u16)]) -> Vec<serde_json::Value> {
    share_bindings
        .iter()
        .map(|(tag, port)| {
            serde_json::json!({
                "inbound": [share_inbound_tag(*port)],
                "action": "route",
                "outbound": tag
            })
        })
        .collect()
}

fn route_prelude_rules(share_bindings: &[(String, u16)]) -> Vec<serde_json::Value> {
    let mut rules = vec![serde_json::json!({"action": "sniff"})];
    rules.extend(share_inbound_route_rules(share_bindings));
    rules.push(socks_in_proxy_rule());
    rules
}

fn bypass_or_direct_rule(
    process_match: &ProcessMatch,
    bypass_action: BypassAction,
    protocol: Option<&str>,
) -> serde_json::Value {
    let extras = match (bypass_action, protocol) {
        (BypassAction::Bypass, Some(protocol)) => {
            serde_json::json!({"protocol": protocol, "action": "bypass", "outbound": "direct"})
        }
        (BypassAction::Bypass, None) => {
            serde_json::json!({"action": "bypass", "outbound": "direct"})
        }
        (BypassAction::Direct, Some(protocol)) => serde_json::json!({
            "protocol": protocol,
            "action": "route",
            "outbound": "direct"
        }),
        (BypassAction::Direct, None) => serde_json::json!({
            "action": "route",
            "outbound": "direct"
        }),
    };
    process_rule(process_match, extras)
}

fn merge_process_match_into_rule(
    mut rule: serde_json::Value,
    process_match: &ProcessMatch,
) -> AppResult<serde_json::Value> {
    let Some(obj) = rule.as_object_mut() else {
        return Ok(rule);
    };

    for key in ["process_name", "process_path", "process_path_regex"] {
        if obj.contains_key(key) {
            return Err(AppError::message(format!(
                "白名单模式下 custom_rules 不能包含 {key}，请使用进程代理清单统一控制"
            )));
        }
    }

    for (key, value) in process_match_fields(process_match) {
        obj.insert(key, value);
    }
    Ok(rule)
}

fn build_dns_rules() -> Vec<serde_json::Value> {
    vec![serde_json::json!({
        "rule_set": ["chinasite"],
        "action": "route",
        "server": "local"
    })]
}

fn append_global_route_tail(route_rules: &mut Vec<serde_json::Value>, custom_rules: &[String]) {
    route_rules.push(serde_json::json!({"protocol": "dns", "action": "hijack-dns"}));
    route_rules.extend(parse_custom_rules(custom_rules));
    route_rules
        .push(serde_json::json!({"ip_is_private": true, "action": "route", "outbound": "direct"}));
}

fn build_global_route_rules(custom_rules: &[String]) -> Vec<serde_json::Value> {
    let mut route_rules = route_prelude_rules(&[]);
    append_global_route_tail(&mut route_rules, custom_rules);
    route_rules
}

fn build_blacklist_route_rules(
    process_proxy: &ProcessProxyConfig,
    custom_rules: &[String],
) -> Vec<serde_json::Value> {
    let mut route_rules = route_prelude_rules(&[]);

    if process_proxy.dns_follow_process {
        route_rules.push(bypass_or_direct_rule(
            &process_proxy.r#match,
            process_proxy.bypass_action,
            Some("dns"),
        ));
    }
    route_rules.push(bypass_or_direct_rule(
        &process_proxy.r#match,
        process_proxy.bypass_action,
        None,
    ));
    append_global_route_tail(&mut route_rules, custom_rules);

    route_rules
}

fn build_whitelist_route_rules(
    process_proxy: &ProcessProxyConfig,
    custom_rules: &[String],
) -> AppResult<Vec<serde_json::Value>> {
    let mut route_rules = route_prelude_rules(&[]);

    if process_proxy.dns_follow_process {
        route_rules.push(process_rule(
            &process_proxy.r#match,
            serde_json::json!({"protocol": "dns", "action": "hijack-dns"}),
        ));
    }

    for custom_rule in parse_custom_rules(custom_rules) {
        route_rules.push(merge_process_match_into_rule(
            custom_rule,
            &process_proxy.r#match,
        )?);
    }

    route_rules.push(process_rule(
        &process_proxy.r#match,
        serde_json::json!({"ip_is_private": true, "action": "route", "outbound": "direct"}),
    ));
    route_rules.push(process_rule(
        &process_proxy.r#match,
        serde_json::json!({"action": "route", "outbound": "proxy"}),
    ));

    Ok(route_rules)
}

fn route_final(mode: ProxyMode, process_proxy: &ProcessProxyConfig) -> &'static str {
    if mode == ProxyMode::Process && process_proxy.mode == ProcessListMode::Whitelist {
        "direct"
    } else {
        "proxy"
    }
}

fn build_route_rules(
    mode: ProxyMode,
    process_proxy: &ProcessProxyConfig,
    custom_rules: &[String],
    share_bindings: &[(String, u16)],
) -> AppResult<Vec<serde_json::Value>> {
    match mode {
        ProxyMode::Global => Ok(build_global_route_rules(custom_rules)),
        ProxyMode::Process => match process_proxy.mode {
            ProcessListMode::Blacklist => {
                Ok(build_blacklist_route_rules(process_proxy, custom_rules))
            }
            ProcessListMode::Whitelist => build_whitelist_route_rules(process_proxy, custom_rules),
        },
        ProxyMode::Pool => Ok(route_prelude_rules(share_bindings)),
    }
}

/// Re-render actions from user intent: a previous policy-route render may have
/// converted bypass into direct, and cannot be used as the source of that intent.
pub fn apply_runtime_routing(
    config: &Config,
    value: &mut serde_json::Value,
    plan: &super::routing::RoutingPlan,
) -> AppResult<()> {
    let process = config.tun_process.normalized().map_err(AppError::message)?;
    if config.mode == ProxyMode::Process {
        process.validate_active().map_err(AppError::message)?;
    }
    let shares = if config.mode == ProxyMode::Pool {
        extract_share_bindings_from_sing_box(value)
    } else {
        Vec::new()
    };
    value["route"]["rules"] = serde_json::to_value(build_route_rules(
        config.mode,
        &process,
        &config.custom_rules,
        &shares,
    )?)?;
    value["route"]["final"] = route_final(config.mode, &process).into();
    normalize_runtime_dns(value);
    apply_local_dns(config.mode, value)?;
    super::sub_direct::apply(config, value)?;
    super::routing::apply(value, plan)
}

fn apply_local_dns(mode: ProxyMode, value: &mut serde_json::Value) -> AppResult<()> {
    let inbounds = value["inbounds"]
        .as_array_mut()
        .ok_or_else(|| AppError::message("DNS_CONFIG_INVALID: missing runtime inbounds"))?;
    inbounds.retain(|inbound| inbound["tag"] != "dns-in");
    if mode != ProxyMode::Global {
        return Ok(());
    }
    inbounds.push(serde_json::json!({
        "type":"direct", "tag":"dns-in", "listen":"127.0.0.1",
        "listen_port":super::openwrt_dns::DNS_PORT, "network":["tcp","udp"]
    }));
    value["route"]["rules"]
        .as_array_mut()
        .ok_or_else(|| AppError::message("DNS_CONFIG_INVALID: missing runtime route rules"))?
        .insert(
            0,
            serde_json::json!({"inbound":["dns-in"],"action":"hijack-dns"}),
        );
    // Client queries follow the global proxy. The node's own bootstrap resolver
    // remains explicitly selected by route.default_domain_resolver.
    value["dns"]["rules"] = serde_json::json!([]);
    let domains = super::openwrt_dns::magic_domains();
    let servers = value["dns"]["servers"]
        .as_array_mut()
        .ok_or_else(|| AppError::message("DNS_CONFIG_INVALID: missing DNS servers"))?;
    servers.retain(|server| server["tag"] != "miao-magic");
    if !domains.is_empty() {
        // A DNS query to MagicDNS may itself be intercepted by the TUN. Keep
        // private names on the direct resolver even on hosts without an earlier
        // Tailscale routing rule; never send these names to the public resolver.
        let mut magic =
            serde_json::json!({"type":"udp","tag":"miao-magic","server":"100.100.100.100"});
        if std::path::Path::new("/sys/class/net/tailscale0").exists() {
            magic["bind_interface"] = "tailscale0".into();
        }
        servers.push(magic);
        value["dns"]["rules"] = serde_json::json!([{"domain_suffix":domains,"server":"miao-magic","strategy":"prefer_ipv4"}]);
    }
    Ok(())
}

fn get_config_template(
    mode: ProxyMode,
    process_proxy: &ProcessProxyConfig,
    custom_rules: &[String],
    share_bindings: &[(String, u16)],
) -> AppResult<serde_json::Value> {
    let route_rules = build_route_rules(mode, process_proxy, custom_rules, share_bindings)?;
    let dns_rules = build_dns_rules();
    let default_domain_resolver = "local";
    let route_final = route_final(mode, process_proxy);
    let inbounds = if mode == ProxyMode::Pool {
        Vec::new()
    } else {
        vec![serde_json::json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "sing-tun",
            "address": ["172.18.0.1/30"],
            "mtu": 9000,
            "auto_route": true,
            "strict_route": true,
            "auto_redirect": true,
            "dns_mode": "disabled"
        })]
    };

    let mut value = serde_json::json!({
        "log": {"disabled": false, "timestamp": true, "level": "info"},
        "experimental": {"clash_api": {"external_controller": "127.0.0.1:6262"}},
        "dns": {
            "final": "cfdns",
            "strategy": "ipv4_only",
            "disable_cache": false,
            "servers": [
                {"type": "tcp", "tag": "cfdns", "server": "1.1.1.1", "detour": "proxy"},
                {"tag": "local", "type": "udp", "server": "223.5.5.5"}
            ],
            "rules": dns_rules
        },
        "inbounds": inbounds,
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": []},
            {"type": "direct", "tag": "direct"}
        ],
        "route": {
            "final": route_final,
            "auto_detect_interface": false,
            "default_domain_resolver": default_domain_resolver,
            "rules": route_rules,
            "rule_set": [
                {"type": "local", "tag": "chinasite", "format": "binary", "path": "./chinasite.srs"},
                {"type": "local", "tag": "chinaip", "format": "binary", "path": "./chinaip.srs"}
            ]
        }
    });
    apply_local_dns(mode, &mut value)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::{
        collect_manual_outbounds, config_cache_fingerprint, extract_legacy_subscription_nodes,
        fetch_subscriptions, normalize_cached_sing_box_config, resolve_node_inventory,
        save_config_to, SubFetchPolicy,
    };
    use crate::error::AppResult;
    use crate::models::{
        Config, PoolConfig, ProcessListMode, ProcessMatch, ProcessProxyConfig, ProxyMode,
    };
    use crate::services::share_ports::SharePortMap;
    use crate::services::sub_nodes::{SubNodeStore, LOCAL_SUBSCRIPTION_PREFIX};
    use crate::services::subscription::SubFetchFailure;
    use crate::test_support::app_state;
    use axum::{
        extract::{Path, State},
        http::StatusCode,
        response::Json,
        routing::get,
        Router,
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::watch;

    #[test]
    fn cache_fingerprint_migrates_legacy_routing_and_includes_lan_scope() {
        let original = Config::default();
        let mut changed: Config = serde_yaml::from_str("tun:\n  routing: policy_route\n").unwrap();
        assert_eq!(
            config_cache_fingerprint(&original).unwrap(),
            config_cache_fingerprint(&changed).unwrap()
        );
        changed.tun = crate::models::TunConfig {
            lan_interfaces: vec!["br-lan".into()],
            ..Default::default()
        };
        assert_ne!(
            config_cache_fingerprint(&original).unwrap(),
            config_cache_fingerprint(&changed).unwrap()
        );
    }

    #[test]
    fn changing_back_to_enhanced_routing_restores_bypass_from_user_intent() {
        let config = Config {
            mode: ProxyMode::Process,
            tun_process: process_proxy(ProcessListMode::Blacklist),
            ..Default::default()
        };
        let mut value =
            super::get_config_template(config.mode, &config.tun_process, &[], &[]).unwrap();
        let policy = crate::services::routing::resolve_with(
            &config,
            crate::services::routing::NftCapability::Unsupported(22),
            false,
        )
        .unwrap();
        super::apply_runtime_routing(&config, &mut value, &policy).unwrap();
        assert_eq!(value["route"]["rules"][2]["action"], "route");
        let enhanced = crate::services::routing::resolve_with(
            &config,
            crate::services::routing::NftCapability::Available,
            false,
        )
        .unwrap();
        super::apply_runtime_routing(&config, &mut value, &enhanced).unwrap();
        assert_eq!(value["route"]["rules"][2]["action"], "bypass");
        assert_eq!(value["route"]["rules"][2]["outbound"], "direct");
    }

    #[test]
    fn cache_only_never_fetches() {
        let store = SubNodeStore::default();
        let subs = vec!["a".to_string(), "b".to_string()];

        // 即使缓存彻底是空的，CacheOnly 也不许联网。
        assert!(SubFetchPolicy::CacheOnly
            .urls_to_fetch(&store, &subs)
            .is_empty());
    }

    #[test]
    fn bootstrap_fetches_only_when_cache_is_empty() {
        let subs = vec!["a".to_string(), "b".to_string()];
        let empty = SubNodeStore::default();
        assert_eq!(
            SubFetchPolicy::CacheOrBootstrap.urls_to_fetch(&empty, &subs),
            subs,
            "缓存为空时做一次首装抓取"
        );

        let mut primed = SubNodeStore::default();
        primed.record_success(
            "a",
            vec![crate::services::sub_nodes::StoredNode {
                name: "n1".to_string(),
                outbound: json!({}),
            }],
            None,
        );
        assert!(
            SubFetchPolicy::CacheOrBootstrap
                .urls_to_fetch(&primed, &subs)
                .is_empty(),
            "只要有任何缓存节点就不再自动抓取"
        );
    }

    #[test]
    fn bootstrap_reparses_local_content_with_missing_nodes() {
        let remote = "https://example.com/sub".to_string();
        let local = format!("{}local", LOCAL_SUBSCRIPTION_PREFIX);
        let subs = vec![remote.clone(), local.clone()];
        let mut store = SubNodeStore::default();
        store.record_success(
            &remote,
            vec![crate::services::sub_nodes::StoredNode {
                name: "remote-node".to_string(),
                outbound: json!({}),
            }],
            None,
        );
        store.record_local_success(
            &local,
            Some("Local".to_string()),
            "proxies: []".to_string(),
            Vec::new(),
            None,
        );

        assert_eq!(
            SubFetchPolicy::CacheOrBootstrap.urls_to_fetch(&store, &subs),
            vec![local]
        );
    }

    #[tokio::test]
    async fn local_subscription_fetch_parses_stored_content_without_network() {
        let source = format!("{}test", LOCAL_SUBSCRIPTION_PREFIX);
        let content = r#"proxies:
  - name: local-node
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: test-password
"#;
        let mut store = SubNodeStore::default();
        store.record_local_success(
            &source,
            Some("Local".to_string()),
            content.to_string(),
            Vec::new(),
            None,
        );
        let state = app_state(Config::default());

        let mut results = fetch_subscriptions(std::slice::from_ref(&source), &store, &state).await;
        let (result_source, result) = results.pop().unwrap();
        let result = result.unwrap();

        assert_eq!(result_source, source);
        assert_eq!(result.node_names, vec!["local-node".to_string()]);
    }

    #[test]
    fn fetch_all_targets_every_subscription() {
        let store = SubNodeStore::default();
        let subs = vec!["a".to_string(), "b".to_string()];
        assert_eq!(SubFetchPolicy::FetchAll.urls_to_fetch(&store, &subs), subs);
    }

    #[tokio::test]
    async fn local_http_is_auto_detected_on_refresh() {
        let source = format!("{}http-proxy", LOCAL_SUBSCRIPTION_PREFIX);
        let mut store = SubNodeStore::default();
        store.record_local_success(
            &source,
            None,
            "https://proxy.example.com:8443#proxy".into(),
            vec![],
            None,
        );
        let state = app_state(Config::default());
        let mut results = fetch_subscriptions(&[source], &store, &state).await;
        let parsed = results.pop().unwrap().1.unwrap();
        assert_eq!(parsed.node_names, vec!["proxy"]);
        assert_eq!(parsed.outbounds[0]["type"], "http");
        assert_eq!(parsed.outbounds[0]["tls"]["enabled"], true);
    }

    #[test]
    #[ignore = "requires MIAO_TEST_SING_BOX and embedded geo rule files"]
    fn target_core_accepts_all_modes() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        for (mode, process_mode, sub_direct) in [
            (ProxyMode::Global, ProcessListMode::Blacklist),
            (ProxyMode::Process, ProcessListMode::Blacklist),
            (ProxyMode::Process, ProcessListMode::Whitelist),
            (ProxyMode::Pool, ProcessListMode::Blacklist),
        ]
        .into_iter()
        .flat_map(|(mode, list)| [(mode, list, false), (mode, list, true)])
        {
            let config = Config {
                mode,
                tun_process: process_proxy(process_mode),
                sub_direct,
                ..Default::default()
            };
            let mut built = build_sing_box_config(&config, vec!["test-node".into()],
                vec![json!({"type":"socks","tag":"test-node","server":"127.0.0.1","server_port":1080})], vec![], vec![]).unwrap();
            assert_eq!(
                crate::services::sub_direct::Inbound::of(&built).is_some(),
                sub_direct && config.proxies_subscriptions()
            );
            crate::services::startup::pin_selector(&mut built, "test-node").unwrap();
            for rule in built["route"]["rule_set"].as_array_mut().unwrap() {
                let filename = if rule["tag"] == "chinaip" {
                    "geoip-cn.srs"
                } else {
                    "geosite-geolocation-cn.srs"
                };
                rule["path"] = json!(std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("embedded")
                    .join(filename));
            }
            for capability in [
                super::super::routing::NftCapability::Available,
                super::super::routing::NftCapability::Unsupported(22),
            ] {
                let plan = super::super::routing::resolve_with(&config, capability, false).unwrap();
                let mut variant = built.clone();
                super::super::routing::apply(&mut variant, &plan).unwrap();
                let mut child = Command::new(std::env::var("MIAO_TEST_SING_BOX").unwrap())
                    .args(["check", "-c", "/dev/stdin"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(variant.to_string().as_bytes())
                    .unwrap();
                let result = child.wait_with_output().unwrap();
                assert!(
                    result.status.success(),
                    "Target core rejected mode {mode:?}: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
            }
        }
    }

    #[test]
    fn legacy_config_cache_imports_nodes_after_manual_selector_entries() {
        let config = Config {
            subs: vec!["https://example.com/sub".to_string()],
            nodes: vec![
                r#"{"type":"socks","tag":"manual","server":"127.0.0.1","server_port":1081}"#
                    .to_string(),
            ],
            ..Default::default()
        };
        let cached = json!({
            "outbounds": [
                {"type":"selector","tag":"proxy","outbounds":["manual","sub-a","sub-b"]},
                {"type":"direct","tag":"direct"},
                {"type":"socks","tag":"manual","server":"127.0.0.1","server_port":1081},
                {"type":"socks","tag":"sub-a","server":"a.example.com","server_port":1080},
                {"type":"http","tag":"sub-b","server":"b.example.com","server_port":8080}
            ]
        });

        let imported = extract_legacy_subscription_nodes(&config, &cached);

        assert_eq!(
            imported
                .iter()
                .map(|node| node.name.as_str())
                .collect::<Vec<_>>(),
            vec!["sub-a", "sub-b"]
        );
        assert_eq!(imported[0].outbound["server"], "a.example.com");
    }

    #[test]
    fn legacy_config_cache_rejects_a_different_manual_node_prefix() {
        let config = Config {
            subs: vec!["https://example.com/sub".to_string()],
            nodes: vec![
                r#"{"type":"socks","tag":"manual","server":"127.0.0.1","server_port":1081}"#
                    .to_string(),
            ],
            ..Default::default()
        };
        let cached = json!({
            "outbounds": [
                {"type":"selector","tag":"proxy","outbounds":["different-manual","sub-a"]},
                {"type":"direct","tag":"direct"},
                {"type":"socks","tag":"different-manual","server":"127.0.0.1","server_port":1081},
                {"type":"socks","tag":"sub-a","server":"a.example.com","server_port":1080}
            ]
        });

        assert!(extract_legacy_subscription_nodes(&config, &cached).is_empty());
    }

    /// 构建器现在是纯函数，账本由调用方持有。绝大多数用例不关心分享模式，
    /// 给它们一本一次性的空账本即可——不再需要环境变量注入和全局测试锁。
    fn build_sing_box_config(
        config: &Config,
        my_names: Vec<String>,
        my_outbounds: Vec<serde_json::Value>,
        final_node_names: Vec<String>,
        final_outbounds: Vec<serde_json::Value>,
    ) -> AppResult<serde_json::Value> {
        let subscription_group_sizes = if final_outbounds.is_empty() {
            Vec::new()
        } else {
            vec![("test-subscription".to_string(), final_outbounds.len())]
        };
        let mut share_map = SharePortMap::default();
        super::build_sing_box_config(
            config,
            my_names,
            my_outbounds,
            final_node_names.into_iter().zip(final_outbounds).collect(),
            subscription_group_sizes,
            &mut share_map,
            true,
        )
    }

    fn manual_outbound() -> serde_json::Value {
        json!({
            "type": "hysteria2",
            "tag": "manual-a",
            "server": "manual.example.com",
            "server_port": 443,
            "password": "secret"
        })
    }

    const LISTED_NAMES: [&str; 4] = [
        "curl",
        "curl (deleted)",
        "git-remote-https",
        "git-remote-https (deleted)",
    ];

    fn process_proxy(mode: ProcessListMode) -> ProcessProxyConfig {
        ProcessProxyConfig {
            mode,
            r#match: ProcessMatch {
                names: vec!["curl".to_string(), "git-remote-https".to_string()],
                paths: vec![],
                path_regex: vec![],
            },
            dns_follow_process: true,
            bypass_action: Default::default(),
            legacy_enabled: false,
        }
    }

    #[test]
    fn collect_manual_outbounds_ignores_invalid_json_nodes() {
        let config = Config {
            nodes: vec![ r#"{"type":"hysteria2","tag":"manual-a","server":"a.example.com","server_port":443,"password":"p","up_mbps":40,"down_mbps":350,"tls":{"enabled":true,"insecure":true}}"#.to_string(), "{invalid-json".to_string(), ],
            ..Default::default()
        };

        let (outbounds, names) = collect_manual_outbounds(&config);

        assert_eq!(outbounds.len(), 1);
        assert_eq!(names, vec!["manual-a"]);
        assert_eq!(outbounds[0]["tag"], "manual-a");
    }

    #[test]
    fn collect_manual_outbounds_preserves_hysteria2_without_default_bandwidth() {
        // 测试：Hysteria2 节点不强制包含带宽默认值
        let config = Config {
            nodes: vec![
    // 不包含 up_mbps/down_mbps 的节点
    r#"{"type":"hysteria2","tag":"no-bandwidth","server":"example.com","server_port":443,"password":"secret","tls":{"enabled":true}}"#.to_string(),
],
            ..Default::default()
        };

        let (outbounds, names) = collect_manual_outbounds(&config);

        assert_eq!(outbounds.len(), 1);
        assert_eq!(names, vec!["no-bandwidth"]);
        // 验证不包含硬编码的带宽字段
        assert!(outbounds[0].get("up_mbps").is_none() || outbounds[0]["up_mbps"].is_null());
        assert!(outbounds[0].get("down_mbps").is_none() || outbounds[0]["down_mbps"].is_null());
    }

    #[test]
    fn collect_manual_outbounds_preserves_socks_and_http_nodes() {
        let config = Config {
            nodes: vec![ r#"{"type":"socks","tag":"socks-a","server":"socks.example.com","server_port":1080}"#.to_string(), r#"{"type":"http","tag":"http-a","server":"http.example.com","server_port":8080,"username":"user","password":"pass"}"#.to_string(), ],
            ..Default::default()
        };

        let (outbounds, names) = collect_manual_outbounds(&config);

        assert_eq!(names, vec!["socks-a", "http-a"]);
        assert_eq!(outbounds[0]["type"], "socks");
        assert_eq!(outbounds[0]["server_port"], 1080);
        assert!(outbounds[0].get("username").is_none());
        assert_eq!(outbounds[1]["type"], "http");
        assert_eq!(outbounds[1]["username"], "user");
        assert_eq!(outbounds[1]["password"], "pass");
    }

    #[test]
    fn build_sing_box_config_merges_nodes_and_valid_custom_rules() {
        let config = Config {
            socks_port: Some(1080),
            custom_rules: vec![
                r#"{"domain_suffix":["example.com"],"action":"route","outbound":"proxy"}"#
                    .to_string(),
                "not-json".to_string(),
            ],
            mode: ProxyMode::Global,
            ..Default::default()
        };

        let my_outbounds = vec![json!({
            "type": "hysteria2",
            "tag": "manual-a",
            "server": "manual.example.com",
            "server_port": 443,
            "password": "secret"
        })];
        let final_outbounds = vec![json!({
            "type": "shadowsocks",
            "tag": "sub-a",
            "server": "sub.example.com",
            "server_port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "password": "sub-secret"
        })];

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            my_outbounds,
            vec!["sub-a".to_string()],
            final_outbounds,
        )
        .unwrap();

        let selector = built["outbounds"][0]["outbounds"].as_array().unwrap();
        assert_eq!(selector.len(), 2);
        assert_eq!(selector[0], "manual-a");
        assert_eq!(selector[1], "sub-a");

        let inbounds = built["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert_eq!(inbounds[0]["type"], "tun");
        assert_eq!(inbounds[0]["dns_mode"], "disabled");
        assert_eq!(
            inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap()["type"],
            "socks"
        );
        assert_eq!(
            inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap()["listen"],
            "127.0.0.1"
        );
        assert_eq!(
            inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap()["listen_port"],
            1080
        );

        let all_outbounds = built["outbounds"].as_array().unwrap();
        assert_eq!(all_outbounds.len(), 4);
        assert_eq!(all_outbounds[2]["tag"], "manual-a");
        assert_eq!(all_outbounds[3]["tag"], "sub-a");

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0],
            json!({"inbound":["dns-in"], "action":"hijack-dns"})
        );
        let rules = &rules[1..];
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(rules[1]["outbound"], "proxy");
        assert_eq!(rules[2]["action"], "hijack-dns");
        assert_eq!(rules[3]["domain_suffix"][0], "example.com");
        assert_eq!(rules[4]["ip_is_private"], true);
    }

    #[test]
    fn build_sing_box_config_blacklist_adds_process_rules_before_dns_hijack() {
        let config = Config {
            mode: ProxyMode::Process,
            tun_process: process_proxy(ProcessListMode::Blacklist),
            ..Default::default()
        };

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![manual_outbound()],
            vec![],
            vec![],
        )
        .unwrap();

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(rules[1]["outbound"], "proxy");
        assert_eq!(rules[2]["process_name"], json!(LISTED_NAMES));
        assert_eq!(rules[2]["protocol"], "dns");
        assert_eq!(rules[2]["action"], "bypass");
        assert_eq!(rules[3]["process_name"], json!(LISTED_NAMES));
        assert_eq!(rules[3]["action"], "bypass");
        assert_eq!(rules[4]["action"], "hijack-dns");
    }

    #[test]
    fn build_sing_box_config_whitelist_scopes_dns_and_uses_direct_final() {
        let config = Config {
            mode: ProxyMode::Process,
            tun_process: process_proxy(ProcessListMode::Whitelist),
            ..Default::default()
        };

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![manual_outbound()],
            vec![],
            vec![],
        )
        .unwrap();

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(rules[1]["action"], "route");
        assert_eq!(rules[1]["outbound"], "proxy");
        assert_eq!(rules[2]["protocol"], "dns");
        assert_eq!(rules[2]["process_name"], json!(LISTED_NAMES));
        assert!(!rules.iter().any(|rule| {
            rule["protocol"] == "dns"
                && rule.get("process_name").is_none()
                && rule["action"] == "hijack-dns"
        }));
        assert_eq!(rules.last().unwrap()["action"], "route");
        assert_eq!(rules.last().unwrap()["outbound"], "proxy");
        assert_eq!(built["route"]["final"], "direct");
    }

    #[test]
    fn build_sing_box_config_whitelist_forces_socks_in_to_proxy() {
        let config = Config {
            mode: ProxyMode::Process,
            tun_process: process_proxy(ProcessListMode::Whitelist),
            ..Default::default()
        };

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![manual_outbound()],
            vec![],
            vec![],
        )
        .unwrap();

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(
            rules[1],
            json!({"inbound": ["socks-in"], "action": "route", "outbound": "proxy"})
        );
        assert_eq!(built["route"]["final"], "direct");
    }

    #[test]
    fn build_sing_box_config_whitelist_scopes_custom_rules_to_processes() {
        let config = Config {
            custom_rules: vec![
                r#"{"domain_suffix":["example.com"],"action":"route","outbound":"direct"}"#
                    .to_string(),
            ],
            mode: ProxyMode::Process,
            tun_process: process_proxy(ProcessListMode::Whitelist),
            ..Default::default()
        };

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![manual_outbound()],
            vec![],
            vec![],
        )
        .unwrap();

        let rules = built["route"]["rules"].as_array().unwrap();
        let custom_rule = rules
            .iter()
            .find(|rule| rule.get("domain_suffix").is_some())
            .unwrap();
        assert_eq!(custom_rule["process_name"], json!(LISTED_NAMES));
    }

    #[test]
    fn replaced_program_files_keep_matching_after_rendering_an_older_cache() {
        use crate::services::routing::{resolve_with, NftCapability};

        for (mode, expected_rules) in [
            (ProcessListMode::Blacklist, 2),
            (ProcessListMode::Whitelist, 4),
        ] {
            let mut tun_process = process_proxy(mode);
            tun_process.r#match.paths = [
                "/opt/My App/app",
                "/usr/bin/a",
                "/usr/bin/a (deleted)",
                "/usr/bin/b (deleted)",
            ]
            .map(String::from)
            .to_vec();
            tun_process.r#match.path_regex = vec!["^/snap/.*/app$".to_string()];
            let config = Config {
                mode: ProxyMode::Process,
                tun_process,
                custom_rules: vec![
                    r#"{"domain_suffix":["example.com"],"action":"route","outbound":"direct"}"#
                        .to_string(),
                ],
                ..Default::default()
            };
            let saved = serde_yaml::to_string(&config).unwrap();
            assert!(!saved.contains("curl (deleted)") && !saved.contains("app (deleted)"));

            for nft in [NftCapability::Available, NftCapability::Unsupported(22)] {
                let mut value =
                    super::get_config_template(config.mode, &config.tun_process, &[], &[]).unwrap();
                for rule in value["route"]["rules"].as_array_mut().unwrap() {
                    if rule.get("process_name").is_some() {
                        rule["process_name"] = json!(["curl", "git-remote-https"]);
                        rule["process_path"] = json!(["/usr/bin/a"]);
                    }
                }
                let plan = resolve_with(&config, nft, false).unwrap();
                super::apply_runtime_routing(&config, &mut value, &plan).unwrap();

                let rules = value["route"]["rules"].as_array().unwrap();
                let listed: Vec<_> = rules
                    .iter()
                    .filter(|rule| rule.get("process_name").is_some())
                    .collect();
                assert_eq!(listed.len(), expected_rules, "{mode:?}");
                for rule in &listed {
                    assert_eq!(rule["process_name"], json!(LISTED_NAMES));
                    assert_eq!(
                        rule["process_path"],
                        json!([
                            "/opt/My App/app",
                            "/opt/My App/app (deleted)",
                            "/usr/bin/a",
                            "/usr/bin/a (deleted)",
                            "/usr/bin/b (deleted)",
                        ])
                    );
                    assert_eq!(rule["process_path_regex"], json!(["^/snap/.*/app$"]));
                }
                let custom = rules
                    .iter()
                    .find(|rule| rule.get("domain_suffix").is_some())
                    .unwrap();
                assert_eq!(
                    custom.get("process_name").is_some(),
                    mode == ProcessListMode::Whitelist
                );
            }
            assert_eq!(serde_yaml::to_string(&config).unwrap(), saved);
        }
    }

    #[test]
    fn build_sing_box_config_errors_when_active_process_has_empty_match() {
        let config = Config {
            mode: ProxyMode::Process,
            tun_process: ProcessProxyConfig::default(),
            ..Default::default()
        };

        let err = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![manual_outbound()],
            vec![],
            vec![],
        )
        .unwrap_err();

        assert!(err.to_string().contains("至少需要填写"));
    }

    #[test]
    fn build_sing_box_config_global_mode_keeps_custom_rules_without_domestic_split() {
        let config = Config {
            custom_rules: vec![
                r#"{"domain_suffix":["example.com"],"action":"route","outbound":"direct"}"#
                    .to_string(),
            ],
            mode: ProxyMode::Global,
            ..Default::default()
        };

        let my_outbounds = vec![json!({
            "type": "hysteria2",
            "tag": "manual-a",
            "server": "manual.example.com",
            "server_port": 443,
            "password": "secret"
        })];

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            my_outbounds,
            vec![],
            vec![],
        )
        .unwrap();

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0],
            json!({"inbound":["dns-in"], "action":"hijack-dns"})
        );
        let rules = &rules[1..];
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(rules[1]["outbound"], "proxy");
        assert_eq!(rules[2]["action"], "hijack-dns");
        assert_eq!(rules[3]["domain_suffix"][0], "example.com");
        assert_eq!(rules[4]["ip_is_private"], true);
        assert_eq!(rules[4]["outbound"], "direct");
        assert!(!rules.iter().any(|rule| rule.get("rule_set").is_some()));

        let dns_rules = built["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().all(|rule| {
            rule["server"] == "miao-magic"
                && rule["domain_suffix"].as_array().is_some_and(|domains| {
                    domains.iter().all(|domain| {
                        domain
                            .as_str()
                            .is_some_and(|name| name.ends_with(".ts.net"))
                    })
                })
        }));
        assert_eq!(built["route"]["final"], "proxy");
    }

    #[test]
    fn build_sing_box_config_renames_duplicate_outbound_tags() {
        let config = Config::default();

        let my_outbounds = vec![json!({
            "type": "hysteria2",
            "tag": "dup",
            "server": "manual.example.com",
            "server_port": 443,
            "password": "manual-secret"
        })];
        let final_outbounds = vec![
            json!({
                "type": "hysteria2",
                "tag": "dup",
                "server": "sub1.example.com",
                "server_port": 443,
                "password": "sub-secret-1"
            }),
            json!({
                "type": "shadowsocks",
                "tag": "dup",
                "server": "sub2.example.com",
                "server_port": 8388,
                "method": "2022-blake3-aes-128-gcm",
                "password": "sub-secret-2"
            }),
        ];

        let built = build_sing_box_config(
            &config,
            vec!["dup".to_string()],
            my_outbounds,
            vec!["dup".to_string(), "dup".to_string()],
            final_outbounds,
        )
        .unwrap();

        let selector = built["outbounds"][0]["outbounds"].as_array().unwrap();
        let selector_tags: Vec<_> = selector
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert_eq!(selector_tags, vec!["dup", "dup (2)", "dup (3)"]);

        let all_outbounds = built["outbounds"].as_array().unwrap();
        assert_eq!(all_outbounds[2]["tag"], "dup");
        assert_eq!(all_outbounds[3]["tag"], "dup (2)");
        assert_eq!(all_outbounds[4]["tag"], "dup (3)");
    }

    #[test]
    fn node_inventory_uses_the_same_normalized_tags_as_selector() {
        let config = Config {
            subs: vec!["sub".to_string()],
            nodes: vec![serde_json::to_string(&json!({
                "type": "hysteria2",
                "tag": "dup",
                "server": "manual.example.com",
                "server_port": 443,
                "password": "manual-secret"
            }))
            .unwrap()],
            ..Default::default()
        };
        let mut store = SubNodeStore::default();
        store.record_success(
            "sub",
            vec![crate::services::sub_nodes::StoredNode {
                name: "dup".to_string(),
                outbound: json!({
                    "type": "hysteria2",
                    "tag": "dup",
                    "server": "sub.example.com",
                    "server_port": 443,
                    "password": "sub-secret"
                }),
            }],
            None,
        );

        let inventory = resolve_node_inventory(&config, &store);
        let (manual_outbounds, manual_names) = collect_manual_outbounds(&config);
        let (sub_names, sub_outbounds) = store.nodes_in_order(&config.subs);
        let built = build_sing_box_config(
            &config,
            manual_names,
            manual_outbounds,
            sub_names,
            sub_outbounds,
        )
        .unwrap();
        let selector: Vec<_> = built["outbounds"][0]["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        let inventory_tags: Vec<_> = inventory.iter().map(|node| node.tag.as_str()).collect();

        assert_eq!(inventory_tags, selector);
        assert_eq!(inventory_tags, vec!["dup", "dup (2)"]);
    }

    #[test]
    fn build_sing_box_config_renames_tags_reserved_by_template() {
        let config = Config::default();

        let my_outbounds = vec![
            json!({
                "type": "hysteria2",
                "tag": "proxy",
                "server": "proxy.example.com",
                "server_port": 443,
                "password": "proxy-secret"
            }),
            json!({
                "type": "hysteria2",
                "tag": "direct",
                "server": "direct.example.com",
                "server_port": 443,
                "password": "direct-secret"
            }),
        ];

        let built = build_sing_box_config(
            &config,
            vec!["proxy".to_string(), "direct".to_string()],
            my_outbounds,
            vec![],
            vec![],
        )
        .unwrap();

        let selector = built["outbounds"][0]["outbounds"].as_array().unwrap();
        let selector_tags: Vec<_> = selector
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect();
        assert_eq!(selector_tags, vec!["proxy (2)", "direct (2)"]);

        let all_outbounds = built["outbounds"].as_array().unwrap();
        assert_eq!(all_outbounds[0]["tag"], "proxy");
        assert_eq!(all_outbounds[1]["tag"], "direct");
        assert_eq!(all_outbounds[2]["tag"], "proxy (2)");
        assert_eq!(all_outbounds[3]["tag"], "direct (2)");
    }

    #[test]
    fn build_sing_box_config_uses_configured_socks_listen_and_port() {
        let config = Config {
            socks_listen: Some("0.0.0.0".to_string()),
            socks_port: Some(2080),
            ..Default::default()
        };
        let my_outbounds = vec![json!({
            "type": "hysteria2",
            "tag": "manual-a",
            "server": "manual.example.com",
            "server_port": 443,
            "password": "secret"
        })];

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            my_outbounds,
            vec![],
            vec![],
        )
        .unwrap();

        let inbounds = built["inbounds"].as_array().unwrap();
        let socks = inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap();
        assert_eq!(socks["type"], "socks");
        assert_eq!(socks["listen"], "0.0.0.0");
        assert_eq!(socks["listen_port"], 2080);
    }

    #[test]
    fn build_sing_box_config_defaults_to_global_mode_with_local_socks() {
        let config = Config::default();

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![json!({
                "type": "hysteria2",
                "tag": "manual-a",
                "server": "manual.example.com",
                "server_port": 443,
                "password": "secret"
            })],
            vec![],
            vec![],
        )
        .unwrap();

        let inbounds = built["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert_eq!(
            inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap()["type"],
            "socks"
        );
        assert_eq!(
            inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap()["listen"],
            "127.0.0.1"
        );
        assert_eq!(
            inbounds.iter().find(|i| i["tag"] == "socks-in").unwrap()["listen_port"],
            1080
        );

        let dns_rules = built["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().all(|rule| {
            rule["server"] == "miao-magic"
                && rule["domain_suffix"].as_array().is_some_and(|domains| {
                    domains.iter().all(|domain| {
                        domain
                            .as_str()
                            .is_some_and(|name| name.ends_with(".ts.net"))
                    })
                })
        }));

        let route_rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(
            route_rules[0],
            json!({"inbound":["dns-in"], "action":"hijack-dns"})
        );
        let route_rules = &route_rules[1..];
        assert_eq!(route_rules.len(), 4);
        assert_eq!(route_rules[0]["action"], "sniff");
        assert_eq!(route_rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(route_rules[1]["outbound"], "proxy");
        assert_eq!(route_rules[2]["action"], "hijack-dns");
        assert_eq!(route_rules[3]["ip_is_private"], true);
        assert_eq!(route_rules[3]["outbound"], "direct");
        assert_eq!(built["route"]["default_domain_resolver"], "local");
    }

    #[test]
    fn build_sing_box_config_supports_global_mode_private_direct() {
        let config = Config {
            mode: ProxyMode::Global,
            ..Default::default()
        };

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![json!({
                "type": "hysteria2",
                "tag": "manual-a",
                "server": "manual.example.com",
                "server_port": 443,
                "password": "secret"
            })],
            vec![],
            vec![],
        )
        .unwrap();

        let dns_rules = built["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().all(|rule| {
            rule["server"] == "miao-magic"
                && rule["domain_suffix"].as_array().is_some_and(|domains| {
                    domains.iter().all(|domain| {
                        domain
                            .as_str()
                            .is_some_and(|name| name.ends_with(".ts.net"))
                    })
                })
        }));

        let route_rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(
            route_rules[0],
            json!({"inbound":["dns-in"], "action":"hijack-dns"})
        );
        let route_rules = &route_rules[1..];
        assert_eq!(route_rules.len(), 4);
        assert_eq!(route_rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(route_rules[1]["outbound"], "proxy");
        assert_eq!(route_rules[3]["ip_is_private"], true);
        assert_eq!(route_rules[3]["outbound"], "direct");
        assert_eq!(built["route"]["default_domain_resolver"], "local");
    }

    #[test]
    fn config_cache_fingerprint_ignores_web_port() {
        let mut first = Config {
            port: Some(6161),
            socks_port: Some(1080),
            mode: ProxyMode::Process,
            subs: vec!["https://example.com/sub".to_string()],
            ..Default::default()
        };
        let mut second = first.clone();
        second.port = Some(7777);

        assert_eq!(
            config_cache_fingerprint(&first).unwrap(),
            config_cache_fingerprint(&second).unwrap()
        );

        first.subs.push("https://example.com/other".to_string());
        assert_ne!(
            config_cache_fingerprint(&first).unwrap(),
            config_cache_fingerprint(&second).unwrap()
        );
    }

    #[test]
    fn config_cache_fingerprint_ignores_auto_switch() {
        let first = Config::default();
        let second = Config {
            auto_switch: true,
            ..Default::default()
        };
        assert_eq!(
            config_cache_fingerprint(&first).unwrap(),
            config_cache_fingerprint(&second).unwrap()
        );
    }

    #[test]
    fn direct_downloads_are_the_first_rule_of_every_render_and_off_changes_nothing() {
        use crate::services::sub_direct::{remove, Inbound};
        for (mode, list, proxied) in [
            (ProxyMode::Global, ProcessListMode::Blacklist, true),
            (ProxyMode::Process, ProcessListMode::Blacklist, true),
            (ProxyMode::Process, ProcessListMode::Whitelist, false),
            (ProxyMode::Pool, ProcessListMode::Blacklist, false),
        ] {
            let off = Config {
                mode,
                tun_process: process_proxy(list),
                custom_rules: vec![r#"{"domain":["example.com"],"outbound":"proxy"}"#.into()],
                ..Default::default()
            };
            let on = Config {
                sub_direct: true,
                ..off.clone()
            };
            let build = |config: &Config| {
                build_sing_box_config(
                    config,
                    vec!["manual-a".into()],
                    vec![manual_outbound()],
                    vec![],
                    vec![],
                )
                .unwrap()
            };
            let plan = super::super::routing::resolve_with(
                &off,
                super::super::routing::NftCapability::Available,
                false,
            )
            .unwrap();
            let baseline = build(&off);
            let mut baseline_restored = baseline.clone();
            super::apply_runtime_routing(&off, &mut baseline_restored, &plan).unwrap();
            let without = |value: &serde_json::Value| {
                let mut value = value.clone();
                remove(&mut value);
                value
            };

            let mut value = build(&on);
            assert_eq!(Inbound::of(&value).is_some(), proxied);
            assert_eq!(without(&value), baseline);
            for _ in 0..2 {
                super::apply_runtime_routing(&on, &mut value, &plan).unwrap();
                assert_eq!(Inbound::of(&value).is_some(), proxied);
                assert_eq!(without(&value), baseline_restored);
                let count = value["inbounds"].as_array().unwrap().len();
                let before = baseline_restored["inbounds"].as_array().unwrap().len();
                assert_eq!(count, before + usize::from(proxied));
            }
            super::apply_runtime_routing(&off, &mut value, &plan).unwrap();
            assert_eq!(value, baseline_restored);
        }
    }

    #[tokio::test]
    async fn config_cache_never_contains_the_direct_inbound() {
        let _runtime_lock = crate::test_support::runtime_dir_lock().lock().await;
        let _store_lock = crate::test_support::subscription_store_lock().lock().await;
        let mut plan = crate::test_support::write_pool_runtime_plan(0).await;
        plan.effective = super::super::routing::EffectiveRouting::Nftables;
        let config = Config {
            sub_direct: true,
            ..Default::default()
        };
        let mut value = json!({
            "inbounds":[{"type":"tun","tag":"tun-in"}], "route":{"rules":[{"action":"sniff"}]}
        });
        let plain = value.clone();
        crate::services::sub_direct::apply(&config, &mut value).unwrap();
        assert_ne!(value, plain);
        super::super::routing::write_config(&value, &plan, 0)
            .await
            .unwrap();
        super::save_config_cache(&config).await;
        let cached = tokio::fs::read_to_string(super::get_config_cache_path())
            .await
            .unwrap();
        let _ = tokio::fs::remove_file(super::get_config_cache_path()).await;
        let _ = tokio::fs::remove_file(super::get_config_cache_meta_path()).await;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&cached).unwrap(),
            plain
        );
    }

    const DIRECT_PASSWORD: &str = "inbound-password";

    /// Stands in for the core's inbound and, behind it, for the provider. Without an answer the
    /// provider cannot be reached.
    async fn fake_direct_inbound(answer: Option<&'static str>) -> (u16, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let serve = move |mut socket: tokio::net::TcpStream, seen: Arc<Mutex<Vec<String>>>| async move {
            let mut head = [0; 2];
            socket.read_exact(&mut head).await?;
            let mut methods = vec![0; head[1].into()];
            socket.read_exact(&mut methods).await?;
            assert!(methods.contains(&2), "credentials must be offered");
            socket.write_all(&[5, 2]).await?;
            socket.read_exact(&mut head).await?;
            let mut user = vec![0; head[1].into()];
            socket.read_exact(&mut user).await?;
            let mut password = vec![0; socket.read_u8().await?.into()];
            socket.read_exact(&mut password).await?;
            if user != b"miao" || password != DIRECT_PASSWORD.as_bytes() {
                return socket.write_all(&[1, 1]).await;
            }
            socket.write_all(&[1, 0]).await?;
            let mut connect = [0; 4];
            socket.read_exact(&mut connect).await?;
            let length = match connect[3] {
                1 => 4,
                3 => socket.read_u8().await?.into(),
                other => panic!("unexpected address type {other}"),
            };
            socket.read_exact(&mut vec![0; length + 2]).await?;
            let Some(answer) = answer else {
                seen.lock().unwrap().push("unreachable".into());
                return socket.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            };
            socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await?);
            }
            seen.lock()
                .unwrap()
                .push(String::from_utf8(request).unwrap());
            socket.write_all(answer.as_bytes()).await
        };
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let _ = serve(socket, seen.clone()).await;
            }
        });
        (port, requests)
    }

    const DIRECT_NODES: &str = "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nproxies:\n  - {name: direct-node, type: ss, server: example.com, port: 8388, cipher: aes-128-gcm, password: password}\n";

    async fn refusing_provider(status: axum::http::StatusCode) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/sub", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let app = axum::Router::new().fallback(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            std::future::ready(status)
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, count)
    }

    async fn state_with_direct_inbound(port: u16, password: &str) -> Arc<crate::state::AppState> {
        let state = app_state(Config {
            sub_direct: true,
            sub_update_hours: Some(24),
            ..Default::default()
        });
        crate::test_support::fake_core(&state).await;
        let mut process = state.sing_process.lock().await;
        let core = process.as_mut().unwrap();
        core.sub_direct = Some(crate::services::sub_direct::Inbound::for_test(
            port, password,
        ));
        core.started_at = std::time::Instant::now() - std::time::Duration::from_secs(300);
        drop(process);
        state.wanted_state.lock().await.state.running = true;
        state
    }

    async fn fetch_one(
        state: &Arc<crate::state::AppState>,
        url: &str,
        kind: super::RefreshKind,
    ) -> Result<crate::services::subscription::FetchResult, SubFetchFailure> {
        let clash = controlled_clash(ControlledCheckOutcome::Dead).await;
        clash.probe_release.send_replace(true);
        let diagnoser = controlled_diagnoser(clash.base, std::time::Duration::from_secs(4));
        let store = SubNodeStore::default();
        super::fetch_subscriptions_with_diagnoser(&[url.into()], &store, state, diagnoser, kind)
            .await
            .pop()
            .unwrap()
            .1
    }

    #[tokio::test]
    async fn a_refused_or_broken_proxied_request_is_repeated_once_without_the_proxy() {
        let (port, requests) = fake_direct_inbound(Some(DIRECT_NODES)).await;
        let state = state_with_direct_inbound(port, DIRECT_PASSWORD).await;
        let (refused, count) = refusing_provider(axum::http::StatusCode::FORBIDDEN).await;
        let (dead, close, _closed) = close_on_signal_server().await;
        close.send_replace(true);
        let dead = format!("http://{dead}/sub");
        for (expected, (url, kind)) in [
            (&refused, super::RefreshKind::Standard),
            (&refused, super::RefreshKind::Scheduled),
            (&dead, super::RefreshKind::Standard),
        ]
        .into_iter()
        .enumerate()
        {
            let result = fetch_one(&state, url, kind).await.unwrap();
            assert_eq!(result.node_names, ["direct-node"]);
            assert_eq!(result.details(), [crate::services::sub_direct::NOTE]);
            assert_eq!(requests.lock().unwrap().len(), expected + 1);
        }
        assert_eq!(count.load(Ordering::SeqCst), 2);
        let request = requests.lock().unwrap()[0].to_lowercase();
        assert!(request.starts_with("get /sub "));
        assert!(request.contains(concat!("user-agent: miao/", env!("CARGO_PKG_VERSION"))));
    }

    #[tokio::test]
    async fn a_failed_direct_attempt_is_reported_after_the_proxied_failure() {
        use crate::models::{DirectFailure, SubFailureKind};
        let (url, _) = refusing_provider(axum::http::StatusCode::FORBIDDEN).await;
        for (answer, kind, http_status) in [
            (
                Some("HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n"),
                SubFailureKind::ProviderError,
                Some(503),
            ),
            (None, SubFailureKind::Connect, None),
        ] {
            let (port, requests) = fake_direct_inbound(answer).await;
            let state = state_with_direct_inbound(port, DIRECT_PASSWORD).await;
            let failure = fetch_one(&state, &url, super::RefreshKind::Standard)
                .await
                .unwrap_err()
                .failure;
            assert_eq!(failure.kind, SubFailureKind::AccessDenied);
            assert_eq!(failure.http_status, Some(403));
            assert_eq!(failure.direct, Some(DirectFailure { kind, http_status }));
            assert_eq!(requests.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn an_unusable_direct_inbound_leaves_the_proxied_failure_unchanged() {
        let (url, _) = refusing_provider(axum::http::StatusCode::FORBIDDEN).await;
        let (port, requests) = fake_direct_inbound(Some(DIRECT_NODES)).await;
        let unused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = unused.local_addr().unwrap().port();
        drop(unused);
        for (port, password) in [
            (closed, DIRECT_PASSWORD),
            (port, "password of another core"),
        ] {
            let state = state_with_direct_inbound(port, password).await;
            let error = fetch_one(&state, &url, super::RefreshKind::Standard)
                .await
                .unwrap_err();
            assert_eq!(error.failure.http_status, Some(403));
            assert_eq!(error.failure.direct, None);
            assert!(!error.diagnostic.contains("directly"));
        }
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn nothing_is_sent_directly_unless_it_is_allowed_at_that_moment() {
        let (port, requests) = fake_direct_inbound(Some(DIRECT_NODES)).await;
        let state = state_with_direct_inbound(port, DIRECT_PASSWORD).await;
        let (url, _) = refusing_provider(StatusCode::FORBIDDEN).await;
        let standard = super::RefreshKind::Standard;
        let refused = |result: Result<_, SubFetchFailure>| {
            assert_eq!(result.unwrap_err().failure.direct, None);
            assert!(requests.lock().unwrap().is_empty());
        };

        for status in [
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            let (url, _) = refusing_provider(status).await;
            refused(fetch_one(&state, &url, standard).await);
        }

        let unproxied = crate::services::subscription_diagnostics::RefreshDiagnoser::new(
            false,
            state.http_client.clone(),
            Default::default(),
        );
        let urls = [url.clone()];
        let store = SubNodeStore::default();
        refused(
            super::fetch_subscriptions_with_diagnoser(&urls, &store, &state, unproxied, standard)
                .await
                .pop()
                .unwrap()
                .1,
        );

        let switching_off = state.sub_direct_off.hold();
        refused(fetch_one(&state, &url, standard).await);
        drop(switching_off);

        state.config.write().await.sub_direct = false;
        refused(fetch_one(&state, &url, standard).await);
        state.config.write().await.sub_direct = true;

        state.config.write().await.mode = ProxyMode::Pool;
        refused(fetch_one(&state, &url, standard).await);
        state.config.write().await.mode = ProxyMode::Global;

        // The user stops the core while the provider's refusal is still on its way.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stopping = format!("http://{}/sub", listener.local_addr().unwrap());
        let stopped = state.clone();
        let app = Router::new().fallback(move || async move {
            stopped.wanted_state.lock().await.state.user_stopped = true;
            StatusCode::FORBIDDEN
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        refused(fetch_one(&state, &stopping, super::RefreshKind::Scheduled).await);
        assert!(state.wanted_state.lock().await.state.user_stopped);

        let mut process = state.sing_process.lock().await.take().unwrap();
        refused(fetch_one(&state, &url, standard).await);
        process.child.kill().await.unwrap();
        *state.sing_process.lock().await = Some(process);
        refused(fetch_one(&state, &url, standard).await);
    }

    #[test]
    fn config_cache_fingerprint_ignores_subscription_settings() {
        let enabled = Config {
            sub_update_hours: Some(24),
            sub_direct: true,
            ..Default::default()
        };
        assert_eq!(
            config_cache_fingerprint(&Config::default()).unwrap(),
            config_cache_fingerprint(&enabled).unwrap()
        );
    }

    #[test]
    fn normalize_cached_sing_box_config_repairs_proxy_dns_bootstrap() {
        let config = json!({
            "route": {
                "default_domain_resolver": "cfdns"
            }
        });

        let normalized = normalize_cached_sing_box_config(config);

        assert_eq!(normalized["route"]["default_domain_resolver"], "local");
    }

    #[test]
    fn remote_dns_works_with_stream_proxies_and_migrates_cached_udp_transport() {
        let config = Config::default();
        let mut runtime =
            super::get_config_template(config.mode, &config.tun_process, &[], &[]).unwrap();
        assert_eq!(runtime["dns"]["servers"][0]["type"], "tcp");
        assert_eq!(runtime["dns"]["servers"][1]["type"], "udp");
        runtime["dns"]["servers"][0]["type"] = "udp".into();
        let cached = normalize_cached_sing_box_config(runtime.clone());
        assert_eq!(cached["dns"]["servers"][0]["type"], "tcp");
        let plan = crate::services::routing::resolve_with(
            &config,
            crate::services::routing::NftCapability::Unsupported(22),
            false,
        )
        .unwrap();
        super::apply_runtime_routing(&config, &mut runtime, &plan).unwrap();
        assert_eq!(runtime["dns"]["servers"][0]["type"], "tcp");
        assert_eq!(runtime["dns"]["servers"][1]["type"], "udp");
    }

    #[test]
    fn build_sing_box_config_errors_when_no_nodes_available() {
        let config = Config::default();

        let err = build_sing_box_config(&config, vec![], vec![], vec![], vec![]).unwrap_err();

        assert!(err.to_string().contains(
            "No nodes available: all subscriptions failed and no manual nodes configured"
        ));
    }

    #[test]
    fn config_has_no_nodes_only_when_subs_and_manual_nodes_empty() {
        assert!(super::config_has_no_nodes(&Config::default()));

        assert!(!super::config_has_no_nodes(&Config {
            subs: vec!["https://example.com/sub".to_string()],
            ..Default::default()
        }));

        assert!(!super::config_has_no_nodes(&Config {
            nodes: vec![r#"{"tag":"manual"}"#.to_string()],
            ..Default::default()
        }));
    }

    #[test]
    fn collect_manual_outbounds_handles_empty_nodes() {
        let config = Config::default();

        let (outbounds, names) = collect_manual_outbounds(&config);

        assert!(outbounds.is_empty());
        assert!(names.is_empty());
    }

    #[test]
    fn collect_manual_outbounds_handles_all_invalid_nodes() {
        let config = Config {
            nodes: vec![
                "not-json".to_string(),
                r#"{}"#.to_string(),
                // Valid JSON but no tag r#"{"type":"hysteria2"}"#.to_string(),
            ],
            ..Default::default()
        };

        let (outbounds, names) = collect_manual_outbounds(&config);

        // All nodes fail validation (missing required fields)
        assert!(outbounds.is_empty());
        assert!(names.is_empty());
    }

    #[test]
    fn build_sing_box_config_preserves_node_order() {
        let config = Config::default();

        let my_outbounds = vec![
            json!({"type": "hysteria2", "tag": "node-1", "server": "s1.example.com", "server_port": 443, "password": "p1"}),
            json!({"type": "hysteria2", "tag": "node-2", "server": "s2.example.com", "server_port": 443, "password": "p2"}),
            json!({"type": "hysteria2", "tag": "node-3", "server": "s3.example.com", "server_port": 443, "password": "p3"}),
        ];

        let built = build_sing_box_config(
            &config,
            vec![
                "node-1".to_string(),
                "node-2".to_string(),
                "node-3".to_string(),
            ],
            my_outbounds,
            vec![],
            vec![],
        )
        .unwrap();

        let selector = built["outbounds"][0]["outbounds"].as_array().unwrap();
        assert_eq!(selector.len(), 3);
        assert_eq!(selector[0], "node-1");
        assert_eq!(selector[1], "node-2");
        assert_eq!(selector[2], "node-3");
    }

    #[test]
    fn build_sing_box_config_handles_no_custom_rules() {
        let config = Config::default();

        let my_outbounds = vec![json!({
            "type": "hysteria2",
            "tag": "manual-a",
            "server": "manual.example.com",
            "server_port": 443,
            "password": "secret"
        })];

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            my_outbounds,
            vec![],
            vec![],
        )
        .unwrap();

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0],
            json!({"inbound":["dns-in"], "action":"hijack-dns"})
        );
        let rules = &rules[1..];
        // Tunnel mode defaults to sniff + explicit SOCKS proxy + hijack-dns + private direct.
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(rules[1]["outbound"], "proxy");
    }

    #[test]
    fn build_sing_box_config_binds_clash_api_to_localhost() {
        let config = Config::default();

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            vec![json!({
                "type": "hysteria2",
                "tag": "manual-a",
                "server": "manual.example.com",
                "server_port": 443,
                "password": "secret"
            })],
            vec![],
            vec![],
        )
        .unwrap();

        assert_eq!(
            built["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:6262"
        );
    }

    #[test]
    fn build_sing_box_config_ignores_all_invalid_custom_rules() {
        let config = Config {
            custom_rules: vec![
                "not-json".to_string(),
                "{invalid".to_string(),
                "".to_string(),
            ],
            ..Default::default()
        };

        let my_outbounds = vec![json!({
            "type": "hysteria2",
            "tag": "manual-a",
            "server": "manual.example.com",
            "server_port": 443,
            "password": "secret"
        })];

        let built = build_sing_box_config(
            &config,
            vec!["manual-a".to_string()],
            my_outbounds,
            vec![],
            vec![],
        )
        .unwrap();

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(
            rules[0],
            json!({"inbound":["dns-in"], "action":"hijack-dns"})
        );
        let rules = &rules[1..];
        // Tunnel mode defaults to sniff + explicit SOCKS proxy + hijack-dns + private direct.
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[1]["inbound"], json!(["socks-in"]));
        assert_eq!(rules[1]["outbound"], "proxy");
    }

    #[tokio::test]
    async fn save_config_performs_atomic_write() {
        let temp_dir = std::env::temp_dir().join(format!(
            "miao-test-save-{}-{}",
            std::process::id(),
            "atomic"
        ));
        let config_path = temp_dir.join("nested").join("config.yaml");

        let config = Config {
            port: Some(8080),
            socks_port: Some(1080),
            subs: vec!["https://example.com/sub".to_string()],
            mode: ProxyMode::Process,
            tun_process: process_proxy(ProcessListMode::Whitelist),
            ..Default::default()
        };

        save_config_to(&config_path, &config).await.unwrap();

        let content = tokio::fs::read_to_string(&config_path).await.unwrap();
        let parsed: Config = serde_yaml::from_str(&content).unwrap();
        assert_eq!(parsed.port, Some(8080));
        assert_eq!(parsed.socks_port, Some(1080));
        assert_eq!(parsed.mode, ProxyMode::Process);
        assert_eq!(parsed.subs.len(), 1);

        // 清理
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn save_config_overwrites_existing_file() {
        let temp_dir = std::env::temp_dir().join(format!(
            "miao-test-save-{}-{}",
            std::process::id(),
            "overwrite"
        ));
        tokio::fs::create_dir_all(&temp_dir).await.unwrap();

        let config_path = temp_dir.join("config.yaml");

        // 先创建旧配置
        tokio::fs::write(
            &config_path,
            "port: 9999\nsocks_port: 1080\nmode: global\nsubs: []\nnodes: []\ncustom_rules: []",
        )
        .await
        .unwrap();

        // 使用原子写入保存新配置
        let config = Config {
            port: Some(7777),
            socks_port: Some(2080),
            mode: ProxyMode::Pool,
            ..Default::default()
        };
        save_config_to(&config_path, &config).await.unwrap();

        let content = tokio::fs::read_to_string(&config_path).await.unwrap();
        let parsed: Config = serde_yaml::from_str(&content).unwrap();
        assert_eq!(parsed.port, Some(7777));
        assert_eq!(parsed.socks_port, Some(2080));

        // 清理
        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[tokio::test]
    async fn save_config_skips_identical_content() {
        let temp_dir =
            std::env::temp_dir().join(format!("miao-test-save-{}-{}", std::process::id(), "skip"));
        tokio::fs::create_dir_all(&temp_dir).await.unwrap();

        let config_path = temp_dir.join("config.yaml");
        let config = Config {
            port: Some(6161),
            ..Default::default()
        };

        save_config_to(&config_path, &config).await.unwrap();
        let before = tokio::fs::metadata(&config_path)
            .await
            .unwrap()
            .modified()
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        save_config_to(&config_path, &config).await.unwrap();

        let after = tokio::fs::metadata(&config_path)
            .await
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(before, after);

        let _ = tokio::fs::remove_dir_all(&temp_dir).await;
    }

    #[test]
    fn build_sing_box_config_pool_has_no_tun_and_adds_fixed_routes() {
        let config = Config {
            socks_port: Some(1080),
            mode: ProxyMode::Pool,
            share: PoolConfig {
                listen: "0.0.0.0".to_string(),
                base_port: 15000,
                username: "user".to_string(),
                password: "pass".to_string(),
                legacy_enabled: false,
            },
            ..Default::default()
        };

        let mut share_map = SharePortMap::default();
        let built = super::build_sing_box_config(
            &config,
            vec!["node-a".to_string(), "node-b".to_string()],
            vec![
                json!({
                    "type": "hysteria2",
                    "tag": "node-a",
                    "server": "a.example.com",
                    "server_port": 443,
                    "password": "secret"
                }),
                json!({
                    "type": "hysteria2",
                    "tag": "node-b",
                    "server": "b.example.com",
                    "server_port": 443,
                    "password": "secret"
                }),
            ],
            vec![],
            vec![],
            &mut share_map,
            true,
        )
        .unwrap();

        let inbounds = built["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 3);
        assert!(inbounds.iter().all(|inbound| inbound["type"] != "tun"));
        assert_eq!(inbounds[1]["tag"], "share-15000");
        assert_eq!(inbounds[1]["listen_port"], 15000);
        assert_eq!(inbounds[1]["users"][0]["username"], "user");
        assert_eq!(inbounds[2]["tag"], "share-15001");

        let rules = built["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["inbound"], json!(["share-15000"]));
        assert_eq!(rules[1]["outbound"], "node-a");
        assert_eq!(rules[2]["inbound"], json!(["share-15001"]));
        assert_eq!(rules[2]["outbound"], "node-b");
        assert_eq!(
            rules[3],
            json!({"inbound": ["socks-in"], "action": "route", "outbound": "proxy"})
        );

        // 账本落在调用方手里，构建本身没有碰过磁盘。
        assert_eq!(share_map.base_port, 15000);
        assert_eq!(share_map.ports.get("node-a"), Some(&15000));
        assert_eq!(share_map.ports.get("node-b"), Some(&15001));
    }

    #[test]
    fn build_sing_box_config_pool_without_auth_omits_users() {
        let config = Config {
            socks_port: Some(1080),
            mode: ProxyMode::Pool,
            share: PoolConfig {
                listen: "0.0.0.0".to_string(),
                base_port: 16000,
                username: String::new(),
                password: String::new(),
                legacy_enabled: false,
            },
            ..Default::default()
        };

        let built = build_sing_box_config(
            &config,
            vec!["solo".to_string()],
            vec![manual_outbound()],
            vec![],
            vec![],
        )
        .unwrap();

        let inbound = &built["inbounds"].as_array().unwrap()[1];
        assert_eq!(inbound["tag"], "share-16000");
        assert_eq!(inbound["listen"], "0.0.0.0");
        assert!(inbound.get("users").is_none());
    }

    #[test]
    fn build_sing_box_config_pool_groups_manual_and_subscription_ports() {
        let config = Config {
            socks_port: Some(1080),
            mode: ProxyMode::Pool,
            share: PoolConfig {
                base_port: 10000,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut share_map = SharePortMap::default();

        let built = super::build_sing_box_config(
            &config,
            vec!["duplicate".to_string()],
            vec![manual_outbound()],
            vec![
                (
                    "duplicate".to_string(),
                    json!({
                        "type": "socks",
                        "tag": "duplicate",
                        "server": "a.example.com",
                        "server_port": 1080
                    }),
                ),
                (
                    "subscription-b".to_string(),
                    json!({
                        "type": "socks",
                        "tag": "subscription-b",
                        "server": "b.example.com",
                        "server_port": 1080
                    }),
                ),
            ],
            vec![
                ("subscription-a".to_string(), 1),
                ("subscription-b".to_string(), 1),
            ],
            &mut share_map,
            true,
        )
        .unwrap();

        let inbounds = built["inbounds"].as_array().unwrap();
        assert_eq!(inbounds[1]["listen_port"], 10000);
        assert_eq!(inbounds[2]["listen_port"], 11000);
        assert_eq!(inbounds[3]["listen_port"], 12000);
        assert_eq!(share_map.ports["duplicate"], 10000);
        assert_eq!(share_map.ports["duplicate (2)"], 11000);
        assert_eq!(share_map.ports["subscription-b"], 12000);
        assert_eq!(share_map.subscription_blocks["subscription-a"], 1);
        assert_eq!(share_map.subscription_blocks["subscription-b"], 2);
    }

    #[test]
    fn config_cache_fingerprint_includes_mode_and_pool_settings() {
        let mut first = Config::default();
        let second = first.clone();
        assert_eq!(
            config_cache_fingerprint(&first).unwrap(),
            config_cache_fingerprint(&second).unwrap()
        );

        first.mode = ProxyMode::Pool;
        first.share.base_port = 13000;
        assert_ne!(
            config_cache_fingerprint(&first).unwrap(),
            config_cache_fingerprint(&second).unwrap()
        );
    }

    #[test]
    fn pool_port_allocations_survive_mode_roundtrip() {
        let mut config = Config {
            mode: ProxyMode::Pool,
            share: PoolConfig {
                base_port: 17000,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut share_map = SharePortMap::default();
        let names = vec!["node-a".to_string(), "node-b".to_string()];
        let outbounds = vec![
            manual_outbound(),
            json!({
                "type": "hysteria2",
                "tag": "node-b",
                "server": "b.example.com",
                "server_port": 443,
                "password": "secret"
            }),
        ];

        super::build_sing_box_config(
            &config,
            names.clone(),
            outbounds.clone(),
            vec![],
            vec![],
            &mut share_map,
            true,
        )
        .unwrap();
        let assigned = share_map.ports.clone();

        config.mode = ProxyMode::Global;
        super::build_sing_box_config(
            &config,
            names.clone(),
            outbounds.clone(),
            vec![],
            vec![],
            &mut share_map,
            true,
        )
        .unwrap();
        config.mode = ProxyMode::Pool;
        super::build_sing_box_config(
            &config,
            names,
            outbounds,
            vec![],
            vec![],
            &mut share_map,
            true,
        )
        .unwrap();

        assert_eq!(share_map.ports, assigned);
    }

    #[test]
    fn subscription_node_comparison_uses_names_outbounds_and_order() {
        let mut before = SubNodeStore::default();
        let outbound = json!({"type":"ss","tag":"node-a","server":"example.com","server_port":1});
        before.record_success(
            "a",
            vec![super::StoredNode {
                name: "node-a".into(),
                outbound: outbound.clone(),
            }],
            None,
        );
        let mut same = before.clone();
        assert!(!super::subscription_nodes_changed(
            &before,
            &same,
            &["a".into()]
        ));

        same.record_success(
            "a",
            vec![super::StoredNode {
                name: "node-a".into(),
                outbound: json!({"type":"ss","tag":"node-a","server":"other.example.com","server_port":1}),
            }],
            None,
        );
        assert!(super::subscription_nodes_changed(
            &before,
            &same,
            &["a".into()]
        ));
    }

    #[test]
    fn notice_only_answer_is_rejected_only_when_real_nodes_are_stored() {
        let notice = vec![super::StoredNode {
            name: "套餐已到期".into(),
            outbound: json!({"server":"127.0.0.1"}),
        }];
        let real = super::StoredNode {
            name: "real".into(),
            outbound: json!({"server":"example.com"}),
        };
        let mut stored = super::SubNodeStore::default();
        assert!(!super::answer_is_only_notice_nodes(&notice, None));
        stored.record_success("a", vec![real], None);
        assert!(super::answer_is_only_notice_nodes(
            &notice,
            stored.subs.get("a")
        ));
    }

    #[derive(Clone, Copy)]
    enum ControlledCheckOutcome {
        Alive,
        Dead,
        NoNetwork,
    }

    impl ControlledCheckOutcome {
        fn name(self) -> &'static str {
            match self {
                Self::Alive => "alive",
                Self::Dead => "dead",
                Self::NoNetwork => "no network",
            }
        }

        fn probes(self) -> (bool, bool) {
            match self {
                Self::Alive => (true, true),
                Self::Dead => (false, true),
                Self::NoNetwork => (false, false),
            }
        }
    }

    #[derive(Clone)]
    struct ControlledClashState {
        node_alive: bool,
        direct_alive: bool,
        probe_started: watch::Sender<bool>,
        probe_release: watch::Receiver<bool>,
        selector_requests: Arc<AtomicUsize>,
    }

    struct ControlledClash {
        base: String,
        probe_started: watch::Receiver<bool>,
        probe_release: watch::Sender<bool>,
        selector_requests: Arc<AtomicUsize>,
    }

    async fn controlled_selector(
        State(control): State<ControlledClashState>,
    ) -> Json<serde_json::Value> {
        control.selector_requests.fetch_add(1, Ordering::SeqCst);
        Json(json!({"now":"node-a","all":["node-a"]}))
    }

    fn probe_answer(alive: bool) -> (StatusCode, Json<serde_json::Value>) {
        if alive {
            (StatusCode::OK, Json(json!({"delay":43})))
        } else {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"message":"Timeout"})),
            )
        }
    }

    async fn controlled_delay(
        State(control): State<ControlledClashState>,
        Path(tag): Path<String>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        if tag == "direct" {
            return probe_answer(control.direct_alive);
        }
        control.probe_started.send_replace(true);
        let mut release = control.probe_release.clone();
        let _ = release.changed().await;
        probe_answer(control.node_alive)
    }

    async fn controlled_clash(outcome: ControlledCheckOutcome) -> ControlledClash {
        let (node_alive, direct_alive) = outcome.probes();
        let (probe_started_tx, probe_started) = watch::channel(false);
        let (probe_release, probe_release_rx) = watch::channel(false);
        let selector_requests = Arc::new(AtomicUsize::new(0));
        let control = ControlledClashState {
            node_alive,
            direct_alive,
            probe_started: probe_started_tx,
            probe_release: probe_release_rx,
            selector_requests: selector_requests.clone(),
        };
        let clash = Router::new()
            .route("/proxies/proxy", get(controlled_selector))
            .route("/proxies/{tag}/delay", get(controlled_delay))
            .with_state(control);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, clash).await.unwrap();
        });
        ControlledClash {
            base: format!("http://{address}"),
            probe_started,
            probe_release,
            selector_requests,
        }
    }

    fn controlled_diagnoser(
        base: String,
        early_proxy_check: std::time::Duration,
    ) -> Arc<crate::services::subscription_diagnostics::RefreshDiagnoser> {
        let timings = crate::services::subscription_diagnostics::RefreshDiagnosisTimings {
            fetch_timeout: std::time::Duration::from_secs(5),
            early_proxy_check,
            probe_timeout: std::time::Duration::from_millis(500),
            controller_timeout: std::time::Duration::from_secs(1),
            direct_tcp_timeout: std::time::Duration::from_millis(200),
        };
        crate::services::subscription_diagnostics::RefreshDiagnoser::with_base(
            true,
            reqwest::Client::new(),
            base,
            timings,
            Arc::new(|| Box::pin(std::future::ready(true))),
        )
    }

    async fn close_on_signal_server() -> (
        std::net::SocketAddr,
        watch::Sender<bool>,
        watch::Receiver<bool>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (close_tx, close_rx) = watch::channel(false);
        let (closed_tx, closed_rx) = watch::channel(false);
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let mut close = close_rx;
            if close.changed().await.is_ok() {
                drop(socket);
                closed_tx.send_replace(true);
            }
        });
        (address, close_tx, closed_rx)
    }

    async fn hanging_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            drop(socket);
        });
        address
    }

    fn assert_controlled_failure(
        result: Result<
            crate::services::subscription::FetchResult,
            crate::services::subscription::SubFetchFailure,
        >,
        outcome: ControlledCheckOutcome,
    ) {
        let failure = result.unwrap_err().failure;
        match outcome {
            ControlledCheckOutcome::Alive => {
                assert_eq!(failure.kind, crate::models::SubFailureKind::Connect);
                assert_eq!(failure.node.as_deref(), Some("node-a"));
            }
            ControlledCheckOutcome::Dead => {
                assert_eq!(failure.kind, crate::models::SubFailureKind::NodeDead);
                assert_eq!(failure.node.as_deref(), Some("node-a"));
            }
            ControlledCheckOutcome::NoNetwork => {
                assert_eq!(failure.kind, crate::models::SubFailureKind::NoNetwork);
                assert_eq!(failure.node, None);
            }
        }
    }

    async fn fetch_failure_before_early_check(outcome: ControlledCheckOutcome) {
        let clash = controlled_clash(outcome).await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused_address = listener.local_addr().unwrap();
        drop(listener);
        let diagnoser = controlled_diagnoser(clash.base.clone(), std::time::Duration::from_secs(1));
        let url = format!("http://{refused_address}/sub");
        let client = reqwest::Client::new();
        let fetch = tokio::spawn(async move {
            super::fetch_remote_subscription(&url, &client, diagnoser).await
        });

        let mut probe_started = clash.probe_started.clone();
        tokio::time::timeout(std::time::Duration::from_secs(2), probe_started.changed())
            .await
            .expect("diagnosis must start")
            .unwrap();
        clash.probe_release.send_replace(true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), fetch)
            .await
            .expect("fetch must finish")
            .unwrap();
        assert_controlled_failure(result, outcome);
    }

    async fn fetch_failure_during_early_check(outcome: ControlledCheckOutcome) {
        let clash = controlled_clash(outcome).await;
        let (address, close, mut closed) = close_on_signal_server().await;
        let diagnoser = controlled_diagnoser(clash.base.clone(), std::time::Duration::ZERO);
        let url = format!("http://{address}/sub");
        let client = reqwest::Client::new();
        let fetch = tokio::spawn(async move {
            super::fetch_remote_subscription(&url, &client, diagnoser).await
        });

        let mut probe_started = clash.probe_started.clone();
        tokio::time::timeout(std::time::Duration::from_secs(2), probe_started.changed())
            .await
            .expect("diagnosis must start")
            .unwrap();
        close.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), closed.changed())
            .await
            .expect("subscription connection must close")
            .unwrap();
        clash.probe_release.send_replace(true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), fetch)
            .await
            .expect("fetch must finish")
            .unwrap();
        assert_controlled_failure(result, outcome);
    }

    #[tokio::test]
    async fn fetch_error_before_early_check_completes_for_every_diagnosis_outcome() {
        for outcome in [
            ControlledCheckOutcome::Alive,
            ControlledCheckOutcome::Dead,
            ControlledCheckOutcome::NoNetwork,
        ] {
            tokio::time::timeout(
                std::time::Duration::from_secs(4),
                fetch_failure_before_early_check(outcome),
            )
            .await
            .unwrap_or_else(|_| panic!("{} diagnosis deadlocked", outcome.name()));
        }
    }

    #[tokio::test]
    async fn fetch_error_while_early_check_runs_completes_for_every_diagnosis_outcome() {
        for outcome in [
            ControlledCheckOutcome::Alive,
            ControlledCheckOutcome::Dead,
            ControlledCheckOutcome::NoNetwork,
        ] {
            tokio::time::timeout(
                std::time::Duration::from_secs(4),
                fetch_failure_during_early_check(outcome),
            )
            .await
            .unwrap_or_else(|_| panic!("{} diagnosis deadlocked", outcome.name()));
        }
    }

    #[tokio::test]
    async fn second_link_error_uses_the_diagnosis_started_by_the_first_link() {
        let outcome = ControlledCheckOutcome::Dead;
        let clash = controlled_clash(outcome).await;
        let diagnoser = controlled_diagnoser(clash.base.clone(), std::time::Duration::ZERO);
        let hanging_address = hanging_server().await;
        let first_url = format!("http://{hanging_address}/sub");
        let first_client = reqwest::Client::new();
        let first = tokio::spawn({
            let diagnoser = diagnoser.clone();
            async move { super::fetch_remote_subscription(&first_url, &first_client, diagnoser).await }
        });

        let mut probe_started = clash.probe_started.clone();
        tokio::time::timeout(std::time::Duration::from_secs(2), probe_started.changed())
            .await
            .expect("first link must start the diagnosis")
            .unwrap();

        let (closing_address, close, mut closed) = close_on_signal_server().await;
        let second_url = format!("http://{closing_address}/sub");
        let second_client = reqwest::Client::new();
        let second = tokio::spawn({
            let diagnoser = diagnoser.clone();
            async move { super::fetch_remote_subscription(&second_url, &second_client, diagnoser).await }
        });
        close.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), closed.changed())
            .await
            .expect("second subscription connection must close")
            .unwrap();
        clash.probe_release.send_replace(true);

        let first = tokio::time::timeout(std::time::Duration::from_secs(2), first)
            .await
            .expect("first link must finish")
            .unwrap();
        let second = tokio::time::timeout(std::time::Duration::from_secs(2), second)
            .await
            .expect("second link must finish")
            .unwrap();
        assert_controlled_failure(first, outcome);
        assert_controlled_failure(second, outcome);
        assert_eq!(clash.selector_requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn early_proxy_diagnosis_ends_a_hanging_fetch_with_node_dead() {
        use axum::{extract::Path, http::StatusCode, response::Json, routing::get, Router};
        use std::future::Future;
        use std::pin::Pin;

        async fn selector() -> Json<serde_json::Value> {
            Json(json!({"now":"node-a","all":["node-a"]}))
        }

        async fn delay(Path(tag): Path<String>) -> (StatusCode, Json<serde_json::Value>) {
            if tag == "direct" {
                (StatusCode::OK, Json(json!({"delay":43})))
            } else {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"message":"Timeout"})),
                )
            }
        }
        let clash = Router::new()
            .route("/proxies/proxy", get(selector))
            .route("/proxies/{tag}/delay", get(delay));
        let clash_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clash_addr = clash_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(clash_listener, clash).await.unwrap();
        });

        let sub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sub_addr = sub_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = sub_listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    drop(socket);
                });
            }
        });

        let timings = crate::services::subscription_diagnostics::RefreshDiagnosisTimings {
            fetch_timeout: std::time::Duration::from_secs(10),
            early_proxy_check: std::time::Duration::ZERO,
            probe_timeout: std::time::Duration::from_millis(200),
            controller_timeout: std::time::Duration::from_secs(1),
            direct_tcp_timeout: std::time::Duration::from_millis(200),
        };
        let direct_check: crate::services::subscription_diagnostics::DirectCheck =
            std::sync::Arc::new(|| {
                Box::pin(async { true }) as Pin<Box<dyn Future<Output = bool> + Send>>
            });
        let diagnoser = crate::services::subscription_diagnostics::RefreshDiagnoser::with_base(
            true,
            reqwest::Client::new(),
            format!("http://{clash_addr}"),
            timings,
            direct_check,
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            super::fetch_remote_subscription(
                &format!("http://{sub_addr}/sub"),
                &reqwest::Client::new(),
                diagnoser,
            ),
        )
        .await
        .expect("early diagnosis must end the hanging fetch");
        let failure = result.unwrap_err().failure;
        assert_eq!(failure.kind, crate::models::SubFailureKind::NodeDead);
        assert_eq!(failure.node.as_deref(), Some("node-a"));
    }

    #[tokio::test]
    async fn fetch_error_before_early_check_does_not_deadlock_with_slow_probe() {
        use axum::{extract::Path, http::StatusCode, response::Json, routing::get, Router};

        async fn selector() -> Json<serde_json::Value> {
            Json(json!({"now":"node-a","all":["node-a"]}))
        }

        async fn delay(Path(tag): Path<String>) -> (StatusCode, Json<serde_json::Value>) {
            if tag != "direct" {
                tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"message":"Timeout"})),
                );
            }
            (StatusCode::OK, Json(json!({"delay":43})))
        }
        let clash = Router::new()
            .route("/proxies/proxy", get(selector))
            .route("/proxies/{tag}/delay", get(delay));
        let clash_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clash_addr = clash_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(clash_listener, clash).await.unwrap();
        });

        let sub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sub_addr = sub_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((socket, _)) = sub_listener.accept().await else {
                return;
            };
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            drop(socket);
        });

        let timings = crate::services::subscription_diagnostics::RefreshDiagnosisTimings {
            fetch_timeout: std::time::Duration::from_secs(5),
            early_proxy_check: std::time::Duration::from_millis(300),
            probe_timeout: std::time::Duration::from_millis(500),
            controller_timeout: std::time::Duration::from_secs(1),
            direct_tcp_timeout: std::time::Duration::from_millis(200),
        };
        let diagnoser = crate::services::subscription_diagnostics::RefreshDiagnoser::with_base(
            true,
            reqwest::Client::new(),
            format!("http://{clash_addr}"),
            timings,
            std::sync::Arc::new(|| Box::pin(std::future::ready(true))),
        );
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            super::fetch_remote_subscription(
                &format!("http://{sub_addr}/sub"),
                &reqwest::Client::new(),
                diagnoser,
            ),
        )
        .await
        .expect("fetch must return rather than wait for its own diagnosis");
        assert_eq!(
            result.unwrap_err().failure.kind,
            crate::models::SubFailureKind::NodeDead
        );
    }

    #[tokio::test]
    async fn answer_arriving_during_early_check_wins_over_late_dead_verdict() {
        use axum::{
            extract::{Path, State},
            http::StatusCode,
            response::Json,
            routing::get,
            Router,
        };
        use tokio::io::AsyncWriteExt;
        use tokio::sync::watch;

        #[derive(Clone)]
        struct ControlledClash {
            probe_started: watch::Sender<bool>,
            probe_release: watch::Receiver<bool>,
        }

        async fn selector() -> Json<serde_json::Value> {
            Json(json!({"now":"node-a","all":["node-a"]}))
        }

        async fn delay(
            State(control): State<ControlledClash>,
            Path(tag): Path<String>,
        ) -> (StatusCode, Json<serde_json::Value>) {
            if tag != "direct" {
                let _ = control.probe_started.send(true);
                let mut release = control.probe_release.clone();
                let _ = release.changed().await;
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"message":"Timeout"})),
                );
            }
            (StatusCode::OK, Json(json!({"delay":43})))
        }

        let (probe_started, mut probe_started_rx) = watch::channel(false);
        let (probe_release_tx, probe_release_rx) = watch::channel(false);
        let clash = Router::new()
            .route("/proxies/proxy", get(selector))
            .route("/proxies/{tag}/delay", get(delay))
            .with_state(ControlledClash {
                probe_started,
                probe_release: probe_release_rx,
            });
        let clash_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clash_addr = clash_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(clash_listener, clash).await.unwrap();
        });

        let (respond_tx, respond_rx) = watch::channel(false);
        let (written_tx, mut written_rx) = watch::channel(false);
        let sub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sub_addr = sub_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = sub_listener.accept().await else {
                return;
            };
            let mut respond = respond_rx;
            if respond.changed().await.is_err() {
                return;
            }
            let body = "proxies:\n  - name: node-a\n    type: ss\n    server: example.com\n    port: 8388\n    cipher: aes-128-gcm\n    password: password\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/yaml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            if socket.write_all(response.as_bytes()).await.is_ok() {
                let _ = written_tx.send(true);
            }
        });

        let timings = crate::services::subscription_diagnostics::RefreshDiagnosisTimings {
            fetch_timeout: std::time::Duration::from_secs(5),
            early_proxy_check: std::time::Duration::ZERO,
            probe_timeout: std::time::Duration::from_millis(500),
            controller_timeout: std::time::Duration::from_secs(1),
            direct_tcp_timeout: std::time::Duration::from_millis(200),
        };
        let diagnoser = crate::services::subscription_diagnostics::RefreshDiagnoser::with_base(
            true,
            reqwest::Client::new(),
            format!("http://{clash_addr}"),
            timings,
            std::sync::Arc::new(|| Box::pin(std::future::ready(true))),
        );
        let sub_url = format!("http://{sub_addr}/sub");
        let client = reqwest::Client::new();
        let fetch = tokio::spawn(async move {
            super::fetch_remote_subscription(&sub_url, &client, diagnoser).await
        });

        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            probe_started_rx.changed(),
        )
        .await
        .expect("probe must start")
        .unwrap();
        respond_tx.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), written_rx.changed())
            .await
            .expect("subscription answer must be written")
            .unwrap();
        probe_release_tx.send(true).unwrap();

        let result = tokio::time::timeout(std::time::Duration::from_secs(2), fetch)
            .await
            .expect("fetch must finish")
            .unwrap()
            .expect("subscription nodes must win over the later dead verdict");
        assert_eq!(result.node_names, vec!["node-a"]);
    }

    #[test]
    fn superseded_activation_error_skips_runtime_restore_decision() {
        let state = std::sync::Arc::new(
            crate::state::AppState::new(crate::models::Config::default()).unwrap(),
        );
        assert!(!super::activation_is_superseded(&state, 0));
        state
            .runtime_epoch
            .store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(super::activation_is_superseded(&state, 0));
    }

    #[tokio::test]
    async fn superseded_epoch_apply_leaves_store_config_and_core_untouched() {
        let _runtime_lock = crate::test_support::runtime_dir_lock().lock().await;
        let _store_lock = crate::test_support::subscription_store_lock().lock().await;
        let old_config = Config::default();
        let new_config = Config {
            nodes: vec![
                r#"{"type":"socks","tag":"manual","server":"example.com","server_port":1080}"#
                    .to_string(),
            ],
            ..Default::default()
        };
        let state = app_state(old_config.clone());
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        let store_before = crate::services::sub_nodes::load_sub_nodes().await;
        crate::services::routing::supersede(&state);

        let result = super::apply_persistent_config_change_with_epoch(
            &state,
            &old_config,
            &new_config,
            true,
            SubFetchPolicy::CacheOnly,
            epoch,
        )
        .await;
        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("superseded apply must fail"),
        };

        assert!(error.to_string().contains("START_CANCELLED"));
        let current = state.config.read().await.clone();
        assert_eq!(
            serde_yaml::to_string(&current).unwrap(),
            serde_yaml::to_string(&old_config).unwrap()
        );
        assert_eq!(
            crate::services::sub_nodes::load_sub_nodes().await,
            store_before
        );
        assert!(state.sing_process.lock().await.is_none());
    }

    #[test]
    fn unchanged_refresh_decision_requires_same_live_core() {
        assert!(super::refresh_can_leave_runtime_untouched(false, true));
        assert!(!super::refresh_can_leave_runtime_untouched(true, true));
        assert!(!super::refresh_can_leave_runtime_untouched(false, false));

        assert!(super::refresh_core_undisturbed(false, false, None, None));
        assert!(super::refresh_core_undisturbed(
            true,
            true,
            Some(10),
            Some(10)
        ));
        assert!(!super::refresh_core_undisturbed(
            true,
            true,
            Some(10),
            Some(11)
        ));
        assert!(!super::refresh_core_undisturbed(
            true,
            false,
            Some(10),
            Some(10)
        ));
    }
}
