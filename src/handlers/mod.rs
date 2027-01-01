pub mod autostart;
pub mod clash;
pub mod delays;
pub mod nodes;
pub mod programs;
pub mod proxy;
pub mod service;
pub mod share;
pub mod static_assets;
pub mod subs;
pub mod tun;
pub mod tun_process;
pub mod version;
pub mod vps;

use std::sync::Arc;

use axum::http::StatusCode;

use crate::{
    models::Config,
    responses::{status_error, success_no_data, HandlerResult},
    services::{
        config::{apply_persistent_config_change, SubFetchPolicy},
        runtime,
        singbox::sing_box_is_running,
    },
    state::AppState,
};

fn restoring_proxy_suffix_for(
    core_running: bool,
    wanted_running: bool,
    has_config: bool,
) -> &'static str {
    if !core_running && wanted_running && has_config {
        "; the proxy is being restored automatically"
    } else {
        ""
    }
}

pub(crate) async fn restoring_proxy_suffix(state: &Arc<AppState>) -> &'static str {
    let config = state.config.read().await;
    let has_config = !config.nodes.is_empty() || !config.subs.is_empty();
    drop(config);
    restoring_proxy_suffix_for(
        sing_box_is_running(state).await,
        runtime::wanted_state(state).await.running,
        has_config,
    )
}

/// 保存 `Config` 里某个子配置，并在需要时重启 sing-box。
///
/// 顺序不是随意的：必须先拿 `config_update` 锁再采样 `was_running`，否则并发的
/// 启停会让"改完要不要重启"的判断出错。把它收在一处，免得每个子配置各抄一份，
/// 之后调整锁序时漏改其中一份。
pub(crate) async fn apply_config_section<T>(
    state: &Arc<AppState>,
    label: &str,
    section: T,
    current: impl Fn(&Config) -> &T,
    apply: impl FnOnce(&mut Config, T),
) -> HandlerResult
where
    T: PartialEq,
{
    if current(&*state.config.read().await) == &section {
        return Ok(success_no_data(format!("{label} unchanged")));
    }
    let epoch = crate::services::routing::supersede(state);
    let _config_update = state.config_update.lock().await;
    crate::services::routing::check_current(state, epoch)
        .map_err(|e| status_error(StatusCode::CONFLICT, e))?;
    let was_running = sing_box_is_running(state).await;
    let old_config = state.config.read().await.clone();

    if current(&old_config) == &section {
        return Ok(success_no_data(format!("{label} unchanged")));
    }

    let mut new_config = old_config.clone();
    apply(&mut new_config, section);

    // 子配置变更（代理池、进程代理）与订阅内容无关，一律用缓存。
    match apply_persistent_config_change(
        state,
        &old_config,
        &new_config,
        was_running,
        SubFetchPolicy::CacheOnly,
    )
    .await
    {
        Ok(_) if was_running => Ok(success_no_data(format!(
            "{label} saved and sing-box restarted"
        ))),
        Ok(_) => Ok(success_no_data(format!(
            "{label} saved{}",
            restoring_proxy_suffix(state).await
        ))),
        Err(e) => Err(status_error(StatusCode::INTERNAL_SERVER_ERROR, e)),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn restoring_suffix_requires_a_down_wanted_core_and_remaining_config() {
        assert_eq!(
            super::restoring_proxy_suffix_for(false, true, true),
            "; the proxy is being restored automatically"
        );
        assert_eq!(super::restoring_proxy_suffix_for(false, false, true), "");
        assert_eq!(super::restoring_proxy_suffix_for(true, true, true), "");
        assert_eq!(super::restoring_proxy_suffix_for(false, true, false), "");
    }
}
