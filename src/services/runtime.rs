use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tracing::warn;

use crate::{error::AppResult, paths::data_file, services::write_file_atomic, state::AppState};

const RUNTIME_STATE_FILE: &str = "runtime.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RuntimeState {
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub user_stopped: bool,
}

#[derive(Clone, Debug)]
pub struct RuntimeStateReport {
    pub state: RuntimeState,
    pub unrecorded: bool,
    pub warning: Option<String>,
}

pub struct WantedState {
    pub state: RuntimeState,
    pub unrecorded: bool,
    path: PathBuf,
}

impl Default for WantedState {
    fn default() -> Self {
        Self {
            state: RuntimeState::default(),
            unrecorded: false,
            path: runtime_state_path(),
        }
    }
}

fn runtime_state_path() -> PathBuf {
    data_file(RUNTIME_STATE_FILE)
}

pub async fn load_runtime_state_report() -> RuntimeStateReport {
    let legacy_running =
        super::proxy::load_last_proxy().await.is_some() && data_file("config.meta.json").is_file();
    read_state(&runtime_state_path(), legacy_running).await
}

fn parse_state(content: &str) -> serde_json::Result<(RuntimeState, bool)> {
    let value: serde_json::Value = serde_json::from_str(content)?;
    let unrecorded = value.get("user_stopped").is_none();
    let state = serde_json::from_value(value)?;
    Ok((state, unrecorded))
}

async fn write_state(path: &std::path::Path, state: RuntimeState) -> AppResult<()> {
    let content = serde_json::to_string(&state)?;
    write_file_atomic(path, &content, "runtime state").await
}

async fn write_state_if_needed(path: &std::path::Path, state: RuntimeState) -> AppResult<()> {
    if let Ok(content) = tokio::fs::read_to_string(path).await {
        if let Ok((existing, unrecorded)) = parse_state(&content) {
            if !unrecorded && existing == state {
                return Ok(());
            }
        }
    }
    write_state(path, state).await
}

async fn read_state(path: &std::path::Path, legacy_running: bool) -> RuntimeStateReport {
    let result = tokio::fs::read_to_string(path).await;
    if matches!(&result, Err(error) if error.kind() == std::io::ErrorKind::NotFound) {
        // Only missing files allow legacy migration; corrupt files fail stopped.
        let state = RuntimeState {
            running: legacy_running,
            user_stopped: false,
        };
        if let Err(error) = write_state(path, state).await {
            warn!(%error, "Unable to persist initial runtime state");
            return RuntimeStateReport {
                state: RuntimeState::default(),
                unrecorded: false,
                warning: Some("无法保存初始运行状态，代理保持停止".into()),
            };
        }
        return RuntimeStateReport {
            state,
            unrecorded: false,
            warning: None,
        };
    }
    match result {
        Ok(content) => match parse_state(&content) {
            Ok((state, unrecorded)) => RuntimeStateReport {
                state,
                unrecorded,
                warning: None,
            },
            Err(error) => {
                warn!(?path, %error, "Runtime state is invalid; proxy remains stopped");
                RuntimeStateReport {
                    state: RuntimeState::default(),
                    unrecorded: false,
                    warning: Some("运行状态文件损坏，代理保持停止；可在面板手动启动".into()),
                }
            }
        },
        Err(error) => {
            warn!(?path, %error, "Unable to read runtime state; proxy remains stopped");
            RuntimeStateReport {
                state: RuntimeState::default(),
                unrecorded: false,
                warning: Some("无法读取运行状态，代理保持停止；请检查文件权限".into()),
            }
        }
    }
}

pub async fn initialize_wanted_state(state: &AppState, report: RuntimeStateReport) {
    let config = state.config.read().await;
    if !config.subs.is_empty() || !config.nodes.is_empty() {
        mark_setup_complete(state).await;
    }
    let mut wanted = state.wanted_state.lock().await;
    wanted.state = report.state;
    wanted.unrecorded = report.unrecorded;
}

pub(crate) async fn mark_setup_complete(state: &AppState) -> bool {
    let path = state
        .wanted_state
        .lock()
        .await
        .path
        .with_file_name("first_setup");
    // The empty file is the entire record. Exclusive creation also covers concurrent instances.
    let Ok(file) = tokio::fs::File::create_new(&path).await else {
        return false;
    };
    let Ok(dir) = tokio::fs::File::open(path.with_file_name(".")).await else {
        return false;
    };
    file.sync_all().await.is_ok() && dir.sync_all().await.is_ok()
}

pub async fn wanted_state(state: &AppState) -> RuntimeState {
    state.wanted_state.lock().await.state
}

pub async fn wanted_state_details(state: &AppState) -> (RuntimeState, bool) {
    let wanted = state.wanted_state.lock().await;
    (wanted.state, wanted.unrecorded)
}

async fn persist_wanted(state: &AppState, next: RuntimeState) -> AppResult<()> {
    let mut wanted = state.wanted_state.lock().await;
    wanted.state = next;
    wanted.unrecorded = false;
    write_state_if_needed(&wanted.path, next).await
}

pub async fn record_user_stopped(state: &AppState) -> AppResult<()> {
    persist_wanted(
        state,
        RuntimeState {
            running: false,
            user_stopped: true,
        },
    )
    .await
}

pub async fn record_no_start(state: &AppState) -> AppResult<()> {
    persist_wanted(
        state,
        RuntimeState {
            running: false,
            user_stopped: false,
        },
    )
    .await
}

/// Returns false when another runtime request superseded this start before the write.
pub async fn record_running_if_current(state: &AppState, epoch: u64) -> AppResult<bool> {
    let mut wanted = state.wanted_state.lock().await;
    if !super::routing::is_current(state, epoch) {
        return Ok(false);
    }
    let next = RuntimeState {
        running: true,
        user_stopped: false,
    };
    wanted.state = next;
    wanted.unrecorded = false;
    write_state_if_needed(&wanted.path, next).await?;
    Ok(true)
}

/// Restore a CLI snapshot only while that CLI request still owns the runtime epoch.
pub async fn restore_if_current(
    state: &AppState,
    previous: RuntimeState,
    epoch: u64,
) -> AppResult<bool> {
    let mut wanted = state.wanted_state.lock().await;
    if !super::routing::is_current(state, epoch) {
        return Ok(false);
    }
    wanted.state = previous;
    wanted.unrecorded = false;
    write_state_if_needed(&wanted.path, previous).await?;
    Ok(true)
}

#[cfg(test)]
pub async fn use_test_path(state: &AppState, path: PathBuf) {
    state.wanted_state.lock().await.path = path;
}

#[cfg(test)]
mod tests {
    use super::{parse_state, RuntimeState};

    #[tokio::test]
    async fn first_run_legacy_migration_and_corruption_have_distinct_behavior() {
        for legacy in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "miao-runtime-test-{}-{}",
                std::process::id(),
                legacy
            ));
            tokio::fs::create_dir_all(&dir).await.unwrap();
            let path = dir.join("runtime.json");
            let _ = tokio::fs::remove_file(&path).await;
            let report = super::read_state(&path, legacy).await;
            assert_eq!(report.state.running, legacy);
            assert!(!report.state.user_stopped);
            assert!(!report.unrecorded);
            assert!(report.warning.is_none());
            let report = super::read_state(&path, !legacy).await;
            assert_eq!(report.state.running, legacy); // migrated state takes precedence
            tokio::fs::write(&path, "corrupt").await.unwrap();
            let report = super::read_state(&path, true).await;
            assert!(!report.state.running);
            assert!(report.warning.is_some());
            assert_eq!(tokio::fs::read_to_string(&path).await.unwrap(), "corrupt");
            tokio::fs::remove_dir_all(dir).await.unwrap();
        }
    }

    #[test]
    fn runtime_state_defaults_to_stopped_without_history() {
        let state = RuntimeState::default();

        assert!(!state.running);
        assert!(!state.user_stopped);
    }

    #[test]
    fn runtime_state_ignores_legacy_route_mode() {
        let state: RuntimeState =
            serde_json::from_str(r#"{"running":false,"route_mode":"rule"}"#).unwrap();
        assert!(!state.running);
    }

    #[test]
    fn old_file_format_is_unrecorded_and_new_file_still_has_the_old_running_key() {
        let (state, unrecorded) = parse_state(r#"{"running":true}"#).unwrap();
        assert!(state.running);
        assert!(!state.user_stopped);
        assert!(unrecorded);

        let content = serde_json::to_string(&RuntimeState {
            running: true,
            user_stopped: true,
        })
        .unwrap();
        #[derive(serde::Deserialize)]
        struct OldReader {
            running: bool,
        }
        let old: OldReader = serde_json::from_str(&content).unwrap();
        assert!(old.running);
        let value: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(value["user_stopped"], true);
    }

    #[tokio::test]
    async fn stop_wins_regardless_of_the_order_in_which_the_writes_reach_the_mutex() {
        for stop_first in [true, false] {
            let state = crate::test_support::app_state(crate::models::Config::default());
            let path = std::env::temp_dir().join(format!(
                "miao-wanted-race-{}-{stop_first}.json",
                std::process::id()
            ));
            let _ = tokio::fs::remove_file(&path).await;
            super::use_test_path(state.as_ref(), path.clone()).await;
            let start_epoch = state
                .runtime_epoch
                .load(std::sync::atomic::Ordering::SeqCst);
            if stop_first {
                let stop_epoch = super::super::routing::supersede(&state);
                assert_ne!(stop_epoch, start_epoch);
                super::record_user_stopped(state.as_ref()).await.unwrap();
                assert!(
                    !super::record_running_if_current(state.as_ref(), start_epoch)
                        .await
                        .unwrap()
                );
            } else {
                assert!(
                    super::record_running_if_current(state.as_ref(), start_epoch)
                        .await
                        .unwrap()
                );
                super::super::routing::supersede(&state);
                super::record_user_stopped(state.as_ref()).await.unwrap();
            }
            let wanted = super::wanted_state(state.as_ref()).await;
            assert!(!wanted.running);
            assert!(wanted.user_stopped);
            let disk: serde_json::Value =
                serde_json::from_str(&tokio::fs::read_to_string(&path).await.unwrap()).unwrap();
            assert_eq!(disk["running"], false);
            assert_eq!(disk["user_stopped"], true);
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    #[tokio::test]
    async fn stop_intent_remains_effective_even_when_persistence_fails() {
        let state = crate::test_support::app_state(crate::models::Config::default());
        let not_a_directory =
            std::env::temp_dir().join(format!("miao-runtime-not-a-dir-{}", std::process::id()));
        tokio::fs::write(&not_a_directory, "file").await.unwrap();
        super::use_test_path(state.as_ref(), not_a_directory.join("runtime.json")).await;

        assert!(super::record_user_stopped(state.as_ref()).await.is_err());
        let _ = tokio::fs::remove_file(not_a_directory).await;
        let wanted = super::wanted_state(state.as_ref()).await;
        assert!(!wanted.running);
        assert!(wanted.user_stopped);
    }

    #[tokio::test]
    async fn superseded_cli_rollback_does_not_restore_the_old_wanted_state() {
        let state = crate::test_support::app_state(crate::models::Config::default());
        let path =
            std::env::temp_dir().join(format!("miao-wanted-rollback-{}.json", std::process::id()));
        let _ = tokio::fs::remove_file(&path).await;
        super::use_test_path(state.as_ref(), path.clone()).await;
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        let previous = RuntimeState {
            running: true,
            user_stopped: false,
        };
        super::super::routing::supersede(&state);
        super::record_user_stopped(state.as_ref()).await.unwrap();

        assert!(!super::restore_if_current(state.as_ref(), previous, epoch)
            .await
            .unwrap());
        let wanted = super::wanted_state(state.as_ref()).await;
        assert!(!wanted.running);
        assert!(wanted.user_stopped);
        let _ = tokio::fs::remove_file(path).await;
    }
}
