use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;
use tokio::sync::{Mutex, RwLock};

use crate::models::{Config, GitHubRelease, NodeHealth, NodeHealthState, SubStatus};

/// 应用状态容器 - 包含所有运行时状态
/// 通过依赖注入传递，避免全局静态变量
pub struct AppState {
    pub embedded: bool,
    pub no_password: bool,
    pub auth: crate::auth::Auth,
    pub config: RwLock<Config>, // 使用 RwLock 支持并发读
    pub config_path: PathBuf,
    pub config_update: Mutex<()>,
    pub wanted_state: Mutex<crate::services::runtime::WantedState>,
    pub sing_process: Mutex<Option<SingBoxProcess>>,
    pub sing_lifecycle: Mutex<()>,
    pub sub_status: Mutex<HashMap<String, SubStatus>>,
    pub config_warning: Mutex<Option<String>>,
    pub config_source: Mutex<Option<String>>,
    pub initializing: AtomicBool,
    pub http_client: reqwest::Client,
    pub version_cache: ArcSwap<VersionCache>, // 使用 ArcSwap 实现无锁读取
    pub shutting_down: AtomicBool,
    pub vps_active: AtomicBool,
    /// A web action supersedes this process's one-time CLI startup intent.
    pub startup_cancelled: AtomicBool,
    /// Superseding requests cancel pending preparation/activation without waiting for I/O locks.
    pub runtime_epoch: AtomicU64,
    pub runtime_status: StdMutex<crate::services::routing::RuntimeStatus>,
    pub recovery: StdMutex<crate::services::supervisor::RecoveryRuntime>,
    pub vps_progress: tokio::sync::broadcast::Sender<crate::services::vps::Job>,
    pub upgrading: AtomicBool, // 防止并发升级
    pub upgrade_attempt: AtomicU64,
    /// `Some(attempt)` asks that attempt to stop before installation.
    pub upgrade_cancel: StdMutex<Option<u64>>,
    pub status_requested_at: StdMutex<Option<Instant>>,
    pub node_health: StdMutex<NodeHealthRuntime>,
}

#[derive(Clone, Default)]
pub struct NodeHealthRuntime {
    pub state: NodeHealthState,
    pub node: Option<String>,
    pub active: Option<String>,
    pub outage_since: Option<Instant>,
    pub temporary: bool,
}

impl NodeHealthRuntime {
    pub fn unknown() -> Self {
        Self::default()
    }

    pub fn api(&self, auto_switch: bool, now: Instant) -> NodeHealth {
        NodeHealth {
            auto_switch,
            state: self.state,
            node: self.node.clone(),
            active: self.active.clone(),
            elapsed_secs: self
                .outage_since
                .map(|since| now.saturating_duration_since(since).as_secs()),
        }
    }
}

impl AppState {
    /// 创建新的应用状态实例
    #[cfg(test)]
    pub fn new(config: Config) -> Result<Self, reqwest::Error> {
        Self::with_config_path(config, PathBuf::from("config.yaml"))
    }

    pub fn with_config_path(config: Config, config_path: PathBuf) -> Result<Self, reqwest::Error> {
        Self::with_embedding(config, config_path, false)
    }

    pub fn with_embedding(
        config: Config,
        config_path: PathBuf,
        embedded: bool,
    ) -> Result<Self, reqwest::Error> {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        Ok(Self {
            embedded,
            no_password: false,
            auth: crate::auth::Auth::default(),
            config: RwLock::new(config),
            config_path,
            config_update: Mutex::new(()),
            wanted_state: Mutex::new(crate::services::runtime::WantedState::default()),
            sing_process: Mutex::new(None),
            sing_lifecycle: Mutex::new(()),
            sub_status: Mutex::new(HashMap::new()),
            config_warning: Mutex::new(None),
            config_source: Mutex::new(None),
            initializing: AtomicBool::new(true),
            http_client,
            version_cache: ArcSwap::new(Arc::new(VersionCache {
                release: None,
                fetched_at: None,
            })),
            shutting_down: AtomicBool::new(false),
            vps_active: AtomicBool::new(false),
            startup_cancelled: AtomicBool::new(false),
            runtime_epoch: AtomicU64::new(0),
            runtime_status: StdMutex::new(crate::services::routing::RuntimeStatus::default()),
            recovery: StdMutex::new(crate::services::supervisor::RecoveryRuntime::default()),
            vps_progress: tokio::sync::broadcast::channel(128).0,
            upgrading: AtomicBool::new(false),
            upgrade_attempt: AtomicU64::new(0),
            upgrade_cancel: StdMutex::new(None),
            status_requested_at: StdMutex::new(None),
            node_health: StdMutex::new(NodeHealthRuntime::unknown()),
        })
    }
}

pub struct SingBoxProcess {
    pub pid: u32,
    pub child: tokio::process::Child,
    pub started_at: Instant,
    pub firewall: Option<Arc<crate::services::firewall::Fw3Rules>>,
    pub routes: Option<Arc<crate::services::route_cleanup::RouteOwnership>>,
    pub dns: Option<crate::services::openwrt_dns::DnsLease>,
    pub output: Arc<crate::services::singbox::ChildOutput>,
}

/// 版本信息缓存
#[derive(Clone)]
pub struct VersionCache {
    pub release: Option<GitHubRelease>,
    pub fetched_at: Option<Instant>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_state_new_creates_valid_instance() {
        let config = Config {
            port: Some(8080),
            socks_port: Some(1080),
            subs: vec!["https://example.com/sub".to_string()],
            ..Default::default()
        };

        let state = AppState::new(config.clone()).unwrap();

        // 验证状态正确初始化
        assert!(state
            .initializing
            .load(std::sync::atomic::Ordering::Relaxed));

        // 验证配置被正确存储
        let locked_config = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async { state.config.read().await.clone() });
        assert_eq!(locked_config.port, Some(8080));
        assert_eq!(locked_config.subs.len(), 1);
        assert_eq!(state.config_path, PathBuf::from("config.yaml"));
    }

    #[test]
    fn version_cache_starts_empty() {
        let config = Config::default();

        let state = AppState::new(config).unwrap();
        let cache = state.version_cache.load();

        assert!(cache.release.is_none());
        assert!(cache.fetched_at.is_none());
    }
}
