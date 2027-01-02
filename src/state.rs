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
    pub programs: crate::services::programs::Programs,
    pub sing_lifecycle: Mutex<()>,
    pub restart: Mutex<()>,
    pub sub_status: Mutex<HashMap<String, SubStatus>>,
    pub sub_schedule: StdMutex<crate::services::sub_schedule::Schedule>,
    pub sub_direct_off: crate::services::sub_direct::SwitchingOff,
    pub config_warning: Mutex<Option<String>>,
    pub config_source: Mutex<Option<String>>,
    pub initializing: AtomicBool,
    pub http_client: reqwest::Client,
    pub external_client: reqwest::Client,
    pub version_cache: ArcSwap<VersionCache>, // 使用 ArcSwap 实现无锁读取
    pub shutting_down: AtomicBool,
    pub vps_active: AtomicBool,
    /// A web action supersedes this process's one-time CLI startup intent.
    pub startup_cancelled: AtomicBool,
    /// Superseding requests cancel pending preparation/activation without waiting for I/O locks.
    pub runtime_epoch: AtomicU64,
    pub runtime_status: StdMutex<crate::services::routing::RuntimeStatus>,
    pub recovery: StdMutex<crate::services::supervisor::RecoveryRuntime>,
    pub core_watch: StdMutex<crate::services::core_watch::Watch>,
    pub core_unresponsive: Arc<tokio::sync::Notify>,
    pub vps_progress: tokio::sync::broadcast::Sender<crate::services::vps::Job>,
    pub upgrading: AtomicBool, // 防止并发升级
    pub upgrade_attempt: AtomicU64,
    /// `Some(attempt)` asks that attempt to stop before installation.
    pub upgrade_cancel: StdMutex<Option<u64>>,
    pub status_requested_at: StdMutex<Option<Instant>>,
    pub node_health: StdMutex<NodeHealthRuntime>,
    pub autostart: StdMutex<crate::services::autostart::Context>,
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

    #[cfg(test)]
    pub fn with_config_path(config: Config, config_path: PathBuf) -> Result<Self, reqwest::Error> {
        Self::with_embedding(config, config_path, false)
    }

    pub fn with_embedding(
        config: Config,
        config_path: PathBuf,
        embedded: bool,
    ) -> Result<Self, reqwest::Error> {
        let http_client = reqwest::Client::builder()
            .redirect(crate::services::core_watch::redirect_policy(
                crate::services::failover::CONTROLLER_BASE,
            ))
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        let external_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .pool_max_idle_per_host(0)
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
            programs: Default::default(),
            sing_lifecycle: Mutex::new(()),
            restart: Mutex::new(()),
            sub_status: Mutex::new(HashMap::new()),
            sub_schedule: StdMutex::default(),
            sub_direct_off: Default::default(),
            config_warning: Mutex::new(None),
            config_source: Mutex::new(None),
            initializing: AtomicBool::new(true),
            http_client,
            external_client,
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
            core_watch: StdMutex::default(),
            core_unresponsive: Arc::default(),
            vps_progress: tokio::sync::broadcast::channel(128).0,
            upgrading: AtomicBool::new(false),
            upgrade_attempt: AtomicU64::new(0),
            upgrade_cancel: StdMutex::new(None),
            status_requested_at: StdMutex::new(None),
            node_health: StdMutex::new(NodeHealthRuntime::unknown()),
            autostart: StdMutex::new(crate::services::autostart::Context::production(
                None, None, None, embedded,
            )),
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
    pub sub_direct: Option<crate::services::sub_direct::Inbound>,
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
    #[tokio::test]
    async fn external_client_never_reuses_idle_connections() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_in_server = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                accepted_in_server.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0_u8; 1024];
                    loop {
                        let Ok(read) = socket.read(&mut buffer).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        request.extend_from_slice(&buffer[..read]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let body = b"ok";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\n\r\n",
                        body.len()
                    );
                    if socket.write_all(response.as_bytes()).await.is_err()
                        || socket.write_all(body).await.is_err()
                    {
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                });
            }
        });

        let state = AppState::new(Config::default()).unwrap();
        let url = format!("http://{address}/");
        for _ in 0..2 {
            let text = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                state.external_client.get(&url).send(),
            )
            .await
            .expect("local test server must answer")
            .unwrap()
            .text()
            .await
            .unwrap();
            assert_eq!(text, "ok");
        }

        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }
}
