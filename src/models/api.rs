use serde::{Deserialize, Serialize};

use crate::models::config::ProxyMode;

#[derive(Serialize)]
pub struct ApiResponse<T: Serialize> {
    pub success: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl<T: Serialize> ApiResponse<T> {
    pub fn success(message: impl Into<String>, data: T) -> Self {
        Self {
            success: true,
            message: message.into(),
            data: Some(data),
        }
    }

    pub fn success_no_data(message: impl Into<String>) -> Self {
        Self {
            success: true,
            message: message.into(),
            data: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            success: false,
            message: message.into(),
            data: None,
        }
    }
}

/// 订阅刷新失败的结构化原因。`Unknown` 只用于读取更新版本写出的缓存。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SubFailureKind {
    LinkGone,
    AccessDenied,
    RateLimited,
    ProviderError,
    NoNodes,
    Dns,
    Certificate,
    Connect,
    Timeout,
    NodeDead,
    NoNetwork,
    Local,
    #[default]
    Unknown,
}

impl SubFailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinkGone => "link_gone",
            Self::AccessDenied => "access_denied",
            Self::RateLimited => "rate_limited",
            Self::ProviderError => "provider_error",
            Self::NoNodes => "no_nodes",
            Self::Dns => "dns",
            Self::Certificate => "certificate",
            Self::Connect => "connect",
            Self::Timeout => "timeout",
            Self::NodeDead => "node_dead",
            Self::NoNetwork => "no_network",
            Self::Local => "local",
            Self::Unknown => "unknown",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "link_gone" => Self::LinkGone,
            "access_denied" => Self::AccessDenied,
            "rate_limited" => Self::RateLimited,
            "provider_error" => Self::ProviderError,
            "no_nodes" => Self::NoNodes,
            "dns" => Self::Dns,
            "certificate" => Self::Certificate,
            "connect" => Self::Connect,
            "timeout" => Self::Timeout,
            "node_dead" => Self::NodeDead,
            "no_network" => Self::NoNetwork,
            "local" => Self::Local,
            _ => Self::Unknown,
        }
    }
}

impl Serialize for SubFailureKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SubFailureKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(Self::parse(&value))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubFailure {
    pub kind: SubFailureKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The attempt without the proxy that followed this failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<DirectFailure>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectFailure {
    pub kind: SubFailureKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

impl SubFailure {
    pub fn new(kind: SubFailureKind) -> Self {
        Self {
            kind,
            http_status: None,
            node: None,
            direct: None,
        }
    }

    pub fn http(kind: SubFailureKind, status: u16) -> Self {
        Self {
            kind,
            http_status: Some(status),
            node: None,
            direct: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SubFailureData {
    pub failure: SubFailure,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RefreshFailure {
    pub host: String,
    pub failure: SubFailure,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SelectionLost {
    pub previous: String,
    pub current: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RefreshSubsData {
    pub failed: Vec<RefreshFailure>,
    pub total: usize,
    pub nodes_changed: bool,
    pub core_restarted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_lost: Option<SelectionLost>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeHealthState {
    #[default]
    Unknown,
    Ok,
    Down,
    Switched,
    AllDown,
}

#[derive(Serialize)]
pub struct NodeHealth {
    pub auto_switch: bool,
    pub state: NodeHealthState,
    pub node: Option<String>,
    pub active: Option<String>,
    pub elapsed_secs: Option<u64>,
}

#[derive(Serialize)]
pub struct SubUpdateStatus {
    pub hours: Option<u32>,
    pub next_secs: Option<u64>,
    pub last: Option<SubUpdateAttempt>,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SubUpdateResult {
    Updated,
    Unchanged,
    Failed,
}

#[derive(Serialize)]
pub struct SubUpdateAttempt {
    pub ago_secs: u64,
    pub result: SubUpdateResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selection_lost: Option<SelectionLost>,
}

#[derive(Serialize)]
pub struct StatusData {
    pub running: bool,
    pub initializing: bool,
    pub mode: ProxyMode,
    pub tun: super::config::TunConfig,
    pub runtime: crate::services::routing::RuntimeStatus,
    pub node_health: NodeHealth,
    pub sub_update: SubUpdateStatus,
    pub sub_direct: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_unresponsive_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub core_restart: Option<crate::services::core_watch::RestartStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leftover_core_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leftover_rules: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_source: Option<String>,
    pub recovery: crate::services::supervisor::RecoveryStatus,
}

#[derive(Serialize, Clone)]
pub struct ConnectivityResult {
    pub name: String,
    pub url: String,
    pub latency_ms: Option<u64>,
    pub success: bool,
}

#[derive(Deserialize)]
pub struct SubRequest {
    pub url: String,
}

#[derive(Deserialize)]
pub struct ContentSubRequest {
    pub content: String,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize)]
pub struct ReplaceSubRequest {
    pub old_url: String,
    pub new_url: String,
}

#[derive(Deserialize)]
pub struct ModeRequest {
    pub mode: ProxyMode,
}

#[derive(Deserialize)]
pub struct LeftoverRulesRequest {
    pub rules: Vec<String>,
}

/// 一个订阅当前的可用状态。
///
/// 刻意和"抓取是否成功"分开：订阅链接通常只有几分钟有效期，抓不动是常态而不是
/// 故障。`Expired` 表示链接已经拉不动了，但上次抓到的节点仍在使用中——前端要把它
/// 渲染成提示而不是错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubState {
    /// 本轮刚抓取成功。
    Ok,
    /// 未抓取，使用本地缓存的节点。
    Cached,
    /// 抓取失败，仍在使用上次成功抓到的节点。
    Expired,
    /// 尚无任何数据。
    Pending,
}

#[derive(Clone, Serialize)]
pub struct SubStatus {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub local: bool,
    pub state: SubState,
    pub node_count: usize,
    #[serde(skip)]
    pub fetched_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_secs: Option<u64>,
    pub details: Vec<String>,
    /// 上次抓取失败的原因；缺失表示原因未知（例如旧版本写出的缓存）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<SubFailure>,
    /// 只用于真正需要用户处理的问题（例如部分节点解析失败）。
    /// 链接失效不填这里，否则前端会渲染成红色异常。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct ShareEndpoint {
    pub tag: String,
    pub port: u16,
    pub listen: String,
    pub url: String,
}

#[derive(Deserialize)]
pub struct ShareTestRequest {
    pub tag: String,
    pub port: u16,
}

#[derive(Serialize, Clone)]
pub struct ShareTestResult {
    pub tag: String,
    pub status_code: u16,
    pub status_text: String,
    pub body: serde_json::Value,
}
