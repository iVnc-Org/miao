use crate::error::{AppError, AppResult};
use crate::models::{SubFailure, SubFailureKind};
use crate::services::node_parser::{
    is_uri_subscription, parse_clash_proxies, parse_uri_subscription,
};
use std::fmt::{Display, Formatter};
use std::path::Path;

pub(crate) const DIRECT_REACHABILITY_HOST: &str = "223.5.5.5";
const SUBSCRIPTION_USER_AGENT: &str = concat!("miao/", env!("CARGO_PKG_VERSION"));

/// 订阅获取结果，包含节点和解析错误信息
#[derive(Debug)]
pub struct FetchResult {
    pub node_names: Vec<String>,
    pub outbounds: Vec<serde_json::Value>,
    pub parse_errors: Vec<String>,
    pub total_count: usize,
    pub unsupported_count: usize,
    pub ignored_count: usize,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

impl FetchResult {
    pub fn diagnostic_summary(&self) -> Option<String> {
        if self.parse_errors.is_empty() && self.unsupported_count == 0 && self.warnings.is_empty() {
            return None;
        }
        let mut message = format!(
            "{} nodes parsed; {} invalid entries; {} unsupported entries; {} HTTP(S) links skipped",
            self.node_names.len(),
            self.parse_errors.len(),
            self.unsupported_count,
            self.ignored_count
        );
        for detail in self.parse_errors.iter().chain(self.warnings.iter()).take(4) {
            message.push_str("; ");
            message.push_str(detail);
        }
        Some(message)
    }

    pub fn details(&self) -> Vec<String> {
        let mut details = self.notes.clone();
        if self.ignored_count > 0 {
            details.push(format!(
                "{} ordinary or ambiguous HTTP(S) web links skipped",
                self.ignored_count
            ));
        }
        details
    }

    pub fn no_nodes_message(&self) -> String {
        self.diagnostic_summary()
            .map(|s| format!("Subscription contains no valid nodes: {s}"))
            .unwrap_or_else(|| if self.ignored_count > 0 {
                format!("No proxy nodes recognized; {} ordinary or ambiguous HTTP(S) web links skipped", self.ignored_count)
            } else { "Subscription content contains no supported nodes".into() })
    }

    pub fn has_skipped_nodes(&self) -> bool {
        !self.parse_errors.is_empty() || self.unsupported_count > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubFetchFailure {
    pub failure: SubFailure,
    pub diagnostic: String,
    pub network_unreachable: bool,
}

impl SubFetchFailure {
    pub fn new(kind: SubFailureKind, diagnostic: impl Into<String>) -> Self {
        Self {
            failure: SubFailure::new(kind),
            diagnostic: diagnostic.into(),
            network_unreachable: false,
        }
    }

    fn http(kind: SubFailureKind, status: reqwest::StatusCode) -> Self {
        Self {
            failure: SubFailure::http(kind, status.as_u16()),
            diagnostic: format!("subscription server returned HTTP {status}"),
            network_unreachable: false,
        }
    }
}

impl Display for SubFetchFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.diagnostic)
    }
}

impl std::error::Error for SubFetchFailure {}

fn error_chain(error: &(dyn std::error::Error + 'static)) -> Vec<String> {
    let mut texts = Vec::new();
    let mut current = Some(error);
    while let Some(err) = current {
        texts.push(err.to_string().to_ascii_lowercase());
        current = err.source();
    }
    texts
}

fn io_errors<'a>(error: &'a (dyn std::error::Error + 'static)) -> Vec<&'a std::io::Error> {
    let mut errors = Vec::new();
    let mut current = Some(error);
    while let Some(err) = current {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            errors.push(io);
        }
        current = err.source();
    }
    errors
}

fn is_dns_lookup_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    error_chain(error).iter().any(|text| {
        text.contains("dns error")
            || text.contains("failed to lookup")
            || text.contains("temporary failure in name resolution")
            || text.contains("name or service not known")
    })
}

fn is_certificate_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    error_chain(error).iter().any(|text| {
        text.contains("invalid peer certificate")
            || text.contains("certificate verify")
            || text.contains("certificate has expired")
            || text.contains("unknown issuer")
            || text.contains("bad certificate")
    })
}

fn is_network_unreachable(error: &reqwest::Error) -> bool {
    io_errors(error).iter().any(|io| {
        matches!(
            io.kind(),
            std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable
        )
    }) || error_chain(error)
        .iter()
        .any(|text| text.contains("network is unreachable") || text.contains("no route to host"))
}

fn classify_reqwest_error(error: &reqwest::Error) -> SubFailureKind {
    if error.is_timeout() {
        SubFailureKind::Timeout
    } else if error.is_redirect() {
        SubFailureKind::ProviderError
    } else if is_dns_lookup_failure(error) {
        SubFailureKind::Dns
    } else if is_certificate_failure(error) {
        SubFailureKind::Certificate
    } else {
        SubFailureKind::Connect
    }
}

fn innermost_cause(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut innermost = error;
    while let Some(source) = innermost.source() {
        innermost = source;
    }
    let text = innermost.to_string();
    (!text.is_empty() && text != error.to_string()).then_some(text)
}

fn reqwest_failure(error: reqwest::Error) -> SubFetchFailure {
    let network_unreachable = is_network_unreachable(&error);
    let kind = classify_reqwest_error(&error);
    let cause = innermost_cause(&error);
    let mut diagnostic = error.without_url().to_string();
    if let Some(cause) = cause {
        if !diagnostic.contains(&cause) {
            diagnostic.push_str(": ");
            diagnostic.push_str(&cause);
        }
    }
    let diagnostic = if diagnostic.trim().is_empty() {
        match kind {
            SubFailureKind::Dns => "subscription host lookup failed".to_string(),
            SubFailureKind::Certificate => "subscription server certificate rejected".to_string(),
            SubFailureKind::Timeout => "subscription request timed out".to_string(),
            _ => "subscription connection failed".to_string(),
        }
    } else {
        diagnostic
    };
    SubFetchFailure {
        failure: SubFailure::new(kind),
        diagnostic,
        network_unreachable,
    }
}

fn status_kind(status: reqwest::StatusCode) -> SubFailureKind {
    match status.as_u16() {
        404 | 410 => SubFailureKind::LinkGone,
        401 | 403 => SubFailureKind::AccessDenied,
        429 => SubFailureKind::RateLimited,
        _ => SubFailureKind::ProviderError,
    }
}

fn no_nodes_failure(diagnostic: impl Into<String>) -> SubFetchFailure {
    SubFetchFailure::new(SubFailureKind::NoNodes, diagnostic)
}

fn local_failure(diagnostic: impl Into<String>) -> SubFetchFailure {
    SubFetchFailure::new(SubFailureKind::Local, diagnostic)
}

fn explicit_port(link: &str) -> Option<u16> {
    let after_scheme = link.split_once("://").map(|(_, rest)| rest)?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or_else(|| {
            after_scheme
                .split(['/', '?', '#'])
                .next()
                .unwrap_or_default()
        });
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        return rest[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse().ok());
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    port.parse().ok()
}

fn format_host(host: &str, port: Option<u16>) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// 主机标签只含主机名和显式端口，绝不带用户info、路径、查询或 fragment。
pub(crate) fn subscription_host_label(link: &str) -> String {
    let Ok(url) = url::Url::parse(link) else {
        return "unknown".to_string();
    };
    let Some(host) = url.host_str() else {
        return "unknown".to_string();
    };
    format_host(host, explicit_port(link))
}

/// 日志里只允许出现 scheme://host[:port]。
pub(crate) fn subscription_log_target(link: &str) -> String {
    let Ok(url) = url::Url::parse(link) else {
        return "subscription".to_string();
    };
    format!("{}://{}", url.scheme(), subscription_host_label(link))
}

#[cfg(test)]
pub async fn fetch_sub(link: &str, client: &reqwest::Client) -> AppResult<FetchResult> {
    fetch_sub_structured(link, client)
        .await
        .map_err(|error| AppError::message(error.diagnostic))
}

pub async fn fetch_sub_structured(
    link: &str,
    client: &reqwest::Client,
) -> Result<FetchResult, SubFetchFailure> {
    let text = read_subscription_text(link, client).await?;
    let result = parse_subscription_text(link, &text).map_err(|error| {
        if local_subscription_path(link).is_some() {
            local_failure(error.to_string())
        } else {
            no_nodes_failure(error.to_string())
        }
    })?;
    if result.node_names.is_empty() {
        return Err(no_nodes_failure(result.no_nodes_message()));
    }
    Ok(result)
}

pub async fn fetch_sub_within(
    link: &str,
    client: &reqwest::Client,
    timeout: std::time::Duration,
) -> Result<FetchResult, SubFetchFailure> {
    tokio::time::timeout(timeout, fetch_sub_structured(link, client))
        .await
        .unwrap_or_else(|_| {
            Err(SubFetchFailure::new(
                SubFailureKind::Timeout,
                "subscription request timed out",
            ))
        })
}

async fn read_subscription_text(
    link: &str,
    client: &reqwest::Client,
) -> Result<String, SubFetchFailure> {
    if let Some(path) = local_subscription_path(link) {
        return tokio::fs::read_to_string(path).await.map_err(|error| {
            local_failure(format!("local subscription file is unreadable: {error}"))
        });
    }

    let response = client
        .get(link)
        .header(reqwest::header::USER_AGENT, SUBSCRIPTION_USER_AGENT)
        .send()
        .await
        .map_err(reqwest_failure)?;

    let status = response.status();
    if !status.is_success() {
        return Err(SubFetchFailure::http(status_kind(status), status));
    }

    response.text().await.map_err(reqwest_failure)
}

pub(crate) fn parse_subscription_text(_link: &str, text: &str) -> AppResult<FetchResult> {
    if text.trim().is_empty() {
        return Err(AppError::message("Subscription response is empty"));
    }

    let parse_result = if is_uri_subscription(text) {
        parse_uri_subscription(text)?
    } else {
        parse_clash_proxies(text)
            .map_err(|_| AppError::message("Failed to parse subscription YAML"))?
    };

    let total_count = parse_result.total_count;
    let node_names: Vec<String> = parse_result.nodes.iter().map(|(n, _)| n.clone()).collect();
    let outbounds: Vec<serde_json::Value> =
        parse_result.nodes.into_iter().map(|(_, o)| o).collect();

    // 解析错误将由调用方统一处理，此处不再打印

    Ok(FetchResult {
        node_names,
        outbounds,
        parse_errors: parse_result.errors,
        total_count,
        unsupported_count: parse_result.unsupported_count,
        ignored_count: parse_result.ignored_count,
        warnings: parse_result.warnings,
        notes: parse_result.notes,
    })
}

fn local_subscription_path(link: &str) -> Option<&str> {
    if let Some(path) = link.strip_prefix("file://") {
        return Some(path);
    }

    let path = Path::new(link);
    if path.is_absolute() || path.exists() {
        Some(link)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose, Engine as _};

    #[test]
    fn unsupported_uri_diagnostics_survive_format_detection() {
        let body =
            general_purpose::STANDARD.encode("vmess://secret-credentials\nhttps://example.com\n");
        let parsed = parse_subscription_text("content://test", &body).unwrap();
        assert_eq!(parsed.total_count, 2);
        assert_eq!(parsed.unsupported_count, 1);
        assert_eq!(parsed.ignored_count, 1);
        assert!(parsed
            .no_nodes_message()
            .contains("unsupported protocol vmess"));
        assert!(!parsed.no_nodes_message().contains("secret-credentials"));
    }

    #[test]
    fn compatibility_notes_do_not_turn_success_into_warning() {
        let parsed = parse_subscription_text(
            "content://test",
            "hy2://secret@example.com?fastopen=1#HY\nhttps://example.com/news",
        )
        .unwrap();
        assert!(parsed.diagnostic_summary().is_none());
        assert_eq!(parsed.details().len(), 2);
        assert!(parsed.details().iter().any(|s| s.contains("fastopen")));
        let invalid =
            parse_subscription_text("content://test", "hy2://secret@example.com?fastopen=maybe")
                .unwrap();
        assert!(invalid.diagnostic_summary().is_some());
        assert_eq!(invalid.parse_errors.len(), 1);
    }

    #[test]
    fn clash_yaml_with_uri_values_is_not_treated_as_uri_list() {
        let yaml = "proxies:\n  - name: proxy\n    type: ss\n    server: example.com\n    port: 8388\n    cipher: aes-128-gcm\n    password: 'https://password'\n";
        let parsed = parse_subscription_text("content://test", yaml).unwrap();
        assert_eq!(parsed.node_names, vec!["proxy"]);
    }

    #[test]
    #[ignore = "requires MIAO_TEST_SUBSCRIPTION and MIAO_TEST_SING_BOX; reads private input without printing it"]
    fn private_subscription_acceptance() {
        let input =
            std::fs::read_to_string(std::env::var("MIAO_TEST_SUBSCRIPTION").unwrap()).unwrap();
        let parsed = parse_subscription_text("content://acceptance", &input)
            .unwrap_or_else(|_| panic!("Private subscription could not be parsed"));
        assert!(!parsed.node_names.is_empty());
        assert!(parsed.total_count >= parsed.node_names.len());
        assert_eq!(parsed.node_names.len(), parsed.outbounds.len());
        assert_eq!(parsed.unsupported_count, 0);
        assert!(
            parsed.parse_errors.is_empty(),
            "{} private entries failed parsing",
            parsed.parse_errors.len()
        );
        assert!(parsed.diagnostic_summary().is_none());
        eprintln!(
            "Private subscription: {} entries, {} parsed nodes, {} ignored links",
            parsed.total_count,
            parsed.node_names.len(),
            parsed.ignored_count
        );
        let config = serde_json::json!({"outbounds":parsed.outbounds});
        let mut child = std::process::Command::new(std::env::var("MIAO_TEST_SING_BOX").unwrap())
            .args(["check", "-c", "/dev/stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(config.to_string().as_bytes())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "Target core rejected parsed subscription configuration"
        );
    }

    #[tokio::test]
    async fn fetch_sub_rejects_http_error_status() {
        use axum::{http::StatusCode, routing::get, Router};

        let app = Router::new().route(
            "/sub",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let err = fetch_sub(&format!("http://{addr}/sub"), &client)
            .await
            .unwrap_err();
        let message = err.to_string();

        assert!(message.contains("subscription server returned HTTP 500"));
        assert!(message.contains("500"));
    }

    #[tokio::test]
    async fn fetch_sub_sends_miao_user_agent() {
        use axum::{
            http::{header, HeaderMap, StatusCode},
            routing::get,
            Router,
        };

        let app = Router::new().route(
            "/sub",
            get(|headers: HeaderMap| async move {
                if headers
                    .get(header::USER_AGENT)
                    .and_then(|value| value.to_str().ok())
                    != Some(SUBSCRIPTION_USER_AGENT)
                {
                    return (StatusCode::FORBIDDEN, "missing user agent");
                }

                (
                    StatusCode::OK,
                    r#"proxies:
  - name: test-node
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: test-password
"#,
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let result = fetch_sub(&format!("http://{addr}/sub"), &reqwest::Client::new())
            .await
            .unwrap();

        assert_eq!(result.node_names, vec!["test-node".to_string()]);
    }

    #[test]
    fn parse_clash_proxies_extracts_supported_nodes() {
        let yaml = r#"
proxies:
  - name: hy2-node
    type: hysteria2
    server: hy.example.com
    port: 443
    password: pass-hy
    sni: hy.example.com
    obfs: salamander
    obfs-password: obfs-pass
  - name: anytls-node
    type: anytls
    server: any.example.com
    port: 8443
    password: pass-any
    sni: any.example.com
    skip-cert-verify: true
  - name: ss-node
    type: ss
    server: ss.example.com
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: pass-ss
    plugin: obfs
    plugin-opts:
      mode: http
      host: cdn.example.com
  - name: ss-inline-obfs-node
    type: ss
    server: ss-inline.example.com
    port: 8389
    cipher: aes-128-gcm
    password: pass-inline
    plugin: simple-obfs;obfs=http;obfs-host=inline.example.com
  - name: ignored-node
    type: vmess
    server: vmess.example.com
    port: 443
    uuid: 123e4567-e89b-12d3-a456-426614174000
    cipher: auto
"#;

        let result = parse_clash_proxies(yaml).unwrap();

        // 4 valid ss/hy2/anytls nodes + 1 vmess (now supported)
        let names: Vec<String> = result.nodes.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(
            names,
            vec![
                "hy2-node",
                "anytls-node",
                "ss-node",
                "ss-inline-obfs-node",
                "ignored-node",
            ]
        );
        assert_eq!(result.nodes.len(), 5);
        assert!(result.errors.is_empty());

        let outbounds: Vec<serde_json::Value> = result.nodes.into_iter().map(|(_, o)| o).collect();
        assert_eq!(outbounds[0]["type"], "hysteria2");
        assert_eq!(outbounds[0]["tag"], "hy2-node");
        assert_eq!(outbounds[0]["tls"]["server_name"], "hy.example.com");
        assert_eq!(outbounds[0]["obfs"]["type"], "salamander");
        assert_eq!(outbounds[0]["obfs"]["password"], "obfs-pass");
        assert_eq!(outbounds[1]["type"], "anytls");
        assert_eq!(outbounds[1]["tls"]["insecure"], true);
        assert_eq!(outbounds[2]["type"], "shadowsocks");
        assert_eq!(outbounds[2]["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(outbounds[2]["plugin"], "obfs-local");
        assert_eq!(
            outbounds[2]["plugin_opts"],
            "obfs=http;obfs-host=cdn.example.com"
        );
        assert_eq!(outbounds[3]["plugin"], "obfs-local");
        assert_eq!(
            outbounds[3]["plugin_opts"],
            "obfs=http;obfs-host=inline.example.com"
        );
        assert_eq!(outbounds[4]["type"], "vmess");
        assert_eq!(outbounds[4]["security"], "auto");
    }

    #[test]
    fn uri_subscription_parse_preserves_simple_obfs_plugin() {
        let body = general_purpose::STANDARD.encode(
            "ss://YWVzLTEyOC1nY206cGFzcw@example.com:12022/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#%E9%A6%99%E6%B8%AF%2001\n",
        );

        let result = parse_uri_subscription(&body).unwrap();
        let outbound = &result.nodes[0].1;

        assert_eq!(outbound["type"], "shadowsocks");
        assert_eq!(outbound["plugin"], "obfs-local");
        assert_eq!(
            outbound["plugin_opts"],
            "obfs=http;obfs-host=cdn.example.com"
        );
    }

    #[test]
    fn parse_clash_proxies_skips_invalid_nodes_with_errors() {
        let yaml = r#"
proxies:
  - name: valid-node
    type: hysteria2
    server: hy.example.com
    port: 443
    password: pass-hy
  - name: invalid-missing-server
    type: hysteria2
    port: 443
    password: pass-hy
  - name: invalid-zero-port
    type: hysteria2
    server: hy.example.com
    port: 0
    password: pass-hy
"#;

        let result = parse_clash_proxies(yaml).unwrap();

        assert_eq!(result.nodes.len(), 1);
        assert_eq!(result.errors.len(), 2);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("invalid-missing-server")));
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("invalid-zero-port")));
    }

    #[test]
    fn parse_clash_proxies_returns_empty_when_proxies_missing() {
        let yaml = "mixed-port: 7890";

        let result = parse_clash_proxies(yaml).unwrap();

        assert!(result.nodes.is_empty());
        assert!(result.errors.is_empty());
    }

    #[test]
    fn parse_clash_proxies_reports_invalid_yaml() {
        let err = parse_clash_proxies("proxies: [").unwrap_err();

        assert!(err
            .to_string()
            .contains("Failed to parse subscription YAML"));
    }

    #[test]
    fn local_subscription_path_accepts_absolute_and_file_urls() {
        assert_eq!(
            local_subscription_path("/tmp/sub.txt"),
            Some("/tmp/sub.txt")
        );
        assert_eq!(
            local_subscription_path("file:///tmp/sub.txt"),
            Some("/tmp/sub.txt")
        );
        assert_eq!(local_subscription_path("https://example.com/sub"), None);
    }

    #[test]
    fn parse_clash_proxies_preserves_node_order() {
        let yaml = r#"
proxies:
  - name: first
    type: hysteria2
    server: first.example.com
    port: 443
    password: pass
  - name: second
    type: anytls
    server: second.example.com
    port: 8443
    password: pass
  - name: third
    type: ss
    server: third.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
"#;

        let result = parse_clash_proxies(yaml).unwrap();

        let names: Vec<String> = result.nodes.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(names, vec!["first", "second", "third"]);
    }

    #[test]
    fn parse_clash_proxies_handles_duplicate_names() {
        let yaml = r#"
proxies:
  - name: duplicate-name
    type: hysteria2
    server: hy1.example.com
    port: 443
    password: pass1
  - name: duplicate-name
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: pass2
"#;

        let result = parse_clash_proxies(yaml).unwrap();

        // Both nodes should be parsed; config generation will de-duplicate tags later.
        assert_eq!(result.nodes.len(), 2);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn parse_clash_proxies_handles_unicode_in_names() {
        let yaml = r#"
proxies:
  - name: "节点-测试"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: pass
"#;

        let result = parse_clash_proxies(yaml).unwrap();

        assert_eq!(result.nodes.len(), 1);
        assert_eq!(result.nodes[0].0, "节点-测试");
    }

    #[test]
    fn parse_clash_proxies_handles_very_long_node_names() {
        let long_name = "a".repeat(200);
        let yaml = format!(
            r#"
proxies:
  - name: "{}"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: pass
"#,
            long_name
        );

        let result = parse_clash_proxies(&yaml).unwrap();

        assert_eq!(result.nodes.len(), 1);
        assert_eq!(result.nodes[0].0, long_name);
    }

    #[test]
    fn parse_clash_proxies_handles_nodes_without_names() {
        let yaml = r#"
proxies:
  - type: hysteria2
    server: hy1.example.com
    port: 443
    password: pass1
  - name: named-node
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: pass2
"#;

        let result = parse_clash_proxies(yaml).unwrap();

        // First node should be reported with index-based name in error
        assert_eq!(result.nodes.len(), 1);
        assert_eq!(result.errors.len(), 1);
        assert!(result.errors[0].contains("<index 0>"));
    }

    async fn response_server(
        status: axum::http::StatusCode,
        body: &'static str,
    ) -> std::net::SocketAddr {
        use axum::{routing::get, Router};
        let app = Router::new()
            .route("/sub", get(move || async move { (status, body) }))
            .route("/sub/{*rest}", get(move || async move { (status, body) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn http_statuses_map_to_structured_failure_kinds() {
        for (status, kind) in [
            (axum::http::StatusCode::NOT_FOUND, SubFailureKind::LinkGone),
            (axum::http::StatusCode::GONE, SubFailureKind::LinkGone),
            (
                axum::http::StatusCode::UNAUTHORIZED,
                SubFailureKind::AccessDenied,
            ),
            (
                axum::http::StatusCode::FORBIDDEN,
                SubFailureKind::AccessDenied,
            ),
            (
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                SubFailureKind::RateLimited,
            ),
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                SubFailureKind::ProviderError,
            ),
            (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                SubFailureKind::ProviderError,
            ),
        ] {
            let addr = response_server(status, "no").await;
            let error = fetch_sub_structured(
                &format!("http://user:secret@{addr}/sub/private/path?token=secret"),
                &reqwest::Client::new(),
            )
            .await
            .unwrap_err();
            assert_eq!(error.failure.kind, kind, "HTTP {status}");
            assert_eq!(error.failure.http_status, Some(status.as_u16()));
            assert!(!error.diagnostic.contains("secret"));
            assert!(!error.diagnostic.contains("/private/path"));
        }
    }

    #[tokio::test]
    async fn redirect_loop_is_a_provider_error_without_status() {
        use axum::{response::Redirect, routing::get, Router};
        let app = Router::new().route("/sub", get(|| async { Redirect::to("/sub") }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let error = fetch_sub_structured(
            &format!("http://user:secret@{addr}/sub?token=secret"),
            &reqwest::Client::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.failure.kind, SubFailureKind::ProviderError);
        assert_eq!(error.failure.http_status, None);
        assert!(!error.diagnostic.contains("secret"));
    }

    #[tokio::test]
    async fn empty_html_and_json_answers_are_no_nodes() {
        for body in ["", "<html>expired</html>", r#"{"error":"expired"}"#] {
            let addr = response_server(axum::http::StatusCode::OK, body).await;
            let error =
                fetch_sub_structured(&format!("http://{addr}/sub"), &reqwest::Client::new())
                    .await
                    .unwrap_err();
            assert_eq!(error.failure.kind, SubFailureKind::NoNodes, "body {body:?}");
        }
    }

    #[tokio::test]
    async fn refused_and_closed_connections_are_connect_failures_without_secrets() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused_addr = listener.local_addr().unwrap();
        drop(listener);
        let refused = fetch_sub_structured(
            &format!("http://user:secret@{refused_addr}/private?token=secret"),
            &reqwest::Client::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.failure.kind, SubFailureKind::Connect);
        assert!(refused.diagnostic.contains("Connection refused"));
        assert!(!refused.diagnostic.contains("secret"));
        assert!(!refused.diagnostic.contains("/private"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                drop(socket);
            }
        });
        let closed = fetch_sub_structured(&format!("http://{addr}/sub"), &reqwest::Client::new())
            .await
            .unwrap_err();
        assert_eq!(closed.failure.kind, SubFailureKind::Connect);
    }

    #[tokio::test]
    async fn incomplete_answer_within_client_timeout_is_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    drop(socket);
                });
            }
        });
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(300))
            .build()
            .unwrap();
        let error = fetch_sub_structured(&format!("http://{addr}/sub"), &client)
            .await
            .unwrap_err();
        assert_eq!(error.failure.kind, SubFailureKind::Timeout);
    }

    #[test]
    fn lookup_and_certificate_text_recognition_is_isolated() {
        struct Chain {
            text: &'static str,
            source: Option<&'static Chain>,
        }
        impl std::fmt::Debug for Chain {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.text)
            }
        }
        impl std::fmt::Display for Chain {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.text)
            }
        }
        impl std::error::Error for Chain {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source.map(|source| source as _)
            }
        }
        static DNS: Chain = Chain {
            text: "dns error: failed to lookup address information",
            source: None,
        };
        static WRAP: Chain = Chain {
            text: "client error",
            source: Some(&DNS),
        };
        static CERT: Chain = Chain {
            text: "invalid peer certificate: certificate has expired",
            source: None,
        };
        assert!(is_dns_lookup_failure(&WRAP));
        assert!(is_certificate_failure(&CERT));
        assert!(!is_dns_lookup_failure(&CERT));
    }

    #[test]
    fn host_and_log_labels_never_include_userinfo_path_or_query() {
        let link = "https://user:secret@example.com:8443/private/path?token=secret#frag";
        assert_eq!(subscription_host_label(link), "example.com:8443");
        assert_eq!(subscription_log_target(link), "https://example.com:8443");
        assert_eq!(
            subscription_host_label("https://[2001:db8::1]:444/sub?token=secret"),
            "[2001:db8::1]:444"
        );
    }
}
