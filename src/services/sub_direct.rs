//! Subscription downloads that bypass the node: a password-protected loopback inbound whose only
//! rule leads to the core's own `direct` outbound, so the core keeps handling marks and loops.
use std::{
    net::{Ipv4Addr, SocketAddr},
    ops::RangeInclusive,
    sync::{
        atomic::{AtomicUsize, Ordering},
        LazyLock,
    },
    time::Duration,
};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::subscription::{fetch_sub_within, FetchResult, SubFetchFailure};
use crate::{
    error::{AppError, AppResult},
    models::{Config, SubFailureKind, DEFAULT_PORT, DEFAULT_SOCKS_PORT},
    state::AppState,
};

const TAG: &str = "sub-direct-in";
const USER: &str = "miao";
const PORTS: RangeInclusive<u16> = 6264..=6273;
/// Translated by the panel.
pub const NOTE: &str = "Downloaded directly from the provider without the proxy";

fn password() -> Option<&'static str> {
    static PASSWORD: LazyLock<Option<String>> = LazyLock::new(|| crate::auth::random().ok());
    PASSWORD.as_deref()
}

fn rule() -> Value {
    json!({"inbound":[TAG],"action":"route","outbound":"direct"})
}

/// Without SO_REUSEADDR, so that every kind of listener on this port counts as taken.
fn can_bind(port: u16) -> bool {
    tokio::net::TcpSocket::new_v4()
        .and_then(|socket| socket.bind((Ipv4Addr::LOCALHOST, port).into()))
        .is_ok()
}

fn free_port(config: &Config, can_bind: impl Fn(u16) -> bool) -> Option<u16> {
    let configured = config.port.unwrap_or(DEFAULT_PORT);
    let panel = crate::embedding::panel_port(configured).unwrap_or(configured);
    let socks = config.socks_port.unwrap_or(DEFAULT_SOCKS_PORT);
    PORTS
        .filter(|port| *port != panel && *port != socks)
        .find(|port| can_bind(*port))
}

/// Takes the inbound out of a rendered configuration. Its password must not reach the cache.
pub fn remove(value: &mut Value) -> bool {
    let mut removed = false;
    if let Some(inbounds) = value.pointer_mut("/inbounds").and_then(Value::as_array_mut) {
        let before = inbounds.len();
        inbounds.retain(|inbound| inbound["tag"] != TAG);
        removed |= inbounds.len() != before;
    }
    if let Some(rules) = value
        .pointer_mut("/route/rules")
        .and_then(Value::as_array_mut)
    {
        let (before, rule) = (rules.len(), rule());
        rules.retain(|existing| *existing != rule);
        removed |= rules.len() != before;
    }
    removed
}

/// Must run after every other rule is in place: this one has to stay first.
pub fn apply(config: &Config, value: &mut Value) -> AppResult<()> {
    apply_with(config, value, can_bind)
}

fn apply_with(config: &Config, value: &mut Value, can_bind: impl Fn(u16) -> bool) -> AppResult<()> {
    remove(value);
    if !config.sub_direct || !config.proxies_subscriptions() {
        return Ok(());
    }
    // This auxiliary listener must never keep the proxy from starting.
    let Some((port, password)) = free_port(config, can_bind).zip(password()) else {
        tracing::warn!(
            "No free port in 6264-6273; direct subscription downloads are unavailable until the next start"
        );
        return Ok(());
    };
    let missing = || AppError::message("Runtime configuration has no inbounds or route rules");
    value["inbounds"]
        .as_array_mut()
        .ok_or_else(missing)?
        .push(json!({
            "type":"socks", "tag":TAG, "listen":"127.0.0.1", "listen_port":port,
            "users":[{"username":USER, "password":password}]
        }));
    value["route"]["rules"]
        .as_array_mut()
        .ok_or_else(missing)?
        .insert(0, rule());
    Ok(())
}

/// The inbound of one core process. It is stored with that process, because a later render or a
/// rollback may choose another port.
#[derive(Clone)]
pub struct Inbound {
    port: u16,
    password: String,
}

impl Inbound {
    pub fn of(config: &Value) -> Option<Self> {
        if config["route"]["rules"][0] != rule() {
            return None;
        }
        let inbound = config["inbounds"]
            .as_array()?
            .iter()
            .find(|inbound| inbound["tag"] == TAG)?;
        Some(Self {
            port: inbound["listen_port"].as_u64()?.try_into().ok()?,
            password: inbound["users"][0]["password"].as_str()?.into(),
        })
    }

    fn client(&self) -> reqwest::Result<reqwest::Client> {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{}", self.port))?
            .basic_auth(USER, &self.password);
        // `no_proxy` drops environment proxies; the explicit one then applies to every host.
        reqwest::Client::builder()
            .no_proxy()
            .proxy(proxy)
            .pool_max_idle_per_host(0)
            .build()
    }

    async fn login(&self) -> std::io::Result<bool> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        stream.write_all(&[5, 1, 2]).await?;
        let mut answer = [0; 2];
        stream.read_exact(&mut answer).await?;
        if answer != [5, 2] {
            return Ok(false);
        }
        let mut request = vec![1, USER.len() as u8];
        request.extend(USER.as_bytes());
        request.push(self.password.len() as u8);
        request.extend(self.password.as_bytes());
        stream.write_all(&request).await?;
        stream.read_exact(&mut answer).await?;
        Ok(answer[1] == 0)
    }

    async fn answers(&self) -> bool {
        matches!(
            tokio::time::timeout(Duration::from_secs(2), self.login()).await,
            Ok(Ok(true))
        )
    }

    /// `None` when the inbound itself could not be used, so that nothing is known about the
    /// provider.
    pub(super) async fn fetch(
        &self,
        link: &str,
        timeout: Duration,
    ) -> Option<Result<FetchResult, SubFetchFailure>> {
        let client = self.client().ok()?;
        let result = fetch_sub_within(link, &client, timeout).await;
        if let Err(failure) = &result {
            if matches!(
                failure.failure.kind,
                SubFailureKind::Connect | SubFailureKind::Timeout | SubFailureKind::Dns
            ) && !self.answers().await
            {
                return None;
            }
        }
        Some(result)
    }

    #[cfg(test)]
    pub fn for_test(port: u16, password: &str) -> Self {
        Self {
            port,
            password: password.into(),
        }
    }
}

pub(super) fn may_help(kind: SubFailureKind) -> bool {
    matches!(
        kind,
        SubFailureKind::NodeDead
            | SubFailureKind::Connect
            | SubFailureKind::Timeout
            | SubFailureKind::Dns
            | SubFailureKind::AccessDenied
    )
}

/// Requests to switch the setting off that are still waiting or being applied.
#[derive(Default)]
pub struct SwitchingOff(AtomicUsize);

pub struct SwitchingOffGuard<'a>(&'a AtomicUsize);

impl SwitchingOff {
    pub fn hold(&self) -> SwitchingOffGuard<'_> {
        self.0.fetch_add(1, Ordering::SeqCst);
        SwitchingOffGuard(&self.0)
    }
}

impl Drop for SwitchingOffGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The running core's inbound, if the user allows a direct attempt at this moment.
pub(super) async fn allowed(state: &AppState) -> Option<Inbound> {
    let inbound = {
        let mut process = state.sing_process.lock().await;
        let core = process.as_mut()?;
        matches!(core.child.try_wait(), Ok(None)).then(|| core.sub_direct.clone())??
    };
    let config = state.config.read().await;
    (config.sub_direct
        && config.proxies_subscriptions()
        && state.sub_direct_off.0.load(Ordering::SeqCst) == 0)
        .then_some(inbound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProcessListMode, ProxyMode};

    fn rendered() -> Value {
        json!({
            "inbounds":[{"type":"socks","tag":"socks-in","listen_port":1080}],
            "route":{"rules":[{"action":"sniff"},{"protocol":"dns","action":"hijack-dns"}]}
        })
    }

    fn enabled() -> Config {
        Config {
            sub_direct: true,
            ..Default::default()
        }
    }

    #[test]
    fn renders_one_inbound_and_the_first_rule_only_where_requests_use_the_node() {
        for (mode, list, proxied) in [
            (ProxyMode::Global, ProcessListMode::Whitelist, true),
            (ProxyMode::Process, ProcessListMode::Blacklist, true),
            (ProxyMode::Process, ProcessListMode::Whitelist, false),
            (ProxyMode::Pool, ProcessListMode::Blacklist, false),
        ] {
            for sub_direct in [true, false] {
                let mut config = Config {
                    mode,
                    sub_direct,
                    ..Default::default()
                };
                config.tun_process.mode = list;
                let mut value = rendered();
                for _ in 0..2 {
                    apply_with(&config, &mut value, |_| true).unwrap();
                }
                if !proxied || !sub_direct {
                    assert_eq!(value, rendered());
                    assert!(Inbound::of(&value).is_none());
                    continue;
                }
                let password = password().unwrap();
                assert!(password.len() >= 32);
                assert_eq!(value["inbounds"].as_array().unwrap().len(), 2);
                assert_eq!(
                    value["inbounds"][1],
                    json!({
                        "type":"socks", "tag":"sub-direct-in", "listen":"127.0.0.1",
                        "listen_port":6264, "users":[{"username":"miao","password":password}]
                    })
                );
                let rules = value["route"]["rules"].as_array().unwrap();
                assert_eq!(rules.len(), 3);
                assert_eq!(
                    rules[0],
                    json!({"inbound":["sub-direct-in"],"action":"route","outbound":"direct"})
                );
                let inbound = Inbound::of(&value).unwrap();
                assert_eq!((inbound.port, inbound.password.as_str()), (6264, password));

                config.sub_direct = false;
                apply_with(&config, &mut value, |_| true).unwrap();
                assert_eq!(value, rendered());
            }
        }
    }

    #[test]
    fn leaves_configurations_without_inbounds_or_rules_alone_when_off() {
        let mut value = json!({"outbounds":[]});
        apply(&Config::default(), &mut value).unwrap();
        assert_eq!(value, json!({"outbounds":[]}));
        assert!(Inbound::of(&value).is_none());
    }

    #[test]
    fn takes_the_first_free_port_and_starts_without_the_inbound_when_none_is_left() {
        let config = enabled();
        assert_eq!(free_port(&config, |_| true), Some(6264));
        assert_eq!(free_port(&config, |port| port != 6264), Some(6265));
        assert_eq!(free_port(&config, |port| port == 6273), Some(6273));
        assert_eq!(free_port(&config, |_| false), None);

        let mut value = rendered();
        apply_with(&config, &mut value, |_| true).unwrap();
        apply_with(&config, &mut value, |_| false).unwrap();
        assert_eq!(value, rendered());
    }

    #[test]
    fn rendering_beside_the_old_core_moves_on_while_its_own_inbound_stays_known() {
        let config = enabled();
        let mut value = rendered();
        apply_with(&config, &mut value, |_| true).unwrap();
        let running = Inbound::of(&value).unwrap();
        apply_with(&config, &mut value, |port| port != running.port).unwrap();
        assert_eq!(Inbound::of(&value).unwrap().port, 6265);
        assert_eq!(running.port, 6264);
        // Once the old core is gone, the next render may take its port again.
        apply_with(&config, &mut value, |_| true).unwrap();
        assert_eq!(Inbound::of(&value).unwrap().port, 6264);
    }

    #[test]
    fn never_takes_the_panel_or_socks_port() {
        let config = Config {
            port: Some(6264),
            socks_port: Some(6265),
            ..enabled()
        };
        assert_eq!(free_port(&config, |_| true), Some(6266));
    }

    #[test]
    fn a_listener_on_any_address_makes_the_port_taken() {
        for address in ["127.0.0.1:0", "0.0.0.0:0"] {
            let listener = std::net::TcpListener::bind(address).unwrap();
            assert!(!can_bind(listener.local_addr().unwrap().port()));
        }
    }

    #[test]
    fn only_failures_of_the_path_or_a_refusal_lead_to_a_direct_attempt() {
        use SubFailureKind::*;
        for (kind, expected) in [
            (NodeDead, true),
            (Connect, true),
            (Timeout, true),
            (Dns, true),
            (AccessDenied, true),
            (NoNetwork, false),
            (Certificate, false),
            (RateLimited, false),
            (ProviderError, false),
            (LinkGone, false),
            (NoNodes, false),
            (Local, false),
            (Unknown, false),
        ] {
            assert_eq!(may_help(kind), expected, "{kind:?}");
        }
    }
}
