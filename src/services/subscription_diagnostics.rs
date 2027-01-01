use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::models::{SubFailure, SubFailureKind};
use crate::services::failover::{
    fetch_selector, probe_node, ProbeVerdict, Timings as FailoverTimings, CONTROLLER_BASE,
};
use crate::services::subscription::{SubFetchFailure, DIRECT_REACHABILITY_HOST};

#[derive(Clone, Debug)]
pub(crate) struct RefreshDiagnosisTimings {
    pub fetch_timeout: Duration,
    pub early_proxy_check: Duration,
    pub probe_timeout: Duration,
    pub controller_timeout: Duration,
    pub direct_tcp_timeout: Duration,
}

impl Default for RefreshDiagnosisTimings {
    fn default() -> Self {
        Self {
            fetch_timeout: Duration::from_secs(30),
            early_proxy_check: Duration::from_secs(5),
            probe_timeout: Duration::from_secs(5),
            controller_timeout: Duration::from_secs(2),
            direct_tcp_timeout: Duration::from_secs(3),
        }
    }
}

impl RefreshDiagnosisTimings {
    fn failover(&self) -> FailoverTimings {
        FailoverTimings {
            probe_timeout: self.probe_timeout,
            controller_timeout: self.controller_timeout,
            ..FailoverTimings::default()
        }
    }
}

pub(crate) type DirectCheck =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

fn io_error_means_no_network(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
    ) || matches!(error.raw_os_error(), Some(101 | 113))
}

async fn tcp_connect_works(address: String, timeout: Duration) -> bool {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(address)).await {
        Err(_) => false,
        Ok(Err(error)) => !io_error_means_no_network(&error),
        Ok(Ok(_)) => true,
    }
}

pub(crate) fn tcp_direct_check(timeout: Duration) -> DirectCheck {
    Arc::new(move || {
        let address = format!("{DIRECT_REACHABILITY_HOST}:443");
        Box::pin(async move { tcp_connect_works(address, timeout).await })
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NetworkDiagnosis {
    NodeAlive { node: String },
    NodeDead { node: String },
    NoNetwork,
    DirectNetwork { working: bool },
    Inconclusive,
}

impl NetworkDiagnosis {
    fn decisive_for_proxy(&self) -> bool {
        matches!(self, Self::NodeDead { .. } | Self::NoNetwork)
    }
}

pub(crate) fn combine_proxy_probe(
    node: &ProbeVerdict,
    direct: &ProbeVerdict,
    node_name: &str,
) -> NetworkDiagnosis {
    match node {
        ProbeVerdict::Alive { .. } => NetworkDiagnosis::NodeAlive {
            node: node_name.to_string(),
        },
        ProbeVerdict::Dead => match direct {
            ProbeVerdict::Alive { .. } => NetworkDiagnosis::NodeDead {
                node: node_name.to_string(),
            },
            ProbeVerdict::Dead => NetworkDiagnosis::NoNetwork,
            ProbeVerdict::Inconclusive => NetworkDiagnosis::Inconclusive,
        },
        ProbeVerdict::Inconclusive => NetworkDiagnosis::Inconclusive,
    }
}

async fn probe_direct_delay(
    client: &reqwest::Client,
    base: &str,
    timings: &FailoverTimings,
) -> ProbeVerdict {
    // Clash silently replaces HTTP test URLs with gstatic. This IP has a valid
    // HTTPS certificate and any HTTP status is enough to prove reachability.
    let endpoint = format!(
        "{base}/proxies/direct/delay?timeout={}&url=https://{}/",
        timings.probe_timeout.as_millis(),
        DIRECT_REACHABILITY_HOST
    );
    let response = match client
        .get(endpoint)
        .timeout(timings.probe_timeout + timings.controller_timeout)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return ProbeVerdict::Inconclusive,
    };
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return ProbeVerdict::Inconclusive;
    }
    if !response.status().is_success() {
        return ProbeVerdict::Dead;
    }
    match response.json::<Value>().await {
        Ok(value) if value.get("delay").and_then(Value::as_u64).is_some() => {
            ProbeVerdict::Alive { delay_ms: 0 }
        }
        _ => ProbeVerdict::Inconclusive,
    }
}

pub(crate) async fn probe_proxy_network(
    client: &reqwest::Client,
    base: &str,
    timings: &FailoverTimings,
) -> NetworkDiagnosis {
    let Some(selector) = fetch_selector(client, base, timings).await else {
        return NetworkDiagnosis::Inconclusive;
    };
    let node = selector.now;
    let (node_probe, direct_probe) = tokio::join!(
        probe_node(client, base, &node, timings, true),
        probe_direct_delay(client, base, timings)
    );
    combine_proxy_probe(&node_probe, &direct_probe, &node)
}

pub(crate) struct RefreshDiagnoser {
    through_proxy: bool,
    client: reqwest::Client,
    base: String,
    timings: RefreshDiagnosisTimings,
    direct_check: DirectCheck,
    diagnosis: watch::Sender<Option<NetworkDiagnosis>>,
    diagnosis_task: std::sync::Mutex<Option<AbortHandle>>,
    decisive: watch::Sender<bool>,
}

impl RefreshDiagnoser {
    pub(crate) fn new(
        through_proxy: bool,
        client: reqwest::Client,
        timings: RefreshDiagnosisTimings,
    ) -> Arc<Self> {
        let direct_check = tcp_direct_check(timings.direct_tcp_timeout);
        Self::with_base(
            through_proxy,
            client,
            CONTROLLER_BASE.to_string(),
            timings,
            direct_check,
        )
    }

    pub(crate) fn with_base(
        through_proxy: bool,
        client: reqwest::Client,
        base: String,
        timings: RefreshDiagnosisTimings,
        direct_check: DirectCheck,
    ) -> Arc<Self> {
        let (decisive, _) = watch::channel(false);
        let (diagnosis, _) = watch::channel(None);
        Arc::new(Self {
            through_proxy,
            client,
            base,
            timings,
            direct_check,
            diagnosis,
            diagnosis_task: std::sync::Mutex::new(None),
            decisive,
        })
    }

    pub(crate) fn through_proxy(&self) -> bool {
        self.through_proxy
    }

    pub(crate) fn timings(&self) -> &RefreshDiagnosisTimings {
        &self.timings
    }

    pub(crate) fn decisive_receiver(&self) -> watch::Receiver<bool> {
        self.decisive.subscribe()
    }

    fn diagnosis_limit(&self) -> Duration {
        let reserve = Duration::from_millis(500);
        if self.through_proxy {
            self.timings.probe_timeout + self.timings.controller_timeout * 2 + reserve
        } else {
            self.timings.direct_tcp_timeout + reserve
        }
    }

    fn start_diagnosis(&self) {
        if self.diagnosis.borrow().is_some() {
            return;
        }
        let mut task = self
            .diagnosis_task
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if task.is_some() || self.diagnosis.borrow().is_some() {
            return;
        }

        let through_proxy = self.through_proxy;
        let client = self.client.clone();
        let base = self.base.clone();
        let timings = self.timings.failover();
        let direct_check = self.direct_check.clone();
        let limit = self.diagnosis_limit();
        let diagnosis = self.diagnosis.clone();
        let decisive = self.decisive.clone();
        let handle = tokio::spawn(async move {
            use futures::FutureExt;

            let work = async move {
                if through_proxy {
                    probe_proxy_network(&client, &base, &timings).await
                } else {
                    NetworkDiagnosis::DirectNetwork {
                        working: direct_check().await,
                    }
                }
            };
            let result = match tokio::time::timeout(
                limit,
                std::panic::AssertUnwindSafe(work).catch_unwind(),
            )
            .await
            {
                Ok(Ok(result)) => result,
                Ok(Err(_)) | Err(_) => NetworkDiagnosis::Inconclusive,
            };
            let decisive_result = through_proxy && result.decisive_for_proxy();
            diagnosis.send_replace(Some(result));
            if decisive_result {
                decisive.send_replace(true);
            }
        });
        *task = Some(handle.abort_handle());
    }

    async fn diagnose(&self) -> NetworkDiagnosis {
        if let Some(result) = self.diagnosis.borrow().clone() {
            return result;
        }
        self.start_diagnosis();
        let mut receiver = self.diagnosis.subscribe();
        loop {
            if let Some(result) = receiver.borrow_and_update().clone() {
                return result;
            }
            if receiver.changed().await.is_err() {
                return NetworkDiagnosis::Inconclusive;
            }
        }
    }

    pub(crate) async fn early_failure(&self) -> Option<SubFailure> {
        if !self.through_proxy {
            return None;
        }
        match self.diagnose().await {
            NetworkDiagnosis::NodeDead { node } => {
                let mut failure = SubFailure::new(SubFailureKind::NodeDead);
                failure.node = Some(node);
                Some(failure)
            }
            NetworkDiagnosis::NoNetwork => Some(SubFailure::new(SubFailureKind::NoNetwork)),
            _ => None,
        }
    }

    pub(crate) async fn apply_to(&self, mut failure: SubFetchFailure) -> SubFetchFailure {
        if !matches!(
            failure.failure.kind,
            SubFailureKind::Dns | SubFailureKind::Connect | SubFailureKind::Timeout
        ) {
            return failure;
        }
        if !self.through_proxy
            && failure.failure.kind == SubFailureKind::Connect
            && !failure.network_unreachable
        {
            return failure;
        }

        match self.diagnose().await {
            NetworkDiagnosis::NodeAlive { node } if self.through_proxy => {
                failure.failure.node = Some(node);
            }
            NetworkDiagnosis::NodeDead { node } if self.through_proxy => {
                failure.failure.kind = SubFailureKind::NodeDead;
                failure.failure.node = Some(node);
            }
            NetworkDiagnosis::NoNetwork if self.through_proxy => {
                failure.failure.kind = SubFailureKind::NoNetwork;
                failure.failure.node = None;
            }
            NetworkDiagnosis::DirectNetwork { working: false } if !self.through_proxy => {
                failure.failure.kind = SubFailureKind::NoNetwork;
            }
            _ => {}
        }
        failure
    }
}

impl Drop for RefreshDiagnoser {
    fn drop(&mut self) {
        let task = self
            .diagnosis_task
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::{Path, Query, State},
        http::StatusCode,
        response::Json,
        routing::get,
        Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn proxy_diagnosis_table_is_conservative() {
        let alive = ProbeVerdict::Alive { delay_ms: 1 };
        let dead = ProbeVerdict::Dead;
        let inconclusive = ProbeVerdict::Inconclusive;

        assert_eq!(
            combine_proxy_probe(&alive, &dead, "node-a"),
            NetworkDiagnosis::NodeAlive {
                node: "node-a".into()
            }
        );
        assert_eq!(
            combine_proxy_probe(&dead, &alive, "node-a"),
            NetworkDiagnosis::NodeDead {
                node: "node-a".into()
            }
        );
        assert_eq!(
            combine_proxy_probe(&dead, &dead, "node-a"),
            NetworkDiagnosis::NoNetwork
        );
        for (node, direct) in [
            (&dead, &inconclusive),
            (&inconclusive, &alive),
            (&inconclusive, &dead),
            (&inconclusive, &inconclusive),
        ] {
            assert_eq!(
                combine_proxy_probe(node, direct, "node-a"),
                NetworkDiagnosis::Inconclusive
            );
        }
    }

    #[derive(Clone)]
    struct FakeClash {
        node_alive: bool,
        direct_alive: bool,
        selector_requests: Arc<AtomicUsize>,
    }

    async fn fake_selector(State(fake): State<FakeClash>) -> Json<Value> {
        fake.selector_requests.fetch_add(1, Ordering::SeqCst);
        Json(serde_json::json!({"now":"node-a","all":["node-a"]}))
    }

    async fn fake_delay(
        State(fake): State<FakeClash>,
        Path(tag): Path<String>,
        Query(query): Query<std::collections::HashMap<String, String>>,
    ) -> (StatusCode, Json<Value>) {
        assert!(query["url"].starts_with("https://"));
        let alive = if tag == "direct" {
            assert_eq!(query["url"], "https://223.5.5.5/");
            fake.direct_alive
        } else {
            fake.node_alive
        };
        if alive {
            (StatusCode::OK, Json(serde_json::json!({"delay":43})))
        } else {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"message":"Timeout"})),
            )
        }
    }

    async fn fake_clash_api(node_alive: bool, direct_alive: bool) -> (String, Arc<AtomicUsize>) {
        let selector_requests = Arc::new(AtomicUsize::new(0));
        let fake = FakeClash {
            node_alive,
            direct_alive,
            selector_requests: selector_requests.clone(),
        };
        let app = Router::new()
            .route("/proxies/proxy", get(fake_selector))
            .route("/proxies/{tag}/delay", get(fake_delay))
            .with_state(fake);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), selector_requests)
    }

    fn test_timings() -> RefreshDiagnosisTimings {
        RefreshDiagnosisTimings {
            fetch_timeout: Duration::from_secs(2),
            early_proxy_check: Duration::ZERO,
            probe_timeout: Duration::from_millis(200),
            controller_timeout: Duration::from_secs(1),
            direct_tcp_timeout: Duration::from_millis(200),
        }
    }

    fn unused_direct_check() -> DirectCheck {
        Arc::new(|| Box::pin(std::future::ready(true)))
    }

    #[tokio::test]
    async fn fake_clash_distinguishes_dead_node_no_network_and_inconclusive() {
        let client = reqwest::Client::new();
        let timings = test_timings().failover();

        let (base, _) = fake_clash_api(false, true).await;
        assert_eq!(
            probe_proxy_network(&client, &base, &timings).await,
            NetworkDiagnosis::NodeDead {
                node: "node-a".into()
            }
        );

        let (base, _) = fake_clash_api(false, false).await;
        assert_eq!(
            probe_proxy_network(&client, &base, &timings).await,
            NetworkDiagnosis::NoNetwork
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, Router::new()).await.unwrap();
        });
        assert_eq!(
            probe_proxy_network(&client, &format!("http://{address}"), &timings).await,
            NetworkDiagnosis::Inconclusive
        );
    }

    #[tokio::test]
    async fn diagnosis_is_shared_and_node_name_is_attached_only_when_alive() {
        let (base, selector_requests) = fake_clash_api(true, false).await;
        let diagnoser = RefreshDiagnoser::with_base(
            true,
            reqwest::Client::new(),
            base,
            test_timings(),
            unused_direct_check(),
        );
        let failure = || SubFetchFailure::new(SubFailureKind::Connect, "connect failed");

        let first = diagnoser.apply_to(failure()).await;
        let second = diagnoser.apply_to(failure()).await;

        assert_eq!(first.failure.kind, SubFailureKind::Connect);
        assert_eq!(first.failure.node.as_deref(), Some("node-a"));
        assert_eq!(second.failure.node.as_deref(), Some("node-a"));
        assert_eq!(selector_requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn direct_check_only_turns_timeout_into_no_network_when_it_fails() {
        for (working, expected) in [
            (false, SubFailureKind::NoNetwork),
            (true, SubFailureKind::Timeout),
        ] {
            let diagnoser = RefreshDiagnoser::with_base(
                false,
                reqwest::Client::new(),
                "http://127.0.0.1:1".into(),
                test_timings(),
                Arc::new(move || Box::pin(std::future::ready(working))),
            );
            let failure = diagnoser
                .apply_to(SubFetchFailure::new(SubFailureKind::Timeout, "timeout"))
                .await;
            assert_eq!(failure.failure.kind, expected);
        }
    }

    #[test]
    fn only_timeout_and_unreachable_io_errors_mean_no_network() {
        assert!(io_error_means_no_network(&std::io::Error::from(
            std::io::ErrorKind::TimedOut
        )));
        assert!(!io_error_means_no_network(&std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused
        )));
        assert!(!io_error_means_no_network(&std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        )));
    }

    #[tokio::test]
    async fn panicking_diagnosis_counts_as_inconclusive() {
        let direct_check: DirectCheck = Arc::new(|| panic!("injected diagnosis panic"));
        let diagnoser = RefreshDiagnoser::with_base(
            false,
            reqwest::Client::new(),
            "http://127.0.0.1:1".into(),
            test_timings(),
            direct_check,
        );

        let failure = tokio::time::timeout(
            Duration::from_secs(2),
            diagnoser.apply_to(SubFetchFailure::new(SubFailureKind::Timeout, "timeout")),
        )
        .await
        .expect("panicking diagnosis must not hang");
        assert_eq!(failure.failure.kind, SubFailureKind::Timeout);
    }

    #[tokio::test]
    async fn dropping_the_refresh_aborts_a_running_diagnosis() {
        struct DropSignal(watch::Sender<bool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.send_replace(true);
            }
        }

        let (started, mut started_rx) = tokio::sync::watch::channel(false);
        let (dropped, mut dropped_rx) = tokio::sync::watch::channel(false);
        let direct_check: DirectCheck = Arc::new(move || {
            started.send_replace(true);
            let dropped = dropped.clone();
            Box::pin(async move {
                let _drop_signal = DropSignal(dropped);
                std::future::pending::<bool>().await
            })
        });
        let timings = RefreshDiagnosisTimings {
            direct_tcp_timeout: Duration::from_secs(30),
            ..test_timings()
        };
        let diagnoser = RefreshDiagnoser::with_base(
            false,
            reqwest::Client::new(),
            "http://127.0.0.1:1".into(),
            timings,
            direct_check,
        );
        let waiting = tokio::spawn({
            let diagnoser = diagnoser.clone();
            async move {
                diagnoser
                    .apply_to(SubFetchFailure::new(SubFailureKind::Timeout, "timeout"))
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), started_rx.changed())
            .await
            .expect("diagnosis must start")
            .unwrap();

        waiting.abort();
        let _ = waiting.await;
        drop(diagnoser);

        tokio::time::timeout(Duration::from_secs(2), dropped_rx.changed())
            .await
            .expect("dropping the refresh must abort the diagnosis")
            .unwrap();
    }

    #[tokio::test]
    async fn closed_local_port_counts_as_a_network_answer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        assert!(tcp_connect_works(address.to_string(), Duration::from_secs(1)).await);
    }
}
