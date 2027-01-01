use nix::libc;
use serde::Serialize;
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tracing::{info, warn};

use super::{failover::CONTROLLER_BASE, routing::RuntimePhase, singbox};
use crate::responses::HandlerResult;
use crate::state::AppState;

#[derive(Clone, Copy)]
struct Timings {
    timeout: Duration,
    healthy: Duration,
    retry: Duration,
    threshold: Duration,
    grace: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            healthy: Duration::from_secs(5),
            retry: Duration::from_secs(2),
            threshold: Duration::from_secs(30),
            grace: Duration::from_secs(5),
        }
    }
}

// Unlike Instant on Linux, this includes time spent suspended.
pub(crate) fn now() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0 {
        return Duration::ZERO;
    }
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Target {
    pid: u32,
    started_at: Instant,
}

fn target(state: &AppState, child: Option<(u32, Instant)>) -> Option<Target> {
    let (pid, started_at) = child?;
    let phase = state
        .runtime_status
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .phase;
    (phase == RuntimePhase::Ready
        && !state.initializing.load(Ordering::SeqCst)
        && !state.shutting_down.load(Ordering::SeqCst))
    .then_some(Target { pid, started_at })
}

struct Series {
    target: Target,
    first: Duration,
    failures: u32,
    unresponsive: bool,
    valid_until: Duration,
}

#[derive(Default)]
pub struct Watch {
    series: Option<Series>,
    timings: Timings,
    pub(crate) restarts: Restarts,
}

pub(crate) fn lock(state: &AppState) -> std::sync::MutexGuard<'_, Watch> {
    state.core_watch.lock().unwrap_or_else(|e| e.into_inner())
}

const WINDOW: Duration = Duration::from_secs(3600);
const LIMIT: usize = 3;

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RestartStatus {
    Restarting,
    Waiting { next_attempt_secs: u64 },
    Limited,
    Recovered { count: u32, last_restart_secs: u64 },
}

#[derive(Default)]
pub(crate) struct Restarts {
    attempts: Vec<Duration>,
    next: Duration,
    active: bool,
    button: Option<oneshot::Sender<HandlerResult>>,
    successes: u32,
    last_success: Option<Duration>,
}

impl Restarts {
    fn limited(&self, at: Duration) -> bool {
        self.attempts.len() == LIMIT && at <= self.attempts[0] + WINDOW
    }

    pub(crate) fn due(&self, at: Duration) -> bool {
        !self.active && !self.limited(at) && at >= self.next
    }

    pub(crate) fn begin(&mut self, at: Duration, pid: u32) -> bool {
        if !self.due(at) {
            return false;
        }
        self.attempts.retain(|start| at <= *start + WINDOW);
        self.attempts.push(at);
        self.active = true;
        let attempt = self.attempts.len();
        warn!(
            pid,
            attempt, "Automatically restarting unresponsive sing-box"
        );
        if attempt == LIMIT {
            warn!("Automatic restart limit reached for unresponsive sing-box");
        }
        true
    }

    pub(crate) fn join(&mut self) -> Option<oneshot::Receiver<HandlerResult>> {
        if !self.active || self.button.is_some() {
            return None;
        }
        let (send, receive) = oneshot::channel();
        self.button = Some(send);
        Some(receive)
    }

    pub(crate) fn finish(&mut self, at: Duration, result: HandlerResult) {
        self.active = false;
        // The rolling window counts starts. The pause only begins when work ends.
        self.next = at + Duration::from_secs(if self.attempts.len() == 1 { 60 } else { 300 });
        let button = self.button.take();
        if result.is_ok() {
            if button.is_some() {
                *self = Self::default();
            } else {
                self.successes = self.successes.saturating_add(1);
                self.last_success = Some(at);
            }
        }
        if let Some(button) = button {
            let _ = button.send(result);
        }
    }

    pub(crate) fn status(
        &self,
        at: Duration,
        running: bool,
        hung: bool,
        enabled: bool,
    ) -> Option<RestartStatus> {
        if self.active {
            return Some(RestartStatus::Restarting);
        }
        if hung {
            return enabled.then(|| {
                if self.limited(at) {
                    RestartStatus::Limited
                } else if at < self.next {
                    RestartStatus::Waiting {
                        next_attempt_secs: (self.next - at).as_secs_f64().ceil() as u64,
                    }
                } else {
                    RestartStatus::Restarting
                }
            });
        }
        let elapsed = at.saturating_sub(self.last_success?).as_secs();
        (running && elapsed < 24 * 3600).then_some(RestartStatus::Recovered {
            count: self.successes,
            last_restart_secs: elapsed,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    None,
    Unresponsive,
    Answered,
}

impl Watch {
    fn begin(&mut self, current: Option<Target>, at: Duration) {
        if let Some(series) = &mut self.series {
            if Some(series.target) != current || at > series.valid_until {
                self.series = None;
            } else {
                series.valid_until = at + self.timings.timeout + self.timings.grace;
            }
        }
    }

    fn finish(
        &mut self,
        probed: Target,
        current: Option<Target>,
        start: Duration,
        end: Duration,
        answered: bool,
    ) -> Change {
        if current != Some(probed) || end > start + self.timings.timeout + self.timings.grace {
            self.series = None;
            return Change::None;
        }
        if answered {
            return if self.series.take().is_some_and(|s| s.unresponsive) {
                Change::Answered
            } else {
                Change::None
            };
        }

        let series = self.series.get_or_insert(Series {
            target: probed,
            first: start,
            failures: 0,
            unresponsive: false,
            valid_until: end,
        });
        series.valid_until = end + self.timings.retry + self.timings.grace;
        series.failures = series.failures.saturating_add(1);
        if !series.unresponsive
            && series.failures >= 3
            && end >= series.first + self.timings.threshold
        {
            series.unresponsive = true;
            return Change::Unresponsive;
        }
        Change::None
    }

    fn elapsed(&self, current: Target, at: Duration) -> Option<u64> {
        let series = self.series.as_ref()?;
        (series.target == current && series.unresponsive && at <= series.valid_until)
            .then(|| at.saturating_sub(series.first).as_secs())
    }
}

pub fn unresponsive_secs(state: &AppState, pid: u32, started_at: Instant) -> Option<u64> {
    let current = target(state, Some((pid, started_at)))?;
    lock(state).elapsed(current, now())
}

pub(crate) async fn while_responsive<T>(
    state: &AppState,
    request: impl std::future::Future<Output = T>,
) -> Option<T> {
    // Subscribe first so a verdict between the check and the request cannot be missed.
    let hung = state.core_unresponsive.notified();
    if let Some((pid, started_at)) = singbox::running_child(state).await {
        if unresponsive_secs(state, pid, started_at).is_some() {
            return None;
        }
    }
    tokio::select! {
        biased;
        _ = hung => None,
        result = request => Some(result),
    }
}

pub fn redirect_policy(base: &str) -> reqwest::redirect::Policy {
    let version = format!("{base}/version");
    reqwest::redirect::Policy::custom(move |attempt| {
        // A redirect is already an answer from the controller.
        if attempt
            .previous()
            .first()
            .is_some_and(|url| url.as_str() == version)
        {
            attempt.stop()
        } else {
            reqwest::redirect::Policy::default().redirect(attempt)
        }
    })
}

async fn probe(client: &reqwest::Client, base: &str, timeout: Duration) -> bool {
    client
        .get(format!("{base}/version"))
        .timeout(timeout)
        .send()
        .await
        .is_ok()
}

fn report(state: &AppState, probed: Target, change: Change) {
    match change {
        Change::Unresponsive => {
            state.core_unresponsive.notify_waiters();
            warn!(pid = probed.pid, "sing-box is not responding");
        }
        Change::Answered => info!(pid = probed.pid, "sing-box is responding again"),
        Change::None => {}
    }
}

pub async fn run(state: Arc<AppState>) {
    let watch = || lock(&state);
    let timings = watch().timings;
    loop {
        let current = target(&state, singbox::running_child(&state).await);
        let start = now();
        watch().begin(current, start);
        if state.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let Some(probed) = current else {
            tokio::time::sleep(timings.healthy).await;
            continue;
        };

        let answered = probe(&state.http_client, CONTROLLER_BASE, timings.timeout).await;
        let current = target(&state, singbox::running_child(&state).await);
        let change = watch().finish(probed, current, start, now(), answered);
        report(&state, probed, change);
        tokio::time::sleep(if answered {
            timings.healthy
        } else {
            timings.retry
        })
        .await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::handlers::service::get_status;
    use crate::models::{Config, NodeHealthState};
    use crate::services::routing;
    use crate::test_support::{app_state, fake_core};
    use axum::extract::State;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    fn secs(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn child() -> Target {
        Target {
            pid: 42,
            started_at: Instant::now(),
        }
    }

    #[test]
    fn repeated_hangs_wait_from_completion_and_release_one_slot_at_a_time() {
        use RestartStatus::*;
        let mut restarts = Restarts::default();
        let started = || Ok(crate::responses::success_no_data("started"));
        assert_eq!(restarts.status(secs(0), true, false, true), None);
        assert_eq!(restarts.status(secs(0), true, true, true), Some(Restarting));
        assert!(restarts.begin(secs(0), 1));
        assert!(!restarts.begin(secs(1), 1));
        assert_eq!(
            restarts.status(secs(2), false, false, true),
            Some(Restarting)
        );
        restarts.finish(secs(10), started());
        assert_eq!(
            restarts.status(secs(12), true, false, true),
            Some(Recovered {
                count: 1,
                last_restart_secs: 2,
            })
        );
        assert!(!restarts.begin(secs(69), 2));
        assert!(restarts.begin(secs(70), 2));
        restarts.finish(secs(75), started());
        assert_eq!(
            restarts.status(secs(135), true, true, true),
            Some(Waiting {
                next_attempt_secs: 240,
            })
        );
        assert!(!restarts.begin(secs(374), 3));
        assert!(restarts.begin(secs(375), 3));
        restarts.finish(secs(380), started());
        assert_eq!(restarts.status(secs(700), true, true, true), Some(Limited));
        assert!(!restarts.begin(secs(3600), 4));
        assert!(restarts.begin(secs(3601), 4));
        restarts.finish(secs(3610), started());
        assert!(!restarts.begin(secs(3909), 5));
        assert!(restarts.begin(secs(3910), 5));
        restarts.finish(secs(3920), started());
        assert_eq!(
            restarts.status(secs(3921), true, false, true),
            Some(Recovered {
                count: 5,
                last_restart_secs: 1,
            })
        );
        assert_eq!(restarts.status(secs(3920 + 86400), true, false, true), None);
    }

    #[test]
    fn preflight_failures_spend_the_same_budget_without_claiming_recovery() {
        let mut restarts = Restarts::default();
        for start in [0, 61, 3500] {
            assert!(restarts.begin(secs(start), 1));
            restarts.finish(
                secs(start + 1),
                Err(crate::responses::status_error(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "bad config",
                )),
            );
            assert_eq!(restarts.status(secs(start + 2), true, false, true), None);
        }
        assert!(!restarts.begin(secs(3601), 1));
        assert!(restarts.begin(secs(3801), 1));
    }

    fn result(watch: &mut Watch, core: Target, start: u64, end: u64, answered: bool) -> Change {
        watch.begin(Some(core), secs(start));
        watch.finish(core, Some(core), secs(start), secs(end), answered)
    }

    pub(crate) fn simulate_hang(state: &AppState, process: Option<(u32, Instant)>) -> u64 {
        let core = target(state, process).expect("ready child");
        let mut watch = state.core_watch.lock().unwrap();
        let at = now().as_secs().saturating_sub(34);
        for start in [at, at + 12, at + 24] {
            report(
                state,
                core,
                result(&mut watch, core, start, start + 10, false),
            );
        }
        at
    }

    pub(crate) fn simulate_answer(state: &AppState, child: (u32, Instant)) {
        let core = target(state, Some(child)).expect("ready child");
        let at = now().as_secs();
        assert_eq!(
            result(&mut lock(state), core, at, at, true),
            Change::Answered
        );
    }

    #[test]
    fn requires_three_failures_and_thirty_seconds_and_reports_each_transition_once() {
        let core = child();
        let mut watch = Watch::default();
        assert_eq!(result(&mut watch, core, 0, 14, false), Change::None);
        assert_eq!(result(&mut watch, core, 16, 30, false), Change::None);
        assert_eq!(watch.elapsed(core, secs(30)), None);
        assert_eq!(
            result(&mut watch, core, 32, 42, false),
            Change::Unresponsive
        );
        assert_eq!(result(&mut watch, core, 44, 54, false), Change::None);
        assert_eq!(watch.elapsed(core, secs(55)), Some(55));
        assert_eq!(result(&mut watch, core, 56, 65, true), Change::Answered);
        assert_eq!(watch.elapsed(core, secs(65)), None);
        for start in (70..140).step_by(14) {
            assert_eq!(
                result(&mut watch, core, start, start + 9, true),
                Change::None
            );
            assert!(watch.series.is_none());
        }
    }

    #[test]
    fn immediate_refusals_still_take_thirty_seconds() {
        let core = child();
        let mut watch = Watch::default();
        for at in (0..30).step_by(2) {
            assert_eq!(result(&mut watch, core, at, at, false), Change::None);
            assert_eq!(watch.elapsed(core, secs(at)), None);
        }
        assert_eq!(
            result(&mut watch, core, 30, 30, false),
            Change::Unresponsive
        );
        assert_eq!(watch.elapsed(core, secs(30)), Some(30));
    }

    #[test]
    fn delayed_pause_or_probe_discards_evidence_even_after_a_verdict() {
        let core = child();
        for (start, end, first) in [(30, 40, 30), (24, 40, 42)] {
            let mut watch = Watch::default();
            result(&mut watch, core, 0, 10, false);
            result(&mut watch, core, 12, 22, false);
            assert_eq!(result(&mut watch, core, start, end, false), Change::None);
            for at in (42..first + 24).step_by(12) {
                assert_eq!(result(&mut watch, core, at, at + 10, false), Change::None);
            }
            assert_eq!(
                result(&mut watch, core, first + 24, first + 34, false),
                Change::Unresponsive
            );
            assert_eq!(watch.elapsed(core, secs(first + 34)), Some(34));
            assert_eq!(watch.elapsed(core, secs(first + 42)), None);
            assert_eq!(
                result(&mut watch, core, first + 42, first + 52, false),
                Change::None
            );
        }
    }

    #[test]
    fn replacement_or_stop_invalidates_a_pending_probe_and_the_series() {
        let core = child();
        for changed in [
            None,
            Some(Target { pid: 43, ..core }),
            Some(Target {
                started_at: core.started_at + secs(1),
                ..core
            }),
        ] {
            let mut watch = Watch::default();
            result(&mut watch, core, 0, 10, false);
            result(&mut watch, core, 12, 22, false);
            watch.begin(Some(core), secs(24));
            assert_eq!(
                watch.finish(core, changed, secs(24), secs(34), false),
                Change::None
            );
            assert!(watch.series.is_none());
            for start in [36, 48, 60] {
                result(&mut watch, core, start, start + 10, false);
            }
            assert_eq!(watch.elapsed(core, secs(70)), Some(34));
            watch.begin(changed, secs(72));
            assert!(watch.series.is_none());
        }
    }

    #[tokio::test]
    async fn only_a_live_ready_child_is_watched_and_its_verdict_masks_node_health() {
        let state = app_state(Config::default());
        let pid = fake_core(&state).await;
        let process = singbox::running_child(&state).await;
        let core = target(&state, process).expect("ready child");
        state.node_health.lock().unwrap().state = NodeHealthState::Ok;
        let status = || async {
            let response = get_status(State(state.clone())).await;
            serde_json::to_value(response.0.data).unwrap()
        };
        let healthy = status().await;
        assert!(healthy.get("core_restart").is_none());
        assert!(healthy.get("core_unresponsive_secs").is_none());
        assert!(healthy.get("leftover_core_pid").is_none());
        assert_eq!(healthy["node_health"]["state"], "ok");

        let at = simulate_hang(&state, process);
        routing::supersede(&state);
        let before = now().as_secs();
        let hung = status().await;
        assert_eq!(hung["running"], true);
        assert_eq!(hung["pid"], pid);
        assert_eq!(hung["node_health"]["state"], "unknown");
        assert!(hung["core_unresponsive_secs"]
            .as_u64()
            .is_some_and(|s| (before..=now().as_secs()).contains(&(at + s))));
        assert!(hung.get("leftover_core_pid").is_none());

        result(
            &mut state.core_watch.lock().unwrap(),
            core,
            at + 36,
            at + 36,
            true,
        );
        assert_eq!(status().await["node_health"]["state"], "ok");
        assert!(status().await.get("core_unresponsive_secs").is_none());

        for flag in [&state.initializing, &state.shutting_down] {
            flag.store(true, Ordering::SeqCst);
            assert!(target(&state, process).is_none());
            flag.store(false, Ordering::SeqCst);
        }
        for phase in [
            RuntimePhase::Starting,
            RuntimePhase::Preparing,
            RuntimePhase::Failed,
            RuntimePhase::Stopped,
        ] {
            routing::status(&state, phase, None, None);
            assert!(target(&state, process).is_none());
        }
        state
            .sing_process
            .lock()
            .await
            .as_mut()
            .unwrap()
            .child
            .kill()
            .await
            .unwrap();
        assert!(singbox::running_child(&state).await.is_none());
    }

    #[tokio::test]
    async fn silent_controller_times_out_but_delayed_http_errors_and_redirects_are_answers() {
        for response in [
            None,
            Some("503 Unavailable"),
            Some("302 Found\r\nLocation: /hang"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(redirect_policy(&base))
                .build()
                .unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, "GET /version HTTP/1.1\r\n");
                if let Some(status) = response {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    reader
                        .get_mut()
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                        )
                        .await
                        .unwrap();
                } else {
                    while reader.read_line(&mut line).await.unwrap() != 0 {}
                }
            });
            let timeout = if response.is_some() {
                secs(10)
            } else {
                secs(1)
            };
            assert_eq!(probe(&client, &base, timeout).await, response.is_some());
            server.await.unwrap();
        }
    }
}
