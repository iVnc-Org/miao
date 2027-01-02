use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};

use super::{
    config::{
        apply_subscription_refresh, fetch_subscriptions_with_diagnoser, merge_subscription_results,
        refresh_diagnoser_for, RefreshKind, SubscriptionRefreshOutcome,
    },
    routing::RuntimePhase,
    sub_nodes::{hydrate_sub_status, is_local_subscription, load_sub_nodes, unix_seconds},
    subscription::subscription_log_target,
};
use crate::{
    error::{AppError, AppResult},
    models::{
        api::{SubUpdateAttempt, SubUpdateResult, SubUpdateStatus},
        Config, SelectionLost, SubFailureKind,
    },
    state::AppState,
};

const WARMUP_SECS: u64 = 120;
const GROUP_SECS: u64 = 10 * 60;

#[derive(Clone, Copy)]
struct Clock {
    now: Instant,
    wall: u64,
}

impl Clock {
    fn read() -> Self {
        Self {
            now: Instant::now(),
            wall: unix_seconds(),
        }
    }

    fn elapsed(self, since: Instant) -> u64 {
        self.now.saturating_duration_since(since).as_secs()
    }
}

#[derive(Clone, Copy, Default)]
struct Link {
    fetched_at: Option<u64>,
    unknown_since: Option<Instant>,
    failed_at: Option<Instant>,
    unanswered: u8,
}

impl Link {
    fn observe(&mut self, fetched_at: Option<u64>, clock: Clock) {
        // A manual success also cancels any pending retry for this link.
        if self.fetched_at != fetched_at {
            *self = Self {
                fetched_at,
                ..Self::default()
            };
        }
        if fetched_at.is_none_or(|time| time > clock.wall) {
            self.unknown_since.get_or_insert(clock.now);
        } else {
            self.unknown_since = None;
        }
    }

    fn remaining(&self, interval: u64, clock: Clock) -> u64 {
        if let Some(failed) = self.failed_at {
            let retry = match self.unanswered {
                0 => interval,
                1 => 10 * 60,
                2 => 30 * 60,
                _ => 60 * 60,
            };
            return retry.min(interval).saturating_sub(clock.elapsed(failed));
        }
        let age = match self.unknown_since {
            Some(since) => clock.elapsed(since),
            None => clock
                .wall
                .saturating_sub(self.fetched_at.unwrap_or(clock.wall)),
        };
        interval.saturating_sub(age)
    }

    fn failed(&mut self, kind: SubFailureKind, now: Instant) {
        self.failed_at = Some(now);
        self.unanswered = match kind {
            SubFailureKind::Dns
            | SubFailureKind::Connect
            | SubFailureKind::Timeout
            | SubFailureKind::NodeDead
            | SubFailureKind::NoNetwork => self.unanswered.saturating_add(1),
            _ => 0,
        };
    }
}

#[derive(Default)]
pub struct Schedule {
    links: HashMap<String, Link>,
    last: Option<(Instant, SubUpdateResult, Option<SelectionLost>)>,
}

impl Schedule {
    fn plan(
        &mut self,
        config: &Config,
        fetched_at: impl Fn(&str) -> Option<u64>,
        clock: Clock,
    ) -> Vec<String> {
        self.links.retain(|url, _| config.subs.contains(url));
        let mut batch = Vec::new();
        let mut due = false;
        for url in config.subs.iter().filter(|url| !is_local_subscription(url)) {
            let link = self.links.entry(url.clone()).or_default();
            link.observe(fetched_at(url), clock);
            if let Some(hours) = config.sub_update_hours {
                let wait = link.remaining(u64::from(hours) * 3600, clock);
                due |= wait == 0;
                if wait <= GROUP_SECS {
                    batch.push(url.clone());
                }
            }
        }
        if due {
            batch
        } else {
            Vec::new()
        }
    }

    fn status(
        &self,
        config: &Config,
        fetched_at: impl Fn(&str) -> Option<u64>,
        uptime: Option<u64>,
        clock: Clock,
    ) -> SubUpdateStatus {
        let next_secs = config
            .sub_update_hours
            .zip(uptime)
            .and_then(|(hours, uptime)| {
                config
                    .subs
                    .iter()
                    .filter(|url| !is_local_subscription(url))
                    .map(|url| {
                        let mut link = self.links.get(url).copied().unwrap_or_default();
                        link.observe(fetched_at(url), clock);
                        link.remaining(u64::from(hours) * 3600, clock)
                    })
                    .min()
                    .map(|wait| wait.max(WARMUP_SECS.saturating_sub(uptime)))
            });
        SubUpdateStatus {
            hours: config.sub_update_hours,
            next_secs,
            last: self
                .last
                .as_ref()
                .map(|(at, result, selection_lost)| SubUpdateAttempt {
                    ago_secs: clock.elapsed(*at),
                    result: *result,
                    selection_lost: selection_lost.clone(),
                }),
        }
    }

    fn complete(
        &mut self,
        urls: &[String],
        refresh: Option<&SubscriptionRefreshOutcome>,
        now: Instant,
    ) -> SubUpdateResult {
        for url in urls {
            let link = self.links.entry(url.clone()).or_default();
            let Some(refresh) = refresh else {
                link.failed(SubFailureKind::Local, now);
                continue;
            };
            if let Some(failure) = refresh.outcome.failures.iter().find(|f| f.url == *url) {
                link.failed(failure.failure.kind, now);
            } else {
                self.links.remove(url);
            }
        }
        let result = match refresh {
            Some(r) if r.outcome.nodes_changed => SubUpdateResult::Updated,
            Some(r) if r.outcome.failures.is_empty() => SubUpdateResult::Unchanged,
            _ => SubUpdateResult::Failed,
        };
        self.last = Some((now, result, refresh.and_then(|r| r.selection_lost.clone())));
        result
    }
}

pub async fn status(state: &AppState, config: &Config, uptime: Option<u64>) -> SubUpdateStatus {
    let subs = state.sub_status.lock().await;
    state
        .sub_schedule
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .status(
            config,
            |url| subs.get(url).and_then(|status| status.fetched_at),
            uptime,
            Clock::read(),
        )
}

pub(super) async fn eligible_pid(state: &AppState, now: Instant) -> Option<u32> {
    if state.initializing.load(Ordering::SeqCst)
        || state.shutting_down.load(Ordering::SeqCst)
        || state.upgrading.load(Ordering::SeqCst)
        || state.vps_active.load(Ordering::SeqCst)
        || state.config.read().await.sub_update_hours.is_none()
        || super::runtime::wanted_state(state).await.user_stopped
        || state
            .runtime_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .phase
            != RuntimePhase::Ready
    {
        return None;
    }
    let mut process = state.sing_process.lock().await;
    let core = process.as_mut()?;
    (now.saturating_duration_since(core.started_at).as_secs() >= WARMUP_SECS
        && matches!(core.child.try_wait(), Ok(None)))
    .then_some(core.pid)
}

async fn record_attempt(
    state: &AppState,
    epoch: u64,
    urls: &[String],
    refresh: &AppResult<SubscriptionRefreshOutcome>,
) -> Option<SubUpdateResult> {
    if refresh.is_err()
        && (super::runtime::wanted_state(state).await.user_stopped
            || !super::routing::is_current(state, epoch))
    {
        return None;
    }
    let mut schedule = state.sub_schedule.lock().unwrap_or_else(|e| e.into_inner());
    Some(schedule.complete(urls, refresh.as_ref().ok(), Instant::now()))
}

fn apply_error_for_log(error: &AppError, subs: &[String]) -> String {
    // Pool allocation errors can name any source, even outside this batch.
    let mut message = error.to_string();
    let mut sources: Vec<_> = subs.iter().filter(|url| !url.is_empty()).collect();
    sources.sort_unstable_by_key(|url| std::cmp::Reverse(url.len()));
    for source in sources {
        message = message.replace(source, "[subscription]");
    }
    message
        .split_whitespace()
        .map(|word| if word.contains("://") { "[url]" } else { word })
        .collect::<Vec<_>>()
        .join(" ")
}

async fn tick(state: &Arc<AppState>) {
    let Ok(guard) = state.config_update.try_lock() else {
        return;
    };
    let config = state.config.read().await.clone();
    let urls = {
        let subs = state.sub_status.lock().await;
        state
            .sub_schedule
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .plan(
                &config,
                |url| subs.get(url).and_then(|status| status.fetched_at),
                Clock::read(),
            )
    };
    if urls.is_empty() {
        return;
    }
    let Some(pid) = eligible_pid(state, Instant::now()).await else {
        return;
    };
    let before = load_sub_nodes().await;
    drop(guard);

    let diagnoser = refresh_diagnoser_for(&config, state, true);
    let mut results = fetch_subscriptions_with_diagnoser(
        &urls,
        &before,
        state,
        diagnoser,
        RefreshKind::Scheduled,
    )
    .await;

    let _guard = state.config_update.lock().await;
    let epoch = state.runtime_epoch.load(Ordering::SeqCst);
    let current = state.config.read().await.clone();
    let store = load_sub_nodes().await;
    results.retain(|(url, _)| {
        current.subs.contains(url) && store.fetched_at(url) == before.fetched_at(url)
    });
    drop(before);
    let targets: Vec<_> = urls
        .iter()
        .map(|url| subscription_log_target(url))
        .collect();
    if results.is_empty() || eligible_pid(state, Instant::now()).await != Some(pid) {
        tracing::info!(?targets, "Discarded scheduled subscription update");
        return;
    }

    let accepted: Vec<_> = results.iter().map(|(url, _)| url.clone()).collect();
    let prepared =
        merge_subscription_results(&current, state, store, results, RefreshKind::Scheduled).await;
    let refresh = apply_subscription_refresh(
        &current,
        state,
        true,
        Some(pid),
        prepared,
        epoch,
        RefreshKind::Scheduled,
    )
    .await;
    if refresh.is_err() {
        hydrate_sub_status(state, &current.subs).await;
    }
    let Some(result) = record_attempt(state, epoch, &accepted, &refresh).await else {
        tracing::info!(?targets, "Discarded scheduled subscription update");
        return;
    };
    if let Err(error) = refresh {
        let error = apply_error_for_log(&error, &current.subs);
        tracing::warn!(?targets, ?result, %error, "Scheduled subscription update");
    } else {
        tracing::info!(?targets, ?result, "Scheduled subscription update");
    }
}

pub async fn run(state: Arc<AppState>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if state.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        tick(&state).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        models::{ProcessListMode, ProxyMode, SubFailure},
        services::{
            config::{GenOutcome, SubscriptionFailure},
            sub_nodes::{save_sub_nodes, StoredNode, SubNodeStore},
        },
        test_support::{app_state, subscription_store_lock},
    };

    fn config(urls: &[&str]) -> Config {
        Config {
            subs: urls.iter().map(|url| url.to_string()).collect(),
            sub_update_hours: Some(1),
            ..Default::default()
        }
    }

    fn start() -> Clock {
        Clock {
            now: Instant::now(),
            wall: 100_000,
        }
    }

    fn later(clock: Clock, secs: u64) -> Clock {
        Clock {
            now: clock.now + Duration::from_secs(secs),
            wall: clock.wall + secs,
        }
    }

    #[test]
    fn only_due_remote_links_trigger_a_batch_and_warmup_delays_it() {
        let mut schedule = Schedule::default();
        let mut config = config(&["a", "b", "c", "content://local"]);
        let clock = start();
        let stamp = |url: &str| {
            Some(
                clock.wall - 3600
                    + match url {
                        "a" => 1,
                        "b" => 601,
                        "c" => 602,
                        _ => 0,
                    },
            )
        };
        let status = schedule.status(&config, stamp, Some(20), clock);
        assert_eq!(status.next_secs, Some(100));
        assert!(status.last.is_none());
        assert_eq!(
            schedule.status(&config, stamp, Some(120), clock).next_secs,
            Some(1)
        );
        assert_eq!(schedule.status(&config, stamp, None, clock).next_secs, None);
        assert!(schedule.plan(&config, stamp, clock).is_empty());
        assert_eq!(schedule.plan(&config, stamp, later(clock, 1)), ["a", "b"]);
        config.sub_update_hours = None;
        assert!(schedule.plan(&config, stamp, later(clock, 5000)).is_empty());
        assert_eq!(
            schedule.status(&config, stamp, Some(200), clock).next_secs,
            None
        );
        config.sub_update_hours = Some(1);
        config.subs.retain(|url| is_local_subscription(url));
        assert!(schedule.plan(&config, stamp, later(clock, 5000)).is_empty());
        assert_eq!(
            schedule.status(&config, stamp, Some(200), clock).next_secs,
            None
        );
        assert!(schedule.links.is_empty());
    }

    #[test]
    fn missing_and_future_timestamps_use_elapsed_time_from_first_observation() {
        let mut schedule = Schedule::default();
        let config = config(&["missing", "future"]);
        let clock = start();
        let stamp = |url: &str| (url == "future").then_some(clock.wall + 100);
        assert!(schedule.plan(&config, stamp, clock).is_empty());
        let mut later_clock = later(clock, 3599);
        later_clock.wall = 1;
        assert!(schedule.plan(&config, stamp, later_clock).is_empty());
        assert_eq!(
            schedule
                .status(&config, stamp, Some(200), later_clock)
                .next_secs,
            Some(1)
        );
        let reboot = later(later_clock, 1);
        assert_eq!(schedule.plan(&config, stamp, reboot), config.subs);
        let mut restarted = Schedule::default();
        assert!(restarted.plan(&config, stamp, reboot).is_empty());

        let mut corrected = later(reboot, 60);
        corrected.wall = clock.wall + 100 + 3600;
        assert_eq!(restarted.plan(&config, stamp, corrected), ["future"]);
        let backward = later(reboot, 120);
        assert!(restarted.plan(&config, stamp, backward).is_empty());
        assert_eq!(restarted.links["future"].remaining(3600, backward), 3600);
    }

    fn refresh(failures: &[(&str, SubFailureKind)]) -> SubscriptionRefreshOutcome {
        SubscriptionRefreshOutcome {
            outcome: GenOutcome {
                sub_nodes: 2,
                nodes_changed: false,
                failures: failures
                    .iter()
                    .map(|(url, kind)| SubscriptionFailure {
                        url: url.to_string(),
                        failure: SubFailure::new(*kind),
                    })
                    .collect(),
            },
            core_restarted: false,
            selection_lost: None,
        }
    }

    #[test]
    fn retry_steps_are_per_link_and_a_manual_or_scheduled_success_resets_them() {
        use SubFailureKind::*;
        let mut config = config(&["a", "b"]);
        config.sub_update_hours = Some(24);
        let mut schedule = Schedule::default();
        let mut clock = start();
        let stamp = |_: &str| Some(1);
        let urls = schedule.plan(&config, stamp, clock);
        assert_eq!(urls, config.subs);
        let first = refresh(&[("a", NodeDead), ("b", LinkGone)]);
        assert_eq!(
            schedule.complete(&urls, Some(&first), clock.now),
            SubUpdateResult::Failed
        );
        for (minutes, kind) in [
            (10, Dns),
            (30, Connect),
            (60, Timeout),
            (60, NoNetwork),
            (60, NodeDead),
        ] {
            let wait = minutes * 60;
            assert_eq!(
                schedule.status(&config, stamp, Some(500), clock).next_secs,
                Some(wait)
            );
            assert!(schedule
                .plan(&config, stamp, later(clock, wait - 1))
                .is_empty());
            clock = later(clock, wait);
            let due = schedule.plan(&config, stamp, clock);
            assert_eq!(due, ["a"]);
            schedule.complete(&due, Some(&refresh(&[("a", kind)])), clock.now);
        }
        assert_eq!(
            schedule.links["b"].remaining(86400, clock),
            86400 - 220 * 60
        );
        assert_eq!(schedule.links["a"].remaining(300, clock), 300);
        let success = refresh(&[]);
        assert_eq!(
            schedule.complete(&urls, Some(&success), clock.now),
            SubUpdateResult::Unchanged
        );
        schedule.plan(&config, stamp, clock);
        schedule.complete(&urls, Some(&first), clock.now);
        assert_eq!(
            schedule.status(&config, stamp, Some(500), clock).next_secs,
            Some(600)
        );
        assert!(schedule
            .plan(&config, |_| Some(clock.wall), later(clock, 600))
            .is_empty());
        assert_eq!(schedule.links["a"].unanswered, 0);
    }

    #[test]
    fn answered_failures_and_apply_errors_wait_the_full_interval() {
        use SubFailureKind::*;
        let mut config = config(&["a"]);
        config.sub_update_hours = Some(12);
        for kind in [
            LinkGone,
            AccessDenied,
            RateLimited,
            ProviderError,
            NoNodes,
            Certificate,
            Local,
            Unknown,
        ] {
            let mut schedule = Schedule::default();
            let clock = start();
            let due = schedule.plan(&config, |_| Some(0), clock);
            schedule.complete(&due, Some(&refresh(&[("a", kind)])), clock.now);
            assert!(schedule
                .plan(&config, |_| Some(0), later(clock, 43199))
                .is_empty());
            assert_eq!(
                schedule.plan(&config, |_| Some(0), later(clock, 43200)),
                ["a"]
            );
            let failed_apply = later(clock, 43200);
            assert_eq!(
                schedule.complete(&due, None, failed_apply.now),
                SubUpdateResult::Failed
            );
            assert_eq!(
                schedule
                    .status(&config, |_| Some(0), Some(500), failed_apply)
                    .next_secs,
                Some(43200)
            );
        }
    }

    #[tokio::test]
    async fn superseded_or_stopped_applies_preserve_the_last_attempt_and_stay_due() {
        let config = config(&["a"]);
        let state = app_state(config.clone());
        let clock = start();
        {
            let mut schedule = state.sub_schedule.lock().unwrap();
            schedule.complete(&config.subs, Some(&refresh(&[])), clock.now);
            assert_eq!(schedule.plan(&config, |_| Some(0), clock), config.subs);
        }
        let error = Err(AppError::message("apply failed"));
        let epoch = super::super::routing::supersede(&state);
        assert_eq!(record_attempt(&state, 0, &config.subs, &error).await, None);
        state.wanted_state.lock().await.state.user_stopped = true;
        assert_eq!(
            record_attempt(&state, epoch, &config.subs, &error).await,
            None
        );
        {
            let mut schedule = state.sub_schedule.lock().unwrap();
            assert_eq!(
                schedule.last,
                Some((clock.now, SubUpdateResult::Unchanged, None))
            );
            assert_eq!(schedule.plan(&config, |_| Some(0), clock), config.subs);
        }

        state.wanted_state.lock().await.state.user_stopped = false;
        assert_eq!(
            record_attempt(&state, epoch, &config.subs, &error).await,
            Some(SubUpdateResult::Failed)
        );
        let schedule = state.sub_schedule.lock().unwrap();
        assert_eq!(schedule.links["a"].remaining(3600, clock), 3600);
    }

    #[test]
    fn apply_log_keeps_the_error_without_exposing_subscription_links() {
        let prefix = "https://user:pass@provider.test/sub";
        let link = format!("{prefix}?token=secret");
        let error = AppError::context(
            "Failed to refresh subscriptions",
            AppError::message(format!(
                "Share mode: no port block available for subscription {link} with base_port 65535\nsee https://other.test/private"
            )),
        );
        assert_eq!(
            apply_error_for_log(&error, &[prefix.into(), link]),
            "Failed to refresh subscriptions: Share mode: no port block available for subscription [subscription] with base_port 65535 see [url]"
        );
    }

    #[test]
    fn status_reports_selection_loss_and_elapsed_time_only_in_this_process() {
        let mut schedule = Schedule::default();
        let config = config(&["a", "b"]);
        let clock = start();
        let mut result = refresh(&[("b", SubFailureKind::Timeout)]);
        result.outcome.nodes_changed = true;
        result.core_restarted = true;
        result.selection_lost = Some(SelectionLost {
            previous: "a1".into(),
            current: "a2".into(),
        });
        schedule.complete(&config.subs, Some(&result), clock.now);
        let status = schedule.status(&config, |_| None, None, later(clock, 125));
        assert_eq!(
            serde_json::to_value(status.last).unwrap(),
            serde_json::json!({
                "ago_secs":125, "result":"updated", "selection_lost":{"previous":"a1","current":"a2"}
            })
        );
        assert!(Schedule::default()
            .status(&config, |_| None, None, clock)
            .last
            .is_none());
    }

    #[test]
    fn scheduled_requests_use_the_manual_diagnosis_route() {
        let mut config = config(&["a"]);
        let state = app_state(config.clone());
        for (mode, list, via_proxy) in [
            (ProxyMode::Global, ProcessListMode::Whitelist, true),
            (ProxyMode::Process, ProcessListMode::Blacklist, true),
            (ProxyMode::Process, ProcessListMode::Whitelist, false),
            (ProxyMode::Pool, ProcessListMode::Blacklist, false),
        ] {
            config.mode = mode;
            config.tun_process.mode = list;
            assert_eq!(
                refresh_diagnoser_for(&config, &state, true).through_proxy(),
                via_proxy
            );
        }
    }

    async fn running(config: Config, started_at: Instant) -> Arc<AppState> {
        let state = app_state(config);
        state.initializing.store(false, Ordering::SeqCst);
        state.runtime_status.lock().unwrap().phase = RuntimePhase::Ready;
        state.wanted_state.lock().await.state.running = true;
        let child = tokio::process::Command::new("sleep")
            .arg("120")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        *state.sing_process.lock().await = Some(crate::state::SingBoxProcess {
            pid: child.id().unwrap(),
            child,
            started_at,
            firewall: None,
            routes: None,
            dns: None,
            sub_direct: None,
            output: Arc::default(),
        });
        state
    }

    #[tokio::test]
    async fn requires_the_same_ready_core_for_two_minutes_and_respects_user_stop_and_busy_states() {
        let clock = start();
        let state = running(config(&["a"]), clock.now).await;
        let now = later(clock, 120).now;
        assert!(eligible_pid(&state, later(clock, 119).now).await.is_none());
        assert!(eligible_pid(&state, now).await.is_some());
        state.config.write().await.sub_update_hours = None;
        assert!(eligible_pid(&state, now).await.is_none());
        state.config.write().await.sub_update_hours = Some(1);
        for flag in [
            &state.initializing,
            &state.upgrading,
            &state.vps_active,
            &state.shutting_down,
        ] {
            flag.store(true, Ordering::SeqCst);
            assert!(eligible_pid(&state, now).await.is_none());
            flag.store(false, Ordering::SeqCst);
        }
        state.wanted_state.lock().await.state.user_stopped = true;
        assert!(eligible_pid(&state, now).await.is_none());
        state.wanted_state.lock().await.state.user_stopped = false;
        state.runtime_status.lock().unwrap().phase = RuntimePhase::Starting;
        assert!(eligible_pid(&state, now).await.is_none());
        state.runtime_status.lock().unwrap().phase = RuntimePhase::Ready;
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
        assert!(eligible_pid(&state, now).await.is_none());
        state.sing_process.lock().await.take();
        assert!(eligible_pid(&state, now).await.is_none());
    }

    fn node(tag: &str, server: &str) -> StoredNode {
        StoredNode {
            name: tag.into(),
            outbound: serde_json::json!({"type":"socks", "tag":tag, "server":server, "server_port":1080}),
        }
    }

    fn answer(nodes: Vec<StoredNode>) -> super::super::subscription::FetchResult {
        super::super::subscription::FetchResult {
            total_count: nodes.len(),
            node_names: nodes.iter().map(|node| node.name.clone()).collect(),
            outbounds: nodes.into_iter().map(|node| node.outbound).collect(),
            parse_errors: vec![],
            unsupported_count: 0,
            ignored_count: 0,
            warnings: vec![],
            notes: vec![],
        }
    }

    #[tokio::test]
    async fn only_scheduled_refreshes_preserve_names_and_order_for_the_same_server_multiset() {
        let config = config(&["a", "b"]);
        let state = app_state(config.clone());
        let old = vec![node("A", "a"), node("B", "b"), node("C", "b")];
        let renamed = vec![node("B", "b"), node("剩余流量：12 GB", "a"), node("C", "b")];
        let changed = vec![node("A", "a"), node("B", "a"), node("C", "b")];
        let mut store = SubNodeStore::default();
        for url in &config.subs {
            store.record_success(url, old.clone(), Some("@1".into()));
            store.record_failure_reason(
                url,
                "expired".into(),
                Some(SubFailure::new(SubFailureKind::LinkGone)),
            );
        }
        store.subs.get_mut("a").unwrap().parse_details = vec!["cached details".into()];
        for (kind, expected) in [
            (RefreshKind::Standard, &renamed),
            (RefreshKind::Scheduled, &old),
        ] {
            let prepared = merge_subscription_results(
                &config,
                &state,
                store.clone(),
                vec![("a".into(), Ok(answer(renamed.clone())))],
                kind,
            )
            .await;
            let a = &prepared.store.subs["a"];
            assert_eq!(a.nodes, *expected);
            assert!(!a.stale && a.failure.is_none() && a.last_error.is_none());
            if kind == RefreshKind::Scheduled {
                assert_eq!(a.parse_details, store.subs["a"].parse_details);
            }
            assert_ne!(a.fetched_at.as_deref(), Some("@1"));
            assert_eq!(
                prepared.outcome.nodes_changed,
                kind == RefreshKind::Standard
            );
            assert_eq!(prepared.store.subs["b"], store.subs["b"]);
        }
        // The cached details stay, but how this download was made must be current.
        let note = super::super::sub_direct::NOTE;
        let mut direct = answer(renamed.clone());
        direct.notes.push(note.into());
        let prepared = merge_subscription_results(
            &config,
            &state,
            store.clone(),
            vec![("a".into(), Ok(direct))],
            RefreshKind::Scheduled,
        )
        .await;
        assert_eq!(
            prepared.store.subs["a"].parse_details,
            ["cached details", note]
        );
        let prepared = merge_subscription_results(
            &config,
            &state,
            prepared.store,
            vec![("a".into(), Ok(answer(renamed.clone())))],
            RefreshKind::Scheduled,
        )
        .await;
        assert_eq!(prepared.store.subs["a"].parse_details, ["cached details"]);
        let prepared = merge_subscription_results(
            &config,
            &state,
            store,
            vec![
                ("a".into(), Ok(answer(renamed))),
                ("b".into(), Ok(answer(changed.clone()))),
            ],
            RefreshKind::Scheduled,
        )
        .await;
        assert!(prepared.outcome.nodes_changed);
        assert_eq!(prepared.store.subs["a"].nodes, old);
        assert_eq!(prepared.store.subs["b"].nodes, changed);
    }

    #[tokio::test]
    async fn scheduled_rename_keeps_the_core_and_a_superseding_action_prevents_the_save() {
        let _store_lock = subscription_store_lock().lock().await;
        let original = load_sub_nodes().await;
        let config = config(&["a"]);
        let state = running(config.clone(), Instant::now() - Duration::from_secs(180)).await;
        let pid = eligible_pid(&state, Instant::now()).await;
        assert!(pid.is_some());
        let mut store = SubNodeStore::default();
        store.record_success("a", vec![node("old", "a")], Some("@1".into()));
        for superseded in [false, true] {
            let before = load_sub_nodes().await;
            let prepared = merge_subscription_results(
                &config,
                &state,
                store.clone(),
                vec![("a".into(), Ok(answer(vec![node("new", "a")])))],
                RefreshKind::Scheduled,
            )
            .await;
            assert!(!prepared.outcome.nodes_changed);
            if superseded {
                super::super::routing::supersede(&state);
            }
            let result = apply_subscription_refresh(
                &config,
                &state,
                true,
                pid,
                prepared,
                0,
                RefreshKind::Scheduled,
            )
            .await;
            let after = load_sub_nodes().await;
            if superseded {
                assert!(result.is_err());
                assert_eq!(after, before);
            } else {
                assert!(!result.unwrap().core_restarted);
                assert_eq!(after.subs["a"].nodes, store.subs["a"].nodes);
                assert_ne!(after.fetched_at("a"), store.fetched_at("a"));
            }
            assert_eq!(eligible_pid(&state, Instant::now()).await, pid);
        }
        save_sub_nodes(&original).await.unwrap();
    }

    #[tokio::test]
    async fn slow_fetch_does_not_lock_out_user_actions_and_rechecks_each_link_before_applying() {
        use tokio::sync::Semaphore;
        let _store_lock = subscription_store_lock().lock().await;
        let original = load_sub_nodes().await;
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback({
            let entered = entered.clone();
            let release = release.clone();
            move || {
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    entered.add_permits(1);
                    release.acquire().await.unwrap().forget();
                    axum::http::StatusCode::NOT_FOUND
                }
            }
        });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let a = format!("http://{addr}/keep");
        let b = format!("http://{addr}/manual");
        let c = format!("http://{addr}/delete");
        let mut config = config(&[&a, &b, &c]);
        config.mode = ProxyMode::Pool;
        let mut store = SubNodeStore::default();
        for url in &config.subs {
            store.record_success(url, vec![node("old", "a")], Some("@1".into()));
        }
        save_sub_nodes(&store).await.unwrap();
        let state = running(config.clone(), Instant::now() - Duration::from_secs(180)).await;
        hydrate_sub_status(&state, &config.subs).await;
        let pid = eligible_pid(&state, Instant::now()).await;
        let wanted = super::super::runtime::wanted_state(&state).await;

        let update = tokio::spawn({
            let state = state.clone();
            async move { tick(&state).await }
        });
        tokio::time::timeout(Duration::from_secs(10), entered.acquire_many(3))
            .await
            .expect("all requests must reach the local server")
            .unwrap()
            .forget();
        {
            let _user_action = state
                .config_update
                .try_lock()
                .expect("fetch must not hold config_update");
            assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), 0);
            super::super::routing::supersede(&state);
            {
                let mut current = state.config.write().await;
                current.subs.retain(|url| url != &c);
                current.sub_update_hours = Some(2);
            }
            store.subs.remove(&c);
            store.record_success(
                &b,
                vec![node("new", "b")],
                Some(format!("@{}", unix_seconds())),
            );
            save_sub_nodes(&store).await.unwrap();
        }
        release.add_permits(3);
        update.await.unwrap();
        let current = load_sub_nodes().await;
        assert!(!current.subs.contains_key(&c));
        assert_eq!(current.subs[&b], store.subs[&b]);
        assert_eq!(current.subs[&a].nodes, store.subs[&a].nodes);
        assert_eq!(
            current.subs[&a].failure.as_ref().unwrap().kind,
            SubFailureKind::LinkGone
        );
        assert_eq!(state.runtime_epoch.load(Ordering::SeqCst), 1);
        assert_eq!(super::super::runtime::wanted_state(&state).await, wanted);
        assert_eq!(eligible_pid(&state, Instant::now()).await, pid);
        let status = crate::handlers::service::get_status(axum::extract::State(state.clone()))
            .await
            .0
            .data
            .unwrap();
        assert_eq!(
            status.sub_update.last.unwrap().result,
            SubUpdateResult::Failed
        );
        assert!(status
            .sub_update
            .next_secs
            .is_some_and(|wait| wait > 3600 && wait <= 7200));
        tick(&state).await;
        assert_eq!(entered.available_permits(), 0);

        // Another request is in flight when the user stops the proxy.
        state.sub_schedule.lock().unwrap().links.clear();
        let update = tokio::spawn({
            let state = state.clone();
            async move { tick(&state).await }
        });
        tokio::time::timeout(Duration::from_secs(10), entered.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        state.wanted_state.lock().await.state.user_stopped = true;
        state.sub_schedule.lock().unwrap().last = None;
        release.add_permits(1);
        update.await.unwrap();
        assert!(state.sub_schedule.lock().unwrap().last.is_none());
        assert_eq!(load_sub_nodes().await, current);
        server.abort();
        save_sub_nodes(&original).await.unwrap();
    }
}
