use serde::Serialize;
use std::sync::{atomic::Ordering, Arc};
use std::time::{Duration, Instant};
use tracing::{info, warn};

use super::core_watch;
use crate::handlers::service::restart_unresponsive;
use crate::services::routing::{self, RuntimePhase};
use crate::state::AppState;

pub const MAX_ATTEMPTS: u32 = 10;

#[derive(Clone)]
pub struct Timings {
    pub pauses: [Duration; MAX_ATTEMPTS as usize],
    pub stable_run: Duration,
    pub tick: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            pauses: [
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(15),
                Duration::from_secs(30),
                Duration::from_secs(60),
                Duration::from_secs(120),
                Duration::from_secs(300),
                Duration::from_secs(600),
                Duration::from_secs(900),
                Duration::from_secs(1800),
            ],
            stable_run: Duration::from_secs(10 * 60),
            tick: Duration::from_millis(500),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    #[default]
    Idle,
    Waiting,
    Starting,
    GaveUp,
}

#[derive(Clone, Debug, Serialize)]
pub struct RecoveryStatus {
    pub state: RecoveryState,
    pub attempt: u32,
    pub max_attempts: u32,
    pub next_attempt_secs: Option<u64>,
    pub signal: Option<i32>,
    pub exits: u32,
    pub last_exit_secs: Option<u64>,
    pub last_error: Option<String>,
    pub unrecorded: bool,
}

#[derive(Clone, Debug)]
struct Observation {
    wanted_running: bool,
    initializing: bool,
    shutting_down: bool,
    upgrading: bool,
    has_config: bool,
    core_running: bool,
    phase: RuntimePhase,
    runtime_error: Option<String>,
    epoch: u64,
    operation_free: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttemptOutcome {
    Success,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StartAttempt {
    attempt: u32,
    epoch: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TickOutcome {
    start: Option<StartAttempt>,
    gave_up: bool,
}

struct SupervisorMachine {
    timings: Timings,
    state: RecoveryState,
    attempts: u32,
    next_at: Option<Instant>,
    active: Option<StartAttempt>,
    observed_epoch: Option<u64>,
    running_since: Option<Instant>,
    last_error: Option<String>,
}

impl SupervisorMachine {
    fn new(timings: Timings) -> Self {
        Self {
            timings,
            state: RecoveryState::Idle,
            attempts: 0,
            next_at: None,
            active: None,
            observed_epoch: None,
            running_since: None,
            last_error: None,
        }
    }

    fn clear_series(&mut self) {
        self.state = RecoveryState::Idle;
        self.attempts = 0;
        self.next_at = None;
        self.active = None;
        self.running_since = None;
        self.last_error = None;
    }

    fn pause(&self, completed_attempts: u32) -> Duration {
        self.timings.pauses[completed_attempts.min(MAX_ATTEMPTS - 1) as usize]
    }

    fn give_up(&mut self) -> bool {
        if self.state == RecoveryState::GaveUp {
            return false;
        }
        self.state = RecoveryState::GaveUp;
        self.next_at = None;
        self.active = None;
        true
    }

    fn register_failure(&mut self, error: String, now: Instant) -> bool {
        self.attempts = (self.attempts + 1).min(MAX_ATTEMPTS);
        self.last_error = Some(error);
        self.active = None;
        if self.attempts >= MAX_ATTEMPTS {
            return self.give_up();
        }
        self.state = RecoveryState::Waiting;
        self.next_at = Some(now + self.pause(self.attempts));
        false
    }

    fn unexpected_exit(&mut self, error: String, now: Instant) -> bool {
        self.last_error = Some(error);
        if self.active.is_some() {
            // Reaching Ready means the active attempt succeeded even when the
            // core exits before its completion is reported back to the machine.
            self.attempts = (self.attempts + 1).min(MAX_ATTEMPTS);
        }
        self.active = None;
        self.running_since = None;
        if self.attempts >= MAX_ATTEMPTS {
            return self.give_up();
        }
        self.state = RecoveryState::Waiting;
        self.next_at = Some(now + self.pause(self.attempts));
        false
    }

    fn finish_attempt(
        &mut self,
        start: StartAttempt,
        outcome: AttemptOutcome,
        error: Option<String>,
        now: Instant,
    ) -> bool {
        if self.active != Some(start) {
            return false;
        }
        self.active = None;
        match outcome {
            AttemptOutcome::Cancelled => {
                self.state = RecoveryState::Idle;
                false
            }
            AttemptOutcome::Success => {
                self.attempts = (self.attempts + 1).min(MAX_ATTEMPTS);
                self.state = RecoveryState::Idle;
                self.next_at = None;
                false
            }
            AttemptOutcome::Failed => {
                self.register_failure(error.unwrap_or_else(|| "start failed".into()), now)
            }
        }
    }

    fn observe_epoch(&mut self, epoch: u64) {
        if let Some(previous) = self.observed_epoch {
            if previous != epoch {
                self.clear_series();
            }
        }
        self.observed_epoch = Some(epoch);
    }

    fn observe(&mut self, observation: Observation, now: Instant) -> TickOutcome {
        self.observe_epoch(observation.epoch);
        if !observation.wanted_running || !observation.has_config {
            self.clear_series();
            return TickOutcome::default();
        }

        if observation.core_running {
            if matches!(self.state, RecoveryState::Waiting | RecoveryState::GaveUp) {
                self.state = RecoveryState::Idle;
                self.next_at = None;
            }
            let since = *self.running_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= self.timings.stable_run
                && (self.attempts > 0
                    || self.state != RecoveryState::Idle
                    || self.last_error.is_some())
            {
                self.clear_series();
                self.running_since = Some(now);
            }
            return TickOutcome::default();
        }
        self.running_since = None;

        if observation.initializing || observation.shutting_down || observation.upgrading {
            return TickOutcome::default();
        }
        if self.state == RecoveryState::Starting {
            return TickOutcome::default();
        }
        if matches!(
            observation.phase,
            RuntimePhase::Preparing | RuntimePhase::Starting
        ) {
            return TickOutcome::default();
        }
        if self.attempts >= MAX_ATTEMPTS {
            return TickOutcome {
                start: None,
                gave_up: self.give_up(),
            };
        }
        if self.next_at.is_none() {
            if self.state == RecoveryState::Idle && !observation.operation_free {
                return TickOutcome::default();
            }
            if self.last_error.is_none() && observation.phase == RuntimePhase::Failed {
                self.last_error = observation.runtime_error.as_deref().map(compact_reason);
            }
            self.state = RecoveryState::Waiting;
            self.next_at = Some(now + self.pause(self.attempts));
        }
        let Some(next_at) = self.next_at else {
            return TickOutcome::default();
        };
        if next_at > now || !observation.operation_free {
            return TickOutcome::default();
        }

        let start = StartAttempt {
            attempt: self.attempts + 1,
            epoch: observation.epoch,
        };
        self.state = RecoveryState::Starting;
        self.active = Some(start);
        self.next_at = None;
        TickOutcome {
            start: Some(start),
            gave_up: false,
        }
    }

    fn api_state(&self) -> (RecoveryState, u32, Option<Instant>) {
        match self.state {
            RecoveryState::Waiting => (
                RecoveryState::Waiting,
                (self.attempts + 1).min(MAX_ATTEMPTS),
                self.next_at,
            ),
            RecoveryState::Starting => (
                RecoveryState::Starting,
                self.active.map_or(self.attempts, |start| start.attempt),
                None,
            ),
            RecoveryState::GaveUp => (RecoveryState::GaveUp, self.attempts, None),
            RecoveryState::Idle => (RecoveryState::Idle, 0, None),
        }
    }
}

pub struct RecoveryRuntime {
    machine: SupervisorMachine,
    exits: u32,
    last_exit_at: Option<Instant>,
    signal: Option<i32>,
}

impl Default for RecoveryRuntime {
    fn default() -> Self {
        Self {
            machine: SupervisorMachine::new(Timings::default()),
            exits: 0,
            last_exit_at: None,
            signal: None,
        }
    }
}

impl RecoveryRuntime {
    pub fn status(&self, now: Instant, unrecorded: bool, phase: RuntimePhase) -> RecoveryStatus {
        let (state, attempt, next_at) = self.machine.api_state();
        let replacing_core = matches!(phase, RuntimePhase::Preparing | RuntimePhase::Starting);
        let (state, next_at) = if state == RecoveryState::Waiting && replacing_core {
            (RecoveryState::Starting, None)
        } else {
            (state, next_at)
        };
        RecoveryStatus {
            state,
            attempt,
            max_attempts: MAX_ATTEMPTS,
            next_attempt_secs: next_at.map(|at| at.saturating_duration_since(now).as_secs()),
            signal: self.signal,
            exits: self.exits,
            last_exit_secs: self
                .last_exit_at
                .map(|at| now.saturating_duration_since(at).as_secs()),
            last_error: self.machine.last_error.clone(),
            unrecorded,
        }
    }
}

fn compact_reason(error: &str) -> String {
    error
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(300)
        .collect()
}

pub fn note_explicit_start_or_stop(state: &AppState) {
    let mut recovery = state
        .recovery
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    recovery.exits = 0;
    recovery.last_exit_at = None;
    recovery.signal = None;
    recovery.machine.clear_series();
}

pub fn note_unexpected_exit(state: &AppState, signal: Option<i32>, error: String) {
    let now = Instant::now();
    let gave_up = {
        let mut recovery = state
            .recovery
            .lock()
            .unwrap_or_else(|lock_error| lock_error.into_inner());
        recovery.exits = recovery.exits.saturating_add(1);
        recovery.last_exit_at = Some(now);
        recovery.signal = signal;
        recovery.machine.unexpected_exit(error.clone(), now)
    };
    warn!(%error, signal, "sing-box exited unexpectedly");
    if gave_up {
        warn!(attempts = MAX_ATTEMPTS, "sing-box recovery gave up");
    }
}

async fn observation(
    state: &Arc<AppState>,
    operation_free: bool,
    core_running: bool,
) -> Observation {
    let wanted = super::runtime::wanted_state(state).await;
    let config = state.config.read().await;
    let has_config = !config.nodes.is_empty() || !config.subs.is_empty();
    drop(config);
    let runtime = state
        .runtime_status
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    Observation {
        runtime_error: runtime.error.clone(),
        wanted_running: wanted.running,
        initializing: state.initializing.load(Ordering::SeqCst),
        shutting_down: state.shutting_down.load(Ordering::SeqCst),
        upgrading: state.upgrading.load(Ordering::SeqCst),
        has_config,
        core_running,
        phase: runtime.phase,
        epoch: state.runtime_epoch.load(Ordering::SeqCst),
        operation_free,
    }
}

fn attempt_outcome(result: &crate::error::AppResult<()>, epoch_current: bool) -> AttemptOutcome {
    let cancelled = !epoch_current
        || matches!(
            result,
            Err(error)
                if error.to_string().contains("START_CANCELLED")
                    || matches!(error, crate::error::AppError::AlreadyRunning)
        );
    if cancelled {
        AttemptOutcome::Cancelled
    } else if result.is_ok() {
        AttemptOutcome::Success
    } else {
        AttemptOutcome::Failed
    }
}

fn spawn_attempt(state: Arc<AppState>, start: StartAttempt) {
    tokio::spawn(async move {
        info!(attempt = start.attempt, "sing-box recovery attempt started");
        let warning = state.config_warning.lock().await.clone();
        let result =
            super::startup::start_from_cache_or_bootstrap(&state, start.epoch, warning, false)
                .await;
        let outcome = attempt_outcome(&result, routing::is_current(&state, start.epoch));
        let cancelled = outcome == AttemptOutcome::Cancelled;
        let error = result
            .as_ref()
            .err()
            .map(|error| compact_reason(&error.to_string()));
        match (&result, cancelled) {
            (Ok(()), false) => info!(
                attempt = start.attempt,
                "sing-box recovery attempt succeeded"
            ),
            (_, true) => info!(
                attempt = start.attempt,
                "sing-box recovery attempt cancelled"
            ),
            (Err(error), false) => {
                warn!(attempt = start.attempt, %error, "sing-box recovery attempt failed")
            }
        }
        let gave_up = {
            let mut recovery = state
                .recovery
                .lock()
                .unwrap_or_else(|lock_error| lock_error.into_inner());
            recovery
                .machine
                .finish_attempt(start, outcome, error, Instant::now())
        };
        if gave_up {
            warn!(attempts = MAX_ATTEMPTS, "sing-box recovery gave up");
        }
    });
}

async fn reset_stale_start_phase(state: &Arc<AppState>) {
    let current_epoch = state.runtime_epoch.load(Ordering::SeqCst);
    let (phase, phase_epoch) = {
        let runtime = state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        (runtime.phase, runtime.phase_epoch)
    };
    if !matches!(phase, RuntimePhase::Preparing | RuntimePhase::Starting)
        || phase_epoch == Some(current_epoch)
    {
        return;
    }
    if super::singbox::sing_box_is_running(state).await {
        return;
    }
    let Ok(_config_update) = state.config_update.try_lock() else {
        return;
    };
    let Ok(_lifecycle) = state.sing_lifecycle.try_lock() else {
        return;
    };
    if super::singbox::sing_box_is_running(state).await {
        return;
    }
    let wanted = super::runtime::wanted_state(state).await;
    let mut runtime = state
        .runtime_status
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if runtime.phase == phase
        && runtime.phase_epoch == phase_epoch
        && phase_epoch != Some(state.runtime_epoch.load(Ordering::SeqCst))
    {
        runtime.phase = if wanted.running {
            RuntimePhase::Failed
        } else {
            RuntimePhase::Stopped
        };
        runtime.phase_epoch = None;
    }
}

async fn supervise_tick(
    state: &Arc<AppState>,
    restart: impl AsyncFnOnce(&Arc<AppState>, (u32, Instant), u64),
) {
    reset_stale_start_phase(state).await;
    let now = Instant::now();
    let epoch = state.runtime_epoch.load(Ordering::SeqCst);
    let child = super::singbox::running_child(state).await;
    let core_running = child.is_some();
    let (config_update, lifecycle, operation_free) = if core_running {
        (None, None, true)
    } else {
        match state.config_update.try_lock() {
            Ok(config_update) => match state.sing_lifecycle.try_lock() {
                Ok(lifecycle) => (Some(config_update), Some(lifecycle), true),
                Err(_) => (None, None, false),
            },
            Err(_) => (None, None, false),
        }
    };
    let core_running = if operation_free && !core_running {
        super::singbox::sing_box_is_running(state).await
    } else {
        core_running
    };
    let observed = observation(state, operation_free, core_running).await;
    drop(lifecycle);
    drop(config_update);
    let (outcome, recovering) = {
        let mut recovery = state
            .recovery
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let recovering = recovery.machine.active.is_some();
        (recovery.machine.observe(observed, now), recovering)
    };
    if outcome.gave_up {
        warn!(attempts = MAX_ATTEMPTS, "sing-box recovery gave up");
    }
    if let Some(start) = outcome.start {
        spawn_attempt(state.clone(), start);
    } else if let Some((pid, started_at)) = child {
        if !recovering
            && core_watch::unresponsive_secs(state, pid, started_at).is_some()
            && core_watch::lock(state).restarts.due(core_watch::now())
        {
            // Keep probing during preparation, but never start crash recovery in the gap.
            restart(state, (pid, started_at), epoch).await;
            if super::singbox::running_child(state).await != child {
                state
                    .recovery
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .machine
                    .running_since = None;
            }
        }
    }
}

pub async fn run(state: Arc<AppState>, timings: Timings) {
    state
        .recovery
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .machine
        .timings = timings.clone();
    let mut interval = tokio::time::interval(timings.tick);
    loop {
        interval.tick().await;
        if state.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        supervise_tick(&state, restart_unresponsive).await;
    }
}

pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(run(state, Timings::default()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timings() -> Timings {
        Timings {
            pauses: [
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(15),
                Duration::from_secs(30),
                Duration::from_secs(60),
                Duration::from_secs(120),
                Duration::from_secs(300),
                Duration::from_secs(600),
                Duration::from_secs(900),
                Duration::from_secs(1800),
            ],
            stable_run: Duration::from_secs(600),
            tick: Duration::from_millis(500),
        }
    }

    fn observation() -> Observation {
        Observation {
            wanted_running: true,
            initializing: false,
            shutting_down: false,
            upgrading: false,
            has_config: true,
            core_running: false,
            phase: RuntimePhase::Failed,
            runtime_error: None,
            epoch: 0,
            operation_free: true,
        }
    }

    fn start_due(machine: &mut SupervisorMachine, at: Instant) -> StartAttempt {
        let outcome = machine.observe(observation(), at);
        outcome.start.expect("start attempt must be due")
    }

    #[tokio::test]
    async fn failed_preparation_is_recorded_and_recovery_plans_another_attempt() {
        let _lock = crate::test_support::runtime_dir_lock().lock().await;
        let state = crate::test_support::app_state(crate::models::Config::default());
        let epoch = state.runtime_epoch.load(Ordering::SeqCst);
        let plan = crate::test_support::write_pool_runtime_plan(epoch).await;
        routing::status_with_epoch(
            &state,
            RuntimePhase::Preparing,
            Some(plan.clone()),
            None,
            Some(epoch),
        );
        super::super::singbox::fail_preparation_for_test(true);
        let result = {
            let _lifecycle = state.sing_lifecycle.lock().await;
            super::super::singbox::start_locked(&state, crate::models::ProxyMode::Pool, epoch).await
        };
        super::super::singbox::fail_preparation_for_test(false);

        assert_eq!(result.unwrap_err().to_string(), "TEST_PREPARATION_FAILED");
        let runtime = state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(runtime.phase, RuntimePhase::Failed);
        assert_eq!(runtime.error.as_deref(), Some("TEST_PREPARATION_FAILED"));
        assert_eq!(runtime.routing, Some(plan));

        let mut machine = SupervisorMachine::new(timings());
        let mut failed = observation();
        failed.phase = runtime.phase;
        failed.runtime_error = runtime.error;
        failed.epoch = epoch;
        let start = Instant::now();
        machine.observe(failed.clone(), start);
        assert_eq!(machine.api_state().0, RecoveryState::Waiting);
        let retry = machine.observe(failed, start + timings().pauses[0]).start;
        assert_eq!(retry.map(|retry| retry.attempt), Some(1));
    }

    #[test]
    fn an_operation_delays_only_a_series_that_has_not_begun() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        let mut busy = observation();
        busy.operation_free = false;

        machine.observe(busy.clone(), start);
        assert_eq!(machine.api_state().0, RecoveryState::Idle);
        machine.observe(busy, start + Duration::from_secs(30));
        assert_eq!(machine.api_state().0, RecoveryState::Idle);

        machine.observe(observation(), start + Duration::from_secs(31));
        assert_eq!(machine.api_state().0, RecoveryState::Waiting);
        assert_eq!(machine.next_at, Some(start + Duration::from_secs(33)));
    }

    #[test]
    fn a_crash_during_an_operation_is_reported_at_once_and_not_lost() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        let mut busy = observation();
        busy.operation_free = false;
        machine.observe(busy.clone(), start);
        assert_eq!(machine.api_state().0, RecoveryState::Idle);

        machine.unexpected_exit("crash".into(), start + Duration::from_secs(1));
        assert_eq!(machine.api_state().0, RecoveryState::Waiting);
        assert_eq!(machine.next_at, Some(start + Duration::from_secs(3)));
        machine.observe(busy, start + Duration::from_secs(2));
        assert_eq!(machine.api_state().0, RecoveryState::Waiting);
        assert_eq!(machine.next_at, Some(start + Duration::from_secs(3)));
    }

    #[test]
    fn waiting_is_reported_as_starting_while_a_start_phase_replaces_the_core() {
        let start = Instant::now();
        let mut runtime = RecoveryRuntime::default();
        runtime.machine.unexpected_exit("crash".into(), start);

        let status = runtime.status(
            start + Duration::from_millis(100),
            false,
            RuntimePhase::Starting,
        );
        assert_eq!(status.state, RecoveryState::Starting);
        assert_eq!(status.attempt, 1);
        assert_eq!(status.next_attempt_secs, None);
        assert_eq!(status.last_error.as_deref(), Some("crash"));
    }

    #[test]
    fn backoff_pauses_precede_attempts_and_the_tenth_failure_gives_up() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        assert!(machine.observe(observation(), start).start.is_none());
        assert!(machine
            .observe(observation(), start + Duration::from_millis(1999))
            .start
            .is_none());
        let first = start_due(&mut machine, start + Duration::from_secs(2));
        assert_eq!(first.attempt, 1);
        assert!(
            machine.finish_attempt(
                first,
                AttemptOutcome::Failed,
                Some("failed".into()),
                start + Duration::from_secs(3),
            ) == false
        );
        assert!(machine
            .observe(observation(), start + Duration::from_secs(7))
            .start
            .is_none());
        let second = start_due(&mut machine, start + Duration::from_secs(8));
        assert_eq!(second.attempt, 2);
        assert_eq!(machine.api_state().0, RecoveryState::Starting);

        let mut now = start + Duration::from_secs(8);
        for expected in 2..MAX_ATTEMPTS {
            assert_eq!(machine.active.unwrap().attempt, expected);
            machine.finish_attempt(
                machine.active.unwrap(),
                AttemptOutcome::Failed,
                Some("failed".into()),
                now,
            );
            now += machine.pause(expected);
            let attempt = start_due(&mut machine, now);
            assert_eq!(attempt.attempt, expected + 1);
        }
        assert!(machine.finish_attempt(
            machine.active.unwrap(),
            AttemptOutcome::Failed,
            Some("failed".into()),
            now,
        ));
        assert_eq!(machine.api_state().0, RecoveryState::GaveUp);
        assert!(machine
            .observe(observation(), now + Duration::from_secs(3600))
            .start
            .is_none());
    }

    #[test]
    fn stable_run_resets_the_series_but_a_short_run_does_not() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        machine.observe(observation(), start);
        let first = start_due(&mut machine, start + Duration::from_secs(2));
        machine.finish_attempt(
            first,
            AttemptOutcome::Success,
            None,
            start + Duration::from_secs(3),
        );

        let mut running = observation();
        running.core_running = true;
        machine.observe(running.clone(), start + Duration::from_secs(3));
        machine.observe(running.clone(), start + Duration::from_secs(300));
        machine.unexpected_exit("exit".into(), start + Duration::from_secs(300));
        assert_eq!(machine.next_at, Some(start + Duration::from_secs(305)));

        let mut machine = SupervisorMachine::new(timings());
        machine.observe(observation(), start);
        let first = start_due(&mut machine, start + Duration::from_secs(2));
        machine.finish_attempt(
            first,
            AttemptOutcome::Success,
            None,
            start + Duration::from_secs(3),
        );
        machine.observe(running.clone(), start + Duration::from_secs(3));
        machine.observe(running.clone(), start + Duration::from_secs(603));
        machine.unexpected_exit("exit".into(), start + Duration::from_secs(603));
        assert_eq!(machine.attempts, 0);
        assert_eq!(machine.next_at, Some(start + Duration::from_secs(605)));
    }

    #[test]
    fn epoch_change_resets_even_after_giving_up() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        machine.attempts = MAX_ATTEMPTS;
        machine.state = RecoveryState::GaveUp;
        machine.observe(observation(), start);
        assert_eq!(machine.api_state().0, RecoveryState::GaveUp);
        let mut changed = observation();
        changed.epoch = 1;
        machine.observe(changed, start + Duration::from_secs(1));
        assert_eq!(machine.attempts, 0);
        assert_eq!(machine.api_state().0, RecoveryState::Waiting);
    }

    #[test]
    fn wanted_stopped_clears_the_series() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        machine.observe(observation(), start);
        assert_eq!(machine.api_state().0, RecoveryState::Waiting);
        let mut stopped = observation();
        stopped.wanted_running = false;
        machine.observe(stopped, start + Duration::from_secs(1));
        assert_eq!(machine.api_state().0, RecoveryState::Idle);
        assert_eq!(machine.attempts, 0);
        assert!(machine.last_error.is_none());
    }

    #[test]
    fn cancelled_attempt_is_not_counted_as_a_failure() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        machine.observe(observation(), start);
        let first = start_due(&mut machine, start + Duration::from_secs(2));
        assert!(!machine.finish_attempt(
            first,
            AttemptOutcome::Cancelled,
            None,
            start + Duration::from_secs(3)
        ));
        assert_eq!(machine.attempts, 0);
        machine.observe(observation(), start + Duration::from_secs(3));
        assert_eq!(machine.next_at, Some(start + Duration::from_secs(5)));
    }

    #[test]
    fn a_core_already_running_leaves_waiting_without_losing_the_series() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        machine.observe(observation(), start);
        assert_eq!(machine.api_state().0, RecoveryState::Waiting);
        machine.last_error = Some("failed".into());

        let mut running = observation();
        running.core_running = true;
        machine.observe(running, start + Duration::from_secs(1));

        assert_eq!(machine.api_state().0, RecoveryState::Idle);
        assert_eq!(machine.attempts, 0);
        assert_eq!(machine.last_error.as_deref(), Some("failed"));
    }

    #[test]
    fn a_core_already_running_leaves_gave_up_without_losing_the_series() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        machine.attempts = MAX_ATTEMPTS;
        machine.state = RecoveryState::GaveUp;
        machine.last_error = Some("failed".into());

        let mut running = observation();
        running.core_running = true;
        machine.observe(running, start);

        assert_eq!(machine.api_state().0, RecoveryState::Idle);
        assert_eq!(machine.attempts, MAX_ATTEMPTS);
        assert_eq!(machine.last_error.as_deref(), Some("failed"));
    }

    #[test]
    fn waiting_after_a_boot_failure_borrows_the_runtime_reason_without_counting_it() {
        let start = Instant::now();
        let mut machine = SupervisorMachine::new(timings());
        let mut failed = observation();
        failed.runtime_error = Some("boot start failed".into());
        machine.observe(failed, start);

        assert_eq!(machine.attempts, 0);
        assert_eq!(machine.last_error.as_deref(), Some("boot start failed"));
        assert_eq!(machine.next_at, Some(start + Duration::from_secs(2)));
    }

    #[test]
    fn current_epoch_cancellation_and_already_running_are_not_failed_attempts() {
        let cancelled: crate::error::AppResult<()> = Err(crate::error::AppError::message(
            "START_CANCELLED: activation superseded by another request",
        ));
        assert_eq!(attempt_outcome(&cancelled, true), AttemptOutcome::Cancelled);
        let already_running: crate::error::AppResult<()> =
            Err(crate::error::AppError::AlreadyRunning);
        assert_eq!(
            attempt_outcome(&already_running, true),
            AttemptOutcome::Cancelled
        );
        let failed: crate::error::AppResult<()> =
            Err(crate::error::AppError::message("bad config"));
        assert_eq!(attempt_outcome(&failed, true), AttemptOutcome::Failed);
    }

    #[tokio::test]
    async fn hung_child_waits_for_crash_recovery_and_failed_replacement_keeps_its_series() {
        let state = crate::test_support::app_state(crate::models::Config {
            subs: vec!["https://example.com/sub".into()],
            ..Default::default()
        });
        state.wanted_state.lock().await.state.running = true;
        crate::test_support::fake_core(&state).await;
        let child = super::super::singbox::running_child(&state).await;
        core_watch::tests::simulate_hang(&state, child);
        note_unexpected_exit(&state, Some(9), "first crash".into());
        let start = {
            let mut recovery = state.recovery.lock().unwrap();
            start_due(
                &mut recovery.machine,
                Instant::now() + Duration::from_secs(2),
            )
        };
        supervise_tick(&state, async |_, _, _| {
            panic!("crash recovery is still active")
        })
        .await;
        state.recovery.lock().unwrap().machine.finish_attempt(
            start,
            AttemptOutcome::Success,
            None,
            Instant::now(),
        );
        supervise_tick(&state, async |state, target, epoch| {
            assert_eq!(Some(target), child);
            assert_eq!(epoch, 0);
            assert!(super::super::singbox::stop_locked(state).await.is_none());
            routing::status(
                state,
                RuntimePhase::Failed,
                None,
                Some("start failed".into()),
            );
        })
        .await;

        let before = Instant::now();
        supervise_tick(&state, async |_, _, _| panic!("no live child")).await;
        let recovery = state.recovery.lock().unwrap();
        assert_eq!(recovery.exits, 1);
        assert_eq!(recovery.machine.state, RecoveryState::Waiting);
        assert_eq!(recovery.machine.attempts, 1);
        assert!(recovery.machine.next_at.unwrap() >= before + timings().pauses[1]);
    }

    #[tokio::test]
    async fn held_config_and_lifecycle_locks_delay_a_new_series_without_losing_it() {
        for hold_config in [true, false] {
            let state = crate::test_support::app_state(crate::models::Config {
                subs: vec!["https://example.com/sub".into()],
                ..Default::default()
            });
            state.wanted_state.lock().await.state = crate::services::runtime::RuntimeState {
                running: true,
                user_stopped: false,
            };
            state.initializing.store(false, Ordering::SeqCst);
            let config_guard = if hold_config {
                Some(state.config_update.lock().await)
            } else {
                None
            };
            let lifecycle_guard = if hold_config {
                None
            } else {
                Some(state.sing_lifecycle.lock().await)
            };

            supervise_tick(&state, restart_unresponsive).await;
            assert_eq!(
                state
                    .recovery
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .machine
                    .state,
                RecoveryState::Idle,
                "hold_config={hold_config}"
            );

            drop(lifecycle_guard);
            drop(config_guard);
            supervise_tick(&state, restart_unresponsive).await;
            assert_eq!(
                state
                    .recovery
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .machine
                    .state,
                RecoveryState::Waiting,
                "hold_config={hold_config}"
            );
        }
    }

    #[tokio::test]
    async fn stale_preparing_and_starting_phases_are_reset_so_a_new_attempt_can_follow() {
        let state = crate::test_support::app_state(crate::models::Config::default());
        for phase in [RuntimePhase::Preparing, RuntimePhase::Starting] {
            let old_epoch = state
                .runtime_epoch
                .load(std::sync::atomic::Ordering::SeqCst);
            routing::status_with_epoch(&state, phase, None, None, Some(old_epoch));
            routing::supersede(&state);
            state.wanted_state.lock().await.state = crate::services::runtime::RuntimeState {
                running: true,
                user_stopped: false,
            };

            reset_stale_start_phase(&state).await;

            let runtime = state
                .runtime_status
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            assert_eq!(runtime.phase, RuntimePhase::Failed);
            assert_eq!(runtime.phase_epoch, None);

            let mut machine = SupervisorMachine::new(timings());
            let mut down = observation();
            down.phase = runtime.phase;
            down.epoch = state
                .runtime_epoch
                .load(std::sync::atomic::Ordering::SeqCst);
            machine.observe(down, Instant::now());
            assert_eq!(machine.api_state().0, RecoveryState::Waiting);
        }
    }

    #[tokio::test]
    async fn a_current_user_start_phase_is_never_reset_as_stale() {
        let state = crate::test_support::app_state(crate::models::Config::default());
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        routing::status_with_epoch(&state, RuntimePhase::Starting, None, None, Some(epoch));

        reset_stale_start_phase(&state).await;

        let runtime = state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(runtime.phase, RuntimePhase::Starting);
        assert_eq!(runtime.phase_epoch, Some(epoch));
    }

    #[test]
    fn lifecycle_states_and_foreign_start_phases_block_recovery() {
        let start = Instant::now();
        for (initializing, shutting_down, upgrading, phase) in [
            (true, false, false, RuntimePhase::Failed),
            (false, true, false, RuntimePhase::Failed),
            (false, false, true, RuntimePhase::Failed),
            (false, false, false, RuntimePhase::Preparing),
            (false, false, false, RuntimePhase::Starting),
        ] {
            let mut machine = SupervisorMachine::new(timings());
            let mut blocked = observation();
            blocked.initializing = initializing;
            blocked.shutting_down = shutting_down;
            blocked.upgrading = upgrading;
            blocked.phase = phase;
            assert!(machine
                .observe(blocked, start + Duration::from_secs(60))
                .start
                .is_none());
        }

        let mut machine = SupervisorMachine::new(timings());
        let mut locked = observation();
        locked.operation_free = false;
        assert!(machine
            .observe(locked, start + Duration::from_secs(60))
            .start
            .is_none());
    }
}
