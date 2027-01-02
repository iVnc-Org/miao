use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::stream::{FuturesUnordered, StreamExt};
use serde_json::Value;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::models::{LastProxy, NodeHealthState};
use crate::services::proxy::load_last_proxy;
use crate::state::{AppState, NodeHealthRuntime};

use super::{core_watch::while_responsive, routing::RuntimePhase};

pub(crate) const CONTROLLER_BASE: &str = "http://127.0.0.1:6262";
pub(crate) const PROBE_URLS: [&str; 2] =
    ["https://www.gstatic.com/generate_204", "https://github.com"];

#[derive(Clone)]
pub struct Timings {
    pub probe_timeout: Duration,
    pub controller_timeout: Duration,
    pub healthy_interval: Duration,
    pub failure_retry: Duration,
    pub inconclusive_retry: Duration,
    pub return_interval: Duration,
    pub batch_wait: Duration,
    pub first_search_retry: Duration,
    pub second_search_retry: Duration,
    pub steady_search_retry: Duration,
    pub relapse_window: Duration,
    pub panel_ttl: Duration,
    pub tick: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            probe_timeout: Duration::from_secs(5),
            controller_timeout: Duration::from_secs(2),
            healthy_interval: Duration::from_secs(30),
            failure_retry: Duration::from_secs(5),
            inconclusive_retry: Duration::from_secs(1),
            return_interval: Duration::from_secs(60),
            batch_wait: Duration::from_secs(1),
            first_search_retry: Duration::from_secs(60),
            second_search_retry: Duration::from_secs(120),
            steady_search_retry: Duration::from_secs(300),
            relapse_window: Duration::from_secs(30 * 60),
            panel_ttl: Duration::from_secs(30),
            tick: Duration::from_secs(2),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    pid: u32,
    chosen: String,
    active: String,
    saved: Option<String>,
    members: Vec<String>,
    auto_switch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecisionBasis {
    generation: u64,
    pid: u32,
    chosen: String,
    active: String,
    saved: Option<String>,
    auto_switch: bool,
}

impl DecisionBasis {
    fn new(generation: u64, snapshot: &Snapshot) -> Self {
        Self {
            generation,
            pid: snapshot.pid,
            chosen: snapshot.chosen.clone(),
            active: snapshot.active.clone(),
            saved: snapshot.saved.clone(),
            auto_switch: snapshot.auto_switch,
        }
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    name: String,
    delay_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecisionStage {
    RecheckDue,
    Rechecking,
    SwitchDue,
    Switching,
}

#[derive(Clone, Debug)]
struct Decision {
    candidate: Candidate,
    basis: DecisionBasis,
    stage: DecisionStage,
    next: Instant,
}

struct Outage {
    chosen: String,
    confirmed_at: Instant,
    dead: String,
    temporary: Option<String>,
    all_down: bool,
    empty_searches: u32,
    search_due: Option<Instant>,
    search_inflight: bool,
    decision: Option<Decision>,
    return_due: Option<Instant>,
    return_inflight: bool,
    return_successes: u32,
    return_ready: bool,
    return_switch_inflight: bool,
}

impl Outage {
    fn new(chosen: String, dead: String, now: Instant) -> Self {
        Self {
            chosen,
            confirmed_at: now,
            dead,
            temporary: None,
            all_down: false,
            empty_searches: 0,
            search_due: None,
            search_inflight: false,
            decision: None,
            return_due: None,
            return_inflight: false,
            return_successes: 0,
            return_ready: false,
            return_switch_inflight: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeKind {
    Active,
    Chosen,
    Recheck,
}

#[derive(Clone, Debug)]
enum Action {
    Probe {
        generation: u64,
        kind: ProbeKind,
        node: String,
        parallel: bool,
    },
    Search {
        generation: u64,
        basis: DecisionBasis,
        candidates: Vec<String>,
    },
    Switch {
        generation: u64,
        basis: DecisionBasis,
        candidate: Candidate,
    },
    Return {
        generation: u64,
        basis: DecisionBasis,
        node: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeVerdict {
    Alive { delay_ms: u64 },
    Dead,
    Inconclusive,
}

#[derive(Clone, Debug)]
enum SearchResult {
    Candidate(Candidate),
    None,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChangeOutcome {
    Applied,
    Failed,
    Dropped,
}

enum Completion {
    Probe {
        generation: u64,
        kind: ProbeKind,
        node: String,
        verdict: ProbeVerdict,
        ended: Instant,
    },
    Search {
        generation: u64,
        basis: DecisionBasis,
        result: SearchResult,
        ended: Instant,
    },
    Switch {
        generation: u64,
        basis: DecisionBasis,
        candidate: Candidate,
        outcome: ChangeOutcome,
        ended: Instant,
    },
    Return {
        generation: u64,
        basis: DecisionBasis,
        node: String,
        outcome: ChangeOutcome,
        ended: Instant,
    },
}

struct FailoverMachine {
    timings: Timings,
    context: Option<Snapshot>,
    generation: u64,
    healthy: bool,
    failures: u32,
    active_due: Option<Instant>,
    active_inflight: bool,
    outage: Option<Outage>,
    known_dead: HashSet<String>,
    return_required: u32,
    last_return_at: Option<Instant>,
    relapse_counted: bool,
}

impl FailoverMachine {
    fn new(timings: Timings) -> Self {
        Self {
            timings,
            context: None,
            generation: 0,
            healthy: false,
            failures: 0,
            active_due: None,
            active_inflight: false,
            outage: None,
            known_dead: HashSet::new(),
            return_required: 3,
            last_return_at: None,
            relapse_counted: false,
        }
    }

    fn clear_runtime_state(&mut self) {
        self.healthy = false;
        self.failures = 0;
        self.active_due = None;
        self.active_inflight = false;
        self.outage = None;
    }

    fn clear_inflight(&mut self, now: Instant) {
        self.active_inflight = false;
        self.active_due = Some(now);
        if let Some(outage) = self.outage.as_mut() {
            outage.search_inflight = false;
            outage.decision = None;
            if outage.return_inflight && outage.return_due.is_none() {
                outage.return_due = Some(now);
            }
            outage.return_inflight = false;
            outage.return_switch_inflight = false;
        }
    }

    fn bump_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    fn observe_core_unavailable(&mut self) {
        if self.context.is_some() {
            self.bump_generation();
        }
        self.context = None;
        self.clear_runtime_state();
    }

    fn observe_panel_gone(&mut self) {
        if self.context.is_some() {
            self.bump_generation();
        }
        self.context = None;
        self.clear_runtime_state();
        self.known_dead.clear();
        self.return_required = 3;
        self.last_return_at = None;
        self.relapse_counted = false;
    }

    fn observe(&mut self, mut snapshot: Snapshot, now: Instant) {
        let saved_is_valid = snapshot
            .saved
            .as_ref()
            .is_some_and(|saved| snapshot.members.iter().any(|member| member == saved));
        if !saved_is_valid {
            if let (Some(context), Some(outage)) = (self.context.as_ref(), self.outage.as_ref()) {
                let running_candidate = outage.decision.as_ref().is_some_and(|decision| {
                    decision.stage == DecisionStage::Switching
                        && decision.candidate.name == snapshot.active
                });
                let our_temporary = context.pid == snapshot.pid
                    && (outage.temporary.as_deref() == Some(snapshot.active.as_str())
                        || running_candidate);
                if our_temporary {
                    snapshot.chosen = outage.chosen.clone();
                }
            }
        }

        let identity_changed = self.context.as_ref().map_or(true, |current| {
            current.pid != snapshot.pid
                || current.chosen != snapshot.chosen
                || current.active != snapshot.active
        });

        if identity_changed {
            let pending_candidate = self.context.as_ref().and_then(|current| {
                if current.pid != snapshot.pid
                    || current.chosen != snapshot.chosen
                    || current.saved != snapshot.saved
                    || current.auto_switch != snapshot.auto_switch
                {
                    return None;
                }
                self.outage.as_ref().and_then(|outage| {
                    outage.decision.as_ref().and_then(|decision| {
                        (decision.stage == DecisionStage::Switching
                            && decision.basis.active == current.active
                            && decision.candidate.name == snapshot.active)
                            .then(|| decision.candidate.clone())
                    })
                })
            });
            if let Some(candidate) = pending_candidate {
                let returning_to_chosen = self
                    .outage
                    .as_ref()
                    .is_some_and(|outage| outage.chosen == candidate.name);
                self.bump_generation();
                self.clear_inflight(now);
                self.context = Some(snapshot);
                if returning_to_chosen {
                    self.finish_outage();
                    self.last_return_at = Some(now);
                    self.relapse_counted = false;
                    self.active_due = Some(now + self.timings.healthy_interval);
                } else {
                    if let Some(outage) = self.outage.as_mut() {
                        outage.temporary = Some(candidate.name);
                        outage.all_down = false;
                        outage.empty_searches = 0;
                        outage.search_due = None;
                        outage.return_successes = 0;
                        outage.return_ready = false;
                        outage.return_due = Some(now + self.timings.return_interval);
                    }
                    self.healthy = false;
                    self.failures = 0;
                    self.active_due = Some(now);
                }
                return;
            }

            let pending_return = self.context.as_ref().is_some_and(|current| {
                current.pid == snapshot.pid
                    && current.chosen == snapshot.chosen
                    && current.saved == snapshot.saved
                    && current.auto_switch == snapshot.auto_switch
                    && self.outage.as_ref().is_some_and(|outage| {
                        outage.return_switch_inflight
                            && outage.chosen == snapshot.active
                            && outage.temporary.as_deref() == Some(current.active.as_str())
                    })
            });
            if pending_return {
                self.context = Some(snapshot);
                self.finish_outage();
                self.last_return_at = Some(now);
                self.relapse_counted = false;
                self.active_due = Some(now + self.timings.healthy_interval);
                return;
            }

            if self
                .context
                .as_ref()
                .is_some_and(|current| current.chosen != snapshot.chosen)
            {
                self.return_required = 3;
                self.last_return_at = None;
                self.relapse_counted = false;
            }
            self.bump_generation();
            self.clear_runtime_state();
            self.context = Some(snapshot);
            self.active_due = Some(now);
            return;
        }

        let auto_changed = self
            .context
            .as_ref()
            .is_some_and(|current| current.auto_switch != snapshot.auto_switch);
        let auto_enabled = snapshot.auto_switch;
        let active = snapshot.active.clone();
        if let Some(context) = self.context.as_mut() {
            *context = snapshot;
        }

        if auto_changed {
            self.bump_generation();
            self.clear_inflight(now);
            if let Some(outage) = self.outage.as_mut() {
                outage.search_due =
                    if auto_enabled && (outage.temporary.is_none() || outage.dead == active) {
                        Some(now)
                    } else {
                        None
                    };
            }
        }
    }

    fn matches_basis(&self, basis: &DecisionBasis) -> bool {
        if self.generation != basis.generation {
            return false;
        }
        let Some(context) = self.context.as_ref() else {
            return false;
        };
        context.pid == basis.pid
            && context.chosen == basis.chosen
            && context.active == basis.active
            && context.saved == basis.saved
            && context.auto_switch == basis.auto_switch
    }

    fn matches_basis_except_saved(&self, basis: &DecisionBasis) -> bool {
        let Some(context) = self.context.as_ref() else {
            return false;
        };
        context.pid == basis.pid
            && context.chosen == basis.chosen
            && context.active == basis.active
            && context.auto_switch == basis.auto_switch
    }

    fn report(&self) -> NodeHealthRuntime {
        let Some(context) = self.context.as_ref() else {
            return NodeHealthRuntime::unknown();
        };
        let Some(outage) = self.outage.as_ref() else {
            return NodeHealthRuntime {
                state: if self.healthy {
                    NodeHealthState::Ok
                } else {
                    NodeHealthState::Unknown
                },
                node: self.healthy.then(|| context.active.clone()),
                active: Some(context.active.clone()),
                outage_since: None,
                temporary: false,
            };
        };

        let searching = outage.search_inflight || outage.decision.is_some();
        let state = if outage.all_down && context.auto_switch {
            NodeHealthState::AllDown
        } else if outage.dead == context.active {
            NodeHealthState::Down
        } else if outage.temporary.is_some() && !searching {
            NodeHealthState::Switched
        } else {
            NodeHealthState::Down
        };
        let node = match state {
            NodeHealthState::Down => outage.dead.clone(),
            NodeHealthState::Switched | NodeHealthState::AllDown => outage.chosen.clone(),
            _ => context.active.clone(),
        };
        NodeHealthRuntime {
            state,
            node: Some(node),
            active: Some(context.active.clone()),
            outage_since: Some(outage.confirmed_at),
            temporary: outage.temporary.is_some(),
        }
    }

    fn candidates_for(context: &Snapshot, dead: &str) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();
        if context.chosen != dead
            && context
                .members
                .iter()
                .any(|member| member == &context.chosen)
            && seen.insert(context.chosen.clone())
        {
            candidates.push(context.chosen.clone());
        }
        for member in &context.members {
            if member != dead && seen.insert(member.clone()) {
                candidates.push(member.clone());
            }
        }
        candidates
    }

    fn take_actions(&mut self, now: Instant) -> Vec<Action> {
        let Some(context) = self.context.clone() else {
            return Vec::new();
        };
        let mut actions = Vec::new();

        if !self.active_inflight && self.active_due.is_some_and(|due| due <= now) {
            self.active_inflight = true;
            let node = context.active.clone();
            let parallel = self.failures > 0 || self.known_dead.contains(&node);
            actions.push(Action::Probe {
                generation: self.generation,
                kind: ProbeKind::Active,
                node,
                parallel,
            });
        }

        if let Some(outage) = self.outage.as_mut() {
            if context.auto_switch
                && !outage.search_inflight
                && outage.decision.is_none()
                && outage.search_due.is_some_and(|due| due <= now)
            {
                outage.search_inflight = true;
                let basis = DecisionBasis::new(self.generation, &context);
                let candidates = Self::candidates_for(&context, &outage.dead);
                actions.push(Action::Search {
                    generation: self.generation,
                    basis,
                    candidates,
                });
            }

            if let Some(decision) = outage.decision.as_mut() {
                match decision.stage {
                    DecisionStage::RecheckDue if decision.next <= now => {
                        decision.stage = DecisionStage::Rechecking;
                        actions.push(Action::Probe {
                            generation: self.generation,
                            kind: ProbeKind::Recheck,
                            node: decision.basis.active.clone(),
                            parallel: true,
                        });
                    }
                    DecisionStage::SwitchDue if decision.next <= now => {
                        decision.stage = DecisionStage::Switching;
                        actions.push(Action::Switch {
                            generation: self.generation,
                            basis: decision.basis.clone(),
                            candidate: decision.candidate.clone(),
                        });
                    }
                    _ => {}
                }
            }

            if outage.temporary.is_some() {
                if outage.return_ready && !outage.return_switch_inflight {
                    outage.return_switch_inflight = true;
                    actions.push(Action::Return {
                        generation: self.generation,
                        basis: DecisionBasis::new(self.generation, &context),
                        node: outage.chosen.clone(),
                    });
                } else if !outage.return_ready
                    && !outage.return_inflight
                    && outage.return_due.is_some_and(|due| due <= now)
                {
                    outage.return_inflight = true;
                    actions.push(Action::Probe {
                        generation: self.generation,
                        kind: ProbeKind::Chosen,
                        node: outage.chosen.clone(),
                        parallel: false,
                    });
                }
            }
        }

        actions
    }

    fn finish_outage(&mut self) {
        self.outage = None;
        self.healthy = true;
        self.failures = 0;
        self.active_inflight = false;
        self.bump_generation();
    }

    fn confirm_dead(&mut self, node: &str, now: Instant) {
        let Some(context) = self.context.clone() else {
            return;
        };

        self.known_dead.insert(node.to_string());
        let mut newly_confirmed = false;
        if self.outage.is_none() {
            if node == context.chosen {
                if let Some(returned_at) = self.last_return_at {
                    let since_return = now.checked_duration_since(returned_at);
                    if since_return.is_some_and(|elapsed| elapsed <= self.timings.relapse_window) {
                        if !self.relapse_counted {
                            self.return_required = (self.return_required * 2).min(24);
                            self.relapse_counted = true;
                        }
                    } else {
                        self.return_required = 3;
                    }
                }
            }
            self.outage = Some(Outage::new(context.chosen.clone(), node.to_string(), now));
            newly_confirmed = true;
        } else if self
            .outage
            .as_ref()
            .is_some_and(|outage| outage.dead != node)
        {
            if let Some(outage) = self.outage.as_mut() {
                outage.dead = node.to_string();
                outage.all_down = false;
                outage.empty_searches = 0;
                outage.decision = None;
                outage.search_due = None;
            }
            newly_confirmed = true;
        }

        if newly_confirmed && context.auto_switch {
            if let Some(outage) = self.outage.as_mut() {
                outage.search_due = Some(now);
            }
        }
    }

    fn temporary_recovered(&mut self, ended: Instant) {
        self.healthy = true;
        self.failures = 0;
        self.bump_generation();
        self.clear_inflight(ended);
        if let Some(outage) = self.outage.as_mut() {
            outage.dead = outage.chosen.clone();
            outage.all_down = false;
            outage.empty_searches = 0;
            outage.search_due = None;
        }
        self.active_due = Some(ended + self.timings.healthy_interval);
    }

    fn active_alive(&mut self, node: &str, ended: Instant) {
        self.known_dead.remove(node);
        self.failures = 0;
        self.healthy = true;
        let temporary_recovered = self
            .outage
            .as_ref()
            .is_some_and(|outage| outage.temporary.as_deref() == Some(node) && outage.dead == node);
        if temporary_recovered {
            self.temporary_recovered(ended);
            return;
        }
        let resolves = self
            .outage
            .as_ref()
            .is_some_and(|outage| outage.temporary.as_deref() != Some(node));
        if resolves {
            self.finish_outage();
        }
        self.active_due = Some(ended + self.timings.healthy_interval);
    }

    fn active_dead(&mut self, node: &str, ended: Instant) {
        let already_confirmed = self
            .outage
            .as_ref()
            .is_some_and(|outage| outage.dead == node);
        if already_confirmed {
            self.active_due = Some(ended + self.timings.healthy_interval);
            return;
        }

        self.failures += 1;
        let required = if self.known_dead.contains(node) { 1 } else { 3 };
        if self.failures >= required {
            self.failures = 0;
            self.confirm_dead(node, ended);
            self.active_due = Some(ended + self.timings.healthy_interval);
        } else {
            self.active_due = Some(ended + self.timings.failure_retry);
        }
    }

    fn chosen_probe_finished(&mut self, node: &str, verdict: ProbeVerdict, ended: Instant) {
        let Some(outage) = self.outage.as_mut() else {
            return;
        };
        outage.return_inflight = false;
        if outage.chosen != node || outage.temporary.is_none() {
            return;
        }
        match verdict {
            ProbeVerdict::Alive { .. } => {
                self.known_dead.remove(node);
                outage.return_successes += 1;
                if outage.return_successes >= self.return_required {
                    outage.return_ready = true;
                    outage.return_due = None;
                } else {
                    outage.return_due = Some(ended + self.timings.return_interval);
                }
            }
            ProbeVerdict::Dead => {
                outage.return_successes = 0;
                outage.return_due = Some(ended + self.timings.return_interval);
            }
            ProbeVerdict::Inconclusive => {
                outage.return_due = Some(ended + self.timings.inconclusive_retry);
            }
        }
    }

    fn recheck_finished(&mut self, node: &str, verdict: ProbeVerdict, ended: Instant) {
        let mut resolve_outage = false;
        let mut recover_temporary = false;
        if let Some(outage) = self.outage.as_mut() {
            if let Some(decision) = outage.decision.as_mut() {
                if decision.stage == DecisionStage::Rechecking && decision.basis.active == node {
                    match verdict {
                        ProbeVerdict::Alive { .. } => {
                            self.known_dead.remove(node);
                            recover_temporary = outage.temporary.is_some() && outage.dead == node;
                            resolve_outage = outage.temporary.is_none();
                            outage.decision = None;
                        }
                        ProbeVerdict::Dead => {
                            decision.stage = DecisionStage::SwitchDue;
                            decision.next = ended;
                        }
                        ProbeVerdict::Inconclusive => {
                            decision.stage = DecisionStage::RecheckDue;
                            decision.next = ended + self.timings.inconclusive_retry;
                        }
                    }
                }
            }
        }
        if recover_temporary {
            self.temporary_recovered(ended);
        }
        if resolve_outage {
            self.finish_outage();
            self.active_due = Some(ended + self.timings.healthy_interval);
        }
    }

    fn complete_probe(
        &mut self,
        generation: u64,
        kind: ProbeKind,
        node: String,
        verdict: ProbeVerdict,
        ended: Instant,
    ) {
        if generation != self.generation {
            return;
        }
        match kind {
            ProbeKind::Active => {
                self.active_inflight = false;
                if self
                    .context
                    .as_ref()
                    .is_none_or(|context| context.active != node)
                {
                    return;
                }
                match verdict {
                    ProbeVerdict::Alive { .. } => self.active_alive(&node, ended),
                    ProbeVerdict::Dead => self.active_dead(&node, ended),
                    ProbeVerdict::Inconclusive => {
                        self.active_due = Some(ended + self.timings.inconclusive_retry)
                    }
                }
            }
            ProbeKind::Chosen => self.chosen_probe_finished(&node, verdict, ended),
            ProbeKind::Recheck => self.recheck_finished(&node, verdict, ended),
        }
    }

    fn complete_search(
        &mut self,
        generation: u64,
        basis: DecisionBasis,
        result: SearchResult,
        ended: Instant,
    ) {
        if generation != self.generation {
            return;
        }
        if let Some(outage) = self.outage.as_mut() {
            outage.search_inflight = false;
        }
        let valid_outage = self
            .outage
            .as_ref()
            .is_some_and(|outage| outage.dead == basis.active);
        if !self.matches_basis(&basis) {
            let retry = valid_outage
                && self.matches_basis_except_saved(&basis)
                && self
                    .context
                    .as_ref()
                    .is_some_and(|context| context.auto_switch);
            if retry {
                if let Some(outage) = self.outage.as_mut() {
                    outage.search_due = Some(ended + self.timings.failure_retry);
                }
            }
            return;
        }
        if !valid_outage {
            return;
        }

        match result {
            SearchResult::Cancelled => {
                if let Some(outage) = self.outage.as_mut() {
                    outage.search_due = Some(ended + self.timings.failure_retry);
                }
            }
            SearchResult::None => {
                if let Some(outage) = self.outage.as_mut() {
                    outage.all_down = true;
                    outage.empty_searches += 1;
                    let delay = match outage.empty_searches {
                        1 => self.timings.first_search_retry,
                        2 => self.timings.second_search_retry,
                        _ => self.timings.steady_search_retry,
                    };
                    outage.search_due = Some(ended + delay);
                }
            }
            SearchResult::Candidate(candidate) => {
                if let Some(outage) = self.outage.as_mut() {
                    outage.all_down = false;
                    outage.search_due = None;
                    outage.decision = Some(Decision {
                        candidate,
                        basis,
                        stage: DecisionStage::RecheckDue,
                        next: ended,
                    });
                }
            }
        }
    }

    fn complete_switch(
        &mut self,
        generation: u64,
        basis: DecisionBasis,
        candidate: Candidate,
        outcome: ChangeOutcome,
        ended: Instant,
    ) {
        if generation != self.generation {
            return;
        }
        if outcome != ChangeOutcome::Applied {
            let retry = self.matches_basis_except_saved(&basis)
                && self
                    .context
                    .as_ref()
                    .is_some_and(|context| context.auto_switch)
                && self
                    .outage
                    .as_ref()
                    .is_some_and(|outage| outage.dead == basis.active);
            if let Some(outage) = self.outage.as_mut() {
                outage.decision = None;
                outage.search_due = retry.then_some(ended + self.timings.failure_retry);
            }
            return;
        }
        if !self.matches_basis(&basis) {
            if let Some(outage) = self.outage.as_mut() {
                outage.decision = None;
            }
            return;
        }

        let returning_to_chosen = self
            .outage
            .as_ref()
            .is_some_and(|outage| outage.chosen == candidate.name);
        if let Some(context) = self.context.as_mut() {
            context.active = candidate.name.clone();
        }

        if returning_to_chosen {
            self.finish_outage();
            self.last_return_at = Some(ended);
            self.relapse_counted = false;
            self.active_due = Some(ended + self.timings.healthy_interval);
        } else {
            self.bump_generation();
            self.clear_inflight(ended);
            if let Some(outage) = self.outage.as_mut() {
                outage.temporary = Some(candidate.name.clone());
                outage.all_down = false;
                outage.empty_searches = 0;
                outage.decision = None;
                outage.search_due = None;
                outage.return_successes = 0;
                outage.return_ready = false;
                outage.return_due = Some(ended + self.timings.return_interval);
            }
            self.healthy = false;
            self.failures = 0;
            self.active_due = Some(ended);
        }
    }

    fn complete_return(
        &mut self,
        generation: u64,
        basis: DecisionBasis,
        node: String,
        outcome: ChangeOutcome,
        ended: Instant,
    ) {
        if generation != self.generation {
            return;
        }
        if outcome != ChangeOutcome::Applied {
            let retry = self.matches_basis_except_saved(&basis)
                && self
                    .outage
                    .as_ref()
                    .is_some_and(|outage| outage.temporary.is_some());
            if let Some(outage) = self.outage.as_mut() {
                outage.return_ready = false;
                outage.return_switch_inflight = false;
                outage.return_due = retry.then_some(ended + self.timings.failure_retry);
            }
            return;
        }
        if !self.matches_basis(&basis) {
            if let Some(outage) = self.outage.as_mut() {
                outage.return_switch_inflight = false;
            }
            return;
        }
        if let Some(context) = self.context.as_mut() {
            context.active = node;
        }
        self.finish_outage();
        self.last_return_at = Some(ended);
        self.relapse_counted = false;
        self.active_due = Some(ended + self.timings.healthy_interval);
    }

    fn complete(&mut self, completion: Completion) {
        match completion {
            Completion::Probe {
                generation,
                kind,
                node,
                verdict,
                ended,
            } => self.complete_probe(generation, kind, node, verdict, ended),
            Completion::Search {
                generation,
                basis,
                result,
                ended,
            } => self.complete_search(generation, basis, result, ended),
            Completion::Switch {
                generation,
                basis,
                candidate,
                outcome,
                ended,
            } => self.complete_switch(generation, basis, candidate, outcome, ended),
            Completion::Return {
                generation,
                basis,
                node,
                outcome,
                ended,
            } => self.complete_return(generation, basis, node, outcome, ended),
        }
    }
}

#[derive(Clone)]
pub(crate) struct SelectorState {
    pub(crate) now: String,
    pub(crate) all: Vec<String>,
}

fn selector_url(base: &str) -> String {
    format!("{base}/proxies/proxy")
}

pub(crate) async fn fetch_selector(
    client: &reqwest::Client,
    base: &str,
    timings: &Timings,
) -> Option<SelectorState> {
    fetch_group(client, &selector_url(base), timings).await
}

pub(crate) async fn fetch_group(
    client: &reqwest::Client,
    url: &str,
    timings: &Timings,
) -> Option<SelectorState> {
    let response = client
        .get(url)
        .timeout(timings.controller_timeout)
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let value = response.json::<Value>().await.ok()?;
    let now = value.get("now")?.as_str()?.to_string();
    let all = value
        .get("all")?
        .as_array()?
        .iter()
        .filter_map(|member| member.as_str().map(str::to_string))
        .collect::<Vec<_>>();
    if all.is_empty() {
        return None;
    }
    Some(SelectorState { now, all })
}

pub(crate) async fn probe_once(
    client: &reqwest::Client,
    base: &str,
    node: &str,
    url: &str,
    timings: &Timings,
) -> ProbeVerdict {
    let endpoint = format!(
        "{base}/proxies/{}/delay?timeout={}&url={}",
        urlencoding::encode(node),
        timings.probe_timeout.as_millis(),
        urlencoding::encode(url)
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
        Ok(value) => value
            .get("delay")
            .and_then(Value::as_u64)
            .map(|delay_ms| ProbeVerdict::Alive { delay_ms })
            .unwrap_or(ProbeVerdict::Inconclusive),
        Err(_) => ProbeVerdict::Inconclusive,
    }
}

async fn probe_node_parallel(
    client: &reqwest::Client,
    base: &str,
    node: &str,
    timings: &Timings,
) -> ProbeVerdict {
    let mut probes = FuturesUnordered::new();
    for url in PROBE_URLS {
        let client = client.clone();
        let base = base.to_string();
        let node = node.to_string();
        let timings = timings.clone();
        probes.push(async move { probe_once(&client, &base, &node, url, &timings).await });
    }

    let mut inconclusive = false;
    while let Some(verdict) = probes.next().await {
        match verdict {
            ProbeVerdict::Alive { delay_ms } => return ProbeVerdict::Alive { delay_ms },
            ProbeVerdict::Inconclusive => inconclusive = true,
            ProbeVerdict::Dead => {}
        }
    }
    if inconclusive {
        ProbeVerdict::Inconclusive
    } else {
        ProbeVerdict::Dead
    }
}

pub(crate) async fn probe_node(
    client: &reqwest::Client,
    base: &str,
    node: &str,
    timings: &Timings,
    parallel: bool,
) -> ProbeVerdict {
    if parallel {
        return probe_node_parallel(client, base, node, timings).await;
    }
    for url in PROBE_URLS {
        match probe_once(client, base, node, url, timings).await {
            ProbeVerdict::Alive { delay_ms } => return ProbeVerdict::Alive { delay_ms },
            ProbeVerdict::Inconclusive => return ProbeVerdict::Inconclusive,
            ProbeVerdict::Dead => {}
        }
    }
    ProbeVerdict::Dead
}

async fn probe_batch(
    client: &reqwest::Client,
    base: &str,
    batch: &[String],
    timings: &Timings,
) -> Option<Candidate> {
    let mut tasks = FuturesUnordered::new();
    for node in batch {
        let client = client.clone();
        let base = base.to_string();
        let node = node.clone();
        let timings = timings.clone();
        tasks.push(async move {
            let verdict = probe_node(&client, &base, &node, &timings, false).await;
            (node, verdict)
        });
    }

    let mut successes = Vec::new();
    let mut deadline = None;
    loop {
        if tasks.is_empty() {
            break;
        }
        let item = if let Some(deadline) = deadline {
            tokio::select! {
                item = tasks.next() => item,
                _ = tokio::time::sleep_until(deadline) => break,
            }
        } else {
            tasks.next().await
        };
        let Some((node, verdict)) = item else {
            break;
        };
        if let ProbeVerdict::Alive { delay_ms } = verdict {
            successes.push(Candidate {
                name: node,
                delay_ms,
            });
            if deadline.is_none() {
                deadline = Some(tokio::time::Instant::now() + timings.batch_wait);
            }
        }
    }

    successes
        .into_iter()
        .min_by_key(|candidate| candidate.delay_ms)
}

async fn current_pid(state: &Arc<AppState>) -> Option<u32> {
    let mut lock = state.sing_process.lock().await;
    let process = lock.as_mut()?;
    match process.child.try_wait() {
        Ok(None) => Some(process.pid),
        _ => None,
    }
}

pub(crate) fn saved_proxy_name(proxy: Option<LastProxy>) -> Option<String> {
    proxy.and_then(|proxy| (proxy.group == "proxy").then_some(proxy.name))
}

fn chosen_name(saved: Option<&str>, active: &str, members: &[String]) -> String {
    match saved {
        Some(name) if members.iter().any(|member| member == name) => name.to_string(),
        _ => active.to_string(),
    }
}

async fn decision_valid<F, Fut>(
    state: &Arc<AppState>,
    client: &reqwest::Client,
    base: &str,
    timings: &Timings,
    basis: &DecisionBasis,
    load_selection: &F,
) -> bool
where
    F: Fn() -> Fut,
    Fut: Future<Output = Option<LastProxy>>,
{
    if state.shutting_down.load(Ordering::SeqCst) {
        return false;
    }
    if state.config.read().await.auto_switch != basis.auto_switch {
        return false;
    }
    if current_pid(state).await != Some(basis.pid) {
        return false;
    }
    let Some(selector) = fetch_selector(client, base, timings).await else {
        return false;
    };
    if selector.now != basis.active {
        return false;
    }
    let saved = saved_proxy_name(load_selection().await);
    saved == basis.saved
}

async fn search_candidates<F, Fut>(
    state: Arc<AppState>,
    client: reqwest::Client,
    base: String,
    timings: Timings,
    basis: DecisionBasis,
    candidates: Vec<String>,
    load_selection: F,
) -> SearchResult
where
    F: Fn() -> Fut,
    Fut: Future<Output = Option<LastProxy>>,
{
    for (index, batch) in candidates.chunks(10).enumerate() {
        if index > 0 {
            if state.shutting_down.load(Ordering::SeqCst)
                || !decision_valid(&state, &client, &base, &timings, &basis, &load_selection).await
            {
                return SearchResult::Cancelled;
            }
        }
        if let Some(candidate) = probe_batch(&client, &base, batch, &timings).await {
            return SearchResult::Candidate(candidate);
        }
    }
    SearchResult::None
}

async fn close_connections(client: &reqwest::Client, base: &str, timings: &Timings, dead: &str) {
    let response = match client
        .get(format!("{base}/connections"))
        .timeout(timings.controller_timeout)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => response,
        Ok(response) => {
            warn!(status = %response.status(), "Failed to list connections after failover");
            return;
        }
        Err(error) => {
            warn!(error = %error, "Failed to list connections after failover");
            return;
        }
    };
    let value = match response.json::<Value>().await {
        Ok(value) => value,
        Err(error) => {
            warn!(error = %error, "Failed to parse connections after failover");
            return;
        }
    };
    let Some(connections) = value.get("connections").and_then(Value::as_array) else {
        return;
    };

    for connection in connections {
        let chains = connection
            .get("chains")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if !chains.contains(&dead) || !chains.contains(&"proxy") {
            continue;
        }
        let id = connection.get("id").and_then(|id| {
            id.as_str()
                .map(str::to_string)
                .or_else(|| id.as_u64().map(|number| number.to_string()))
        });
        let Some(id) = id else {
            continue;
        };
        let result = client
            .delete(format!("{base}/connections/{}", urlencoding::encode(&id)))
            .timeout(timings.controller_timeout)
            .send()
            .await;
        match result {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                warn!(status = %response.status(), "Failed to close a connection through the dead node")
            }
            Err(error) => {
                warn!(error = %error, "Failed to close a connection through the dead node")
            }
        }
    }
}

async fn perform_change<F, Fut>(
    state: Arc<AppState>,
    client: reqwest::Client,
    base: String,
    timings: Timings,
    basis: DecisionBasis,
    target: String,
    load_selection: F,
) -> ChangeOutcome
where
    F: Fn() -> Fut,
    Fut: Future<Output = Option<LastProxy>>,
{
    let _guard = state.config_update.lock().await;
    while_responsive(&state, async {
        if !decision_valid(&state, &client, &base, &timings, &basis, &load_selection).await {
            return ChangeOutcome::Dropped;
        }
        let result = client
            .put(selector_url(&base))
            .timeout(timings.controller_timeout)
            .json(&serde_json::json!({ "name": target }))
            .send()
            .await;
        if result.is_ok_and(|response| response.status().is_success()) {
            ChangeOutcome::Applied
        } else {
            ChangeOutcome::Failed
        }
    })
    .await
    .unwrap_or(ChangeOutcome::Dropped)
}

fn spawn_action<F, Fut>(
    action: Action,
    state: Arc<AppState>,
    base: String,
    timings: Timings,
    load_selection: F,
    completions: mpsc::Sender<Completion>,
) where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Option<LastProxy>> + Send + 'static,
{
    match action {
        Action::Probe {
            generation,
            kind,
            node,
            parallel,
        } => {
            let client = state.http_client.clone();
            tokio::spawn(async move {
                let verdict = probe_node(&client, &base, &node, &timings, parallel).await;
                let _ = completions
                    .send(Completion::Probe {
                        generation,
                        kind,
                        node,
                        verdict,
                        ended: Instant::now(),
                    })
                    .await;
            });
        }
        Action::Search {
            generation,
            basis,
            candidates,
            ..
        } => {
            let client = state.http_client.clone();
            let load_selection = load_selection.clone();
            tokio::spawn(async move {
                let result = search_candidates(
                    state,
                    client,
                    base,
                    timings,
                    basis.clone(),
                    candidates,
                    load_selection,
                )
                .await;
                let _ = completions
                    .send(Completion::Search {
                        generation,
                        basis,
                        result,
                        ended: Instant::now(),
                    })
                    .await;
            });
        }
        Action::Switch {
            generation,
            basis,
            candidate,
            ..
        } => {
            let client = state.http_client.clone();
            let target = candidate.name.clone();
            let dead = basis.active.clone();
            tokio::spawn(async move {
                let outcome = perform_change(
                    state,
                    client.clone(),
                    base.clone(),
                    timings.clone(),
                    basis.clone(),
                    target,
                    load_selection,
                )
                .await;
                let _ = completions
                    .send(Completion::Switch {
                        generation,
                        basis,
                        candidate,
                        outcome,
                        ended: Instant::now(),
                    })
                    .await;
                if outcome == ChangeOutcome::Applied {
                    close_connections(&client, &base, &timings, &dead).await;
                }
            });
        }
        Action::Return {
            generation,
            basis,
            node,
            ..
        } => {
            let client = state.http_client.clone();
            let target = node.clone();
            tokio::spawn(async move {
                let outcome = perform_change(
                    state,
                    client,
                    base,
                    timings,
                    basis.clone(),
                    target,
                    load_selection,
                )
                .await;
                let _ = completions
                    .send(Completion::Return {
                        generation,
                        basis,
                        node,
                        outcome,
                        ended: Instant::now(),
                    })
                    .await;
            });
        }
    }
}

async fn observe_machine<F, Fut>(
    machine: &mut FailoverMachine,
    state: &Arc<AppState>,
    base: &str,
    timings: &Timings,
    load_selection: &F,
) where
    F: Fn() -> Fut,
    Fut: Future<Output = Option<LastProxy>>,
{
    if state.shutting_down.load(Ordering::SeqCst) {
        machine.observe_core_unavailable();
        return;
    }
    let auto_switch = state.config.read().await.auto_switch;
    let panel_open = state
        .status_requested_at
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_some_and(|seen| seen.elapsed() <= timings.panel_ttl);
    if !auto_switch && !panel_open {
        machine.observe_panel_gone();
        return;
    }

    let phase = state
        .runtime_status
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .phase;
    let initializing = state.initializing.load(Ordering::SeqCst);
    if initializing || phase != RuntimePhase::Ready {
        machine.observe_core_unavailable();
        return;
    }
    let Ok(_config_update) = state.config_update.try_lock() else {
        return;
    };
    let Some(pid) = current_pid(state).await else {
        machine.observe_core_unavailable();
        return;
    };
    let Some(Some(selector)) =
        while_responsive(state, fetch_selector(&state.http_client, base, timings)).await
    else {
        return;
    };
    let saved = saved_proxy_name(load_selection().await);
    let chosen = chosen_name(saved.as_deref(), &selector.now, &selector.all);
    machine.observe(
        Snapshot {
            pid,
            chosen,
            active: selector.now,
            saved,
            members: selector.all,
            auto_switch,
        },
        Instant::now(),
    );
}

fn publish_report(state: &Arc<AppState>, report: &NodeHealthRuntime) {
    let previous = {
        let mut current = state
            .node_health
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        std::mem::replace(&mut *current, report.clone())
    };
    if previous.state == report.state
        && previous.node == report.node
        && previous.active == report.active
    {
        return;
    }
    let node = report.node.as_deref().unwrap_or("-");
    let active = report.active.as_deref().unwrap_or("-");
    match report.state {
        NodeHealthState::Down => {
            warn!(node = %node, active = %active, "Proxy node confirmed dead")
        }
        NodeHealthState::Switched => {
            warn!(node = %node, active = %active, "Proxy traffic temporarily switched")
        }
        NodeHealthState::AllDown => {
            warn!(node = %node, active = %active, "No working proxy node found")
        }
        NodeHealthState::Ok
            if matches!(
                previous.state,
                NodeHealthState::Down | NodeHealthState::Switched | NodeHealthState::AllDown
            ) =>
        {
            info!(node = %node, active = %active, "Proxy node recovered")
        }
        _ => {}
    }
}

pub async fn run(state: Arc<AppState>) {
    run_with_selection_loader(
        state,
        CONTROLLER_BASE.to_string(),
        Timings::default(),
        load_last_proxy,
    )
    .await;
}

async fn run_with_selection_loader<F, Fut>(
    state: Arc<AppState>,
    base: String,
    timings: Timings,
    load_selection: F,
) where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Option<LastProxy>> + Send + 'static,
{
    let mut machine = FailoverMachine::new(timings.clone());
    let (completions, mut receiver) = mpsc::channel(128);

    while !state.shutting_down.load(Ordering::SeqCst) {
        while let Ok(completion) = receiver.try_recv() {
            machine.complete(completion);
        }
        observe_machine(&mut machine, &state, &base, &timings, &load_selection).await;
        while let Ok(completion) = receiver.try_recv() {
            machine.complete(completion);
        }
        for action in machine.take_actions(Instant::now()) {
            spawn_action(
                action,
                state.clone(),
                base.clone(),
                timings.clone(),
                load_selection.clone(),
                completions.clone(),
            );
        }
        publish_report(&state, &machine.report());

        tokio::select! {
            _ = tokio::time::sleep(timings.tick) => {}
            completion = receiver.recv() => {
                if let Some(completion) = completion {
                    machine.complete(completion);
                }
            }
        }
    }
    publish_report(&state, &NodeHealthRuntime::unknown());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_timings() -> Timings {
        Timings {
            probe_timeout: Duration::from_millis(30),
            controller_timeout: Duration::from_millis(30),
            healthy_interval: Duration::from_secs(30),
            failure_retry: Duration::from_secs(5),
            inconclusive_retry: Duration::from_secs(1),
            return_interval: Duration::from_secs(60),
            batch_wait: Duration::from_millis(20),
            first_search_retry: Duration::from_secs(60),
            second_search_retry: Duration::from_secs(120),
            steady_search_retry: Duration::from_secs(300),
            relapse_window: Duration::from_secs(30 * 60),
            panel_ttl: Duration::from_secs(30),
            tick: Duration::from_millis(5),
        }
    }

    fn snapshot(pid: u32, chosen: &str, active: &str, auto_switch: bool) -> Snapshot {
        Snapshot {
            pid,
            chosen: chosen.into(),
            active: active.into(),
            saved: Some(chosen.into()),
            members: vec!["a".into(), "b".into(), "c".into()],
            auto_switch,
        }
    }

    fn machine_at(start: Instant, auto_switch: bool) -> FailoverMachine {
        let mut machine = FailoverMachine::new(test_timings());
        machine.observe(snapshot(10, "a", "a", auto_switch), start);
        machine
    }

    fn active_probe(machine: &mut FailoverMachine, now: Instant) -> (u64, String) {
        machine
            .take_actions(now)
            .into_iter()
            .find_map(|action| match action {
                Action::Probe {
                    generation,
                    kind: ProbeKind::Active,
                    node,
                    ..
                } => Some((generation, node)),
                _ => None,
            })
            .expect("active probe action")
    }

    fn probe_plan(
        machine: &mut FailoverMachine,
        now: Instant,
        expected_kind: ProbeKind,
    ) -> (u64, String, bool) {
        machine
            .take_actions(now)
            .into_iter()
            .find_map(|action| match action {
                Action::Probe {
                    generation,
                    kind,
                    node,
                    parallel,
                } if kind == expected_kind => Some((generation, node, parallel)),
                _ => None,
            })
            .expect("probe action")
    }

    fn probe_now(machine: &mut FailoverMachine, now: Instant, verdict: ProbeVerdict) -> Instant {
        let (generation, node) = active_probe(machine, now);
        let ended = now + Duration::from_millis(20);
        machine.complete_probe(generation, ProbeKind::Active, node, verdict, ended);
        ended
    }

    fn confirm_dead(machine: &mut FailoverMachine, start: Instant) -> Instant {
        let mut now = probe_now(machine, start, ProbeVerdict::Dead);
        now = probe_now(machine, now + Duration::from_secs(5), ProbeVerdict::Dead);
        probe_now(machine, now + Duration::from_secs(5), ProbeVerdict::Dead)
    }

    fn search_action(
        machine: &mut FailoverMachine,
        now: Instant,
    ) -> (u64, DecisionBasis, Vec<String>) {
        machine
            .take_actions(now)
            .into_iter()
            .find_map(|action| match action {
                Action::Search {
                    generation,
                    basis,
                    candidates,
                } => Some((generation, basis, candidates)),
                _ => None,
            })
            .expect("search action")
    }

    fn switch_action(
        machine: &mut FailoverMachine,
        now: Instant,
    ) -> (u64, DecisionBasis, Candidate) {
        machine
            .take_actions(now)
            .into_iter()
            .find_map(|action| match action {
                Action::Switch {
                    generation,
                    basis,
                    candidate,
                } => Some((generation, basis, candidate)),
                _ => None,
            })
            .expect("switch action")
    }

    fn recheck_action(machine: &mut FailoverMachine, now: Instant) -> (u64, String) {
        machine
            .take_actions(now)
            .into_iter()
            .find_map(|action| match action {
                Action::Probe {
                    generation,
                    kind: ProbeKind::Recheck,
                    node,
                    ..
                } => Some((generation, node)),
                _ => None,
            })
            .expect("recheck action")
    }

    fn chosen_probe_action(machine: &mut FailoverMachine, now: Instant) -> (u64, String) {
        let mut chosen = None;
        for action in machine.take_actions(now) {
            match action {
                Action::Probe {
                    generation,
                    kind: ProbeKind::Chosen,
                    node,
                    ..
                } => chosen = Some((generation, node)),
                Action::Probe {
                    generation,
                    kind: ProbeKind::Active,
                    node,
                    ..
                } => machine.complete_probe(
                    generation,
                    ProbeKind::Active,
                    node,
                    ProbeVerdict::Alive { delay_ms: 20 },
                    now + Duration::from_millis(5),
                ),
                _ => {}
            }
        }
        chosen.expect("chosen probe action")
    }

    fn return_action(machine: &mut FailoverMachine, now: Instant) -> (u64, DecisionBasis, String) {
        let mut return_action = None;
        for action in machine.take_actions(now) {
            match action {
                Action::Return {
                    generation,
                    basis,
                    node,
                } => return_action = Some((generation, basis, node)),
                Action::Probe {
                    generation,
                    kind: ProbeKind::Active,
                    node,
                    ..
                } => machine.complete_probe(
                    generation,
                    ProbeKind::Active,
                    node,
                    ProbeVerdict::Alive { delay_ms: 20 },
                    now + Duration::from_millis(5),
                ),
                _ => {}
            }
        }
        return_action.expect("return action")
    }

    fn prepare_switch(
        machine: &mut FailoverMachine,
        start: Instant,
    ) -> (Instant, u64, DecisionBasis, Candidate) {
        let dead_at = confirm_dead(machine, start);
        let (generation, basis, candidates) = search_action(machine, dead_at);
        assert_eq!(candidates, vec!["b", "c"]);
        let candidate = Candidate {
            name: "b".into(),
            delay_ms: 50,
        };
        let search_end = dead_at + Duration::from_millis(30);
        machine.complete_search(
            generation,
            basis,
            SearchResult::Candidate(candidate.clone()),
            search_end,
        );
        let (generation, node) = recheck_action(machine, search_end);
        assert_eq!(node, "a");
        let recheck_end = search_end + Duration::from_millis(20);
        machine.complete_probe(
            generation,
            ProbeKind::Recheck,
            node,
            ProbeVerdict::Dead,
            recheck_end,
        );
        let (generation, basis, candidate) = switch_action(machine, recheck_end);
        assert_eq!(candidate.name, "b");
        (recheck_end, generation, basis, candidate)
    }

    fn drive_to_switch(machine: &mut FailoverMachine, start: Instant) -> (Instant, Candidate) {
        let (recheck_end, generation, basis, candidate) = prepare_switch(machine, start);
        let switched_at = recheck_end + Duration::from_millis(10);
        machine.complete_switch(
            generation,
            basis,
            candidate.clone(),
            ChangeOutcome::Applied,
            switched_at,
        );
        (switched_at, candidate)
    }

    fn prepare_return(
        machine: &mut FailoverMachine,
        start: Instant,
    ) -> (Instant, u64, DecisionBasis, String) {
        let (switched_at, _) = drive_to_switch(machine, start);
        let (generation, node) = active_probe(machine, switched_at);
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            switched_at + Duration::from_millis(10),
        );
        let mut probe_at = switched_at + machine.timings.return_interval;
        for _ in 0..3 {
            let (generation, node) = chosen_probe_action(machine, probe_at);
            let ended = probe_at + Duration::from_millis(10);
            machine.complete_probe(
                generation,
                ProbeKind::Chosen,
                node,
                ProbeVerdict::Alive { delay_ms: 20 },
                ended,
            );
            probe_at = ended + machine.timings.return_interval;
        }
        let (generation, basis, node) = return_action(machine, probe_at);
        (probe_at, generation, basis, node)
    }

    #[test]
    fn healthy_node_is_ok_and_probed_every_thirty_seconds() {
        let start = Instant::now();
        let mut machine = machine_at(start, false);
        let ended = probe_now(&mut machine, start, ProbeVerdict::Alive { delay_ms: 20 });

        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Ok);
        assert_eq!(report.node.as_deref(), Some("a"));
        assert_eq!(machine.active_due, Some(ended + Duration::from_secs(30)));
        assert!(machine
            .take_actions(ended + Duration::from_secs(29))
            .is_empty());
        assert!(!machine
            .take_actions(ended + Duration::from_secs(30))
            .is_empty());
    }

    #[test]
    fn one_or_two_failures_then_success_do_not_mark_the_node_dead() {
        let start = Instant::now();
        let mut machine = machine_at(start, false);
        let first = probe_now(&mut machine, start, ProbeVerdict::Dead);
        assert_eq!(machine.report().state, NodeHealthState::Unknown);
        let retry = machine.timings.failure_retry;
        let second = probe_now(&mut machine, first + retry, ProbeVerdict::Dead);
        assert_eq!(machine.report().state, NodeHealthState::Unknown);
        probe_now(
            &mut machine,
            second + retry,
            ProbeVerdict::Alive { delay_ms: 10 },
        );

        assert_eq!(machine.report().state, NodeHealthState::Ok);
        assert_eq!(machine.failures, 0);
        assert!(machine.outage.is_none());
    }

    #[test]
    fn three_failures_confirm_death_without_searching_when_the_option_is_off() {
        let start = Instant::now();
        let mut machine = machine_at(start, false);
        let dead_at = confirm_dead(&mut machine, start);

        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Down);
        assert_eq!(report.node.as_deref(), Some("a"));
        assert_eq!(report.active.as_deref(), Some("a"));
        assert_eq!(report.outage_since, Some(dead_at));
        assert!(!machine
            .take_actions(dead_at)
            .iter()
            .any(|action| matches!(action, Action::Search { .. })));
    }

    #[test]
    fn inconclusive_probe_is_not_a_verdict() {
        let start = Instant::now();
        let mut machine = machine_at(start, false);
        let ended = probe_now(&mut machine, start, ProbeVerdict::Inconclusive);

        assert_eq!(machine.failures, 0);
        assert_eq!(machine.report().state, NodeHealthState::Unknown);
        assert_eq!(
            machine.active_due,
            Some(ended + machine.timings.inconclusive_retry)
        );
    }

    #[test]
    fn confirmed_death_searches_rechecks_and_switches() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (switched_at, candidate) = drive_to_switch(&mut machine, start);

        assert_eq!(candidate.name, "b");
        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Switched);
        assert_eq!(report.node.as_deref(), Some("a"));
        assert_eq!(report.active.as_deref(), Some("b"));
        let (generation, node) = active_probe(&mut machine, switched_at);
        assert_eq!(node, "b");
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            switched_at + Duration::from_millis(10),
        );
    }

    #[test]
    fn observing_the_pending_switch_before_its_completion_keeps_the_outage() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (recheck_end, generation, basis, candidate) = prepare_switch(&mut machine, start);
        let observed_at = recheck_end + Duration::from_millis(5);
        machine.observe(snapshot(10, "a", "b", true), observed_at);

        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Switched);
        assert_eq!(report.node.as_deref(), Some("a"));
        assert_eq!(report.active.as_deref(), Some("b"));
        assert!(machine.outage.as_ref().is_some_and(|outage| {
            outage.temporary.as_deref() == Some("b") && outage.decision.is_none()
        }));
        machine.complete_switch(
            generation,
            basis,
            candidate,
            ChangeOutcome::Applied,
            observed_at + Duration::from_millis(5),
        );
        assert_eq!(machine.report().state, NodeHealthState::Switched);
    }

    #[test]
    fn observing_the_pending_return_before_its_completion_marks_the_return() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (action_at, generation, basis, node) = prepare_return(&mut machine, start);
        let observed_at = action_at + Duration::from_millis(5);
        machine.observe(snapshot(10, "a", "a", true), observed_at);

        assert!(machine.outage.is_none());
        assert_eq!(machine.last_return_at, Some(observed_at));
        assert_eq!(machine.report().active.as_deref(), Some("a"));
        machine.complete_return(
            generation,
            basis,
            node,
            ChangeOutcome::Applied,
            observed_at + Duration::from_millis(5),
        );
        assert_eq!(machine.last_return_at, Some(observed_at));
    }

    #[test]
    fn dropped_switch_is_retried_even_when_only_the_saved_form_changed() {
        for saved_changed in [false, true] {
            let start = Instant::now();
            let mut machine = machine_at(start, true);
            let (recheck_end, generation, basis, candidate) = prepare_switch(&mut machine, start);
            if saved_changed {
                machine.context.as_mut().unwrap().saved = None;
            }
            let ended = recheck_end + Duration::from_millis(10);
            machine.complete_switch(generation, basis, candidate, ChangeOutcome::Dropped, ended);

            let outage = machine.outage.as_ref().unwrap();
            assert!(outage.decision.is_none());
            assert_eq!(
                outage.search_due,
                Some(ended + machine.timings.failure_retry)
            );
        }
    }

    #[test]
    fn cancelled_search_is_retried_when_only_the_saved_form_changed() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let dead_at = confirm_dead(&mut machine, start);
        let (generation, basis, _) = search_action(&mut machine, dead_at);
        machine.context.as_mut().unwrap().saved = None;
        let ended = dead_at + Duration::from_millis(20);
        machine.complete_search(generation, basis, SearchResult::Cancelled, ended);

        let outage = machine.outage.as_ref().unwrap();
        assert!(!outage.search_inflight);
        assert_eq!(
            outage.search_due,
            Some(ended + machine.timings.failure_retry)
        );
    }

    #[test]
    fn dropped_return_is_retried_even_when_only_the_saved_form_changed() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (action_at, generation, basis, node) = prepare_return(&mut machine, start);
        machine.context.as_mut().unwrap().saved = None;
        let ended = action_at + Duration::from_millis(10);
        machine.complete_return(generation, basis, node, ChangeOutcome::Dropped, ended);

        let outage = machine.outage.as_ref().unwrap();
        assert!(!outage.return_switch_inflight);
        assert_eq!(
            outage.return_due,
            Some(ended + machine.timings.failure_retry)
        );
    }

    #[test]
    fn finishing_an_outage_lets_a_new_active_probe_replace_the_invalidated_one() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (action_at, generation, basis, node) = prepare_return(&mut machine, start);
        machine.active_due = Some(action_at);
        let (active_generation, active_node) = active_probe(&mut machine, action_at);
        assert!(machine.active_inflight);
        machine.complete_return(
            generation,
            basis,
            node,
            ChangeOutcome::Applied,
            action_at + Duration::from_millis(10),
        );

        assert!(!machine.active_inflight);
        machine.complete_probe(
            active_generation,
            ProbeKind::Active,
            active_node,
            ProbeVerdict::Dead,
            action_at + Duration::from_millis(20),
        );
        assert!(!machine.active_inflight);
    }

    #[test]
    fn unsaved_selection_stays_chosen_through_the_switch_and_return() {
        let start = Instant::now();
        let mut machine = FailoverMachine::new(test_timings());
        let mut initial = snapshot(10, "a", "a", true);
        initial.saved = None;
        machine.observe(initial, start);
        let (switched_at, candidate) = drive_to_switch(&mut machine, start);
        assert_eq!(candidate.name, "b");

        let mut observed = snapshot(10, "b", "b", true);
        observed.saved = None;
        machine.observe(observed, switched_at + Duration::from_millis(1));
        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Switched);
        assert_eq!(report.node.as_deref(), Some("a"));
        assert_eq!(report.active.as_deref(), Some("b"));

        let (generation, node) = active_probe(&mut machine, switched_at);
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            switched_at + Duration::from_millis(10),
        );
        let mut probe_at = switched_at + machine.timings.return_interval;
        for _ in 0..3 {
            let (generation, node) = chosen_probe_action(&mut machine, probe_at);
            assert_eq!(node, "a");
            let ended = probe_at + Duration::from_millis(10);
            machine.complete_probe(
                generation,
                ProbeKind::Chosen,
                node,
                ProbeVerdict::Alive { delay_ms: 20 },
                ended,
            );
            probe_at = ended + machine.timings.return_interval;
        }
        let (generation, basis, node) = return_action(&mut machine, probe_at);
        assert_eq!(node, "a");
        machine.complete_return(
            generation,
            basis,
            node,
            ChangeOutcome::Applied,
            probe_at + Duration::from_millis(10),
        );
        assert_eq!(machine.report().state, NodeHealthState::Ok);
    }

    #[test]
    fn observing_the_pending_switch_to_the_chosen_node_ends_the_outage() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (switched_at, temporary) = drive_to_switch(&mut machine, start);
        assert_eq!(temporary.name, "b");
        let temporary_dead_at = confirm_dead(&mut machine, switched_at);
        let (generation, basis, candidates) = search_action(&mut machine, temporary_dead_at);
        assert_eq!(candidates, vec!["a", "c"]);
        let candidate = Candidate {
            name: "a".into(),
            delay_ms: 30,
        };
        let search_end = temporary_dead_at + Duration::from_millis(20);
        machine.complete_search(
            generation,
            basis,
            SearchResult::Candidate(candidate),
            search_end,
        );
        let (generation, node) = recheck_action(&mut machine, search_end);
        assert_eq!(node, "b");
        let recheck_end = search_end + Duration::from_millis(10);
        machine.complete_probe(
            generation,
            ProbeKind::Recheck,
            node,
            ProbeVerdict::Dead,
            recheck_end,
        );
        let (_generation, _basis, candidate) = switch_action(&mut machine, recheck_end);
        assert_eq!(candidate.name, "a");

        machine.observe(
            snapshot(10, "a", "a", true),
            recheck_end + Duration::from_millis(5),
        );

        assert!(machine.outage.is_none());
        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Ok);
        assert_eq!(report.node.as_deref(), Some("a"));
        assert_eq!(report.active.as_deref(), Some("a"));
    }

    #[test]
    fn suspicion_controls_which_probes_use_parallel_sites() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let mut now = start;
        for expected_parallel in [false, true, true] {
            let (generation, node, parallel) = probe_plan(&mut machine, now, ProbeKind::Active);
            assert_eq!(parallel, expected_parallel);
            let ended = now + Duration::from_millis(20);
            machine.complete_probe(
                generation,
                ProbeKind::Active,
                node,
                ProbeVerdict::Dead,
                ended,
            );
            now = ended + machine.timings.failure_retry;
        }

        let (generation, basis, _) = search_action(&mut machine, now);
        let search_end = now + Duration::from_millis(20);
        machine.complete_search(
            generation,
            basis,
            SearchResult::Candidate(Candidate {
                name: "b".into(),
                delay_ms: 30,
            }),
            search_end,
        );
        let (generation, node, parallel) = probe_plan(&mut machine, search_end, ProbeKind::Recheck);
        assert_eq!(node, "a");
        assert!(parallel);
        let recheck_end = search_end + Duration::from_millis(20);
        machine.complete_probe(
            generation,
            ProbeKind::Recheck,
            node,
            ProbeVerdict::Dead,
            recheck_end,
        );
        let (generation, basis, candidate) = switch_action(&mut machine, recheck_end);
        let switched_at = recheck_end + Duration::from_millis(10);
        machine.complete_switch(
            generation,
            basis,
            candidate,
            ChangeOutcome::Applied,
            switched_at,
        );

        let (generation, node, parallel) = probe_plan(&mut machine, switched_at, ProbeKind::Active);
        assert!(!parallel);
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            switched_at + Duration::from_millis(10),
        );
        let chosen_at = switched_at + machine.timings.return_interval;
        let (_, node, parallel) = probe_plan(&mut machine, chosen_at, ProbeKind::Chosen);
        assert_eq!(node, "a");
        assert!(!parallel);
    }

    #[test]
    fn all_down_repeats_the_search_after_one_two_then_five_minutes() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let dead_at = confirm_dead(&mut machine, start);
        let mut end = dead_at;
        for (empty_count, pause) in [(1, 60), (2, 120), (3, 300)] {
            let (generation, basis, _) = search_action(&mut machine, end);
            machine.complete_search(generation, basis, SearchResult::None, end);
            let outage = machine.outage.as_ref().unwrap();
            assert_eq!(outage.empty_searches, empty_count);
            assert_eq!(outage.search_due, Some(end + Duration::from_secs(pause)));
            end += Duration::from_secs(pause);
        }
        assert_eq!(machine.report().state, NodeHealthState::AllDown);
    }

    #[test]
    fn all_down_is_reported_between_searches() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let dead_at = confirm_dead(&mut machine, start);
        let (generation, basis, _) = search_action(&mut machine, dead_at);
        machine.complete_search(generation, basis, SearchResult::None, dead_at);

        assert_eq!(machine.report().state, NodeHealthState::AllDown);
    }

    #[test]
    fn switching_nodes_replaces_an_active_probe_that_is_still_in_flight() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (recheck_end, generation, basis, candidate) = prepare_switch(&mut machine, start);
        machine.active_due = Some(recheck_end);
        let (old_generation, old_node) = active_probe(&mut machine, recheck_end);
        assert_eq!(old_node, "a");
        assert!(machine.active_inflight);
        let switched_at = recheck_end + Duration::from_millis(10);
        machine.complete_switch(
            generation,
            basis,
            candidate,
            ChangeOutcome::Applied,
            switched_at,
        );

        assert!(!machine.active_inflight);
        let (new_generation, new_node) = active_probe(&mut machine, switched_at);
        assert_eq!(new_node, "b");
        machine.complete_probe(
            old_generation,
            ProbeKind::Active,
            old_node,
            ProbeVerdict::Dead,
            switched_at + Duration::from_millis(20),
        );
        assert!(machine.active_inflight);
        machine.complete_probe(
            new_generation,
            ProbeKind::Active,
            new_node,
            ProbeVerdict::Alive { delay_ms: 20 },
            switched_at + Duration::from_millis(30),
        );
        assert!(!machine.active_inflight);
    }

    #[test]
    fn all_down_is_kept_while_a_later_search_is_running() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let dead_at = confirm_dead(&mut machine, start);
        let (generation, basis, _) = search_action(&mut machine, dead_at);
        machine.complete_search(generation, basis, SearchResult::None, dead_at);
        let retry_at = dead_at + machine.timings.first_search_retry;
        let _ = search_action(&mut machine, retry_at);

        assert_eq!(machine.report().state, NodeHealthState::AllDown);
    }

    #[test]
    fn chosen_node_returns_after_three_successes() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (switched_at, _) = drive_to_switch(&mut machine, start);
        let (generation, node) = active_probe(&mut machine, switched_at);
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            switched_at + Duration::from_millis(10),
        );
        let mut probe_at = switched_at + machine.timings.return_interval;
        for count in 1..=3 {
            let (generation, node) = chosen_probe_action(&mut machine, probe_at);
            assert_eq!(node, "a");
            let ended = probe_at + Duration::from_millis(20);
            machine.complete_probe(
                generation,
                ProbeKind::Chosen,
                node,
                ProbeVerdict::Alive { delay_ms: 30 },
                ended,
            );
            if count < 3 {
                assert!(machine
                    .outage
                    .as_ref()
                    .is_some_and(|outage| !outage.return_ready));
                probe_at = ended + machine.timings.return_interval;
            }
        }

        let (generation, basis, node) =
            return_action(&mut machine, probe_at + Duration::from_millis(20));
        assert_eq!(node, "a");
        let returned_at = probe_at + Duration::from_millis(30);
        machine.complete_return(generation, basis, node, ChangeOutcome::Applied, returned_at);
        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Ok);
        assert_eq!(report.active.as_deref(), Some("a"));
        assert_eq!(machine.last_return_at, Some(returned_at));
    }

    #[test]
    fn relapse_doubles_the_required_successes() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (switched_at, _) = drive_to_switch(&mut machine, start);
        let (generation, node) = active_probe(&mut machine, switched_at);
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            switched_at + Duration::from_millis(10),
        );
        let mut probe_at = switched_at + machine.timings.return_interval;
        for _ in 0..3 {
            let (generation, node) = chosen_probe_action(&mut machine, probe_at);
            let ended = probe_at + Duration::from_millis(10);
            machine.complete_probe(
                generation,
                ProbeKind::Chosen,
                node,
                ProbeVerdict::Alive { delay_ms: 20 },
                ended,
            );
            probe_at = ended + machine.timings.return_interval;
        }
        let (generation, basis, node) = return_action(&mut machine, probe_at);
        let returned_at = probe_at + Duration::from_millis(10);
        machine.complete_return(generation, basis, node, ChangeOutcome::Applied, returned_at);

        let relapse_start = returned_at + machine.timings.healthy_interval;
        machine.observe(snapshot(10, "a", "a", true), relapse_start);
        confirm_dead(&mut machine, relapse_start);
        assert_eq!(machine.return_required, 6);
    }

    #[test]
    fn choosing_another_node_resets_the_relapse_count() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        machine.return_required = 12;
        machine.last_return_at = Some(start);
        machine.relapse_counted = true;

        machine.observe(snapshot(10, "c", "c", true), start + Duration::from_secs(1));

        assert_eq!(machine.return_required, 3);
        assert_eq!(machine.last_return_at, None);
        assert!(!machine.relapse_counted);
    }

    #[test]
    fn stability_longer_than_thirty_minutes_resets_the_return_count() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        machine.last_return_at = Some(start);
        let later = start + machine.timings.relapse_window + Duration::from_secs(1);
        machine.observe(snapshot(10, "a", "a", true), later);
        confirm_dead(&mut machine, later);
        assert_eq!(machine.return_required, 3);
    }

    #[test]
    fn temporary_node_death_restarts_the_search_with_chosen_first() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (switched_at, _) = drive_to_switch(&mut machine, start);
        let mut now = probe_now(&mut machine, switched_at, ProbeVerdict::Dead);
        let retry = machine.timings.failure_retry;
        now = probe_now(&mut machine, now + retry, ProbeVerdict::Dead);
        let dead_at = probe_now(&mut machine, now + retry, ProbeVerdict::Dead);

        assert_eq!(machine.report().state, NodeHealthState::Down);
        let (_, _, candidates) = search_action(&mut machine, dead_at);
        assert_eq!(candidates, vec!["a", "c"]);
    }

    fn drive_temporary_all_down(machine: &mut FailoverMachine, start: Instant) -> Instant {
        let (switched_at, _) = drive_to_switch(machine, start);
        let mut now = probe_now(machine, switched_at, ProbeVerdict::Dead);
        let retry = machine.timings.failure_retry;
        now = probe_now(machine, now + retry, ProbeVerdict::Dead);
        let dead_at = probe_now(machine, now + retry, ProbeVerdict::Dead);
        let (generation, basis, _) = search_action(machine, dead_at);
        let search_end = dead_at + Duration::from_millis(20);
        machine.complete_search(generation, basis, SearchResult::None, search_end);
        assert_eq!(machine.report().state, NodeHealthState::AllDown);
        search_end
    }

    #[test]
    fn recovered_temporary_node_returns_to_switched_and_resets_its_outage() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let search_end = drive_temporary_all_down(&mut machine, start);
        let probe_at = search_end + machine.timings.healthy_interval;
        let (generation, node) = active_probe(&mut machine, probe_at);
        assert_eq!(node, "b");
        let recovered_at = probe_at + Duration::from_millis(20);
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            recovered_at,
        );

        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Switched);
        let outage = machine.outage.as_ref().unwrap();
        assert_eq!(outage.dead, "a");
        assert!(!outage.all_down);
        assert_eq!(outage.empty_searches, 0);
        assert!(outage.search_due.is_none());

        let healthy_interval = machine.timings.healthy_interval;
        let first_failure = probe_now(
            &mut machine,
            recovered_at + healthy_interval,
            ProbeVerdict::Dead,
        );
        assert_eq!(machine.report().state, NodeHealthState::Switched);
        let retry = machine.timings.failure_retry;
        let second_failure = probe_now(&mut machine, first_failure + retry, ProbeVerdict::Dead);
        probe_now(&mut machine, second_failure + retry, ProbeVerdict::Dead);
        assert_eq!(machine.report().state, NodeHealthState::Down);
    }

    #[test]
    fn temporary_recovery_during_recheck_cancels_the_alternative_switch() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (switched_at, _) = drive_to_switch(&mut machine, start);
        let mut now = probe_now(&mut machine, switched_at, ProbeVerdict::Dead);
        let retry = machine.timings.failure_retry;
        now = probe_now(&mut machine, now + retry, ProbeVerdict::Dead);
        let dead_at = probe_now(&mut machine, now + retry, ProbeVerdict::Dead);
        let (generation, basis, _) = search_action(&mut machine, dead_at);
        let candidate = Candidate {
            name: "c".into(),
            delay_ms: 30,
        };
        let search_end = dead_at + Duration::from_millis(20);
        machine.complete_search(
            generation,
            basis,
            SearchResult::Candidate(candidate),
            search_end,
        );
        let (generation, node) = recheck_action(&mut machine, search_end);
        assert_eq!(node, "b");
        machine.complete_probe(
            generation,
            ProbeKind::Recheck,
            node,
            ProbeVerdict::Alive { delay_ms: 20 },
            search_end + Duration::from_millis(20),
        );

        let report = machine.report();
        assert_eq!(report.state, NodeHealthState::Switched);
        assert_eq!(report.active.as_deref(), Some("b"));
        let outage = machine.outage.as_ref().unwrap();
        assert_eq!(outage.dead, "a");
        assert!(outage.decision.is_none());
        assert!(!machine
            .take_actions(search_end + Duration::from_millis(30))
            .iter()
            .any(|action| matches!(action, Action::Switch { .. })));
    }

    #[test]
    fn user_selecting_another_or_the_temporary_node_ends_the_switch() {
        for (chosen, active) in [("c", "c"), ("b", "b")] {
            let start = Instant::now();
            let mut machine = machine_at(start, true);
            let (switched_at, _) = drive_to_switch(&mut machine, start);
            machine.observe(
                snapshot(10, chosen, active, true),
                switched_at + Duration::from_secs(1),
            );

            assert!(machine.outage.is_none());
            assert_eq!(machine.report().state, NodeHealthState::Unknown);
            assert_eq!(machine.report().active.as_deref(), Some(active));
        }
    }

    #[test]
    fn option_off_during_all_down_reports_a_manual_down_state() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let dead_at = confirm_dead(&mut machine, start);
        let (generation, basis, _) = search_action(&mut machine, dead_at);
        machine.complete_search(generation, basis, SearchResult::None, dead_at);
        assert_eq!(machine.report().state, NodeHealthState::AllDown);

        machine.observe(
            snapshot(10, "a", "a", false),
            dead_at + Duration::from_secs(1),
        );

        assert_eq!(machine.report().state, NodeHealthState::Down);
    }

    #[test]
    fn option_off_while_switched_keeps_the_temporary_node_as_the_choice() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        let (switched_at, _) = drive_to_switch(&mut machine, start);
        machine.observe(
            snapshot(10, "b", "b", false),
            switched_at + Duration::from_secs(1),
        );

        assert!(machine.outage.is_none());
        assert_eq!(machine.report().active.as_deref(), Some("b"));
    }

    #[test]
    fn switching_the_option_on_while_dead_searches_at_once() {
        let start = Instant::now();
        let mut machine = machine_at(start, false);
        let dead_at = confirm_dead(&mut machine, start);
        machine.observe(
            snapshot(10, "a", "a", true),
            dead_at + Duration::from_secs(2),
        );

        let actions = machine.take_actions(dead_at + Duration::from_secs(2));
        assert!(actions
            .iter()
            .any(|action| matches!(action, Action::Search { .. })));
    }

    #[test]
    fn core_restart_with_a_known_dead_node_needs_only_one_failure() {
        let start = Instant::now();
        let mut machine = machine_at(start, true);
        confirm_dead(&mut machine, start);
        machine.observe_core_unavailable();
        let restarted = start + Duration::from_secs(20);
        machine.observe(snapshot(11, "a", "a", true), restarted);

        let (generation, node, parallel) = probe_plan(&mut machine, restarted, ProbeKind::Active);
        assert!(parallel);
        let ended = restarted + Duration::from_millis(20);
        machine.complete_probe(
            generation,
            ProbeKind::Active,
            node,
            ProbeVerdict::Dead,
            ended,
        );
        assert_eq!(machine.report().state, NodeHealthState::Down);
        assert_eq!(machine.report().outage_since, Some(ended));
    }

    #[test]
    fn the_idle_tick_is_two_seconds() {
        assert_eq!(Timings::default().tick, Duration::from_secs(2));
    }

    #[test]
    fn panel_gone_forgets_the_health_state() {
        let start = Instant::now();
        let mut machine = machine_at(start, false);
        confirm_dead(&mut machine, start);
        machine.observe_panel_gone();

        assert_eq!(machine.report().state, NodeHealthState::Unknown);
        assert!(machine.known_dead.is_empty());
        machine.observe(
            snapshot(10, "a", "a", false),
            start + Duration::from_secs(40),
        );
        probe_now(
            &mut machine,
            start + Duration::from_secs(40),
            ProbeVerdict::Dead,
        );
        assert_ne!(machine.report().state, NodeHealthState::Down);
    }
}

#[cfg(test)]
mod controller_tests {
    use super::*;
    use axum::{
        extract::{Path, Query, State},
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::{delete, get},
        Json, Router,
    };
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use tokio::sync::{Barrier, Notify};
    use tokio::task::JoinHandle;

    use crate::models::Config;
    use crate::services::routing::RuntimePhase;
    use crate::state::SingBoxProcess;

    #[derive(Clone)]
    enum NodeBehavior {
        Alive {
            delay_ms: u64,
            sleep_ms: u64,
        },
        GatedAlive {
            delay_ms: u64,
            release: Arc<Notify>,
        },
        BarrierAlive {
            delay_ms: u64,
            barrier: Arc<Barrier>,
        },
        DeadAfterTimeout,
        Dead,
    }

    struct ControllerState {
        now: StdMutex<String>,
        members: Vec<String>,
        behavior: StdMutex<HashMap<String, NodeBehavior>>,
        url_behavior: StdMutex<HashMap<(String, String), NodeBehavior>>,
        puts: StdMutex<Vec<String>>,
        deletes: StdMutex<Vec<String>>,
        delay_hits: StdMutex<HashMap<String, usize>>,
        url_delay_hits: StdMutex<HashMap<(String, String), usize>>,
        connections: StdMutex<Value>,
    }

    impl ControllerState {
        fn new(now: &str, members: Vec<String>) -> Arc<Self> {
            Arc::new(Self {
                now: StdMutex::new(now.into()),
                members,
                behavior: StdMutex::new(HashMap::new()),
                url_behavior: StdMutex::new(HashMap::new()),
                puts: StdMutex::new(Vec::new()),
                deletes: StdMutex::new(Vec::new()),
                delay_hits: StdMutex::new(HashMap::new()),
                url_delay_hits: StdMutex::new(HashMap::new()),
                connections: StdMutex::new(json!({"connections": []})),
            })
        }

        fn set_behavior(&self, node: &str, behavior: NodeBehavior) {
            self.behavior.lock().unwrap().insert(node.into(), behavior);
        }

        fn set_url_behavior(&self, node: &str, url: &str, behavior: NodeBehavior) {
            self.url_behavior
                .lock()
                .unwrap()
                .insert((node.into(), url.into()), behavior);
        }

        fn set_now(&self, now: &str) {
            *self.now.lock().unwrap() = now.into();
        }

        fn puts(&self) -> Vec<String> {
            self.puts.lock().unwrap().clone()
        }

        fn deletes(&self) -> Vec<String> {
            self.deletes.lock().unwrap().clone()
        }

        fn delay_hits(&self, node: &str) -> usize {
            self.delay_hits
                .lock()
                .unwrap()
                .get(node)
                .copied()
                .unwrap_or(0)
        }

        fn url_delay_hits(&self, node: &str, url: &str) -> usize {
            self.url_delay_hits
                .lock()
                .unwrap()
                .get(&(node.into(), url.into()))
                .copied()
                .unwrap_or(0)
        }
    }

    async fn get_selector(State(controller): State<Arc<ControllerState>>) -> Json<Value> {
        Json(json!({
            "now": controller.now.lock().unwrap().clone(),
            "all": controller.members,
        }))
    }

    async fn put_selector(
        State(controller): State<Arc<ControllerState>>,
        Json(body): Json<Value>,
    ) -> StatusCode {
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return StatusCode::BAD_REQUEST;
        };
        if !controller.members.iter().any(|member| member == name) {
            return StatusCode::NOT_FOUND;
        }
        controller.puts.lock().unwrap().push(name.into());
        *controller.now.lock().unwrap() = name.into();
        StatusCode::NO_CONTENT
    }

    async fn delay(
        State(controller): State<Arc<ControllerState>>,
        Path(tag): Path<String>,
        Query(query): Query<HashMap<String, String>>,
    ) -> Response {
        if !controller.members.iter().any(|member| member == &tag) {
            return StatusCode::NOT_FOUND.into_response();
        }
        *controller
            .delay_hits
            .lock()
            .unwrap()
            .entry(tag.clone())
            .or_insert(0) += 1;
        if let Some(url) = query.get("url") {
            *controller
                .url_delay_hits
                .lock()
                .unwrap()
                .entry((tag.clone(), url.clone()))
                .or_insert(0) += 1;
        }
        let behavior = query
            .get("url")
            .and_then(|url| {
                controller
                    .url_behavior
                    .lock()
                    .unwrap()
                    .get(&(tag.clone(), url.clone()))
                    .cloned()
            })
            .or_else(|| controller.behavior.lock().unwrap().get(&tag).cloned());
        match behavior.unwrap_or(NodeBehavior::Dead) {
            NodeBehavior::Alive { delay_ms, sleep_ms } => {
                if sleep_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                }
                (StatusCode::OK, Json(json!({"delay": delay_ms}))).into_response()
            }
            NodeBehavior::GatedAlive { delay_ms, release } => {
                release.notified().await;
                (StatusCode::OK, Json(json!({"delay": delay_ms}))).into_response()
            }
            NodeBehavior::BarrierAlive { delay_ms, barrier } => {
                barrier.wait().await;
                (StatusCode::OK, Json(json!({"delay": delay_ms}))).into_response()
            }
            NodeBehavior::DeadAfterTimeout => {
                let timeout_ms = query
                    .get("timeout")
                    .and_then(|timeout| timeout.parse::<u64>().ok())
                    .unwrap_or(0);
                tokio::time::sleep(Duration::from_millis(timeout_ms)).await;
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"message":"dead"})),
                )
                    .into_response()
            }
            NodeBehavior::Dead => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"message":"dead"})),
            )
                .into_response(),
        }
    }

    async fn connections(State(controller): State<Arc<ControllerState>>) -> Json<Value> {
        Json(controller.connections.lock().unwrap().clone())
    }

    async fn delete_connection(
        State(controller): State<Arc<ControllerState>>,
        Path(id): Path<String>,
    ) -> StatusCode {
        controller.deletes.lock().unwrap().push(id);
        StatusCode::NO_CONTENT
    }

    async fn fake_controller(
        now: &str,
        members: Vec<String>,
    ) -> (String, Arc<ControllerState>, JoinHandle<()>) {
        let controller = ControllerState::new(now, members);
        let app = Router::new()
            .route("/proxies/proxy", get(get_selector).put(put_selector))
            .route("/proxies/{tag}/delay", get(delay))
            .route("/connections", get(connections))
            .route("/connections/{id}", delete(delete_connection))
            .with_state(controller.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), controller, server)
    }

    fn fast_timings() -> Timings {
        Timings {
            probe_timeout: Duration::from_millis(35),
            controller_timeout: Duration::from_secs(2),
            healthy_interval: Duration::from_millis(30),
            failure_retry: Duration::from_millis(5),
            inconclusive_retry: Duration::from_millis(3),
            return_interval: Duration::from_secs(60),
            batch_wait: Duration::from_millis(500),
            first_search_retry: Duration::from_secs(60),
            second_search_retry: Duration::from_secs(120),
            steady_search_retry: Duration::from_secs(300),
            relapse_window: Duration::from_secs(30 * 60),
            panel_ttl: Duration::from_secs(30),
            tick: Duration::from_millis(2),
        }
    }

    async fn running_state(auto_switch: bool) -> Arc<AppState> {
        let state = crate::test_support::app_state(Config {
            auto_switch,
            ..Default::default()
        });
        state.initializing.store(false, Ordering::SeqCst);
        state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .phase = RuntimePhase::Ready;
        let mut command = tokio::process::Command::new("sleep");
        command.arg("20");
        let child = command.spawn().unwrap();
        let pid = child.id().unwrap();
        *state.sing_process.lock().await = Some(SingBoxProcess {
            pid,
            child,
            started_at: Instant::now(),
            firewall: None,
            routes: None,
            dns: None,
            sub_direct: None,
            output: Arc::new(crate::services::singbox::ChildOutput::default()),
        });
        state
    }

    async fn stop_fake_core(state: &Arc<AppState>) {
        if let Some(mut process) = state.sing_process.lock().await.take() {
            let _ = process.child.start_kill();
            let _ = process.child.wait().await;
        }
    }

    fn selection_loader(
        selection: Arc<StdMutex<Option<LastProxy>>>,
    ) -> impl Fn() -> std::future::Ready<Option<LastProxy>> + Clone + Send + Sync {
        move || std::future::ready(selection.lock().unwrap().clone())
    }

    async fn wait_for(condition: impl Fn() -> bool, what: &str) {
        for _ in 0..500 {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("timed out waiting for {what}");
    }

    async fn cleanup(state: Arc<AppState>, supervisor: JoinHandle<()>, server: JoinHandle<()>) {
        supervisor.abort();
        server.abort();
        stop_fake_core(&state).await;
    }

    #[tokio::test]
    async fn dead_node_switches_to_fastest_candidate_and_closes_only_matching_connections() {
        let dead = "dead/节点🙂";
        let slow = "slow/节点🙂";
        let fast = "fast/节点🙂";
        let members = vec![dead.into(), slow.into(), fast.into()];
        let (base, controller, server) = fake_controller(dead, members).await;
        controller.set_behavior(dead, NodeBehavior::Dead);
        controller.set_behavior(
            slow,
            NodeBehavior::Alive {
                delay_ms: 100,
                sleep_ms: 1,
            },
        );
        controller.set_behavior(
            fast,
            NodeBehavior::Alive {
                delay_ms: 20,
                sleep_ms: 10,
            },
        );
        *controller.connections.lock().unwrap() = json!({"connections": [
            {"id":"match-1","chains":[dead,"proxy"]},
            {"id":"other-node","chains":[slow,"proxy"]},
            {"id":"other-chain","chains":[dead,"direct"]},
            {"id":"match/2","chains":[dead,"proxy"]}
        ]});

        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(Some(LastProxy {
            group: "proxy".into(),
            name: dead.into(),
        })));
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            fast_timings(),
            selection_loader(selection.clone()),
        ));

        wait_for(
            || controller.puts() == vec![fast.to_string()],
            "failover PUT",
        )
        .await;
        wait_for(|| controller.deletes().len() == 2, "connection closes").await;
        assert_eq!(controller.deletes(), vec!["match-1", "match/2"]);
        assert_eq!(
            selection
                .lock()
                .unwrap()
                .as_ref()
                .map(|proxy| proxy.name.as_str()),
            Some(dead)
        );
        let health = state.node_health.lock().unwrap().clone();
        assert_eq!(health.state, NodeHealthState::Switched);
        assert_eq!(health.node.as_deref(), Some(dead));
        assert_eq!(health.active.as_deref(), Some(fast));
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn completions_wake_the_loop_before_the_idle_tick() {
        let members = vec!["a".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior(
            "a",
            NodeBehavior::Alive {
                delay_ms: 10,
                sleep_ms: 0,
            },
        );
        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(Some(LastProxy {
            group: "proxy".into(),
            name: "a".into(),
        })));
        let mut timings = fast_timings();
        timings.tick = Duration::from_secs(2);
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            timings,
            selection_loader(selection),
        ));

        wait_for(
            || state.node_health.lock().unwrap().state == NodeHealthState::Ok,
            "healthy report before the idle tick",
        )
        .await;
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn nobody_alive_means_no_put_and_all_down() {
        let members = vec!["a".to_string(), "b".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior("a", NodeBehavior::Dead);
        controller.set_behavior("b", NodeBehavior::Dead);
        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(Some(LastProxy {
            group: "proxy".into(),
            name: "a".into(),
        })));
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            fast_timings(),
            selection_loader(selection),
        ));

        wait_for(
            || state.node_health.lock().unwrap().state == NodeHealthState::AllDown,
            "all_down",
        )
        .await;
        assert!(controller.puts().is_empty());
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn selection_changed_during_the_search_drops_the_decision() {
        let members = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior("a", NodeBehavior::Dead);
        let release = Arc::new(Notify::new());
        controller.set_behavior(
            "b",
            NodeBehavior::GatedAlive {
                delay_ms: 30,
                release: release.clone(),
            },
        );
        controller.set_behavior("c", NodeBehavior::Dead);
        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(Some(LastProxy {
            group: "proxy".into(),
            name: "a".into(),
        })));
        let selection_for_wait = selection.clone();
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            fast_timings(),
            selection_loader(selection.clone()),
        ));

        wait_for(|| controller.delay_hits("b") > 0, "candidate probe").await;
        *selection_for_wait.lock().unwrap() = Some(LastProxy {
            group: "proxy".into(),
            name: "c".into(),
        });
        controller.set_now("c");
        release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(controller.puts().is_empty());
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn recovered_chosen_node_is_restored_without_closing_connections_again() {
        let members = vec!["a".to_string(), "b".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior("a", NodeBehavior::Dead);
        controller.set_behavior(
            "b",
            NodeBehavior::Alive {
                delay_ms: 30,
                sleep_ms: 0,
            },
        );
        *controller.connections.lock().unwrap() = json!({"connections": [
            {"id":"old","chains":["a","proxy"]}
        ]});
        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(Some(LastProxy {
            group: "proxy".into(),
            name: "a".into(),
        })));
        let mut timings = fast_timings();
        timings.return_interval = Duration::from_millis(15);
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            timings,
            selection_loader(selection),
        ));

        wait_for(|| controller.puts() == vec!["b"], "temporary switch").await;
        wait_for(
            || controller.deletes() == vec!["old"],
            "old connection close",
        )
        .await;
        controller.set_behavior(
            "a",
            NodeBehavior::Alive {
                delay_ms: 10,
                sleep_ms: 0,
            },
        );

        wait_for(
            || controller.puts() == vec!["b", "a"],
            "return to chosen node",
        )
        .await;
        assert_eq!(controller.deletes(), vec!["old"]);
        wait_for(
            || state.node_health.lock().unwrap().state == NodeHealthState::Ok,
            "healthy state after return",
        )
        .await;
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn observation_skips_while_config_update_is_locked() {
        let members = vec!["a".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior(
            "a",
            NodeBehavior::Alive {
                delay_ms: 10,
                sleep_ms: 0,
            },
        );
        let state = running_state(true).await;
        let selection: Arc<StdMutex<Option<LastProxy>>> = Arc::new(StdMutex::new(None));
        let load_selection = selection_loader(selection);
        let timings = fast_timings();
        let mut machine = FailoverMachine::new(timings.clone());
        let guard = state.config_update.lock().await;

        let skipped = tokio::time::timeout(
            Duration::from_millis(30),
            observe_machine(&mut machine, &state, &base, &timings, &load_selection),
        )
        .await;
        assert!(skipped.is_ok());
        assert!(machine.context.is_none());

        drop(guard);
        observe_machine(&mut machine, &state, &base, &timings, &load_selection).await;
        assert!(machine.context.is_some());
        server.abort();
        stop_fake_core(&state).await;
    }

    #[tokio::test]
    async fn unsaved_selection_switches_stays_switched_and_returns() {
        let members = vec!["a".to_string(), "b".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior("a", NodeBehavior::Dead);
        controller.set_behavior(
            "b",
            NodeBehavior::Alive {
                delay_ms: 20,
                sleep_ms: 0,
            },
        );
        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(None));
        let mut timings = fast_timings();
        timings.return_interval = Duration::from_millis(15);
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            timings,
            selection_loader(selection),
        ));

        wait_for(|| controller.puts() == vec!["b"], "temporary switch").await;
        wait_for(
            || state.node_health.lock().unwrap().state == NodeHealthState::Switched,
            "switched state without a saved selection",
        )
        .await;
        assert_eq!(state.node_health.lock().unwrap().node.as_deref(), Some("a"));
        controller.set_behavior(
            "a",
            NodeBehavior::Alive {
                delay_ms: 10,
                sleep_ms: 0,
            },
        );

        wait_for(
            || controller.puts() == vec!["b", "a"],
            "return without a saved selection",
        )
        .await;
        wait_for(
            || state.node_health.lock().unwrap().state == NodeHealthState::Ok,
            "healthy state after unsaved return",
        )
        .await;
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn tags_with_slashes_spaces_and_emoji_are_percent_encoded() {
        let candidate = "方向/😀 node".to_string();
        let members = vec!["a".to_string(), candidate.clone()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior("a", NodeBehavior::Dead);
        controller.set_behavior(
            &candidate,
            NodeBehavior::Alive {
                delay_ms: 20,
                sleep_ms: 0,
            },
        );
        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(Some(LastProxy {
            group: "proxy".into(),
            name: "a".into(),
        })));
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            fast_timings(),
            selection_loader(selection),
        ));

        wait_for(
            || controller.puts() == vec![candidate.clone()],
            "encoded candidate switch",
        )
        .await;
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn delay_error_at_the_core_timeout_still_counts_as_dead() {
        let members = vec!["a".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior("a", NodeBehavior::DeadAfterTimeout);
        let client = reqwest::Client::new();
        let timings = fast_timings();

        let verdict = probe_once(
            &client,
            &base,
            "a",
            "https://www.gstatic.com/generate_204",
            &timings,
        )
        .await;

        assert_eq!(verdict, ProbeVerdict::Dead);
        assert_eq!(controller.delay_hits("a"), 1);
        server.abort();
    }

    #[tokio::test]
    async fn suspected_active_probe_asks_both_sites_at_the_same_time() {
        let gstatic = "https://www.gstatic.com/generate_204";
        let github = "https://github.com";
        let members = vec!["a".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_behavior("a", NodeBehavior::Dead);
        let state = running_state(true).await;
        let selection = Arc::new(StdMutex::new(Some(LastProxy {
            group: "proxy".into(),
            name: "a".into(),
        })));
        let mut timings = fast_timings();
        timings.failure_retry = Duration::from_millis(80);
        let supervisor = tokio::spawn(run_with_selection_loader(
            state.clone(),
            base,
            timings,
            selection_loader(selection),
        ));

        wait_for(
            || {
                controller.url_delay_hits("a", gstatic) == 1
                    && controller.url_delay_hits("a", github) == 1
            },
            "first sequential probe",
        )
        .await;
        let barrier = Arc::new(Barrier::new(2));
        controller.set_url_behavior(
            "a",
            gstatic,
            NodeBehavior::BarrierAlive {
                delay_ms: 10,
                barrier: barrier.clone(),
            },
        );
        controller.set_url_behavior(
            "a",
            github,
            NodeBehavior::BarrierAlive {
                delay_ms: 10,
                barrier,
            },
        );

        wait_for(
            || {
                controller.url_delay_hits("a", gstatic) == 2
                    && controller.url_delay_hits("a", github) == 2
            },
            "parallel suspected probe",
        )
        .await;
        cleanup(state, supervisor, server).await;
    }

    #[tokio::test]
    async fn healthy_probe_stops_after_gstatic_answers() {
        let gstatic = "https://www.gstatic.com/generate_204";
        let github = "https://github.com";
        let members = vec!["a".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_url_behavior(
            "a",
            gstatic,
            NodeBehavior::Alive {
                delay_ms: 12,
                sleep_ms: 0,
            },
        );
        controller.set_url_behavior(
            "a",
            github,
            NodeBehavior::Alive {
                delay_ms: 99,
                sleep_ms: 0,
            },
        );
        let client = reqwest::Client::new();

        let verdict = probe_node(&client, &base, "a", &fast_timings(), false).await;

        assert_eq!(verdict, ProbeVerdict::Alive { delay_ms: 12 });
        assert_eq!(controller.url_delay_hits("a", gstatic), 1);
        assert_eq!(controller.url_delay_hits("a", github), 0);
        server.abort();
    }

    #[tokio::test]
    async fn parallel_probe_is_alive_when_one_site_answers() {
        let gstatic = "https://www.gstatic.com/generate_204";
        let github = "https://github.com";
        let members = vec!["a".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_url_behavior("a", gstatic, NodeBehavior::Dead);
        controller.set_url_behavior(
            "a",
            github,
            NodeBehavior::Alive {
                delay_ms: 12,
                sleep_ms: 0,
            },
        );
        let client = reqwest::Client::new();

        let verdict = probe_node(&client, &base, "a", &fast_timings(), true).await;

        assert_eq!(verdict, ProbeVerdict::Alive { delay_ms: 12 });
        assert_eq!(controller.url_delay_hits("a", gstatic), 1);
        assert_eq!(controller.url_delay_hits("a", github), 1);
        server.abort();
    }

    #[tokio::test]
    async fn gstatic_failure_falls_back_to_github() {
        let members = vec!["a".to_string()];
        let (base, controller, server) = fake_controller("a", members).await;
        controller.set_url_behavior(
            "a",
            "https://www.gstatic.com/generate_204",
            NodeBehavior::Dead,
        );
        controller.set_url_behavior(
            "a",
            "https://github.com",
            NodeBehavior::Alive {
                delay_ms: 12,
                sleep_ms: 0,
            },
        );
        let client = reqwest::Client::new();
        let verdict = probe_node(&client, &base, "a", &fast_timings(), false).await;
        assert_eq!(verdict, ProbeVerdict::Alive { delay_ms: 12 });
        assert_eq!(controller.delay_hits("a"), 2);
        server.abort();
    }
}
