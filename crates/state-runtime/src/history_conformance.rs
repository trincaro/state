//! Bounded, test-only D1d3 concurrent-history checker.
//!
//! This module intentionally has no dependency on the Raft adapter, durable
//! store, or production guarded-effect evaluator.  It is an independently
//! written sequential specification for the small D1 reference domain.  A
//! PASS means one legal sequentialization was found within the declared
//! operation/search bounds; it is not a proof of all distributed executions.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod decision;
pub(crate) mod lifecycle;
pub use decision::{
    Advice, Claim, Decision, DecisionConfig, DecisionOutcome, DecisionReceipt, ImageObservation,
};

pub const DEFAULT_LEDGER_CAPACITY: usize = 8;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Guard {
    None,
    Authority { holder: String, epoch: u64 },
    Fence { token: u64 },
    Unsupported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Effect {
    pub scope: String,
    pub request_id: String,
    pub binding: Vec<u8>,
    pub delta: i64,
    pub guard: Guard,
    pub expected_value: Option<i64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Operation {
    Grant {
        holder: String,
        expected_epoch: u64,
    },
    Fence {
        token: u64,
    },
    Effect(Effect),
    Reconcile {
        scope: String,
        request_id: String,
        binding: Vec<u8>,
    },
    Decision(Box<Decision>),
    ObserveImage(Box<ImageObservation>),
}

// The abstract result space deliberately includes outcomes that individual
// focused traces need not all construct. Later campaign profiles use the
// complete accepted result vocabulary.
#[allow(dead_code)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    GrantCommitted {
        epoch: u64,
        holder: String,
    },
    GrantRejectedExpectedEpoch {
        current_epoch: u64,
    },
    FenceInstalled {
        highest: u64,
    },
    FenceRejectedStale {
        highest: u64,
    },
    EffectCommitted,
    EffectHistorical,
    EffectRejectedBindingConflict,
    EffectRejectedAuthority,
    EffectRejectedFence,
    EffectRejectedAtCommit,
    EffectRejectedCapacity,
    EffectUnsupported,
    ReconcileFound,
    ReconcileBindingConflict,
    ReconcileNotFound,
    /// An unavailable reconciliation has no state claim. It is allowed at any
    /// point but never proves a negative result.
    ReconcileUnavailable,
    /// No response was delivered. The checker may include or omit this
    /// operation, subject to later observations and real-time constraints.
    Unknown,
    Decision(DecisionOutcome),
    ImageObserved,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Invocation {
    pub id: String,
    /// Per-harness logical event order, not a distributed wall clock.
    pub invoke: u64,
    /// Completion/delivery boundary. `None` means the client observed no
    /// result and the operation is represented by `Outcome::Unknown`.
    pub complete: Option<u64>,
    pub operation: Operation,
    pub observed: Outcome,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct StateObservation {
    pub holder: String,
    pub epoch: u64,
    pub highest_fence: u64,
    pub resource: i64,
    pub retained_requests: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Verdict {
    Pass { linearization: Vec<String> },
    Fail { reason: String },
    Inconclusive { reason: String },
}

#[derive(Clone, Debug)]
pub struct Checker {
    pub ledger_capacity: usize,
    pub search_budget: usize,
}

#[derive(Debug, Serialize)]
pub struct DecisionReport {
    pub verdict: Verdict,
    pub explored: usize,
}

impl Default for Checker {
    fn default() -> Self {
        Self {
            ledger_capacity: DEFAULT_LEDGER_CAPACITY,
            search_budget: 20_000,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Retained {
    Effect(Vec<u8>),
    Transfer(Box<DecisionReceipt>),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ModelState {
    holder: String,
    epoch: u64,
    highest_fence: u64,
    resource: i64,
    retained: BTreeMap<(String, String), Retained>,
    decision: Option<DecisionConfig>,
}

impl ModelState {
    fn observation(&self) -> StateObservation {
        StateObservation {
            holder: self.holder.clone(),
            epoch: self.epoch,
            highest_fence: self.highest_fence,
            resource: self.resource,
            retained_requests: self.retained.len(),
        }
    }
}

impl Checker {
    pub fn check(&self, history: &[Invocation], expected: Option<&StateObservation>) -> Verdict {
        self.check_from(history, expected, ModelState::default())
            .verdict
    }

    pub fn check_decisions(
        &self,
        history: &[Invocation],
        config: DecisionConfig,
    ) -> DecisionReport {
        self.check_from(
            history,
            None,
            ModelState {
                decision: Some(config),
                ..ModelState::default()
            },
        )
    }

    fn check_from(
        &self,
        history: &[Invocation],
        expected: Option<&StateObservation>,
        initial: ModelState,
    ) -> DecisionReport {
        if history.len() > 12 {
            return DecisionReport {
                explored: 0,
                verdict: Verdict::Inconclusive {
                    reason: format!(
                        "history length {} exceeds bounded checker maximum 12",
                        history.len()
                    ),
                },
            };
        }
        let mut ids = std::collections::BTreeSet::new();
        if history.iter().any(|record| {
            matches!(record.observed, Outcome::Unknown) != record.complete.is_none()
                || !ids.insert(&record.id)
                || record
                    .complete
                    .is_some_and(|completion| completion <= record.invoke)
                || matches!(&record.operation, Operation::Decision(decision)
                    if decision.committed_by.is_some_and(|boundary| record.complete.is_some()
                        || decision.reconcile || !decision.available || boundary <= record.invoke))
        }) {
            return DecisionReport {
                explored: 0,
                verdict: Verdict::Fail {
                    reason: "invalid or repeated invocation, completion, or delivery boundary"
                        .into(),
                },
            };
        }
        let mut predecessors = vec![0_u16; history.len()];
        for (left_index, left) in history.iter().enumerate() {
            let Some(left_complete) = left.complete.or(match &left.operation {
                Operation::Decision(decision) => decision.committed_by,
                _ => None,
            }) else {
                continue;
            };
            for (right_index, right) in history.iter().enumerate() {
                if left_index != right_index && left_complete < right.invoke {
                    predecessors[right_index] |= 1 << left_index;
                }
            }
        }
        let mut explored = 0;
        let mut trace = Vec::new();
        let verdict = match self.search(
            history,
            &predecessors,
            0,
            initial,
            &mut trace,
            &mut explored,
            expected,
        ) {
            Search::Pass(order) => Verdict::Pass {
                linearization: order,
            },
            Search::Budget => Verdict::Inconclusive {
                reason: format!(
                    "checker search budget {} exhausted after {explored} branches",
                    self.search_budget
                ),
            },
            Search::NoMatch => Verdict::Fail {
                reason: format!("no legal sequentialization after {explored} branches"),
            },
        };
        DecisionReport { verdict, explored }
    }

    #[allow(clippy::too_many_arguments)]
    fn search(
        &self,
        history: &[Invocation],
        predecessors: &[u16],
        done: u16,
        state: ModelState,
        trace: &mut Vec<String>,
        explored: &mut usize,
        expected: Option<&StateObservation>,
    ) -> Search {
        if done.count_ones() as usize == history.len() {
            return match expected {
                Some(observed) if state.observation() != *observed => Search::NoMatch,
                _ => Search::Pass(trace.clone()),
            };
        }
        for index in 0..history.len() {
            let bit = 1_u16 << index;
            if done & bit != 0 || predecessors[index] & !done != 0 {
                continue;
            }
            let record = &history[index];
            if matches!(record.observed, Outcome::Unknown) {
                // An ambiguous client observation can correspond either to an
                // omitted proposal or to one committed operation. Later
                // reconciliation/final-state observations constrain this.
                if !matches!(&record.operation, Operation::Decision(decision) if decision.committed_by.is_some())
                {
                    if *explored == self.search_budget {
                        return Search::Budget;
                    }
                    *explored += 1;
                    trace.push(format!("{}:unknown-omitted", record.id));
                    match self.search(
                        history,
                        predecessors,
                        done | bit,
                        state.clone(),
                        trace,
                        explored,
                        expected,
                    ) {
                        Search::Pass(order) => return Search::Pass(order),
                        Search::Budget => return Search::Budget,
                        Search::NoMatch => {}
                    }
                    trace.pop();
                }
                if let Some(next) = self.apply_unknown_committed(&state, &record.operation) {
                    if *explored == self.search_budget {
                        return Search::Budget;
                    }
                    *explored += 1;
                    trace.push(format!("{}:unknown-committed", record.id));
                    match self.search(
                        history,
                        predecessors,
                        done | bit,
                        next,
                        trace,
                        explored,
                        expected,
                    ) {
                        Search::Pass(order) => return Search::Pass(order),
                        Search::Budget => return Search::Budget,
                        Search::NoMatch => {}
                    }
                    trace.pop();
                }
                continue;
            }
            if *explored == self.search_budget {
                return Search::Budget;
            }
            *explored += 1;
            if let Some(next) = self.apply(&state, &record.operation, &record.observed) {
                trace.push(record.id.clone());
                match self.search(
                    history,
                    predecessors,
                    done | bit,
                    next,
                    trace,
                    explored,
                    expected,
                ) {
                    Search::Pass(order) => return Search::Pass(order),
                    Search::Budget => return Search::Budget,
                    Search::NoMatch => {}
                }
                trace.pop();
            }
        }
        Search::NoMatch
    }

    fn apply(
        &self,
        state: &ModelState,
        operation: &Operation,
        observed: &Outcome,
    ) -> Option<ModelState> {
        let mut next = state.clone();
        match operation {
            Operation::Grant {
                holder,
                expected_epoch,
            } => {
                if *expected_epoch == state.epoch {
                    if !matches!(observed, Outcome::GrantCommitted { epoch, holder: result_holder } if *epoch == state.epoch + 1 && result_holder == holder)
                    {
                        return None;
                    }
                    next.epoch += 1;
                    next.holder = holder.clone();
                } else if !matches!(observed, Outcome::GrantRejectedExpectedEpoch { current_epoch } if *current_epoch == state.epoch)
                {
                    return None;
                }
            }
            Operation::Fence { token } => {
                if *token < state.highest_fence {
                    if !matches!(observed, Outcome::FenceRejectedStale { highest } if *highest == state.highest_fence)
                    {
                        return None;
                    }
                } else {
                    if !matches!(observed, Outcome::FenceInstalled { highest } if *highest == *token)
                    {
                        return None;
                    }
                    next.highest_fence = *token;
                }
            }
            Operation::Effect(effect) => {
                let key = (effect.scope.clone(), effect.request_id.clone());
                if let Some(retained) = state.retained.get(&key) {
                    return if retained == &Retained::Effect(effect.binding.clone()) {
                        matches!(observed, Outcome::EffectHistorical | Outcome::Unknown)
                            .then_some(next)
                    } else {
                        matches!(observed, Outcome::EffectRejectedBindingConflict).then_some(next)
                    };
                }
                if state.retained.len() >= self.ledger_capacity {
                    return matches!(observed, Outcome::EffectRejectedCapacity).then_some(next);
                }
                let permitted = match &effect.guard {
                    Guard::None => true,
                    Guard::Authority { holder, epoch } => {
                        holder == &state.holder && *epoch == state.epoch
                    }
                    Guard::Fence { token } => *token > 0 && *token >= state.highest_fence,
                    Guard::Unsupported => {
                        return matches!(observed, Outcome::EffectUnsupported).then_some(next);
                    }
                };
                if !permitted {
                    let outcome = match effect.guard {
                        Guard::Authority { .. } => Outcome::EffectRejectedAuthority,
                        Guard::Fence { .. } => Outcome::EffectRejectedFence,
                        _ => unreachable!(),
                    };
                    return (*observed == outcome).then_some(next);
                }
                if effect
                    .expected_value
                    .is_some_and(|value| value != state.resource)
                    || state.resource.checked_add(effect.delta).is_none()
                {
                    return matches!(observed, Outcome::EffectRejectedAtCommit).then_some(next);
                }
                if !matches!(observed, Outcome::EffectCommitted | Outcome::Unknown) {
                    return None;
                }
                next.resource += effect.delta;
                next.retained
                    .insert(key, Retained::Effect(effect.binding.clone()));
            }
            Operation::Reconcile {
                scope,
                request_id,
                binding,
            } => {
                if matches!(observed, Outcome::ReconcileUnavailable) {
                    return Some(next);
                }
                let key = (scope.clone(), request_id.clone());
                let expected = match state.retained.get(&key) {
                    Some(Retained::Effect(retained)) if retained == binding => {
                        Outcome::ReconcileFound
                    }
                    Some(_) => Outcome::ReconcileBindingConflict,
                    None => Outcome::ReconcileNotFound,
                };
                if *observed != expected {
                    return None;
                }
            }
            Operation::Decision(request) => {
                if matches!(observed, Outcome::Decision(DecisionOutcome::Unavailable)) {
                    return Some(next);
                }
                let expected = next.decision_transition(request, self.ledger_capacity);
                if *observed != Outcome::Decision(expected) {
                    return None;
                }
            }
            Operation::ObserveImage(image) => {
                if *observed != Outcome::ImageObserved || !state.matches_image(image) {
                    return None;
                }
            }
        }
        Some(next)
    }

    /// A missing client response can hide a successful state-changing command.
    /// Rejections and read-only reconciliations are observationally equivalent
    /// to the omitted branch, so only committed state-changing alternatives
    /// need a second branch here.
    fn apply_unknown_committed(
        &self,
        state: &ModelState,
        operation: &Operation,
    ) -> Option<ModelState> {
        match operation {
            Operation::Grant {
                holder,
                expected_epoch,
            } if *expected_epoch == state.epoch => self.apply(
                state,
                operation,
                &Outcome::GrantCommitted {
                    epoch: state.epoch + 1,
                    holder: holder.clone(),
                },
            ),
            Operation::Fence { token } if *token >= state.highest_fence => self.apply(
                state,
                operation,
                &Outcome::FenceInstalled { highest: *token },
            ),
            Operation::Effect(_) => self.apply(state, operation, &Outcome::Unknown),
            Operation::Decision(request) => {
                let mut next = state.clone();
                next.decision_transition(request, self.ledger_capacity);
                (next != *state).then_some(next)
            }
            Operation::ObserveImage(_) => None,
            Operation::Grant { .. } | Operation::Fence { .. } | Operation::Reconcile { .. } => None,
        }
    }
}

enum Search {
    Pass(Vec<String>),
    NoMatch,
    Budget,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn effect(request: &str, binding: &[u8], guard: Guard) -> Operation {
        Operation::Effect(Effect {
            scope: "consumer-a".into(),
            request_id: request.into(),
            binding: binding.to_vec(),
            delta: 1,
            guard,
            expected_value: None,
        })
    }

    fn record(
        id: &str,
        invoke: u64,
        complete: u64,
        operation: Operation,
        observed: Outcome,
    ) -> Invocation {
        Invocation {
            id: id.into(),
            invoke,
            complete: Some(complete),
            operation,
            observed,
        }
    }

    #[test]
    fn accepts_valid_unknown_commit_reconciled_later() {
        let history = vec![
            record(
                "grant",
                1,
                2,
                Operation::Grant {
                    holder: "a".into(),
                    expected_epoch: 0,
                },
                Outcome::GrantCommitted {
                    epoch: 1,
                    holder: "a".into(),
                },
            ),
            Invocation {
                id: "lost".into(),
                invoke: 3,
                complete: None,
                operation: effect(
                    "r1",
                    b"one",
                    Guard::Authority {
                        holder: "a".into(),
                        epoch: 1,
                    },
                ),
                observed: Outcome::Unknown,
            },
            record(
                "reconcile",
                4,
                5,
                Operation::Reconcile {
                    scope: "consumer-a".into(),
                    request_id: "r1".into(),
                    binding: b"one".to_vec(),
                },
                Outcome::ReconcileFound,
            ),
        ];
        assert!(matches!(
            Checker::default().check(
                &history,
                Some(&StateObservation {
                    holder: "a".into(),
                    epoch: 1,
                    highest_fence: 0,
                    resource: 1,
                    retained_requests: 1
                })
            ),
            Verdict::Pass { .. }
        ));
    }

    #[test]
    fn unknown_grant_can_be_constrained_by_a_later_guarded_effect() {
        let history = vec![
            Invocation {
                id: "lost-grant".into(),
                invoke: 1,
                complete: None,
                operation: Operation::Grant {
                    holder: "a".into(),
                    expected_epoch: 0,
                },
                observed: Outcome::Unknown,
            },
            record(
                "effect-after-grant",
                2,
                3,
                effect(
                    "r1",
                    b"one",
                    Guard::Authority {
                        holder: "a".into(),
                        epoch: 1,
                    },
                ),
                Outcome::EffectCommitted,
            ),
        ];
        assert!(matches!(
            Checker::default().check(
                &history,
                Some(&StateObservation {
                    holder: "a".into(),
                    epoch: 1,
                    highest_fence: 0,
                    resource: 1,
                    retained_requests: 1,
                })
            ),
            Verdict::Pass { .. }
        ));
    }

    #[test]
    fn rejects_deliberately_invalid_histories() {
        let cases = vec![
            vec![
                record(
                    "first",
                    1,
                    2,
                    effect("r", b"a", Guard::None),
                    Outcome::EffectCommitted,
                ),
                record(
                    "duplicate",
                    3,
                    4,
                    effect("r", b"a", Guard::None),
                    Outcome::EffectCommitted,
                ),
            ],
            vec![record(
                "stale-authority",
                1,
                2,
                effect(
                    "r",
                    b"a",
                    Guard::Authority {
                        holder: "old".into(),
                        epoch: 1,
                    },
                ),
                Outcome::EffectCommitted,
            )],
            vec![
                record(
                    "fence",
                    1,
                    2,
                    Operation::Fence { token: 2 },
                    Outcome::FenceInstalled { highest: 2 },
                ),
                record(
                    "stale-fence",
                    3,
                    4,
                    effect("r", b"a", Guard::Fence { token: 1 }),
                    Outcome::EffectCommitted,
                ),
            ],
            vec![
                record(
                    "first",
                    1,
                    2,
                    effect("r", b"a", Guard::None),
                    Outcome::EffectCommitted,
                ),
                record(
                    "changed",
                    3,
                    4,
                    effect("r", b"b", Guard::None),
                    Outcome::EffectHistorical,
                ),
            ],
            vec![record(
                "fabricated",
                1,
                2,
                Operation::Reconcile {
                    scope: "consumer-a".into(),
                    request_id: "r".into(),
                    binding: b"a".to_vec(),
                },
                Outcome::ReconcileFound,
            )],
            vec![
                record(
                    "known-commit",
                    1,
                    2,
                    effect("r", b"a", Guard::None),
                    Outcome::EffectCommitted,
                ),
                record(
                    "false-absence",
                    3,
                    4,
                    Operation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "r".into(),
                        binding: b"a".to_vec(),
                    },
                    Outcome::ReconcileNotFound,
                ),
            ],
        ];
        for (index, history) in cases.into_iter().enumerate() {
            assert!(
                matches!(
                    Checker::default().check(&history, None),
                    Verdict::Fail { .. }
                ),
                "invalid fixture {index} was accepted"
            );
        }
    }

    #[test]
    fn enforces_real_time_and_final_recovery_observation() {
        let history = vec![
            record(
                "transfer",
                1,
                2,
                Operation::Grant {
                    holder: "new".into(),
                    expected_epoch: 0,
                },
                Outcome::GrantCommitted {
                    epoch: 1,
                    holder: "new".into(),
                },
            ),
            record(
                "old-after-transfer",
                3,
                4,
                effect(
                    "r",
                    b"a",
                    Guard::Authority {
                        holder: "old".into(),
                        epoch: 0,
                    },
                ),
                Outcome::EffectCommitted,
            ),
        ];
        assert!(matches!(
            Checker::default().check(&history, None),
            Verdict::Fail { .. }
        ));
        let valid = vec![record(
            "effect",
            1,
            2,
            effect("r", b"a", Guard::None),
            Outcome::EffectCommitted,
        )];
        assert!(matches!(
            Checker::default().check(&valid, Some(&StateObservation::default())),
            Verdict::Fail { .. }
        ));
    }
}
