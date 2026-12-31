//! Independent D1e1 sequential rules used by the bounded history search.
//! Signed Evidence and transport authentication are abstract premises. The
//! adapter records the complete semantic binding as data for exact equality.

use super::{ModelState, Retained, StateObservation};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DecisionConfig {
    pub identity: String,
    pub scope: String,
    pub resource: String,
    pub group: String,
    pub domain: String,
    pub proposer: String,
    pub grant: String,
    pub grant_version: u64,
    pub submit: bool,
    pub disclose: bool,
    pub qualified_holder: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub scope: String,
    pub request: String,
    pub proposer: String,
    pub namespace: String,
    pub domain: String,
    pub resource: String,
    pub group: String,
    pub grant: String,
    pub grant_version: u64,
    pub configuration: String,
    pub holder: String,
    pub epoch: u64,
    pub fence: Option<u64>,
    pub qualified: bool,
    pub applicable_context: bool,
    pub eligible: Vec<String>,
    pub advice: Advice,
    /// Full structural semantic binding, independent of production encoding
    /// and matching. The fixed-size adapter separately checks wire errors.
    pub semantic: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Advice {
    Ranked { holders: Vec<String>, current: bool },
    Abstain,
    Failure,
    Timeout,
    Malformed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub authenticated: Option<String>,
    pub available: bool,
    pub reconcile: bool,
    pub claim: Claim,
    /// Harness-observed committed boundary for a response that was lost.
    /// A durable log append alone is insufficient to set this field.
    pub committed_by: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DecisionReceipt {
    pub claim: Claim,
    pub previous_holder: Option<String>,
    pub epoch: u64,
    pub fence: Option<u64>,
    pub sequence: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DecisionOutcome {
    Committed(Box<DecisionReceipt>),
    Historical(Box<DecisionReceipt>),
    Opaque,
    Denied,
    RefusedMalformed,
    RejectedStale,
    RejectedIneligible,
    RejectedNoAdvice,
    Conflict,
    Full,
    Exhausted,
    Absent,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageObservation {
    pub configuration: String,
    pub state: StateObservation,
    pub transfers: Vec<DecisionReceipt>,
    pub effects: Vec<(String, String, Vec<u8>)>,
}

impl ModelState {
    pub(super) fn decision_transition(
        &mut self,
        input: &Decision,
        capacity: usize,
    ) -> DecisionOutcome {
        use DecisionOutcome as Result;
        if !input.available {
            return Result::Unavailable;
        }
        let Some(config) = &self.decision else {
            return Result::Denied;
        };
        let claim = &input.claim;
        if input.authenticated.as_ref() != Some(&config.proposer)
            || claim.proposer != config.proposer
            || claim.scope != config.scope
            || claim.namespace != config.scope
            || claim.domain != config.domain
            || claim.resource != config.resource
            || claim.group != config.group
            || claim.grant != config.grant
            || claim.grant_version != config.grant_version
        {
            return Result::Denied;
        }
        if input.reconcile && !config.disclose {
            return Result::Denied;
        }
        if claim.advice == Advice::Malformed {
            return if input.reconcile || !config.submit {
                Result::Denied
            } else {
                Result::RefusedMalformed
            };
        }
        let key = (claim.scope.clone(), claim.request.clone());
        if let Some(retained) = self.retained.get(&key) {
            if !config.disclose {
                return if config.submit {
                    Result::Opaque
                } else {
                    Result::Denied
                };
            }
            return match retained {
                Retained::Transfer(receipt)
                    if Some(&receipt.claim.proposer) != input.authenticated.as_ref() =>
                {
                    Result::Denied
                }
                Retained::Transfer(receipt) if claim == &receipt.claim => {
                    Result::Historical(receipt.clone())
                }
                _ => Result::Conflict,
            };
        }
        if input.reconcile {
            return Result::Absent;
        }
        if !config.submit {
            return Result::Denied;
        }
        let result = if claim.configuration != config.identity
            || !claim.qualified
            || !claim.applicable_context
            || claim.eligible != [config.qualified_holder.clone()]
            || claim.epoch != self.epoch
            || claim.fence != self.fence()
        {
            Result::RejectedStale
        } else if claim.holder != config.qualified_holder {
            Result::RejectedIneligible
        } else if !matches!(&claim.advice, Advice::Ranked { holders, current: true } if holders.as_slice() == std::slice::from_ref(&claim.holder))
        {
            Result::RejectedNoAdvice
        } else if self.retained.len() >= capacity {
            Result::Full
        } else if let Some(epoch) = self.epoch.checked_add(1) {
            let receipt = Box::new(DecisionReceipt {
                claim: claim.clone(),
                previous_holder: (self.epoch != 0).then(|| self.holder.clone()),
                epoch,
                fence: self.fence(),
                sequence: self.retained.len() + 1,
            });
            self.holder.clone_from(&claim.holder);
            self.epoch = epoch;
            self.retained
                .insert(key, Retained::Transfer(receipt.clone()));
            Result::Committed(receipt)
        } else {
            Result::Exhausted
        };
        if config.disclose {
            result
        } else {
            Result::Opaque
        }
    }

    fn fence(&self) -> Option<u64> {
        (self.highest_fence != 0).then_some(self.highest_fence)
    }

    pub(super) fn matches_image(&self, image: &ImageObservation) -> bool {
        if self.observation() != image.state
            || self
                .decision
                .as_ref()
                .is_none_or(|config| config.identity != image.configuration)
            || image.transfers.len() + image.effects.len() != self.retained.len()
        {
            return false;
        }
        let mut observed = std::collections::BTreeMap::new();
        for receipt in &image.transfers {
            if observed
                .insert(
                    (receipt.claim.scope.clone(), receipt.claim.request.clone()),
                    Retained::Transfer(Box::new(receipt.clone())),
                )
                .is_some()
            {
                return false;
            }
        }
        for (scope, request, binding) in &image.effects {
            if observed
                .insert(
                    (scope.clone(), request.clone()),
                    Retained::Effect(binding.clone()),
                )
                .is_some()
            {
                return false;
            }
        }
        self.retained == observed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history_conformance::{Checker, Invocation, Operation, Outcome, Verdict};

    fn config() -> DecisionConfig {
        DecisionConfig {
            identity: "fixed".into(),
            scope: "ns".into(),
            resource: "control".into(),
            group: "group".into(),
            domain: "domain".into(),
            proposer: "alice".into(),
            grant: "grant".into(),
            grant_version: 1,
            submit: true,
            disclose: true,
            qualified_holder: "b".into(),
        }
    }

    fn claim(request: &str, epoch: u64, fence: Option<u64>) -> Claim {
        let c = config();
        Claim {
            scope: c.scope.clone(),
            request: request.into(),
            proposer: c.proposer,
            namespace: c.scope,
            domain: c.domain,
            resource: c.resource,
            group: c.group,
            grant: c.grant,
            grant_version: c.grant_version,
            configuration: c.identity,
            holder: "b".into(),
            epoch,
            fence,
            qualified: true,
            applicable_context: true,
            eligible: vec!["b".into()],
            advice: Advice::Ranked {
                holders: vec!["b".into()],
                current: true,
            },
            semantic: serde_json::json!({"eval": "test-evaluation"}),
        }
    }

    fn decision(claim: Claim, reconcile: bool) -> Operation {
        Operation::Decision(Box::new(Decision {
            authenticated: Some("alice".into()),
            available: true,
            reconcile,
            claim,
            committed_by: None,
        }))
    }

    fn receipt(claim: &Claim, previous: Option<&str>, sequence: usize) -> Box<DecisionReceipt> {
        Box::new(DecisionReceipt {
            epoch: claim.epoch + 1,
            fence: claim.fence,
            claim: claim.clone(),
            previous_holder: previous.map(str::to_string),
            sequence,
        })
    }

    fn record(i: u64, operation: Operation, observed: Outcome) -> Invocation {
        Invocation {
            id: format!("op-{i}"),
            invoke: i * 2,
            complete: (observed != Outcome::Unknown).then_some(i * 2 + 1),
            operation,
            observed,
        }
    }

    fn observed(i: u64, claim: Claim, reconcile: bool, result: DecisionOutcome) -> Invocation {
        record(i, decision(claim, reconcile), Outcome::Decision(result))
    }

    fn check(history: &[Invocation], valid: bool, config: DecisionConfig) {
        let report = Checker::default().check_decisions(history, config);
        assert!(
            if valid {
                matches!(report.verdict, Verdict::Pass { .. })
            } else {
                matches!(report.verdict, Verdict::Fail { .. })
            },
            "{report:?} for {history:?}"
        );
        assert!(report.explored > 0, "test must exercise semantic search");
    }

    #[test]
    fn legal_decision_histories_include_competition_unknown_full_retry_and_recovery() {
        let a = claim("a", 0, None);
        let first = receipt(&a, None, 1);
        let mut winner = observed(
            1,
            a.clone(),
            false,
            DecisionOutcome::Committed(first.clone()),
        );
        winner.complete = Some(6);
        let loser = observed(
            2,
            claim("loser", 0, None),
            false,
            DecisionOutcome::RejectedStale,
        );
        let next = claim("new-generation", 1, None);
        let second = receipt(&next, Some("b"), 2);
        let image = ImageObservation {
            configuration: "fixed".into(),
            state: StateObservation {
                holder: "admin".into(),
                epoch: 3,
                highest_fence: 9,
                resource: 0,
                retained_requests: 2,
            },
            transfers: vec![*first.clone(), *second.clone()],
            effects: vec![],
        };
        let mut history = vec![
            loser,
            winner,
            record(4, decision(next.clone(), false), Outcome::Unknown),
            observed(5, next, true, DecisionOutcome::Historical(second)),
            record(
                6,
                Operation::Grant {
                    holder: "admin".into(),
                    expected_epoch: 2,
                },
                Outcome::GrantCommitted {
                    holder: "admin".into(),
                    epoch: 3,
                },
            ),
            record(
                7,
                Operation::Fence { token: 9 },
                Outcome::FenceInstalled { highest: 9 },
            ),
            observed(
                8,
                a.clone(),
                false,
                DecisionOutcome::Historical(first.clone()),
            ),
            record(
                9,
                Operation::ObserveImage(Box::new(image)),
                Outcome::ImageObserved,
            ),
        ];
        check(&history, true, config());
        history.push(observed(
            10,
            claim("full", 3, Some(9)),
            false,
            DecisionOutcome::Full,
        ));
        history.push(observed(11, a, false, DecisionOutcome::Historical(first)));
        assert!(matches!(
            Checker {
                ledger_capacity: 2,
                search_budget: 20_000
            }
            .check_decisions(&history, config())
            .verdict,
            Verdict::Pass { .. }
        ));
    }

    #[test]
    fn deliberately_illegal_decision_histories_fail_semantic_search() {
        let a = claim("a", 0, None);
        let first = receipt(&a, None, 1);
        let committed = observed(
            1,
            a.clone(),
            false,
            DecisionOutcome::Committed(first.clone()),
        );
        let mut forged = committed.clone();
        let Operation::Decision(input) = &mut forged.operation else {
            unreachable!()
        };
        input.authenticated = Some("mallory".into());
        check(&[forged], false, config());
        for kind in ["unqualified", "ineligible", "stale", "fence"] {
            let mut changed = a.clone();
            match kind {
                "unqualified" => changed.qualified = false,
                "ineligible" => {
                    changed.holder = "unattested".into();
                    changed.advice = Advice::Ranked {
                        holders: vec!["unattested".into()],
                        current: true,
                    };
                }
                "stale" => changed.epoch = 1,
                _ => {}
            }
            let mut fabricated = receipt(&changed, None, 1);
            if kind == "fence" {
                fabricated.fence = Some(9);
            }
            check(
                &[observed(
                    1,
                    changed,
                    false,
                    DecisionOutcome::Committed(fabricated),
                )],
                false,
                config(),
            );
        }
        let mut advanced = first.clone();
        advanced.epoch += 1;
        check(
            &[
                committed.clone(),
                observed(2, a.clone(), false, DecisionOutcome::Committed(advanced)),
            ],
            false,
            config(),
        );
        let mut conflicting = claim("a", 1, None);
        conflicting.semantic = serde_json::json!({"eval": "conflict"});
        check(
            &[
                committed.clone(),
                observed(
                    2,
                    conflicting.clone(),
                    false,
                    DecisionOutcome::Committed(receipt(&conflicting, Some("b"), 2)),
                ),
            ],
            false,
            config(),
        );
        let effect = super::super::Effect {
            scope: "ns".into(),
            request_id: "a".into(),
            binding: vec![1],
            delta: 1,
            guard: super::super::Guard::None,
            expected_value: None,
        };
        check(
            &[
                committed.clone(),
                record(2, Operation::Effect(effect), Outcome::EffectCommitted),
            ],
            false,
            config(),
        );
        check(
            &[observed(
                1,
                a.clone(),
                true,
                DecisionOutcome::Historical(first.clone()),
            )],
            false,
            config(),
        );
        let unauthorized = DecisionConfig {
            disclose: false,
            ..config()
        };
        check(
            &[
                observed(1, a.clone(), false, DecisionOutcome::Opaque),
                observed(
                    2,
                    a.clone(),
                    true,
                    DecisionOutcome::Historical(first.clone()),
                ),
            ],
            false,
            unauthorized,
        );
        let mut unavailable = observed(1, a.clone(), true, DecisionOutcome::Absent);
        let Operation::Decision(input) = &mut unavailable.operation else {
            unreachable!()
        };
        input.available = false;
        check(&[unavailable], false, config());
        for (epoch, transfers) in [(0, vec![*first.clone()]), (1, vec![])] {
            let image = ImageObservation {
                configuration: "fixed".into(),
                state: StateObservation {
                    epoch,
                    holder: "b".into(),
                    retained_requests: transfers.len(),
                    ..StateObservation::default()
                },
                transfers,
                effects: vec![],
            };
            check(
                &[
                    committed.clone(),
                    record(
                        2,
                        Operation::ObserveImage(Box::new(image)),
                        Outcome::ImageObserved,
                    ),
                ],
                false,
                config(),
            );
        }
        let delayed = observed(
            2,
            a.clone(),
            false,
            DecisionOutcome::Committed(first.clone()),
        );
        check(
            &[
                observed(1, a, true, DecisionOutcome::Historical(first)),
                delayed,
            ],
            false,
            config(),
        );
    }

    #[test]
    fn decision_search_exact_budget_and_input_bounds() {
        let a = claim("one", 0, None);
        let history = [observed(
            1,
            a.clone(),
            false,
            DecisionOutcome::Committed(receipt(&a, None, 1)),
        )];
        let checked = Checker {
            ledger_capacity: 8,
            search_budget: 1,
        }
        .check_decisions(&history, config());
        assert_eq!(checked.explored, 1);
        assert!(matches!(checked.verdict, Verdict::Pass { .. }));
        let exhausted = Checker {
            ledger_capacity: 8,
            search_budget: 0,
        }
        .check_decisions(&history, config());
        assert!(matches!(exhausted.verdict, Verdict::Inconclusive { .. }));
        assert!(matches!(
            Checker::default()
                .check_decisions(&vec![history[0].clone(); 13], config())
                .verdict,
            Verdict::Inconclusive { .. }
        ));
    }

    #[test]
    fn witnessed_commit_cannot_be_omitted_or_ordered_after_following_read() {
        let binding = claim("commit", 0, None);
        let mut lost = record(1, decision(binding.clone(), false), Outcome::Unknown);
        let Operation::Decision(request) = &mut lost.operation else {
            unreachable!()
        };
        request.committed_by = Some(3);
        let absence = observed(2, binding.clone(), true, DecisionOutcome::Absent);
        check(&[lost.clone(), absence], false, config());
        let found = observed(
            2,
            binding.clone(),
            true,
            DecisionOutcome::Historical(receipt(&binding, None, 1)),
        );
        check(&[lost, found], true, config());
    }

    #[test]
    fn replay_representative_decision_history() {
        let recorded: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/verification/evidence/r4id1e1-lost-response.json"
        ))
        .unwrap();
        let history: Vec<Invocation> = serde_json::from_value(recorded["history"].clone()).unwrap();
        let config: DecisionConfig = serde_json::from_value(recorded["config"].clone()).unwrap();
        let report = Checker::default().check_decisions(&history, config.clone());
        assert!(matches!(report.verdict, Verdict::Pass { .. }), "{report:?}");
        for id in ["found-before-election", "found-after-election"] {
            let mut changed = history.clone();
            changed
                .iter_mut()
                .find(|call| call.id == id)
                .unwrap()
                .observed = Outcome::Decision(DecisionOutcome::Absent);
            assert!(
                matches!(
                    Checker::default()
                        .check_decisions(&changed, config.clone())
                        .verdict,
                    Verdict::Fail { .. }
                ),
                "a committed transfer cannot disappear at {id}"
            );
        }
        let mut changed = history;
        let retry = changed.iter_mut().find(|call| call.id == "retry").unwrap();
        let Outcome::Decision(DecisionOutcome::Historical(receipt)) = &retry.observed else {
            panic!("fixture must deliver a historical retry receipt");
        };
        let mut duplicate = receipt.clone();
        duplicate.epoch += 1;
        retry.observed = Outcome::Decision(DecisionOutcome::Committed(duplicate));
        assert!(matches!(
            Checker::default().check_decisions(&changed, config).verdict,
            Verdict::Fail { .. }
        ));
    }
}
