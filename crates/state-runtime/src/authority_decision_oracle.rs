//! Independent D1e1 sequential reference. Credentials and signature/admission
//! results are inputs from the abstract trust boundary. This does not model
//! cryptography, Raft ordering, or filesystem operations.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Evidence {
    pub authenticated: bool,
    pub trusted: bool,
    pub admitted: bool,
    pub static_only: bool,
    pub scope: &'static str,
    pub target: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Context {
    pub scope: &'static str,
    pub configuration: u8,
    pub proposer: &'static str,
    pub grant: u8,
    pub evidence: Evidence,
    pub candidates: BTreeSet<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Advice {
    Ranked(Vec<&'static str>),
    Abstain,
    Failure,
    Timeout,
    Stale,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Proposal {
    pub request: &'static str,
    pub context: Context,
    pub holder: &'static str,
    pub epoch: u64,
    pub fence: Option<u64>,
    pub evaluation: &'static str,
    pub advice: Advice,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Caller {
    pub authenticated: bool,
    pub principal: &'static str,
    pub submit: bool,
    pub disclose: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Rejection {
    Unauthorized,
    Unqualified,
    Ineligible,
    NoRecommendation,
    Stale,
    Conflict,
    Full,
}

/// Independent result table for the scoped C1 permission matrix. An otherwise
/// valid submitter is independent of historical ownership.
pub(super) fn decision_permission(
    case: &str,
    submit: bool,
    disclose: bool,
    historical: bool,
) -> bool {
    match (case, historical) {
        ("valid", false) | ("receipt owned by another caller", false) => submit,
        ("valid", true) => disclose,
        _ => false,
    }
}

pub(super) fn qualify(context: &Context) -> Result<BTreeSet<&'static str>, Rejection> {
    let e = &context.evidence;
    if !(e.authenticated && e.trusted && e.admitted && e.static_only)
        || e.scope != context.scope
        || !context.candidates.contains(e.target)
    {
        return Err(Rejection::Unqualified);
    }
    Ok([e.target].into())
}

pub(super) fn admit_new(
    configured: &Context,
    proposed: &Proposal,
    epoch: u64,
    fence: Option<u64>,
) -> Result<(), Rejection> {
    if proposed.context.proposer != configured.proposer
        || proposed.context.grant != configured.grant
        || proposed.context.scope != configured.scope
    {
        return Err(Rejection::Unauthorized);
    }
    let eligible = qualify(configured)?;
    if proposed.context != *configured || (proposed.epoch, proposed.fence) != (epoch, fence) {
        return Err(Rejection::Stale);
    }
    if !eligible.contains(proposed.holder) {
        return Err(Rejection::Ineligible);
    }
    if let Advice::Ranked(order) = &proposed.advice
        && order.first().copied() == Some(proposed.holder)
        && order.iter().all(|holder| eligible.contains(holder))
        && order.iter().collect::<BTreeSet<_>>().len() == order.len()
    {
        return Ok(());
    }
    Err(Rejection::NoRecommendation)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Receipt {
    pub binding: Proposal,
    pub epoch: u64,
    pub fence: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Outcome {
    BeforeSubmission(Rejection),
    Rejected(Rejection),
    Committed(Receipt),
    Historical(Receipt),
    Unavailable,
    Unknown,
    Absent,
    Recovered,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Image {
    context: Context,
    pub holder: &'static str,
    pub epoch: u64,
    pub fence: Option<u64>,
    history: BTreeMap<(&'static str, &'static str), Receipt>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Oracle {
    pub image: Image,
    available: bool,
    capacity: usize,
}

pub(super) enum Step<'a> {
    Submit(&'a Caller, &'a Proposal, Delivery),
    Reconcile(&'a Caller, &'a Proposal),
    Restart(&'a Image),
}

#[derive(Clone, Copy)]
pub(super) enum Delivery {
    Observed,
    LostAfterCommit,
    UnknownBeforeOrdering,
}

impl Oracle {
    pub fn new(context: Context, capacity: usize) -> Self {
        Self {
            image: Image {
                context,
                holder: "incumbent",
                epoch: 0,
                fence: Some(7),
                history: BTreeMap::new(),
            },
            available: true,
            capacity,
        }
    }

    pub fn step(&mut self, step: Step<'_>) -> Outcome {
        let (caller, proposal, delivery) = match step {
            Step::Submit(caller, proposal, delivery) => (caller, proposal, Some(delivery)),
            Step::Reconcile(caller, proposal) => (caller, proposal, None),
            Step::Restart(snapshot) => {
                // The abstract persistence boundary supplies the latest
                // committed image. Crash/reopen may not replace it with an
                // invented or older authoritative state.
                if snapshot != &self.image {
                    return Outcome::Unavailable;
                }
                self.image = snapshot.clone();
                self.available = true;
                return Outcome::Recovered;
            }
        };
        let context = &self.image.context;
        if !caller.authenticated
            || caller.principal != context.proposer
            || caller.principal != proposal.context.proposer
            || proposal.context.scope != context.scope
            || (delivery.is_none() && !caller.disclose)
            || (!caller.disclose && !caller.submit)
        {
            return Outcome::BeforeSubmission(Rejection::Unauthorized);
        }
        if !self.available {
            return Outcome::Unavailable;
        }
        if matches!(delivery, Some(Delivery::UnknownBeforeOrdering)) {
            return Outcome::Unknown;
        }
        let key = (proposal.context.scope, proposal.request);
        if let Some(record) = self.image.history.get(&key) {
            if !caller.disclose {
                return Outcome::BeforeSubmission(Rejection::Unauthorized);
            }
            return if proposal == &record.binding {
                Outcome::Historical(record.clone())
            } else {
                Outcome::Rejected(Rejection::Conflict)
            };
        }
        let Some(delivery) = delivery else {
            return Outcome::Absent;
        };
        if !caller.submit {
            return Outcome::BeforeSubmission(Rejection::Unauthorized);
        }
        if !matches!(proposal.advice, Advice::Ranked(_)) {
            return Outcome::BeforeSubmission(Rejection::NoRecommendation);
        }
        if let Err(error) = admit_new(context, proposal, self.image.epoch, self.image.fence) {
            return Outcome::Rejected(error);
        }
        if self.image.history.len() >= self.capacity {
            return Outcome::Rejected(Rejection::Full);
        }
        let receipt = Receipt {
            binding: proposal.clone(),
            epoch: self
                .image
                .epoch
                .checked_add(1)
                .expect("bounded oracle epoch"),
            fence: self.image.fence,
        };
        self.image.epoch = receipt.epoch;
        self.image.holder = proposal.holder;
        self.image.history.insert(key, receipt.clone());
        match delivery {
            Delivery::Observed => Outcome::Committed(receipt),
            Delivery::LostAfterCommit | Delivery::UnknownBeforeOrdering => Outcome::Unknown,
        }
    }

    fn checks(&self, step: Step<'_>, observed: &Outcome, image: &Image) -> bool {
        let mut expected = self.clone();
        expected.step(step) == *observed && expected.image == *image
    }
}

// Constructs a structurally plausible but unchecked success. Negative tests
// use this fixture so the oracle cannot reject merely because the returned
// binding belongs to a different invocation.
fn unchecked_success(before: &Image, proposal: &Proposal) -> (Outcome, Image) {
    let mut image = before.clone();
    image.holder = proposal.holder;
    image.epoch += 1;
    let receipt = Receipt {
        binding: proposal.clone(),
        epoch: image.epoch,
        fence: image.fence,
    };
    image
        .history
        .insert((proposal.context.scope, proposal.request), receipt.clone());
    (Outcome::Committed(receipt), image)
}

pub(super) fn fixture() -> (Context, Proposal) {
    let context = Context {
        scope: "internal-control",
        configuration: 1,
        proposer: "reference-proposer",
        grant: 1,
        evidence: Evidence {
            authenticated: true,
            trusted: true,
            admitted: true,
            static_only: true,
            scope: "internal-control",
            target: "holder-b",
        },
        candidates: ["holder-a", "holder-b"].into(),
    };
    let proposal = Proposal {
        request: "request-1",
        context: context.clone(),
        holder: "holder-b",
        epoch: 0,
        fence: Some(7),
        evaluation: "evaluation-1",
        advice: Advice::Ranked(vec!["holder-b"]),
    };
    (context, proposal)
}

// A contract fixture assembled separately from the production encoder.
// The fictitious evidence digests and configuration identity are fixed bytes.
pub(super) fn abstaining_binding_vector() -> Vec<u8> {
    let segments: &[&[u8]] = &[
        b"authority-transfer-binding-v1",
        b"AuthorityTransfer",
        b"internal-control",
        b"request-1",
        b"group-v1",
        b"config-v1",
        b"resource-1",
        b"reference-proposer",
        b"authority-transition-v1",
    ];
    let mut vector = Vec::new();
    let strings = |out: &mut Vec<u8>, values: &[&[u8]]| {
        for value in values {
            out.extend((value.len() as u32).to_be_bytes());
            out.extend(*value);
        }
    };
    strings(&mut vector, segments);
    vector.extend(1u64.to_be_bytes());
    strings(
        &mut vector,
        &[b"reference", b"internal-control", b"holder-b"],
    );
    vector.extend([0; 8]);
    vector.extend([9; 32]);
    vector.extend([1, 0, 0, 0, 0, 0, 0, 0, 7]);
    strings(
        &mut vector,
        &[
            b"r3d-v0",
            b"reference-observer-v1",
            b"trincaro.reference-holder-eligibility.v1",
            b"evidence-1",
            b"source-1",
            b"incarnation-1",
            b"key-1",
            b"reference",
            b"internal-control",
            b"group-v1",
            b"config-v1",
            b"resource-1",
            b"holder-b",
            b"reference-observer-v1",
            b"reference-authority-policy-v1",
            b"reference-derivation-v1",
            b"AcceptedForInfluenceV1",
            b"StaticBootstrapOnly",
        ],
    );
    vector.extend(2u64.to_be_bytes());
    vector.extend(3u64.to_be_bytes());
    vector.extend([4; 32]);
    vector.extend([5; 32]);
    vector.extend([6; 32]);
    strings(
        &mut vector,
        &[
            b"reference-authority-policy-v1",
            b"reference-derivation-v1",
            b"positive-holder-eligibility-v1",
        ],
    );
    vector.extend([0, 0, 0, 1]);
    strings(&mut vector, &[b"holder-b"]);
    vector.push(0);
    strings(
        &mut vector,
        &[
            b"ordered-transfer-admission-v1",
            b"NoRecommendationNoTransferV1",
        ],
    );
    vector
}

fn caller() -> Caller {
    Caller {
        authenticated: true,
        principal: "reference-proposer",
        submit: true,
        disclose: true,
    }
}

#[test]
fn preflight_never_substitutes_fallback_and_qualification_checks_all_inputs() {
    let (context, proposal) = fixture();
    let caller = caller();
    let mut oracle = Oracle::new(context.clone(), 8);
    let original = oracle.image.clone();
    for advice in [
        Advice::Abstain,
        Advice::Failure,
        Advice::Timeout,
        Advice::Stale,
    ] {
        let attempt = Proposal {
            advice,
            ..proposal.clone()
        };
        assert_eq!(
            oracle.step(Step::Submit(&caller, &attempt, Delivery::Observed)),
            Outcome::BeforeSubmission(Rejection::NoRecommendation)
        );
        assert_eq!(oracle.image, original);
    }
    let e = &context.evidence;
    for evidence in [
        Evidence {
            authenticated: false,
            ..e.clone()
        },
        Evidence {
            trusted: false,
            ..e.clone()
        },
        Evidence {
            admitted: false,
            ..e.clone()
        },
        Evidence {
            static_only: false,
            ..e.clone()
        },
        Evidence {
            scope: "wrong-scope",
            ..e.clone()
        },
        Evidence {
            target: "unconfigured-holder",
            ..e.clone()
        },
    ] {
        assert_eq!(
            qualify(&Context {
                evidence,
                ..context.clone()
            }),
            Err(Rejection::Unqualified)
        );
    }
}

#[test]
fn legal_unknown_commit_retry_conflict_capacity_and_recovery() {
    let (context, p) = fixture();
    let mut oracle = Oracle::new(context, 1);
    let caller = caller();
    assert_eq!(
        oracle.step(Step::Submit(&caller, &p, Delivery::LostAfterCommit)),
        Outcome::Unknown
    );
    let receipt = Receipt {
        binding: p.clone(),
        epoch: 1,
        fence: Some(7),
    };
    assert_eq!(
        oracle.step(Step::Reconcile(&caller, &p)),
        Outcome::Historical(receipt.clone())
    );
    let snapshot = oracle.image.clone();
    let mut next = p.clone();
    next.epoch = 1;
    assert_eq!(
        oracle.step(Step::Submit(&caller, &next, Delivery::Observed)),
        Outcome::Rejected(Rejection::Conflict)
    );
    next.request = "request-2";
    assert_eq!(
        oracle.step(Step::Submit(&caller, &next, Delivery::Observed)),
        Outcome::Rejected(Rejection::Full)
    );
    oracle.available = false;
    assert_eq!(oracle.step(Step::Restart(&snapshot)), Outcome::Recovered);
    assert_eq!(
        oracle.step(Step::Submit(&caller, &p, Delivery::Observed)),
        Outcome::Historical(receipt)
    );
    assert_eq!(oracle.image, snapshot);

    let mut empty = Oracle::new(next.context.clone(), 1);
    assert_eq!(
        empty.step(Step::Submit(&caller, &p, Delivery::UnknownBeforeOrdering)),
        Outcome::Unknown
    );
    assert_eq!(empty.step(Step::Reconcile(&caller, &p)), Outcome::Absent);
    assert!(matches!(
        empty.step(Step::Submit(&caller, &p, Delivery::Observed)),
        Outcome::Committed(_)
    ));
}

#[test]
fn rejects_fabrication_reexecution_stale_admission_and_regression() {
    let (context, p) = fixture();
    let caller = caller();
    let empty = Oracle::new(context.clone(), 2);
    let receipt = Receipt {
        binding: p.clone(),
        epoch: 1,
        fence: Some(7),
    };
    assert!(!empty.checks(
        Step::Reconcile(&caller, &p),
        &Outcome::Historical(receipt),
        &empty.image
    ));
    let mut committed = empty.clone();
    let success = committed.step(Step::Submit(&caller, &p, Delivery::Observed));
    assert!(empty.checks(
        Step::Submit(&caller, &p, Delivery::Observed),
        &success,
        &committed.image
    ));
    for (field, proposal) in [
        (
            "epoch",
            Proposal {
                epoch: 4,
                ..p.clone()
            },
        ),
        (
            "fence",
            Proposal {
                fence: None,
                ..p.clone()
            },
        ),
        (
            "holder",
            Proposal {
                holder: "holder-a",
                ..p.clone()
            },
        ),
        (
            "evidence",
            Proposal {
                context: Context {
                    evidence: Evidence {
                        admitted: false,
                        ..context.evidence.clone()
                    },
                    ..context.clone()
                },
                ..p.clone()
            },
        ),
    ] {
        let (fabricated_success, fabricated_image) = unchecked_success(&empty.image, &proposal);
        assert!(
            !empty.checks(
                Step::Submit(&caller, &proposal, Delivery::Observed),
                &fabricated_success,
                &fabricated_image
            ),
            "{field}"
        );
    }
    let unauthorized = Caller {
        submit: false,
        ..caller.clone()
    };
    assert!(!empty.checks(
        Step::Submit(&unauthorized, &p, Delivery::Observed),
        &success,
        &committed.image
    ));
    let no_disclosure = Caller {
        disclose: false,
        ..caller.clone()
    };
    assert_eq!(
        committed.step(Step::Reconcile(&no_disclosure, &p)),
        Outcome::BeforeSubmission(Rejection::Unauthorized)
    );
    let (second_success, duplicated) = unchecked_success(&committed.image, &p);
    assert!(!committed.checks(
        Step::Submit(&caller, &p, Delivery::Observed),
        &second_success,
        &duplicated
    ));
    let changed = Proposal {
        evaluation: "evaluation-2",
        ..p.clone()
    };
    let (conflicting_success, conflicting_image) = unchecked_success(&committed.image, &changed);
    assert!(!committed.checks(
        Step::Submit(&caller, &changed, Delivery::Observed),
        &conflicting_success,
        &conflicting_image
    ));
    committed.available = false;
    assert!(!committed.checks(
        Step::Reconcile(&caller, &p),
        &Outcome::Absent,
        &committed.image
    ));
    assert!(!committed.checks(
        Step::Restart(&empty.image),
        &Outcome::Recovered,
        &empty.image
    ));
    let mut regressed = committed.image.clone();
    regressed.fence = Some(6);
    assert!(!committed.checks(Step::Restart(&regressed), &Outcome::Recovered, &regressed));
}
