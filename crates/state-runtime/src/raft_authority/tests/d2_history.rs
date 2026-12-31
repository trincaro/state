//! Independent bounded checker for observed format-6 admission histories.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Offer {
    pub peer: usize,
    pub expected: u64,
    pub nonce: [u8; 16],
    pub approver: u64,
    pub policy: u64,
    pub wire: Vec<u8>,
}

impl Offer {
    pub fn observed(
        command: &d2::Command,
        peer: u64,
        expected: u64,
        approver: u64,
        policy: u64,
    ) -> Self {
        let wire: Vec<u8> = serde_json::from_value(serde_json::to_value(command).unwrap()).unwrap();
        let body = wire.strip_prefix(b"trincaro-d2-admission-v1\0").unwrap();
        let (prefix, rest) = body.split_at(36);
        assert_eq!(&prefix[32..], &[0, 0, 0, 1]);
        fn label(bytes: &[u8]) -> (&[u8], &[u8]) {
            let (n, remaining) = bytes.split_first().unwrap();
            let (label, remaining) = remaining.split_at(*n as usize);
            assert!(!label.is_empty() && label.len() <= 32);
            assert!(label.first() != Some(&b'-') && label.last() != Some(&b'-'));
            assert!(
                label
                    .iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            );
            (label, remaining)
        }
        let (candidate, rest) = label(rest);
        assert_eq!(&rest[..8], peer.to_be_bytes());
        assert_eq!(&rest[8..16], expected.to_be_bytes());
        let nonce = rest[16..32].try_into().unwrap();
        assert_ne!(nonce, [0; 16]);
        assert_eq!(rest[32], if peer == approver { 1 } else { 2 });
        let (operator, rest) = label(&rest[33..]);
        assert_eq!(candidate == operator, peer == approver);
        assert_eq!(&rest[..8], approver.to_be_bytes());
        assert_eq!(&rest[8..], policy.to_be_bytes());
        Self {
            peer: (peer - 1) as usize,
            expected,
            nonce,
            approver,
            policy,
            wire,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Row {
    generation: u64,
    offer: Offer,
    position: LogId<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Seam {
    rows: [Option<Row>; 3],
    // A crossing unresolved operation retains its disposition in every seam.
    resolved: BTreeMap<u64, bool>,
    pending: BTreeMap<u64, Call>,
    applied: BTreeMap<u64, (LogId<u64>, Offer)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ResultAt {
    Applied(LogId<u64>),
    Suppressed(LogId<u64>),
    Unresolved(LogId<u64>),
    Retry(LogId<u64>),
    Conflict,
    Exact(LogId<u64>),
    NotYet,
    UnknownHistorical,
    WitnessedHistorical(LogId<u64>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Call {
    pub id: u64,
    pub start: u64,
    pub end: Option<u64>,
    pub offer: Offer,
    pub locally_approved: bool,
    pub result: ResultAt,
}

#[derive(Debug)]
pub(super) enum Verdict {
    Pass(Box<Seam>),
    Fail,
    Inconclusive,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Choice {
    Apply,
    Omit,
    Carry,
}

fn step(state: &mut Seam, call: &Call, choice: Choice) -> bool {
    use ResultAt::*;
    if let Some(pending) = state.pending.remove(&call.id) {
        let ResultAt::Unresolved(original_position) = pending.result else {
            return false;
        };
        let observed_position = match call.result {
            Applied(at) | Suppressed(at) | Unresolved(at) => at,
            _ => return false,
        };
        if pending.offer != call.offer
            || pending.start != call.start
            || pending.locally_approved != call.locally_approved
            || original_position != observed_position
            || pending.end.is_some_and(|end| call.end != Some(end))
        {
            return false;
        }
    }
    if matches!(call.result, Unresolved(_)) {
        if choice == Choice::Carry {
            return !state.resolved.contains_key(&call.id)
                && state.pending.insert(call.id, call.clone()).is_none();
        }
        let include = choice == Choice::Apply;
        if let Some(prior) = state.resolved.insert(call.id, include) {
            return prior == include;
        }
        if !include {
            return true;
        }
    } else if state.resolved.contains_key(&call.id) {
        return false;
    }
    let slot = &mut state.rows[call.offer.peer];
    let generation = slot.as_ref().map_or(0, |row| row.generation);
    let Some(target) = call.offer.expected.checked_add(1) else {
        return false;
    };
    let exact = |at| {
        slot.as_ref()
            .is_some_and(|row| row.offer == call.offer && row.position == at)
    };
    match call.result {
        Applied(position) | Suppressed(position) | Unresolved(position) => {
            if !call.locally_approved
                || generation != call.offer.expected
                || position.index == 0
                || state
                    .applied
                    .last_key_value()
                    .is_some_and(|(&index, (last, _))| {
                        index >= position.index || last.leader_id.term > position.leader_id.term
                    })
                || slot.as_ref().is_some_and(|row| {
                    row.offer.nonce == call.offer.nonce || row.position.index >= position.index
                })
            {
                return false;
            }
            if state
                .applied
                .insert(position.index, (position, call.offer.clone()))
                .is_some()
            {
                return false;
            }
            *slot = Some(Row {
                generation: target,
                offer: call.offer.clone(),
                position,
            });
            true
        }
        Retry(at) => call.locally_approved && exact(at),
        Conflict => {
            generation == target && slot.as_ref().is_some_and(|row| row.offer != call.offer)
        }
        Exact(at) => exact(at),
        NotYet => generation == call.offer.expected,
        UnknownHistorical => generation > target,
        WitnessedHistorical(at) => {
            generation > target
                && state
                    .applied
                    .get(&at.index)
                    .is_some_and(|(position, offer)| *position == at && *offer == call.offer)
                && slot
                    .as_ref()
                    .is_some_and(|row| at.index < row.position.index)
        }
    }
}

pub(super) fn check(
    calls: &[Call],
    initial: Seam,
    wanted: Option<&Seam>,
    budget: usize,
) -> Verdict {
    let mut expanded = calls.to_vec();
    for (&id, call) in &initial.pending {
        if !calls.iter().any(|next| next.id == id) {
            expanded.push(call.clone());
        }
    }
    let calls = expanded.as_slice();
    if calls.len() > 12 {
        return Verdict::Inconclusive;
    }
    fn search(
        calls: &[Call],
        used: u16,
        state: Seam,
        wanted: Option<&Seam>,
        budget: &mut usize,
    ) -> Verdict {
        if used.count_ones() as usize == calls.len() {
            return if wanted.is_none_or(|wanted| wanted == &state) {
                Verdict::Pass(Box::new(state))
            } else {
                Verdict::Fail
            };
        }
        for (i, call) in calls.iter().enumerate() {
            if used & (1 << i) != 0
                || calls.iter().enumerate().any(|(j, prior)| {
                    used & (1 << j) == 0 && prior.end.is_some_and(|end| end < call.start)
                })
            {
                continue;
            }
            let choices: &[Choice] = if matches!(call.result, ResultAt::Unresolved(_)) {
                if wanted.is_some_and(|seam| seam.pending.contains_key(&call.id)) {
                    &[Choice::Carry]
                } else {
                    &[Choice::Omit, Choice::Apply]
                }
            } else {
                &[Choice::Apply]
            };
            for &choice in choices {
                let Some(left) = budget.checked_sub(1) else {
                    return Verdict::Inconclusive;
                };
                *budget = left;
                let mut next = state.clone();
                if step(&mut next, call, choice) {
                    match search(calls, used | (1 << i), next, wanted, budget) {
                        Verdict::Fail => {}
                        outcome => return outcome,
                    }
                }
            }
        }
        Verdict::Fail
    }
    if calls
        .iter()
        .any(|call| call.end.is_some_and(|end| end < call.start))
    {
        return Verdict::Fail;
    }
    let mut budget = budget;
    search(calls, 0, initial, wanted, &mut budget)
}

impl Seam {
    pub fn carrying(call: &Call) -> Self {
        assert!(matches!(call.result, ResultAt::Unresolved(_)));
        Self {
            pending: BTreeMap::from([(call.id, call.clone())]),
            ..Self::default()
        }
    }

    pub fn assert_image(&self, image: &PersistedRaftStore) {
        let stored = serde_json::to_value(image.machine.peer_admissions.as_ref().unwrap()).unwrap();
        for (actual, expected) in stored["rows"].as_array().unwrap().iter().zip(&self.rows) {
            match expected {
                Some(row) => {
                    assert_eq!(
                        actual["command"],
                        serde_json::to_value(&row.offer.wire).unwrap()
                    );
                    assert_eq!(
                        actual["position"],
                        serde_json::to_value(row.position).unwrap()
                    );
                    assert!(
                        image
                            .machine
                            .last_applied
                            .is_some_and(|at| at.index >= row.position.index)
                    );
                }
                None => assert!(actual.is_null()),
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Linked {
    clock: u64,
    seam: Seam,
    calls: Vec<Call>,
}

impl Linked {
    // These are sequential control invocations, including a suppressed reply
    // for which the process supplied an independent applied observation.
    pub fn observe(
        &mut self,
        command: &d2::Command,
        peer: u64,
        expected: u64,
        approver: u64,
        explicitly_approved: bool,
        result: ResultAt,
    ) {
        self.clock += 2;
        self.calls.push(Call {
            id: self.clock,
            start: self.clock,
            end: (!matches!(result, ResultAt::Suppressed(_))).then_some(self.clock + 1),
            offer: Offer::observed(command, peer, expected, approver, 1),
            locally_approved: explicitly_approved,
            result,
        });
    }

    pub fn seal(&mut self, image: &PersistedRaftStore) {
        let Verdict::Pass(next) = check(&self.calls, self.seam.clone(), None, 20_000) else {
            panic!("no legal bounded history across the observed seam");
        };
        next.assert_image(image);
        self.seam = *next;
        self.calls.clear();
    }
}

#[test]
fn rejects_cross_peer_log_regression_and_changed_pending_identity() {
    fn at(index: u64) -> LogId<u64> {
        LogId::new(openraft::LeaderId::new(1, 1), index)
    }
    let first = Call {
        id: 1,
        start: 1,
        end: Some(2),
        offer: Offer {
            peer: 0,
            expected: 0,
            nonce: [1; 16],
            approver: 1,
            policy: 1,
            wire: vec![1],
        },
        locally_approved: true,
        result: ResultAt::Applied(at(20)),
    };
    let mut second = first.clone();
    second.id = 2;
    second.start = 3;
    second.end = Some(4);
    second.offer.peer = 1;
    second.offer.nonce = [2; 16];
    second.offer.wire = vec![2];
    second.result = ResultAt::Applied(at(10));
    assert!(matches!(
        check(&[first.clone(), second], Seam::default(), None, 20_000),
        Verdict::Fail
    ));
    let mut pending = first;
    pending.end = None;
    pending.result = ResultAt::Unresolved(at(20));
    let seam = Seam::carrying(&pending);
    let mut resolved = pending.clone();
    resolved.end = Some(4);
    resolved.result = ResultAt::Applied(at(20));
    assert!(matches!(
        check(&[resolved.clone()], seam.clone(), None, 20_000),
        Verdict::Pass(_)
    ));
    for changed in [
        Call {
            start: 0,
            ..resolved.clone()
        },
        Call {
            locally_approved: false,
            ..resolved.clone()
        },
        Call {
            result: ResultAt::Applied(at(10)),
            ..resolved.clone()
        },
    ] {
        assert!(matches!(
            check(&[changed], seam.clone(), None, 20_000),
            Verdict::Fail
        ));
    }
}
