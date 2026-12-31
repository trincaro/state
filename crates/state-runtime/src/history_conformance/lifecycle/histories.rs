use super::*;

const LIMIT: usize = 12;
const BUDGET: usize = 20_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Operation {
    Ordered(Caller, Mutation, LogId),
    Refusal(Caller, Mutation),
    Query(Caller, Read, bool),
    Recover(Image, bool),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Observation {
    Known(Outcome),
    Unknown,
    Recovery(bool),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Call {
    pub(super) id: u64,
    pub(super) invoke: u64,
    pub(super) complete: Option<u64>,
    pub(super) applied_by: Option<u64>,
    pub(super) operation: Operation,
    pub(super) observed: Observation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Step {
    pub(super) id: u64,
    pub(super) omitted: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Verdict {
    Pass(Vec<Step>),
    Fail,
    Inconclusive,
}

fn step(state: &mut Image, call: &Call, omitted: bool, successes: &mut BTreeSet<Key>) -> bool {
    if omitted {
        return call.observed == Observation::Unknown && call.applied_by.is_none();
    }
    let outcome = match &call.operation {
        Operation::Ordered(actor, command, log) => {
            let Some(result) = state.apply(*actor, command, *log) else {
                return false;
            };
            if let Mutation::Submit(key, _) = command
                && state
                    .live
                    .get(key)
                    .is_some_and(|p| p.receipt.reference.applied == *log)
                && !successes.insert(*key)
            {
                return false;
            }
            if call.observed == Observation::Unknown {
                return state.applied == *log;
            }
            Observation::Known(result)
        }
        Operation::Query(actor, read, barrier) => {
            Observation::Known(state.read(*actor, read, *barrier))
        }
        Operation::Refusal(actor, command) => {
            let Err(reason) = state.check_envelope(*actor, command) else {
                return false;
            };
            Observation::Known(reason.into())
        }
        Operation::Recover(image, trusted) => {
            let accepted = *trusted && state.advances_to(image);
            if accepted {
                *state = image.clone();
            }
            Observation::Recovery(accepted)
        }
    };
    call.observed == outcome
}

fn valid_calls(calls: &[Call]) -> bool {
    let mut ids = BTreeSet::new();
    calls.iter().all(|call| {
        ids.insert(call.id)
            && (call.observed == Observation::Unknown) == call.complete.is_none()
            && call.complete.is_none_or(|t| t > call.invoke)
            && call.applied_by.is_none_or(|t| {
                t > call.invoke
                    && call.complete.is_none()
                    && matches!(call.operation, Operation::Ordered(..))
            })
            && (call.observed != Observation::Unknown
                || matches!(call.operation, Operation::Ordered(..)))
    })
}

fn precedes(a: &Call, b: &Call) -> bool {
    a.complete.or(a.applied_by).is_some_and(|t| t < b.invoke)
}

struct Search<'a> {
    calls: &'a [Call],
    target: Option<&'a Image>,
    remaining: usize,
}

impl Search<'_> {
    fn visit(
        &mut self,
        state: &Image,
        done: u16,
        path: &mut Vec<Step>,
        successes: &BTreeSet<Key>,
    ) -> Verdict {
        if path.len() == self.calls.len() {
            return if self.target.is_none_or(|target| target == state) {
                Verdict::Pass(path.clone())
            } else {
                Verdict::Fail
            };
        }
        for index in 0..self.calls.len() {
            let bit = 1 << index;
            let call = &self.calls[index];
            if done & bit != 0
                || self
                    .calls
                    .iter()
                    .enumerate()
                    .any(|(i, a)| done & (1 << i) == 0 && precedes(a, call))
            {
                continue;
            }
            for omitted in [false, true] {
                if omitted && (call.observed != Observation::Unknown || call.applied_by.is_some()) {
                    continue;
                }
                if self.remaining == 0 {
                    return Verdict::Inconclusive;
                }
                self.remaining -= 1;
                let mut next = state.clone();
                let mut observed = successes.clone();
                if !step(&mut next, call, omitted, &mut observed) {
                    continue;
                }
                path.push(Step {
                    id: call.id,
                    omitted,
                });
                let result = self.visit(&next, done | bit, path, &observed);
                path.pop();
                if result != Verdict::Fail {
                    return result;
                }
            }
        }
        Verdict::Fail
    }
}

pub(super) fn check(
    state: &Image,
    calls: &[Call],
    target: Option<&Image>,
    budget: usize,
) -> Verdict {
    check_counted(state, calls, target, budget).0
}

pub(super) fn check_counted(
    state: &Image,
    calls: &[Call],
    target: Option<&Image>,
    budget: usize,
) -> (Verdict, usize) {
    if calls.len() > LIMIT {
        return (Verdict::Inconclusive, 0);
    }
    if !valid_calls(calls) || !state.valid() {
        return (Verdict::Fail, 0);
    }
    let mut search = Search {
        calls,
        target,
        remaining: budget.min(BUDGET),
    };
    let result = search.visit(
        state,
        0,
        &mut Vec::new(),
        &state.live.keys().copied().collect(),
    );
    (result, budget.min(BUDGET) - search.remaining)
}

pub(super) struct Segment {
    pub(super) calls: Vec<Call>,
    pub(super) witness: Vec<Step>,
    pub(super) before: Image,
    pub(super) after: Image,
}

/// Compose explicit witnesses rather than selecting new local witnesses across
/// seams. A crossing call must occur in the canonical overlapping suffix.
/// Disjoint cuts need a successful status/reconciliation barrier at the seam.
pub(super) fn linked(initial: &Image, segments: &[Segment]) -> Verdict {
    let mut stream = Vec::<(&Call, Step)>::new();
    let mut boundaries = vec![initial.clone()];
    let mut successes: BTreeSet<_> = initial.live.keys().copied().collect();
    if !initial.valid() {
        return Verdict::Fail;
    }
    for segment in segments {
        if segment.calls.len() > LIMIT || stream.len() + segment.calls.len() > BUDGET {
            return Verdict::Inconclusive;
        }
        if !valid_calls(&segment.calls) || segment.calls.len() != segment.witness.len() {
            return Verdict::Fail;
        }
        let by_id: BTreeMap<_, _> = segment.calls.iter().map(|call| (call.id, call)).collect();
        if segment
            .witness
            .iter()
            .map(|s| s.id)
            .collect::<BTreeSet<_>>()
            .len()
            != by_id.len()
        {
            return Verdict::Fail;
        }
        let overlap = segment
            .witness
            .iter()
            .take_while(|step| stream.iter().any(|(c, _)| c.id == step.id))
            .count();
        let Some(start) = stream.len().checked_sub(overlap) else {
            return Verdict::Fail;
        };
        if boundaries[start] != segment.before {
            return Verdict::Fail;
        }
        for (old, step) in stream[start..].iter().zip(&segment.witness) {
            if old.1 != *step || by_id.get(&step.id) != Some(&old.0) {
                return Verdict::Fail;
            }
        }
        if let Some(first) = segment.calls.iter().map(|call| call.invoke).min()
            && stream[..start].iter().any(|(call, _)| {
                call.observed == Observation::Unknown
                    && call.applied_by.is_none_or(|witness| witness >= first)
            })
        {
            return Verdict::Fail;
        }
        if overlap == 0
            && let Some((cut, _)) = stream.last()
        {
            let Some(cut_end) = cut.complete else {
                return Verdict::Fail;
            };
            if !matches!(&cut.operation, Operation::Query(_, _, true))
                || !matches!(
                    &cut.observed,
                    Observation::Known(Outcome::Status { .. } | Outcome::Historical(_))
                )
                || stream[..stream.len() - 1]
                    .iter()
                    .any(|(call, _)| call.complete.is_none_or(|t| t >= cut.invoke))
                || segment.calls.iter().any(|call| call.invoke <= cut_end)
            {
                return Verdict::Fail;
            }
        }
        for choice in &segment.witness[overlap..] {
            let Some(call) = by_id.get(&choice.id) else {
                return Verdict::Fail;
            };
            if stream
                .iter()
                .any(|(old, _)| old.id == call.id || precedes(call, old))
            {
                return Verdict::Fail;
            }
            let mut next = boundaries.last().expect("initial boundary").clone();
            if !step(&mut next, call, choice.omitted, &mut successes) {
                return Verdict::Fail;
            }
            boundaries.push(next);
            stream.push((call, *choice));
        }
        if boundaries.last() != Some(&segment.after) {
            return Verdict::Fail;
        }
    }
    Verdict::Pass(stream.into_iter().map(|(_, step)| step).collect())
}
