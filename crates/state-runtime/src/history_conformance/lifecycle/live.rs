//! Independent adapter for observations from the fixed three-voter fixture.
use super::{histories::*, *};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub(crate) enum Input {
    Effect {
        generation: u64,
        slot: u64,
        delta: i64,
    },
    Transfer {
        generation: u64,
        slot: u64,
        epoch: u64,
    },
    Seal(u64, u64),
    Ack {
        submit: Box<Input>,
        lifetime: u64,
        position: Position,
    },
    Retire(u64, u64),
    Advance(u64),
    Status,
    Reconcile(Box<Input>),
}

pub(crate) type Position = (u64, u64, u64);

#[derive(Clone, Debug, Serialize)]
pub(crate) enum Output {
    Receipt {
        historical: bool,
        generation: u64,
        slot: u64,
        lifetime: u64,
        position: Position,
        value: Option<i64>,
        epoch: Option<u64>,
    },
    Status(u64, u64, u64),
    Acknowledged,
    OpenAbsent,
    Sealed,
    Retired,
    Closed,
    Outside,
    Conflict,
    Unavailable,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Event {
    pub(crate) id: u64,
    pub(crate) invoke: u64,
    pub(crate) end: Option<u64>,
    pub(crate) applied_by: Option<u64>,
    pub(crate) position: Option<Position>,
    pub(crate) barrier: bool,
    pub(crate) input: Input,
    pub(crate) output: Output,
}

fn log((term, leader, index): Position) -> LogId {
    LogId {
        term,
        leader: leader.try_into().unwrap(),
        index,
    }
}

fn binding(input: &Input) -> (Key, Binding) {
    let (generation, sequence, binding) = match input {
        Input::Effect {
            generation,
            slot,
            delta,
        } => (*generation, *slot, tests::effect(*delta)),
        Input::Transfer {
            generation,
            slot,
            epoch,
        } => (*generation, *slot, tests::transfer(*epoch)),
        _ => panic!("expected a mutation binding: {input:?}"),
    };
    (
        Key {
            domain: 1,
            generation,
            sequence,
        },
        binding,
    )
}

fn command(input: &Input) -> Mutation {
    match input {
        Input::Effect { .. } | Input::Transfer { .. } => {
            let (key, binding) = binding(input);
            Mutation::Submit(key, binding)
        }
        Input::Seal(g, s) => Mutation::Seal(*g, *s),
        Input::Retire(g, r) => Mutation::Retire(*g, *r),
        Input::Advance(g) => Mutation::Advance(*g),
        Input::Ack {
            submit,
            lifetime,
            position,
        } => {
            let (key, binding) = binding(submit);
            Mutation::Acknowledge(
                ReceiptRef {
                    key,
                    success: *lifetime,
                    applied: log(*position),
                },
                binding,
            )
        }
        _ => panic!("expected an ordered action: {input:?}"),
    }
}

fn compare(observed: &Output, expected: &Outcome) -> bool {
    match (observed, expected) {
        (
            Output::Receipt {
                historical,
                generation,
                slot,
                lifetime,
                position,
                value,
                epoch,
            },
            Outcome::Committed(r) | Outcome::Historical(r),
        ) => {
            let transfer = matches!(r.binding, Binding::Transfer { .. });
            *historical == matches!(expected, Outcome::Historical(_))
                && (*generation, *slot, *lifetime, log(*position))
                    == (
                        r.reference.key.generation,
                        r.reference.key.sequence,
                        r.reference.success,
                        r.reference.applied,
                    )
                && *value == (!transfer).then_some(r.value)
                && *epoch == transfer.then_some(r.epoch)
        }
        (
            Output::Status(g, s, r),
            Outcome::Status {
                generation,
                sealed,
                retired,
            },
        ) => (g, s, r) == (generation, sealed, retired),
        (Output::Acknowledged, Outcome::Acknowledged)
        | (Output::OpenAbsent, Outcome::OpenAbsent)
        | (Output::Sealed, Outcome::SealedUnapplied)
        | (Output::Retired, Outcome::Retired)
        | (Output::Closed, Outcome::ClosedGeneration)
        | (Output::Outside, Outcome::OutsideWindow)
        | (Output::Conflict, Outcome::Conflict)
        | (Output::Unavailable, Outcome::Unavailable) => true,
        _ => false,
    }
}

pub(crate) struct Recorder {
    initial: Image,
    state: Image,
    caller: Caller,
    calls: Vec<Call>,
    segments: Vec<Segment>,
    pub(crate) events: Vec<Event>,
    branches: usize,
}

impl Recorder {
    pub(crate) fn new() -> Self {
        let (initial, caller) = tests::fixture();
        Self {
            state: initial.clone(),
            initial,
            caller,
            calls: Vec::new(),
            segments: Vec::new(),
            events: Vec::new(),
            branches: 0,
        }
    }

    pub(crate) fn observe(&mut self, event: Event) {
        let operation = match &event.input {
            Input::Status => Operation::Query(self.caller, Read::Status, event.barrier),
            Input::Reconcile(input) => {
                let (key, binding) = binding(input);
                Operation::Query(self.caller, Read::Reconcile(key, binding), event.barrier)
            }
            input => Operation::Ordered(
                self.caller,
                command(input),
                log(event.position.expect("observed applied log")),
            ),
        };
        let expected = match &operation {
            Operation::Ordered(caller, command, position) => self
                .state
                .apply(*caller, command, *position)
                .expect("valid independently ordered transition"),
            Operation::Query(caller, read, barrier) => self.state.read(*caller, read, *barrier),
            _ => unreachable!(),
        };
        let observed = if matches!(event.output, Output::Unknown) {
            assert!(
                event.applied_by.is_some(),
                "this adapter requires a witnessed unknown"
            );
            Observation::Unknown
        } else {
            assert!(
                compare(&event.output, &expected),
                "event {event:?}, oracle {expected:?}"
            );
            Observation::Known(expected)
        };
        self.calls.push(Call {
            id: event.id,
            invoke: event.invoke,
            complete: event.end,
            applied_by: event.applied_by,
            operation,
            observed,
        });
        self.events.push(event);
    }

    pub(crate) fn observe_omitted(&mut self, event: Event) {
        assert!(
            matches!(event.output, Output::Unknown)
                && event.end.is_none()
                && event.applied_by.is_none()
        );
        // The position is the witnessed uncommitted append. The checker may
        // still try the apply branch, constrained by later observations.
        self.calls.push(Call {
            id: event.id,
            invoke: event.invoke,
            complete: None,
            applied_by: None,
            operation: Operation::Ordered(
                self.caller,
                command(&event.input),
                log(event.position.unwrap()),
            ),
            observed: Observation::Unknown,
        });
        self.events.push(event);
    }

    pub(crate) fn seal_segment(&mut self) {
        let before = self
            .segments
            .last()
            .map_or_else(|| self.initial.clone(), |segment| segment.after.clone());
        let calls = std::mem::take(&mut self.calls);
        let (verdict, branches) = check_counted(&before, &calls, Some(&self.state), 20_000);
        let Verdict::Pass(witness) = verdict else {
            panic!("bounded history: {verdict:?}, branches={branches}, calls={calls:?}");
        };
        self.branches += branches;
        self.segments.push(Segment {
            calls,
            witness,
            before,
            after: self.state.clone(),
        });
    }

    pub(crate) fn finish(
        self,
        value: i64,
        holder: u8,
        epoch: u64,
        fence: u64,
        accounting: [u64; 5],
        retained: &[(u64, u64)],
    ) -> serde_json::Value {
        assert!(self.calls.is_empty());
        assert_eq!(
            (
                self.state.value,
                self.state.holder,
                self.state.epoch,
                self.state.fence
            ),
            (value, holder, epoch, fence)
        );
        assert_eq!(
            accounting,
            [
                self.state.generation,
                self.state.sealed,
                self.state.retired,
                self.state.lifetime,
                self.state.retired_successes
            ]
        );
        assert_eq!(
            retained,
            self.state
                .live
                .keys()
                .map(|k| (k.generation, k.sequence))
                .collect::<Vec<_>>()
        );
        let verdict = linked(&self.initial, &self.segments);
        let Verdict::Pass(witness) = verdict else {
            panic!("linked history: {verdict:?}");
        };
        serde_json::json!({"verdict":"PASS", "segments":self.segments.len(), "branches":self.branches,
            "bounds":[12,20000], "witness":witness.iter().map(|s| (s.id, s.omitted)).collect::<Vec<_>>(), "events":self.events})
    }
}
