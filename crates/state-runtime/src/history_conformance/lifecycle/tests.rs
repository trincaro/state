use super::histories::*;
use super::*;

pub(super) fn fixture() -> (Image, Caller) {
    let scope = Scope {
        domain: 1,
        group: 2,
        namespace: 3,
        resource: 4,
        producer: 5,
        grant: 6,
        version: 1,
    };
    let config = Config {
        scope,
        grants: 1023,
        window: 8,
        capacity: 8,
        max_sequence: u64::MAX,
        max_generation: u64::MAX,
        max_receipts: u64::MAX,
        context: 7,
        evidence: 8,
        eligible: 9,
    };
    (
        Image::initial(config),
        Caller {
            verified: Some(5),
            scope,
            permissions: 1023,
        },
    )
}

fn key(generation: u64, sequence: u64) -> Key {
    Key {
        domain: 1,
        generation,
        sequence,
    }
}
pub(super) fn effect(delta: i64) -> Binding {
    Binding::Effect {
        guard: Guard::None,
        expected: None,
        delta,
    }
}
pub(super) fn transfer(epoch: u64) -> Binding {
    Binding::Transfer {
        epoch,
        fence: 0,
        context: 7,
        evidence: 8,
        recommended: 9,
    }
}
fn log(index: u64) -> LogId {
    LogId {
        index,
        term: 1,
        leader: 1,
    }
}
fn apply(state: &mut Image, actor: Caller, command: Mutation) -> Outcome {
    if let Err(reason) = state.check_envelope(actor, &command) {
        return reason.into();
    }
    let position = log(state.applied.index + 1);
    let result = state.apply(actor, &command, position).unwrap();
    assert!(state.valid());
    result
}
fn committed(outcome: Outcome) -> Receipt {
    let Outcome::Committed(receipt) = outcome else {
        panic!("{outcome:?}")
    };
    receipt
}

#[test]
fn issuance_conflict_and_closure() {
    let (mut s, a) = fixture();
    let k = key(1, 2);
    assert_eq!(
        s.read(a, &Read::Reconcile(k, effect(1)), true),
        Outcome::OpenAbsent
    );
    assert_eq!(
        s.read(a, &Read::Reconcile(k, effect(1)), false),
        Outcome::Unavailable
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(k, effect(0))),
        Outcome::RejectedGuard
    );
    // New intent reuses a slot contrary to the allocator rule. Ordered state
    // has no failed-attempt journal and sees the first successful binding.
    let r = committed(apply(&mut s, a, Mutation::Submit(k, effect(1))));
    let t = committed(apply(&mut s, a, Mutation::Submit(key(1, 1), transfer(0))));
    assert_eq!((r.reference.success, t.reference.success), (1, 2));
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(k, transfer(1))),
        Outcome::Conflict
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(k, effect(1))),
        Outcome::Historical(r.clone())
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Seal(1, 3)),
        Outcome::Status {
            generation: 1,
            sealed: 3,
            retired: 0
        }
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(key(1, 3), effect(1))),
        Outcome::SealedUnapplied
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(k, effect(1))),
        Outcome::Historical(r.clone())
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Retire(1, 3)),
        Outcome::Status {
            generation: 1,
            sealed: 3,
            retired: 0
        }
    );
    let fabricated = ReceiptRef {
        applied: LogId {
            leader: 2,
            ..r.reference.applied
        },
        ..r.reference
    };
    assert_eq!(
        apply(&mut s, a, Mutation::Acknowledge(fabricated, effect(1))),
        Outcome::Opaque
    );
    assert!(!s.live[&k].acknowledged);
    for receipt in [r, t] {
        assert_eq!(
            apply(
                &mut s,
                a,
                Mutation::Acknowledge(receipt.reference, receipt.binding.clone())
            ),
            Outcome::Acknowledged
        );
        let last = s.last_change;
        assert_eq!(
            apply(
                &mut s,
                a,
                Mutation::Acknowledge(receipt.reference, receipt.binding)
            ),
            Outcome::Acknowledged
        );
        assert_eq!(s.last_change, last);
    }
    let old = s.clone();
    apply(&mut s, a, Mutation::Retire(1, 3));
    assert_eq!(
        (s.retired_successes, s.lifetime, s.value, s.epoch, s.fence),
        (2, 2, 1, 1, 0)
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(k, effect(1))),
        Outcome::Retired
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(key(1, 3), effect(1))),
        Outcome::Retired
    );
    apply(&mut s, a, Mutation::Advance(1));
    apply(&mut s, a, Mutation::Advance(1));
    assert_eq!(s.generation, 2);
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(k, effect(1))),
        Outcome::ClosedGeneration
    );
    assert!(old.advances_to(&s));
}

#[test]
fn authorization_and_operation_guards() {
    let (mut s, a) = fixture();
    let k = key(1, 1);
    let b = effect(2);
    let only_effect = Caller {
        permissions: DISCLOSE_EFFECT,
        ..a
    };
    assert_eq!(
        s.read(only_effect, &Read::Reconcile(k, b.clone()), true),
        Outcome::Opaque
    );
    assert_eq!(
        apply(&mut s, only_effect, Mutation::Submit(k, b.clone())),
        Outcome::Denied
    );
    let submit = Caller {
        permissions: ISSUE | EFFECT,
        ..a
    };
    assert_eq!(
        apply(&mut s, submit, Mutation::Submit(k, b.clone())),
        Outcome::Opaque
    );
    assert_eq!(
        apply(&mut s, submit, Mutation::Submit(k, b.clone())),
        Outcome::Opaque
    );
    assert_eq!(s.lifetime, 1);
    let refused = call(
        3,
        Operation::Refusal(only_effect, Mutation::Submit(k, effect(2))),
        Observation::Known(Outcome::Denied),
    );
    assert!(matches!(
        check(&s, &[refused], Some(&s), BUDGET),
        Verdict::Pass(_)
    ));
    assert!(matches!(
        s.read(only_effect, &Read::Reconcile(k, b), true),
        Outcome::Historical(_)
    ));
    assert_eq!(
        s.read(only_effect, &Read::Reconcile(k, effect(3)), true),
        Outcome::Opaque
    );
    for scope in [
        Scope {
            domain: 0,
            ..a.scope
        },
        Scope {
            group: 0,
            ..a.scope
        },
        Scope {
            namespace: 0,
            ..a.scope
        },
        Scope {
            resource: 0,
            ..a.scope
        },
        Scope {
            grant: 0,
            ..a.scope
        },
        Scope {
            version: 0,
            ..a.scope
        },
    ] {
        assert_eq!(
            apply(&mut s, Caller { scope, ..a }, Mutation::Seal(1, 1)),
            Outcome::Denied
        );
    }
    assert_eq!(
        apply(
            &mut s,
            Caller {
                verified: Some(0),
                ..a
            },
            Mutation::Retire(1, 1)
        ),
        Outcome::Denied
    );
    let seal_only = Caller {
        permissions: SEAL,
        ..a
    };
    assert_eq!(
        apply(&mut s, seal_only, Mutation::Seal(1, 1)),
        Outcome::Opaque
    );
    assert_eq!(s.read(seal_only, &Read::Status, true), Outcome::Denied);
    let status_only = Caller {
        permissions: STATUS,
        ..a
    };
    assert_eq!(s.read(status_only, &Read::Status, true), s.status());
    assert_eq!(
        s.read(status_only, &Read::Reconcile(k, effect(2)), true),
        Outcome::Denied
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(key(1, 0), effect(1))),
        Outcome::Invalid
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(key(2, 1), effect(1))),
        Outcome::Invalid
    );
    assert_eq!(
        apply(&mut s, a, Mutation::Submit(key(1, 9), effect(1))),
        Outcome::OutsideWindow
    );
    assert_eq!(
        apply(
            &mut s,
            a,
            Mutation::Submit(
                key(1, 2),
                Binding::Effect {
                    guard: Guard::Authority {
                        holder: 9,
                        epoch: 1
                    },
                    expected: None,
                    delta: 1,
                }
            )
        ),
        Outcome::RejectedGuard
    );
    committed(apply(
        &mut s,
        a,
        Mutation::Submit(
            key(1, 2),
            Binding::Effect {
                guard: Guard::Fence(7),
                expected: Some(2),
                delta: 1,
            },
        ),
    ));
    assert_eq!(s.fence, 0);
}

#[test]
fn durable_atomicity_snapshot_and_exhaustion() {
    let (mut s, a) = fixture();
    s.config.max_generation = 2;
    s.config.max_receipts = 1;
    s.config.max_sequence = 1;
    let r = committed(apply(&mut s, a, Mutation::Submit(key(1, 1), effect(1))));
    apply(&mut s, a, Mutation::Seal(1, 1));
    apply(&mut s, a, Mutation::Acknowledge(r.reference, r.binding));
    let retirement = Mutation::Retire(1, 1);
    let mut store = Durable::new(s.clone());
    assert_eq!(
        store.execute(a, &retirement, log(4), Fault::BeforeReplace),
        None
    );
    assert!(!store.available);
    assert!(store.reopen());
    assert_eq!(store.visible, s);
    assert_eq!(
        store.execute(a, &retirement, log(4), Fault::AfterReplace),
        None
    );
    assert!(store.reopen());
    assert_eq!((store.visible.live.len(), store.visible.retired), (0, 1));
    assert!(
        store
            .execute(a, &Mutation::Advance(1), log(5), Fault::None)
            .is_some()
    );
    let image = store.visible.clone();
    let mut lagging = Durable::new(s);
    assert!(lagging.install(image.clone(), true));
    assert!(lagging.can_purge(log(5)));
    assert!(!lagging.can_purge(LogId { term: 2, ..log(5) }));
    assert!(!lagging.install(
        Image {
            retired_successes: 0,
            ..image.clone()
        },
        true
    ));
    assert!(!lagging.install(
        Image {
            applied: LogId {
                term: 2,
                ..image.applied
            },
            ..image.clone()
        },
        true
    ));
    assert_eq!(
        apply(
            &mut lagging.visible,
            a,
            Mutation::Submit(key(2, 1), effect(1))
        ),
        Outcome::Exhausted
    );
    apply(&mut lagging.visible, a, Mutation::Advance(2));
    assert_eq!(lagging.visible.generation, 2);
}

fn call(id: u64, operation: Operation, observed: Observation) -> Call {
    Call {
        id,
        invoke: 2 * id,
        complete: Some(2 * id + 1),
        applied_by: None,
        operation,
        observed,
    }
}
fn ordered(id: u64, a: Caller, m: Mutation, outcome: Outcome) -> Call {
    call(
        id,
        Operation::Ordered(a, m, log(id)),
        Observation::Known(outcome),
    )
}
fn absent(id: u64, a: Caller, k: Key) -> Call {
    call(
        id,
        Operation::Query(a, Read::Reconcile(k, effect(1)), true),
        Observation::Known(Outcome::OpenAbsent),
    )
}
const BUDGET: usize = 20_000;

#[test]
fn late_commit_and_illegal_observations() {
    let (s, a) = fixture();
    let k = key(1, 1);
    let mut witness = s.clone();
    let command = Mutation::Submit(k, effect(1));
    let receipt = committed(apply(&mut witness, a, command.clone()));
    let mut pending = ordered(1, a, command, Outcome::Committed(receipt.clone()));
    pending.complete = None;
    pending.observed = Observation::Unknown;
    let read = absent(2, a, k);
    let mut found = call(
        3,
        Operation::Query(a, Read::Reconcile(k, effect(1)), true),
        Observation::Known(Outcome::Historical(receipt.clone())),
    );
    let calls = [pending.clone(), read.clone(), found.clone()];
    let Verdict::Pass(path) = check(&s, &calls, Some(&witness), BUDGET) else {
        panic!("late commit")
    };
    assert_eq!(
        path.iter().map(|step| step.id).collect::<Vec<_>>(),
        [2, 1, 3]
    );
    assert_eq!(check(&s, &calls, None, 0), Verdict::Inconclusive);
    pending.applied_by = Some(3);
    assert_eq!(
        check(
            &s,
            &[pending.clone(), read.clone(), found.clone()],
            None,
            BUDGET
        ),
        Verdict::Fail
    );
    pending.applied_by = None;
    found.operation = Operation::Query(a, Read::Reconcile(k, effect(1)), false);
    assert_eq!(
        check(&s, &[pending, read, found], None, BUDGET),
        Verdict::Fail
    );
    let wrong = Caller {
        permissions: DISCLOSE_EFFECT,
        ..a
    };
    let illegal = [
        ordered(
            2,
            a,
            Mutation::Submit(k, transfer(0)),
            Outcome::Committed(receipt.clone()),
        ),
        ordered(
            2,
            a,
            Mutation::Submit(k, effect(1)),
            Outcome::Committed(receipt.clone()),
        ),
        ordered(
            2,
            a,
            Mutation::Acknowledge(
                ReceiptRef {
                    success: 2,
                    ..receipt.reference
                },
                effect(1),
            ),
            Outcome::Acknowledged,
        ),
        ordered(
            2,
            Caller {
                permissions: STATUS,
                ..a
            },
            Mutation::Seal(1, 1),
            Outcome::Status {
                generation: 1,
                sealed: 1,
                retired: 0,
            },
        ),
        call(
            2,
            Operation::Query(wrong, Read::Reconcile(k, effect(2)), true),
            Observation::Known(Outcome::Conflict),
        ),
        call(
            2,
            Operation::Recover(
                Image {
                    live: BTreeMap::new(),
                    lifetime: 0,
                    ..witness.clone()
                },
                true,
            ),
            Observation::Recovery(true),
        ),
    ];
    for case in illegal {
        assert_eq!(check(&witness, &[case], None, BUDGET), Verdict::Fail);
    }
    let false_closure = call(
        2,
        Operation::Query(a, Read::Reconcile(k, effect(1)), true),
        Observation::Known(Outcome::SealedUnapplied),
    );
    assert_eq!(check(&s, &[false_closure], None, BUDGET), Verdict::Fail);
}

#[test]
fn witness_composition_refuses_incompatible_unknowns() {
    let (s, a) = fixture();
    let k = key(1, 1);
    let mut after = s.clone();
    let m = Mutation::Submit(k, effect(1));
    let r = committed(apply(&mut after, a, m.clone()));
    let mut unknown = ordered(1, a, m, Outcome::Committed(r.clone()));
    unknown.complete = None;
    unknown.observed = Observation::Unknown;
    let find = call(
        3,
        Operation::Query(a, Read::Reconcile(k, effect(1)), true),
        Observation::Known(Outcome::Historical(r)),
    );
    let left = vec![absent(2, a, k), unknown.clone()];
    let right = vec![unknown, find];
    let Verdict::Pass(l) = check(&s, &left, Some(&s), BUDGET) else {
        panic!()
    };
    let Verdict::Pass(r) = check(&s, &right, Some(&after), BUDGET) else {
        panic!()
    };
    assert_eq!(
        linked(
            &s,
            &[
                Segment {
                    calls: left,
                    witness: l,
                    before: s.clone(),
                    after: s.clone()
                },
                Segment {
                    calls: right,
                    witness: r,
                    before: s.clone(),
                    after
                },
            ]
        ),
        Verdict::Fail
    );
}

#[test]
fn history_rejects_reuse_and_bad_retirement_boundaries() {
    let (initial, owner) = fixture();
    let k = key(1, 1);
    let b = effect(1);
    let command = Mutation::Submit(k, b.clone());
    let mut unsealed = initial.clone();
    let receipt = committed(apply(&mut unsealed, owner, command.clone()));
    let mut sealed = unsealed.clone();
    apply(&mut sealed, owner, Mutation::Seal(1, 1));
    let mut acknowledged = sealed.clone();
    apply(
        &mut acknowledged,
        owner,
        Mutation::Acknowledge(receipt.reference, b.clone()),
    );
    let mut retired = acknowledged;
    let command_retire = Mutation::Retire(1, 1);
    let status = apply(&mut retired, owner, command_retire.clone());
    let retirement = ordered(4, owner, command_retire, status);
    for base in [&unsealed, &sealed] {
        assert_eq!(
            check(base, std::slice::from_ref(&retirement), None, BUDGET),
            Verdict::Fail
        );
    }

    let duplicate = ordered(5, owner, command, Outcome::Committed(receipt.clone()));
    assert_eq!(check(&retired, &[duplicate], None, BUDGET), Verdict::Fail);
    let mut regressive = retired.clone();
    (regressive.sealed, regressive.retired, regressive.applied) = (0, 0, log(5));
    assert!(regressive.valid());
    let regressed = call(
        5,
        Operation::Recover(regressive, true),
        Observation::Recovery(true),
    );
    assert_eq!(check(&retired, &[regressed], None, BUDGET), Verdict::Fail);
    let mut corrupted = retired.clone();
    corrupted.value += 1;
    assert_eq!(
        check(&sealed, &[retirement], Some(&corrupted), BUDGET),
        Verdict::Fail
    );

    let obsolete = retired.clone();
    apply(&mut retired, owner, Mutation::Advance(1));
    let revival = call(
        6,
        Operation::Recover(
            Image {
                applied: log(6),
                ..obsolete
            },
            true,
        ),
        Observation::Recovery(true),
    );
    assert_eq!(check(&retired, &[revival], None, BUDGET), Verdict::Fail);
    let fabricated = call(
        6,
        Operation::Query(owner, Read::Reconcile(k, b), true),
        Observation::Known(Outcome::Historical(receipt)),
    );
    assert_eq!(check(&retired, &[fabricated], None, BUDGET), Verdict::Fail);
}

#[test]
fn overlapping_lifecycle_orders_preserve_the_linked_witness() {
    let (initial, owner) = fixture();
    let k = key(1, 1);
    let binding = effect(1);
    let submit = Mutation::Submit(k, binding.clone());
    let seal = Mutation::Seal(1, 1);
    let mut image = initial.clone();
    let receipt = committed(apply(&mut image, owner, submit.clone()));
    let a = ordered(
        1,
        owner,
        submit.clone(),
        Outcome::Committed(receipt.clone()),
    );
    let mut b = ordered(2, owner, seal.clone(), apply(&mut image, owner, seal));
    b.invoke = a.invoke;
    b.complete = None;
    b.observed = Observation::Unknown;
    b.applied_by = Some(6);
    let first = vec![b.clone(), a.clone()];
    let Verdict::Pass(path) = check(&initial, &first, Some(&image), BUDGET) else {
        panic!("submission before lost seal")
    };
    let prefix = Segment {
        calls: first,
        witness: path,
        before: initial.clone(),
        after: image.clone(),
    };

    let before = {
        let mut partial = initial.clone();
        apply(&mut partial, owner, submit.clone());
        partial
    };
    let ack = Mutation::Acknowledge(receipt.reference, binding.clone());
    let retire = Mutation::Retire(1, 1);
    let retry = ordered(3, owner, submit, Outcome::Historical(receipt));
    assert_eq!(
        image.apply(owner, &ack, log(4)),
        Some(Outcome::Acknowledged)
    );
    let acknowledge = ordered(4, owner, ack, Outcome::Acknowledged);
    let mut retire_call = ordered(5, owner, retire.clone(), apply(&mut image, owner, retire));
    retire_call.invoke = retry.invoke;
    let second = vec![retire_call, b, retry, acknowledge];
    let Verdict::Pass(path) = check(&before, &second, Some(&image), BUDGET) else {
        panic!("retry and ACK preceding retirement")
    };
    let suffix = Segment {
        calls: second,
        witness: path,
        before,
        after: image.clone(),
    };
    assert!(matches!(linked(&initial, &[prefix, suffix]), Verdict::Pass(path) if path.len() == 5));

    let mut empty = initial;
    let delayed = Mutation::Submit(k, binding);
    let advance = Mutation::Advance(1);
    let mut rollover = ordered(1, owner, advance.clone(), apply(&mut empty, owner, advance));
    let replay = ordered(2, owner, delayed, Outcome::ClosedGeneration);
    rollover.complete = replay.complete;
    assert!(matches!(
        check(&fixture().0, &[replay, rollover], None, BUDGET),
        Verdict::Pass(_)
    ));
}

#[test]
fn synthetic_linked_workload_128_successes() {
    let (initial, actor) = fixture();
    let mut s = initial.clone();
    let mut segments = Vec::new();
    let mut id = 0;
    for generation in 1..=16 {
        let start = s.clone();
        let mut writes = Vec::new();
        let mut acknowledgments = Vec::new();
        for sequence in 1..=8 {
            let b = if sequence % 2 == 0 {
                transfer(s.epoch)
            } else {
                effect(1)
            };
            let m = Mutation::Submit(key(generation, sequence), b);
            id += 1;
            let r = committed(s.apply(actor, &m, log(id)).unwrap());
            writes.push(ordered(id, actor, m, Outcome::Committed(r.clone())));
            acknowledgments.push(Mutation::Acknowledge(r.reference, r.binding));
        }
        id += 1;
        writes.push(call(
            id,
            Operation::Query(actor, Read::Status, true),
            Observation::Known(s.status()),
        ));
        let Verdict::Pass(path) = check(&start, &writes, Some(&s), BUDGET) else {
            panic!("fill")
        };
        segments.push(Segment {
            calls: writes,
            witness: path,
            before: start,
            after: s.clone(),
        });
        let start = s.clone();
        let mut releases = Vec::new();
        for m in [Mutation::Seal(generation, 8)]
            .into_iter()
            .chain(acknowledgments)
            .chain([
                Mutation::Retire(generation, 8),
                Mutation::Advance(generation),
            ])
        {
            id += 1;
            let result = s.apply(actor, &m, log(id)).unwrap();
            releases.push(ordered(id, actor, m, result));
        }
        id += 1;
        releases.push(call(
            id,
            Operation::Query(actor, Read::Status, true),
            Observation::Known(s.status()),
        ));
        let Verdict::Pass(path) = check(&start, &releases, Some(&s), BUDGET) else {
            panic!("drain")
        };
        segments.push(Segment {
            calls: releases,
            witness: path,
            before: start,
            after: s.clone(),
        });
    }
    assert_eq!(
        (s.lifetime, s.retired_successes, s.generation, s.live.len()),
        (128, 128, 17, 0)
    );
    assert!(matches!(linked(&initial, &segments), Verdict::Pass(path) if path.len()==id as usize));
}
