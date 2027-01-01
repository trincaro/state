use super::*;
use crate::authority_decision::tests::qualify_fixture;

struct TestDirectory(PathBuf);
impl TestDirectory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "trincaro-lifecycle-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestDirectory {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn identity(id: u64) -> RaftNodeIdentity {
    RaftNodeIdentity {
        stable_node_identity: format!("lifecycle-{id}"),
        node_incarnation: "test".into(),
        raft_node_id: id,
    }
}

pub(in crate::raft_authority) fn registration(
    bootstrap: &ValidatedDecisionBootstrap,
) -> Registration {
    Registration::new(
        bootstrap.record(),
        "registered-lifecycle".into(),
        "lifecycle-grant".into(),
        1,
        ALL_PERMISSIONS,
    )
    .unwrap()
}

pub(in crate::raft_authority) fn key(
    registration: &Registration,
    generation: u64,
    sequence: u64,
) -> RequestKey {
    RequestKey::new(registration.domain.clone(), generation, sequence).unwrap()
}

pub(in crate::raft_authority) fn effect(
    registration: &Registration,
    key: &RequestKey,
    delta: i64,
) -> Intent {
    Intent::Effect(Box::new(GuardedEffectCommand {
        resource_group: registration.group.clone(),
        configuration: registration.configuration.clone(),
        guard_contract_version: D1B_GUARD_CONTRACT_VERSION.into(),
        request_scope: registration.namespace.clone(),
        request_id: key.legacy_request_id(),
        binding: vec![255],
        effect_spec: "effect-v1".into(),
        candidate: "candidate".into(),
        resource: registration.resource.clone(),
        operation: "increment-i64-v1".into(),
        delta,
        guard: ReplicatedGuard::NoAuthority,
        expected_value: None,
        at_commit_contract_version: "d1c-at-commit-v0".into(),
    }))
}

pub(in crate::raft_authority) fn transfer(
    bootstrap: &ValidatedDecisionBootstrap,
    caller: &TrustedCallerContext,
    key: &RequestKey,
    epoch: u64,
) -> Intent {
    Intent::Transfer(Box::new(
        prepare_transfer(
            bootstrap.record(),
            caller,
            key.legacy_request_id(),
            DecisionState { epoch, fence: None },
            |input| Ok(reference_recommendation(input, "lifecycle-test".into())),
        )
        .unwrap(),
    ))
}

pub(in crate::raft_authority) fn auth(
    registration: &Registration,
) -> (ConsumerAuthorizationPolicy, TrustedCallerContext) {
    let mut policy = ConsumerAuthorizationPolicy::default();
    assert!(policy.configure_lifecycle_grant(registration.clone()));
    let caller = TrustedCallerContext::from_verified_transport(ConsumerIdentity(
        registration.principal.clone(),
    ))
    .unwrap();
    (policy, caller)
}

fn commit(result: ResultKind) -> Receipt {
    let ResultKind::Committed(receipt) = result else {
        panic!("expected a committed receipt: {result:?}");
    };
    *receipt
}

fn log(index: u64) -> LogId<u64> {
    LogId::new(openraft::CommittedLeaderId::new(1, 1), index)
}

fn issue(
    machine: &mut PersistedAuthorityMachine,
    registration: &Registration,
    action: Action,
) -> ResultKind {
    let log = log(machine.last_applied.map_or(1, |id| id.index + 1));
    machine.last_applied = Some(log);
    apply(
        machine,
        &Command {
            version: VERSION,
            grant_version: registration.grant_version,
            action,
        },
        log,
    )
}

#[test]
fn lifecycle_full_mixed_image_ack_and_snapshot_headroom() {
    let directory = TestDirectory::new();
    let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
    let mut reg = registration(&bootstrap);
    reg.domain = "d".repeat(128);
    reg.grant_id = "g".repeat(128);
    reg.grant_version = u64::MAX;
    let (_, caller) = auth(&reg);
    let max = u64::MAX;
    let mut metadata = Metadata::new(reg.clone());
    metadata.generation = max - 1;
    metadata.retired = max - 8;
    metadata.sealed = max - 8;
    metadata.retired_successes = max - 8;
    let first = LogId::new(openraft::CommittedLeaderId::new(max, max), max - 100);
    metadata.last_change = Some(first);
    let members = openraft::Membership::new(
        vec![BTreeSet::from([max - 2, max - 1, max])],
        BTreeMap::from([
            (
                max,
                BasicNode::new("[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:65535"),
            ),
            (
                max - 1,
                BasicNode::new("[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.254]:65535"),
            ),
            (
                max - 2,
                BasicNode::new("[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.253]:65535"),
            ),
        ]),
    );
    let mut machine = PersistedAuthorityMachine {
        decision_configuration: Some(bootstrap.record().clone()),
        lifecycle: Some(metadata),
        commit_sequence: max - 8,
        membership: StoredMembership::new(Some(first), members),
        last_applied: Some(first),
        ..Default::default()
    };
    let mut receipts = Vec::new();
    let mut max_submit = 0;
    let mut max_ack = 0;
    let mut max_effect = 0;
    let mut max_transfer = 0;
    for i in 1..=8 {
        let key = key(&reg, max - 1, max - 8 + i);
        let intent = if i == 1 {
            transfer(&bootstrap, &caller, &key, 0)
        } else {
            let mut action = effect(&reg, &key, 1);
            let padding = MAX_BINDING_BYTES - action.canonical().unwrap().len();
            let Intent::Effect(command) = &mut action else {
                unreachable!()
            };
            command.binding.resize(1 + padding, 255);
            assert_eq!(action.canonical().unwrap().len(), MAX_BINDING_BYTES);
            action
        };
        let action = Action::Submit { key, intent };
        let command = Command {
            version: VERSION,
            grant_version: max,
            action,
        };
        assert!(command.valid_encoding());
        max_submit = max_submit.max(encoded_size(&command).unwrap());
        let position = LogId {
            index: first.index + i,
            ..first
        };
        machine.last_applied = Some(position);
        let receipt = commit(apply(&mut machine, &command, position));
        let receipt_size = encoded_size(&receipt).unwrap();
        match receipt.intent.kind() {
            MutationKind::Effect => max_effect = max_effect.max(receipt_size),
            MutationKind::Transfer => max_transfer = max_transfer.max(receipt_size),
        }
        max_ack = max_ack.max(
            encoded_size(&Command {
                version: VERSION,
                grant_version: max,
                action: receipt.ack().unwrap(),
            })
            .unwrap(),
        );
        receipts.push(receipt);
    }
    let full = machine.clone();
    assert!(validate_machine(&machine));
    let snapshot_size = |machine: &PersistedAuthorityMachine| {
        encoded_size(&PersistedSnapshot {
            format_version: IMAGE_VERSION,
            meta: SnapshotMeta {
                last_log_id: machine.last_applied,
                last_membership: machine.membership.clone(),
                snapshot_id: "\"".repeat(128),
            },
            machine: machine.clone(),
        })
        .unwrap()
    };
    let secure = super::super::peer_trust::tests::secure_snapshot_size(&PersistedSnapshot {
        format_version: IMAGE_VERSION,
        meta: SnapshotMeta {
            last_log_id: machine.last_applied,
            last_membership: machine.membership.clone(),
            snapshot_id: "\"".repeat(128),
        },
        machine: machine.clone(),
    });
    assert!(secure <= D1D1_MAX_SNAPSHOT_BYTES);
    eprintln!("format-five mixed ledger candidate {secure} bytes");
    let full_size = snapshot_size(&machine);
    assert!(full_size <= D1D1_MAX_SNAPSHOT_BYTES);
    let mut index = first.index + 8;
    let mut advance = |machine: &mut PersistedAuthorityMachine, action| {
        index += 1;
        let position = LogId { index, ..first };
        machine.last_applied = Some(position);
        apply(
            machine,
            &Command {
                version: VERSION,
                grant_version: max,
                action,
            },
            position,
        )
    };
    assert!(matches!(
        advance(
            &mut machine,
            Action::Seal {
                generation: max - 1,
                through: max
            }
        ),
        ResultKind::Status(Status {
            sealed: u64::MAX,
            ..
        })
    ));
    for receipt in receipts {
        assert_eq!(
            advance(&mut machine, receipt.ack().unwrap()),
            ResultKind::Acknowledged
        );
    }
    assert!(validate_machine(&machine));
    let acked_size = snapshot_size(&machine);
    assert!(acked_size <= D1D1_MAX_SNAPSHOT_BYTES);
    advance(
        &mut machine,
        Action::Retire {
            generation: max - 1,
            through: max,
        },
    );
    advance(
        &mut machine,
        Action::Advance {
            generation: max - 1,
        },
    );
    assert_eq!(machine.lifecycle.as_ref().unwrap().generation, max);
    assert_eq!(machine.commit_sequence, max);
    assert!(validate_machine(&machine));
    assert!(preserves(&full, &machine));
    assert!(snapshot_size(&machine) <= D1D1_MAX_SNAPSHOT_BYTES);
    eprintln!(
        "D1f mixed image full={full_size} acked={acked_size} drained={} metadata={} submit={max_submit} ACK={max_ack} effect={max_effect} transfer={max_transfer}",
        snapshot_size(&machine),
        encoded_size(full.lifecycle.as_ref().unwrap()).unwrap()
    );
}

#[test]
fn lifecycle_recovery_rejects_erasure_and_partial_retirement() {
    let directory = TestDirectory::new();
    let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
    let reg = registration(&bootstrap);
    let mut m = PersistedAuthorityMachine {
        decision_configuration: Some(bootstrap.record().clone()),
        lifecycle: Some(Metadata::new(reg.clone())),
        ..Default::default()
    };
    let key = key(&reg, 1, 1);
    let binding = effect(&reg, &key, 1);
    let receipt = commit(issue(
        &mut m,
        &reg,
        Action::Submit {
            key: key.clone(),
            intent: binding.clone(),
        },
    ));
    let mut erased = m.clone();
    erased.lifecycle_pairs.clear();
    erased.commit_sequence = 0;
    assert!(validate_machine(&erased));
    assert!(!preserves(&m, &erased));
    issue(
        &mut m,
        &reg,
        Action::Seal {
            generation: 1,
            through: 1,
        },
    );
    let unacknowledged = m.clone();
    issue(
        &mut m,
        &reg,
        Action::Retire {
            generation: 1,
            through: 1,
        },
    );
    assert_eq!(m.lifecycle_pairs, unacknowledged.lifecycle_pairs);
    let Action::Ack {
        mut reference,
        intent,
    } = receipt.ack().unwrap()
    else {
        unreachable!()
    };
    reference.applied.leader_id = openraft::CommittedLeaderId::new(1, 2);
    assert_eq!(
        issue(&mut m, &reg, Action::Ack { reference, intent }),
        ResultKind::Opaque
    );
    assert!(!m.lifecycle_pairs[0].acknowledged);
    assert_eq!(
        issue(&mut m, &reg, receipt.ack().unwrap()),
        ResultKind::Acknowledged
    );
    let old = m.clone();
    issue(
        &mut m,
        &reg,
        Action::Retire {
            generation: 1,
            through: 1,
        },
    );
    assert!(preserves(&old, &m));
    let mut partial = m.clone();
    partial.lifecycle.as_mut().unwrap().retired = 0;
    assert!(!preserves(&old, &partial));
    assert_eq!(
        issue(
            &mut m,
            &reg,
            Action::Submit {
                key,
                intent: binding
            }
        ),
        ResultKind::Retired
    );
    let metadata = m.lifecycle.as_ref().unwrap().clone();
    issue(
        &mut m,
        &reg,
        Action::Retire {
            generation: 1,
            through: 1,
        },
    );
    assert_eq!(m.lifecycle.as_ref(), Some(&metadata));
    let mut malformed = m.clone();
    malformed.commit_sequence += 1;
    assert!(!validate_machine(&malformed));
    assert!(RequestKey::new(reg.domain.clone(), 0, 1).is_none());
    assert!(RequestKey::new(reg.domain.clone(), 1, 0).is_none());
    assert!(RequestKey::new("https://?".into(), 1, 1).is_none());
}

use crate::history_conformance::lifecycle::runtime_fixture::{Model, ObservedReceipt};

pub(in crate::raft_authority) fn position(log: LogId<u64>) -> (u64, u64, u64) {
    (log.leader_id.term, log.leader_id.node_id, log.index)
}

pub(in crate::raft_authority) fn history_input(
    action: &Action,
) -> crate::history_conformance::lifecycle::live::Input {
    use crate::history_conformance::lifecycle::live::Input;
    let submit = |key: &RequestKey, intent: &Intent| match intent {
        Intent::Effect(effect) => Input::Effect {
            generation: key.generation,
            slot: key.sequence,
            delta: effect.delta,
        },
        Intent::Transfer(transfer) => Input::Transfer {
            generation: key.generation,
            slot: key.sequence,
            epoch: transfer.expected_epoch,
        },
    };
    match action {
        Action::Submit { key, intent } => submit(key, intent),
        Action::Seal {
            generation,
            through,
        } => Input::Seal(*generation, *through),
        Action::Retire {
            generation,
            through,
        } => Input::Retire(*generation, *through),
        Action::Advance { generation } => Input::Advance(*generation),
        Action::Ack { reference, intent } => Input::Ack {
            submit: Box::new(submit(&reference.key, intent)),
            lifetime: reference.sequence,
            position: position(reference.applied),
        },
    }
}

pub(in crate::raft_authority) fn assert_model_image(
    machine: &PersistedAuthorityMachine,
    reg: &Registration,
    oracle: &crate::history_conformance::lifecycle::runtime_fixture::Model,
) {
    let metadata = machine.lifecycle.as_ref().unwrap();
    oracle.assert_state(
        machine.resources[&reg.resource],
        machine.authorities[&reg.resource].epoch,
        [
            metadata.generation,
            metadata.sealed,
            metadata.retired,
            machine.commit_sequence,
            metadata.retired_successes,
        ],
        &machine
            .lifecycle_pairs
            .iter()
            .map(|pair| {
                let key = &pair.receipt.reference.key;
                (key.generation, key.sequence)
            })
            .collect::<Vec<_>>(),
    );
}

pub(in crate::raft_authority) fn observe_receipt(receipt: &Receipt) -> ObservedReceipt {
    let (term, leader, index) = position(receipt.reference.applied);
    let (value, epoch) = match receipt.result {
        ResultFields::Effect { value, .. } => (Some(value), None),
        ResultFields::Transfer { epoch, .. } => (None, Some(epoch)),
    };
    ObservedReceipt {
        generation: receipt.reference.key.generation,
        slot: receipt.reference.key.sequence,
        lifetime: receipt.reference.sequence,
        term,
        leader,
        index,
        value,
        epoch,
    }
}

async fn until(mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(8), async {
        while !predicate() {
            // These fixtures observe persisted state while peer actors need
            // the same executor and store. Do not keep a waiter runnable or
            // repeatedly take the store lock between actual state changes.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("required authoritative fixture condition");
}

async fn read_status(
    node: &AuthorityNode,
    policy: &ConsumerAuthorizationPolicy,
    caller: &TrustedCallerContext,
) -> Status {
    let result = node.lifecycle_status(policy, caller).await;
    let ResultKind::Status(status) = result else {
        panic!("expected a linearizable status: {result:?}");
    };
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_voter_lifecycle_reclaims_and_recovers_through_real_snapshot() {
    let directory = TestDirectory::new();
    let evidence = directory.path().join("evidence.redb");
    let bootstrap = qualify_fixture(&evidence, "holder-b");
    let reg = registration(&bootstrap);
    let (policy, caller) = auth(&reg);
    let path = |id| directory.path().join(format!("node-{id}.json"));
    let mut nodes = Vec::new();
    for id in 1..=3 {
        nodes.push(
            AuthorityNode::start_versioned(
                identity(id),
                "127.0.0.1:0".into(),
                path(id),
                Some(&bootstrap),
                Some(&reg),
                id == 1,
            )
            .await
            .unwrap(),
        );
    }
    let mut nodes: [Option<AuthorityNode>; 3] = {
        bootstrap_static_group(&nodes).await.unwrap();
        let mut nodes = nodes.into_iter().map(Some);
        std::array::from_fn(|_| nodes.next().unwrap())
    };
    let first = nodes[0].as_ref().unwrap();
    let submit = |key: &RequestKey, intent: &Intent| Action::Submit {
        key: key.clone(),
        intent: intent.clone(),
    };
    let order = |action| first.order_lifecycle(&policy, &caller, action);
    let initial = read_status(first, &policy, &caller).await;
    assert_eq!(
        initial,
        Status {
            generation: 1,
            sealed: 0,
            retired: 0
        }
    );
    let mut oracle = Model::new();
    let mut receipts = Vec::new();
    for sequence in 1..=8 {
        let key = key(&reg, 1, sequence);
        let intent = if sequence == 1 {
            transfer(&bootstrap, &caller, &key, 0)
        } else {
            effect(&reg, &key, 1)
        };
        let receipt = commit(order(submit(&key, &intent)).await.unwrap());
        assert_eq!(receipt.reference.sequence, sequence);
        oracle.submit(sequence == 1, &observe_receipt(&receipt));
        receipts.push((key, intent, receipt));
    }
    let (one, transfer_one, first_receipt) = &receipts[0];
    let nine = key(&reg, 1, 9);
    let nine_intent = effect(&reg, &nine, 1);
    assert_eq!(
        order(submit(&nine, &nine_intent)).await.unwrap(),
        ResultKind::OutsideWindow
    );
    assert_eq!(
        order(submit(one, transfer_one)).await.unwrap(),
        ResultKind::Historical(Box::new(first_receipt.clone()))
    );
    assert_eq!(
        order(submit(one, &effect(&reg, one, 1))).await.unwrap(),
        ResultKind::Conflict
    );
    let legacy = match effect(&reg, one, 1) {
        Intent::Effect(command) => *command,
        _ => unreachable!(),
    };
    assert_eq!(
        submit_guarded_effect(&first.raft, legacy).await.unwrap(),
        GuardedEffectApplyResult::RejectedContext
    );
    let other =
        TrustedCallerContext::from_verified_transport(ConsumerIdentity("other".into())).unwrap();
    assert_eq!(
        first
            .order_lifecycle(
                &policy,
                &other,
                Action::Seal {
                    generation: 1,
                    through: 8
                }
            )
            .await
            .unwrap(),
        ResultKind::Denied
    );
    let permit = first.mutation_permits.try_acquire_many(8).unwrap();
    assert_eq!(
        order(submit(one, transfer_one)).await.unwrap(),
        ResultKind::Unavailable
    );
    assert_eq!(
        order(Action::Seal {
            generation: 1,
            through: 8
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 8,
            retired: 0
        })
    );
    drop(permit);
    let mut reclamation = vec![position(first.store.applied_log_id().unwrap())];
    assert_eq!(
        order(Action::Retire {
            generation: 1,
            through: 8
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 8,
            retired: 0
        })
    );
    for (_, _, receipt) in &receipts {
        assert_eq!(
            order(receipt.ack().unwrap()).await.unwrap(),
            ResultKind::Acknowledged
        );
        reclamation.push(position(first.store.applied_log_id().unwrap()));
    }
    assert_eq!(
        order(Action::Retire {
            generation: 1,
            through: 8
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 8,
            retired: 8
        })
    );
    reclamation.push(position(first.store.applied_log_id().unwrap()));
    oracle.drain(1, 8, &reclamation);
    assert_eq!(
        order(submit(one, transfer_one)).await.unwrap(),
        ResultKind::Retired
    );
    let r9 = commit(order(submit(&nine, &nine_intent)).await.unwrap());
    assert_eq!(r9.reference.sequence, 9);
    oracle.submit(false, &observe_receipt(&r9));
    assert_eq!(
        first
            .reconcile_lifecycle(&policy, &caller, &nine, &nine_intent)
            .await,
        ResultKind::Historical(Box::new(r9.clone()))
    );
    let applied = first.store.applied_log_id().unwrap().index;
    for node in nodes.iter().flatten() {
        until(|| {
            node.store
                .applied_log_id()
                .is_some_and(|id| id.index >= applied)
        })
        .await;
    }

    let old = nodes[0].take().unwrap();
    let old_endpoint = old.endpoint.clone();
    old.shutdown().await;
    std::fs::remove_file(evidence).unwrap();
    let leader = nodes[1].as_ref().unwrap();
    leader.raft.runtime_config().elect(true);
    wait_for_leader(&leader.raft, 2).await.unwrap();
    let order = |action| leader.order_lifecycle(&policy, &caller, action);
    assert_eq!(
        order(Action::Advance { generation: 1 }).await.unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 8,
            retired: 8
        })
    );
    assert_eq!(
        leader
            .reconcile_lifecycle(&policy, &caller, &nine, &nine_intent)
            .await,
        ResultKind::Historical(Box::new(r9.clone()))
    );
    assert_eq!(
        order(Action::Seal {
            generation: 1,
            through: 10
        })
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 10,
            retired: 8
        })
    );
    let mut reclamation = vec![position(leader.store.applied_log_id().unwrap())];
    let gap = key(&reg, 1, 10);
    assert_eq!(
        leader
            .reconcile_lifecycle(&policy, &caller, &gap, &effect(&reg, &gap, 1))
            .await,
        ResultKind::SealedUnapplied
    );
    assert_eq!(
        order(r9.ack().unwrap()).await.unwrap(),
        ResultKind::Acknowledged
    );
    reclamation.push(position(leader.store.applied_log_id().unwrap()));
    order(Action::Retire {
        generation: 1,
        through: 10,
    })
    .await
    .unwrap();
    reclamation.push(position(leader.store.applied_log_id().unwrap()));
    oracle.drain(1, 10, &reclamation);
    assert_eq!(
        order(Action::Advance { generation: 1 }).await.unwrap(),
        ResultKind::Status(Status {
            generation: 2,
            sealed: 0,
            retired: 0
        })
    );
    assert_eq!(
        order(submit(one, transfer_one)).await.unwrap(),
        ResultKind::ClosedGeneration
    );
    let rollover = leader
        .store
        .state
        .lock()
        .unwrap()
        .machine
        .lifecycle
        .as_ref()
        .unwrap()
        .last_change
        .unwrap();
    oracle.advance(1, position(rollover));
    let fresh = key(&reg, 2, 1);
    let fresh_intent = effect(&reg, &fresh, 1);
    let r10 = commit(order(submit(&fresh, &fresh_intent)).await.unwrap());
    oracle.submit(false, &observe_receipt(&r10));
    // Keep voter 1 offline while a suffix larger than the batch limit is
    // committed. The initial catch-up therefore needs multiple real batches.
    for _ in 0..(2 * MAX_BATCH + 1) {
        assert_eq!(
            order(submit(&fresh, &fresh_intent)).await.unwrap(),
            ResultKind::Historical(Box::new(r10.clone()))
        );
    }
    let catchup = leader.store.applied_log_id().unwrap().index;
    let follower_prefix = AuthorityNode::start_versioned(
        identity(1),
        old_endpoint.clone(),
        path(1),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    let snapshot_count = follower_prefix
        .store
        .snapshot_installations
        .load(Ordering::Acquire);
    until(|| {
        follower_prefix
            .store
            .applied_log_id()
            .is_some_and(|id| id.index >= catchup)
    })
    .await;
    assert_eq!(
        follower_prefix
            .store
            .snapshot_installations
            .load(Ordering::Acquire),
        snapshot_count
    );
    follower_prefix.shutdown().await;
    // Advance the snapshot past the retained follower's last applied entry.
    assert_eq!(
        order(submit(&fresh, &fresh_intent)).await.unwrap(),
        ResultKind::Historical(Box::new(r10.clone()))
    );
    let target = leader.store.applied_log_id().unwrap().index;
    leader.raft.trigger().snapshot().await.unwrap();
    until(|| {
        leader
            .raft
            .metrics()
            .borrow()
            .snapshot
            .is_some_and(|id| id.index >= target)
    })
    .await;
    leader.raft.trigger().purge_log(target).await.unwrap();
    until(|| {
        leader
            .store
            .purged_log_id()
            .is_some_and(|id| id.index >= target)
    })
    .await;
    // Leave a compatible suffix after the snapshot. The recovered follower
    // must install the snapshot over TCP and then apply this later mutation.
    let suffix = key(&reg, 2, 2);
    let suffix_intent = effect(&reg, &suffix, 1);
    let r11 = commit(order(submit(&suffix, &suffix_intent)).await.unwrap());
    oracle.submit(false, &observe_receipt(&r11));
    let recovered = AuthorityNode::start_versioned(
        identity(1),
        old_endpoint.clone(),
        path(1),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    until(|| {
        recovered
            .store
            .snapshot_installations
            .load(Ordering::Acquire)
            > 0
            && recovered
                .store
                .applied_log_id()
                .is_some_and(|id| id.index >= r11.reference.applied.index)
    })
    .await;
    assert_eq!(
        recovered.lifecycle_status(&policy, &caller).await,
        ResultKind::Unavailable
    );
    {
        let image = recovered.store.state.lock().unwrap();
        assert!(validate_machine(&image.machine));
        assert_model_image(&image.machine, &reg, &oracle);
        assert_eq!(image.machine.commit_sequence, 11);
        assert_eq!(
            image.machine.lifecycle.as_ref().unwrap().retired_successes,
            9
        );
        assert_eq!(
            lookup(&image.machine, &fresh, &fresh_intent),
            ResultKind::Historical(Box::new(r10))
        );
        assert_eq!(
            lookup(&image.machine, &suffix, &suffix_intent),
            ResultKind::Historical(Box::new(r11))
        );
        assert_eq!(
            lookup(&image.machine, one, transfer_one),
            ResultKind::ClosedGeneration
        );
    }
    recovered.shutdown().await;
    let recovered =
        AuthorityNode::start_versioned(identity(1), old_endpoint, path(1), None, None, false)
            .await
            .unwrap();
    assert_eq!(recovered.store.protected_value(&reg.resource), Some(10));
    recovered.store.quarantined.store(true, Ordering::Release);
    assert_eq!(
        recovered.lifecycle_status(&policy, &caller).await,
        ResultKind::Unavailable
    );
    recovered.shutdown().await;
    nodes[2].take().unwrap().shutdown().await;
    assert_eq!(
        nodes[1]
            .as_ref()
            .unwrap()
            .lifecycle_status(&policy, &caller)
            .await,
        ResultKind::Unavailable
    );
    nodes[1].take().unwrap().shutdown().await;
}

#[tokio::test]
async fn durable_lifecycle_fault_leaves_old_or_complete_retired_image() {
    let directory = TestDirectory::new();
    let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
    let reg = registration(&bootstrap);
    for (name, fault, replaced) in [
        ("before", PersistenceFault::Rename, false),
        ("after", PersistenceFault::AfterRename, true),
    ] {
        let path = directory.path().join(format!("{name}.json"));
        let store = AuthorityStore::open(&path).unwrap();
        let mode = PersistedAuthorityMachine {
            decision_configuration: Some(bootstrap.record().clone()),
            lifecycle: Some(Metadata::new(reg.clone())),
            ..Default::default()
        };
        store
            .initialize_versioned_node(
                &identity(1),
                &cluster_name(&mode),
                Some(&bootstrap),
                Some(&reg),
                None,
            )
            .unwrap();
        openraft::storage::RaftLogStorage::save_committed(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).0,
            Some(log(4)),
        )
        .await
        .unwrap();
        let key = key(&reg, 1, 1);
        let intent = effect(&reg, &key, 1);
        let entry = |index, action| Entry {
            log_id: log(index),
            payload: EntryPayload::Normal(ReplicatedCommand::LifecycleV1(Box::new(Command {
                version: VERSION,
                grant_version: reg.grant_version,
                action,
            }))),
        };
        let results = openraft::storage::RaftStateMachine::apply(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).1,
            [
                entry(
                    1,
                    Action::Submit {
                        key: key.clone(),
                        intent: intent.clone(),
                    },
                ),
                entry(
                    2,
                    Action::Seal {
                        generation: 1,
                        through: 1,
                    },
                ),
            ],
        )
        .await
        .unwrap();
        let ReplicatedApplyResult::LifecycleV1(ResultKind::Committed(receipt)) = &results[0] else {
            panic!("expected a persisted receipt");
        };
        openraft::storage::RaftStateMachine::apply(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).1,
            [entry(3, receipt.ack().unwrap())],
        )
        .await
        .unwrap();
        let retire = entry(
            4,
            Action::Retire {
                generation: 1,
                through: 1,
            },
        );
        store.inject_persistence_fault(fault);
        assert!(
            openraft::storage::RaftStateMachine::apply(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).1,
                [retire.clone()]
            )
            .await
            .is_err()
        );
        assert_eq!(store.is_quarantined(), replaced);
        assert_eq!(store.state.lock().unwrap().machine.lifecycle_pairs.len(), 1);
        let reopened = AuthorityStore::open(path).unwrap();
        {
            let image = reopened.state.lock().unwrap();
            assert_eq!(image.machine.lifecycle_pairs.is_empty(), replaced);
            assert_eq!(
                image.machine.lifecycle.as_ref().unwrap().retired,
                u64::from(replaced)
            );
        }
        if !replaced {
            openraft::storage::RaftStateMachine::apply(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(reopened.clone()).1,
                [retire],
            )
            .await
            .unwrap();
        }
        let result = openraft::storage::RaftStateMachine::apply(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(reopened.clone()).1,
            [entry(5, Action::Submit { key, intent })],
        )
        .await
        .unwrap();
        assert!(matches!(
            result.as_slice(),
            [ReplicatedApplyResult::LifecycleV1(ResultKind::Retired)]
        ));
        assert_eq!(reopened.protected_value(&reg.resource), Some(1));
    }
}

#[test]
fn lifecycle_permissions_mask_history_and_prevent_ungranted_changes() {
    let directory = TestDirectory::new();
    let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
    let mut reg = registration(&bootstrap);
    let key = key(&reg, 1, 1);
    let action = Action::Submit {
        key: key.clone(),
        intent: effect(&reg, &key, 1),
    };
    reg.permissions = ISSUE | EFFECT | SEAL;
    let mut image = PersistedAuthorityMachine {
        decision_configuration: Some(bootstrap.record().clone()),
        lifecycle: Some(Metadata::new(reg.clone())),
        ..Default::default()
    };
    assert_eq!(issue(&mut image, &reg, action.clone()), ResultKind::Opaque);
    assert_eq!(image.commit_sequence, 1);
    assert_eq!(issue(&mut image, &reg, action), ResultKind::Opaque);
    assert_eq!(
        issue(
            &mut image,
            &reg,
            Action::Seal {
                generation: 1,
                through: 1
            }
        ),
        ResultKind::Opaque
    );
    assert_eq!(
        issue(
            &mut image,
            &reg,
            Action::Retire {
                generation: 1,
                through: 1
            }
        ),
        ResultKind::Denied
    );
    assert_eq!(image.commit_sequence, 1);
    let mut single_result = reg.clone();
    single_result.permissions = DISCLOSE_EFFECT;
    assert!(matches!(
        disclose(&single_result, lookup(&image, &key, &effect(&reg, &key, 1))),
        ResultKind::Historical(_)
    ));
    assert_eq!(
        disclose(&single_result, lookup(&image, &key, &effect(&reg, &key, 2))),
        ResultKind::Opaque
    );
    assert_eq!(
        disclose(&single_result, ResultKind::OpenAbsent),
        ResultKind::Opaque
    );
    let ResultKind::Historical(mut receipt) = lookup(&image, &key, &effect(&reg, &key, 1)) else {
        unreachable!()
    };
    receipt.owner = "forged".into();
    assert_eq!(
        disclose(&single_result, ResultKind::Historical(receipt)),
        ResultKind::Opaque
    );
    let mut command = Command {
        version: 2,
        grant_version: 1,
        action: Action::Seal {
            generation: 1,
            through: 2,
        },
    };
    assert!(!command.matches(&reg));
    command.version = VERSION;
    command.grant_version = 2;
    assert!(!command.matches(&reg));
    let mut wrong = key.clone();
    wrong.domain = "elsewhere".into();
    command.grant_version = reg.grant_version;
    command.action = Action::Submit {
        key: wrong,
        intent: effect(&reg, &key, 1),
    };
    assert!(!command.matches(&reg));
}

mod campaign;
pub(in crate::raft_authority) use campaign::{assert_linked, capture};

pub(in crate::raft_authority) fn secure_maximal_replication_fixture()
-> Vec<Entry<AuthorityRaftTypes>> {
    let directory = TestDirectory::new();
    let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
    let registration = registration(&bootstrap);
    (1..=4)
        .map(|index| {
            let key = key(&registration, 1, index);
            let mut intent = effect(&registration, &key, 1);
            let padding = MAX_BINDING_BYTES - intent.canonical().unwrap().len();
            let Intent::Effect(command) = &mut intent else {
                unreachable!()
            };
            command.binding.resize(1 + padding, 255);
            let entry = Entry {
                log_id: log(index),
                payload: EntryPayload::Normal(ReplicatedCommand::LifecycleV1(Box::new(Command {
                    version: VERSION,
                    grant_version: registration.grant_version,
                    action: Action::Submit { key, intent },
                }))),
            };
            assert!(valid_group_entry(Some(&registration), &entry));
            entry
        })
        .collect()
}
#[cfg(feature = "authority-redb")]
mod public_flow {
    use super::*;
    mod flow {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/receipt_lifecycle/flow.rs"
        ));
    }
    struct Local {
        machine: PersistedAuthorityMachine,
        reg: Registration,
    }
    impl flow::Client for Local {
        async fn rpc(&mut self, method: &str, bytes: Vec<u8>) -> Vec<u8> {
            let m = &mut self.machine;
            let result =
                match crate::consumer_grpc::d1f::local_call(self.reg.clone(), method, &bytes) {
                    (Some(action), None) => issue(m, &self.reg, action),
                    (None, Some((key, intent))) => lookup(m, &key, &intent),
                    (None, None) => ResultKind::Status(m.lifecycle.as_ref().unwrap().status()),
                    _ => unreachable!(),
                };
            assert!(validate_machine(m));
            if m.commit_sequence == 8 && m.lifecycle.as_ref().unwrap().retired == 0 {
                let ninth = key(&self.reg, 1, 9);
                assert_eq!(
                    lookup(m, &ninth, &effect(&self.reg, &ninth, 1)),
                    ResultKind::OutsideWindow
                );
                assert_eq!(m.lifecycle_pairs.len(), 8);
            }
            if method == "AcknowledgeEffect" || method == "RetireThrough" {
                let image = serde_json::to_vec(m).unwrap();
                *m = serde_json::from_slice(&image).unwrap();
                assert!(validate_machine(m));
            }
            serde_json::to_vec(&result).unwrap()
        }
    }
    #[tokio::test]
    async fn worker_reclaims_without_reuse() {
        let dir = TestDirectory::new();
        let bootstrap = qualify_fixture(&dir.path().join("evidence.redb"), "holder-b");
        let reg = registration(&bootstrap);
        let machine = PersistedAuthorityMachine {
            decision_configuration: Some(bootstrap.record().clone()),
            lifecycle: Some(Metadata::new(reg.clone())),
            ..Default::default()
        };
        let mut worker = Local { machine, reg };
        flow::exercise(&mut worker, [9; 32], dir.path()).await;
        assert_eq!(worker.machine.commit_sequence, 9);
        assert!(worker.machine.lifecycle_pairs.is_empty());
        let metadata = worker.machine.lifecycle.unwrap();
        assert_eq!(metadata.generation, 2);
        assert_eq!(metadata.retired_successes, 9);
    }

    #[test]
    fn wrong_ack_and_unconsumed_transfer_block_release() {
        let dir = TestDirectory::new();
        let bootstrap = qualify_fixture(&dir.path().join("evidence.redb"), "holder-b");
        let reg = registration(&bootstrap);
        let mut m = PersistedAuthorityMachine {
            decision_configuration: Some(bootstrap.record().clone()),
            lifecycle: Some(Metadata::new(reg.clone())),
            ..Default::default()
        };
        let (_, caller) = auth(&reg);
        let first = key(&reg, 1, 1);
        let second = key(&reg, 1, 2);
        let intent = effect(&reg, &first, 1);
        let receipt = commit(issue(
            &mut m,
            &reg,
            Action::Submit {
                key: first.clone(),
                intent: intent.clone(),
            },
        ));
        let t = commit(issue(
            &mut m,
            &reg,
            Action::Submit {
                key: second.clone(),
                intent: transfer(&bootstrap, &caller, &second, 0),
            },
        ));
        assert!(
            reg.consumer_ack(t.reference.clone(), t.intent.clone())
                .is_none()
        );
        for i in 0..3 {
            let mut r = receipt.reference.clone();
            match i {
                0 => r.sequence += 1,
                1 => r.applied.index += 1,
                _ => r.applied.leader_id.term += 1,
            }
            assert_eq!(
                issue(&mut m, &reg, reg.consumer_ack(r, intent.clone()).unwrap()),
                ResultKind::Opaque
            );
        }
        let changed = reg
            .consumer_ack(receipt.reference.clone(), effect(&reg, &first, 2))
            .unwrap();
        assert_eq!(issue(&mut m, &reg, changed), ResultKind::Conflict);
        assert!(!m.lifecycle_pairs[0].acknowledged);
        for _ in 0..2 {
            assert_eq!(
                issue(
                    &mut m,
                    &reg,
                    reg.consumer_ack(receipt.reference.clone(), intent.clone())
                        .unwrap()
                ),
                ResultKind::Acknowledged
            );
        }
        issue(
            &mut m,
            &reg,
            Action::Seal {
                generation: 1,
                through: 3,
            },
        );
        let third = key(&reg, 1, 3);
        assert_eq!(
            lookup(&m, &third, &effect(&reg, &third, 1)),
            ResultKind::SealedUnapplied
        );
        issue(
            &mut m,
            &reg,
            Action::Retire {
                generation: 1,
                through: 3,
            },
        );
        issue(&mut m, &reg, Action::Advance { generation: 1 });
        assert_eq!(
            m.lifecycle.as_ref().unwrap().status(),
            Status {
                generation: 1,
                sealed: 3,
                retired: 0
            }
        );
        assert_eq!(m.lifecycle_pairs.len(), 2);
        assert!(validate_machine(&m));
    }
}
