use super::*;
use crate::authority_decision::tests::qualify_fixture_with_permissions;
use crate::authority_decision_oracle as oracle;

mod campaign;

fn transfer_auth(
    record: &DecisionConfigurationRecord,
) -> (ConsumerAuthorizationPolicy, TrustedCallerContext) {
    let grant = record.configuration().proposer.clone();
    let caller =
        TrustedCallerContext::from_verified_transport(ConsumerIdentity(grant.principal.clone()))
            .unwrap();
    let mut policy = ConsumerAuthorizationPolicy::default();
    assert!(policy.configure_decision_grant(grant));
    (policy, caller)
}

fn proposal(
    record: &DecisionConfigurationRecord,
    caller: &TrustedCallerContext,
    request: &str,
    epoch: u64,
    fence: Option<u64>,
) -> AuthorityTransferBindingV1 {
    prepare_transfer(
        record,
        caller,
        request.into(),
        DecisionState { epoch, fence },
        |input| {
            assert_eq!(input.policy, "reference-authority-policy-v1");
            Ok(reference_recommendation(input, "evaluation-1".into()))
        },
    )
    .unwrap()
}

async fn start_transfer_cluster(
    directory: &Path,
    bootstrap: &ValidatedDecisionBootstrap,
) -> Vec<AuthorityNode> {
    let mut nodes = Vec::new();
    for id in 1..=3 {
        let node = AuthorityNode::start_configured(
            identity(id),
            "127.0.0.1:0".into(),
            directory.join(format!("transfer-{id}.json")),
            bootstrap,
        )
        .await
        .unwrap();
        if id != 1 {
            node.raft.runtime_config().elect(false);
        }
        nodes.push(node);
    }
    bootstrap_static_group(&nodes).await.unwrap();
    nodes
}

// OpenRaft's read heartbeat has a fixed 50 ms budget in this runtime.
// Establishing availability is separate from checking a returned result.
// Poll only the read-only request during expected healthy-quorum service.
async fn reconcile_with_quorum(
    leader: &AuthorityNode,
    policy: &ConsumerAuthorizationPolicy,
    caller: &TrustedCallerContext,
    binding: &AuthorityTransferBindingV1,
) -> TransferReconciliation {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let result = leader.reconcile_transfer(policy, caller, binding).await;
            if result != TransferReconciliation::Unavailable {
                return result;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("healthy quorum did not complete a transfer read barrier")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicated_authority_transfer_competing_requests_and_legacy_commands_match_oracle() {
    use AuthorityTransferResult as Result;
    let directory = directory();
    std::fs::create_dir_all(&directory).unwrap();
    let bootstrap = qualify_fixture(&directory.join("evidence.redb"), "holder-b");
    let record = bootstrap.record();
    let (policy, caller) = transfer_auth(record);
    let nodes = start_transfer_cluster(&directory, &bootstrap).await;
    let leader = &nodes[0];
    install_fence(&leader.raft, fence(7)).await.unwrap();
    let (reference, baseline) = oracle::fixture();
    let mut expected = oracle::Oracle::new(reference, D1C_REQUEST_CAPACITY);
    let actor = oracle::Caller {
        authenticated: true,
        principal: "reference-proposer",
        submit: true,
        disclose: true,
    };
    let first = proposal(record, &caller, baseline.request, 0, Some(7));
    let second = proposal(record, &caller, "request-2", 0, Some(7));
    let (a, b) = tokio::join!(
        leader.submit_transfer(&policy, &caller, first.clone()),
        leader.submit_transfer(&policy, &caller, second.clone()),
    );
    let (winner, loser, receipt) = match (a.unwrap(), b.unwrap()) {
        (Result::Committed(receipt), Result::Rejected(DecisionError::Stale)) => {
            (first, second, receipt)
        }
        (Result::Rejected(DecisionError::Stale), Result::Committed(receipt)) => {
            (second, first, receipt)
        }
        actual => panic!("expected exactly one transfer, observed {actual:?}"),
    };
    let mut winning_reference = baseline.clone();
    let mut losing_reference = baseline;
    if winner.request_id == "request-1" {
        losing_reference.request = "request-2";
    } else {
        winning_reference.request = "request-2";
    }
    let oracle::Outcome::Committed(reference_receipt) = expected.step(oracle::Step::Submit(
        &actor,
        &winning_reference,
        oracle::Delivery::Observed,
    )) else {
        panic!("oracle must accept independently defined winning proposal");
    };
    assert_eq!(
        expected.step(oracle::Step::Submit(
            &actor,
            &losing_reference,
            oracle::Delivery::Observed
        )),
        oracle::Outcome::Rejected(oracle::Rejection::Stale),
    );
    assert_eq!(receipt.binding, winner);
    assert_eq!(
        receipt.binding.request_id,
        reference_receipt.binding.request
    );
    assert_eq!(
        receipt.binding.intended_holder,
        reference_receipt.binding.holder
    );
    assert_eq!(
        (receipt.epoch, receipt.fence),
        (reference_receipt.epoch, reference_receipt.fence)
    );
    assert_eq!(receipt.previous_holder, None);
    assert_eq!(
        expected.step(oracle::Step::Reconcile(&actor, &winning_reference)),
        oracle::Outcome::Historical(reference_receipt.clone()),
    );
    assert_eq!(
        reconcile_with_quorum(leader, &policy, &caller, &winner).await,
        TransferReconciliation::HistoricalReceipt(receipt.clone()),
    );
    assert_eq!(
        reconcile_with_quorum(leader, &policy, &caller, &loser).await,
        TransferReconciliation::NotFoundInConsistentSnapshot,
    );
    for voter in &nodes {
        wait_for_authority(voter, expected.image.epoch, expected.image.holder).await;
        assert_eq!(
            voter.store.highest_fence("resource-1"),
            expected.image.fence
        );
    }
    let pending_fence = proposal(record, &caller, "pending-fence", 1, Some(7));
    install_fence(&leader.raft, fence(8)).await.unwrap();
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, pending_fence)
            .await
            .unwrap(),
        Result::Rejected(DecisionError::Stale)
    );
    let pending_grant = proposal(record, &caller, "pending-grant", 1, Some(8));
    assert!(matches!(
        submit_grant(&leader.raft, grant("legacy-holder", 1))
            .await
            .unwrap(),
        AuthorityApplyResult::Granted { epoch: 2, .. }
    ));
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, pending_grant)
            .await
            .unwrap(),
        Result::Rejected(DecisionError::Stale)
    );
    assert_eq!(
        expected.step(oracle::Step::Submit(
            &actor,
            &winning_reference,
            oracle::Delivery::Observed
        )),
        oracle::Outcome::Historical(reference_receipt),
    );
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, winner.clone())
            .await
            .unwrap(),
        Result::HistoricalReceipt(receipt.clone())
    );
    assert_eq!(
        leader.store.authority("resource-1").unwrap().holder,
        "legacy-holder"
    );
    assert_eq!(leader.store.highest_fence("resource-1"), Some(8));
    let mut changed = winner.clone();
    changed.observer = "other-observer".into();
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, changed)
            .await
            .unwrap(),
        Result::BindingConflict
    );

    let mut effect_collision = effect(
        &winner.request_id,
        &winner.canonical_bytes().unwrap(),
        ReplicatedGuard::NoAuthority,
    );
    effect_collision.request_scope = winner.request_scope.clone();
    assert_eq!(
        submit_guarded_effect(&leader.raft, effect_collision.clone())
            .await
            .unwrap(),
        GuardedEffectApplyResult::RejectedBindingConflict
    );
    assert_eq!(
        reconcile_effect(
            &leader.raft,
            &leader.store,
            &EffectReconciliationReference {
                request_scope: effect_collision.request_scope.clone(),
                request_id: effect_collision.request_id,
                resource: effect_collision.resource.clone(),
                operation: effect_collision.operation.clone(),
                binding: effect_collision.binding,
            }
        )
        .await,
        EffectReconciliation::RequestBindingConflict
    );
    for index in 1..D1C_REQUEST_CAPACITY {
        let mut effect = effect(
            &format!("effect-{index}"),
            b"legacy-effect",
            ReplicatedGuard::CurrentAuthority {
                holder: "legacy-holder".into(),
                epoch: 2,
            },
        );
        effect.request_scope = winner.request_scope.clone();
        assert!(matches!(
            submit_guarded_effect(&leader.raft, effect).await.unwrap(),
            GuardedEffectApplyResult::Committed(_)
        ));
    }
    let collision = proposal(record, &caller, "effect-1", 2, Some(8));
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, collision.clone())
            .await
            .unwrap(),
        Result::BindingConflict
    );
    assert_eq!(
        reconcile_with_quorum(leader, &policy, &caller, &collision).await,
        TransferReconciliation::BindingConflict
    );
    assert_eq!(
        leader
            .submit_transfer(
                &policy,
                &caller,
                proposal(record, &caller, "overflow", 2, Some(8))
            )
            .await
            .unwrap(),
        Result::Capacity
    );
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, winner)
            .await
            .unwrap(),
        Result::HistoricalReceipt(receipt)
    );
    assert_eq!(leader.store.protected_value("resource-1"), Some(7));
    assert_eq!(leader.store.authority("resource-1").unwrap().epoch, 2);
    for voter in nodes {
        voter.shutdown().await;
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicated_authority_transfer_survives_failover_remote_snapshot_and_restart() {
    use AuthorityTransferResult as Result;
    let directory = directory();
    std::fs::create_dir_all(&directory).unwrap();
    let evidence_path = directory.join("evidence.redb");
    let bootstrap = qualify_fixture(&evidence_path, "holder-b");
    let (policy, caller) = transfer_auth(bootstrap.record());
    let mut nodes = start_transfer_cluster(&directory, &bootstrap).await;
    let first = proposal(bootstrap.record(), &caller, "first", 1, Some(7));
    submit_grant(&nodes[0].raft, grant("incumbent", 0))
        .await
        .unwrap();
    install_fence(&nodes[0].raft, fence(7)).await.unwrap();
    let Result::Committed(first_receipt) = nodes[0]
        .submit_transfer(&policy, &caller, first.clone())
        .await
        .unwrap()
    else {
        panic!("initial transfer");
    };
    assert_eq!(first_receipt.previous_holder.as_deref(), Some("incumbent"));
    for node in &nodes {
        wait_for_authority(node, 2, "holder-b").await;
    }
    let previous_leader = nodes.remove(0);
    let previous_endpoint = previous_leader.endpoint.clone();
    let lagged_at = previous_leader.store.applied_log_id().unwrap();
    previous_leader.shutdown().await;
    assert!(TcpStream::connect(&previous_endpoint).await.is_err());
    std::fs::remove_file(evidence_path).unwrap();

    let leader = &nodes[0];
    leader.raft.runtime_config().elect(true);
    wait_for_leader(&leader.raft, 2).await.unwrap();
    let next = proposal(
        &leader.store.decision_configuration().unwrap(),
        &caller,
        "quorum-transfer",
        2,
        Some(7),
    );
    let Result::Committed(next_receipt) = leader
        .submit_transfer(&policy, &caller, next.clone())
        .await
        .unwrap()
    else {
        panic!("healthy majority transfer");
    };
    assert_eq!(next_receipt.epoch, 3);
    assert_eq!(next_receipt.fence, Some(7));
    assert_eq!(next_receipt.previous_holder.as_deref(), Some("holder-b"));
    wait_for_authority(&nodes[1], 3, "holder-b").await;
    assert!(TcpStream::connect(&previous_endpoint).await.is_err());
    assert_eq!(
        reconcile_with_quorum(leader, &policy, &caller, &first).await,
        TransferReconciliation::HistoricalReceipt(first_receipt.clone())
    );

    leader.raft.trigger().snapshot().await.unwrap();
    let snapshot_log = tokio::time::timeout(Duration::from_secs(5), async {
        let mut metrics = leader.raft.metrics();
        loop {
            if let Some(log) = metrics
                .borrow()
                .snapshot
                .filter(|log| log.index >= next_receipt.applied_log_index)
            {
                return log;
            }
            metrics.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(snapshot_log.index > lagged_at.index);
    leader
        .raft
        .trigger()
        .purge_log(snapshot_log.index)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while leader
            .store
            .purged_log_id()
            .is_none_or(|log| log.index < snapshot_log.index)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        submit_grant(&leader.raft, grant("suffix-holder", 3))
            .await
            .unwrap(),
        AuthorityApplyResult::Granted { epoch: 4, .. }
    ));
    let previous_path = directory.join("transfer-1.json");
    let recovered = AuthorityNode::start(
        identity(1),
        previous_endpoint.clone(),
        previous_path.clone(),
    )
    .await
    .unwrap();
    recovered.raft.runtime_config().elect(false);
    wait_for_authority(&recovered, 4, "suffix-holder").await;
    assert!(recovered.store.snapshot_installation_count() >= 1);
    assert!(recovered.store.purged_log_id().unwrap().index >= snapshot_log.index);
    assert_eq!(recovered.store.highest_fence("resource-1"), Some(7));
    assert_eq!(
        recovered.reconcile_transfer(&policy, &caller, &next).await,
        TransferReconciliation::Unavailable
    );
    recovered.shutdown().await;

    let reopened = AuthorityNode::start(
        RaftNodeIdentity {
            node_incarnation: "transfer-snapshot-reopen".into(),
            ..identity(1)
        },
        previous_endpoint,
        previous_path,
    )
    .await
    .unwrap();
    reopened.raft.runtime_config().elect(false);
    assert_eq!(reopened.store.authority("resource-1").unwrap().epoch, 4);
    assert_eq!(
        reopened.store.reconcile_transfer_unchecked(
            &policy,
            &caller,
            &next,
            &next.canonical_bytes().unwrap()
        ),
        TransferReconciliation::HistoricalReceipt(next_receipt.clone())
    );
    assert_eq!(
        reconcile_with_quorum(leader, &policy, &caller, &first).await,
        TransferReconciliation::HistoricalReceipt(first_receipt)
    );
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, next)
            .await
            .unwrap(),
        Result::HistoricalReceipt(next_receipt)
    );
    assert_eq!(leader.store.authority("resource-1").unwrap().epoch, 4);

    // Poison only the follower's own store. A following legacy grant
    // supplies a network persistence attempt while the other two voters
    // remain available. The isolated-store test targets transfer apply
    // itself, independently of this cluster admission check.
    reopened
        .store
        .inject_persistence_fault(PersistenceFault::AfterRename);
    assert!(matches!(
        submit_grant(&leader.raft, grant("quorum-after-restart", 4))
            .await
            .unwrap(),
        AuthorityApplyResult::Granted { epoch: 5, .. }
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !reopened.store.is_quarantined() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("post-rename fault quarantines this follower");
    let while_quarantined = proposal(bootstrap.record(), &caller, "quarantined-probe", 5, Some(7));
    assert_eq!(
        reopened
            .submit_transfer(&policy, &caller, while_quarantined.clone())
            .await
            .unwrap(),
        Result::Unavailable
    );
    assert_eq!(
        reopened
            .reconcile_transfer(&policy, &caller, &while_quarantined)
            .await,
        TransferReconciliation::Unavailable
    );
    // The previous grant can finish with the follower's last usable
    // acknowledgment. Order another operation after confirmed quarantine
    // and after the healthy follower applies the previous grant.
    wait_for_authority(&nodes[1], 5, "quorum-after-restart").await;
    let Result::Committed(after_quarantine) = leader
        .submit_transfer(&policy, &caller, while_quarantined.clone())
        .await
        .unwrap()
    else {
        panic!("healthy majority transfer while a voter is quarantined");
    };
    assert_eq!(after_quarantine.epoch, 6);
    wait_for_authority(&nodes[1], 6, "holder-b").await;
    assert_eq!(
        reconcile_with_quorum(leader, &policy, &caller, &while_quarantined).await,
        TransferReconciliation::HistoricalReceipt(after_quarantine)
    );

    nodes.pop().unwrap().shutdown().await;
    reopened.shutdown().await;
    let leader = nodes.pop().unwrap();
    let absent = proposal(bootstrap.record(), &caller, "minority-absent", 6, Some(7));
    let read = tokio::time::timeout(
        Duration::from_secs(2),
        leader.reconcile_transfer(&policy, &caller, &absent),
    )
    .await;
    assert_eq!(read.unwrap(), TransferReconciliation::Unavailable);
    let write = tokio::time::timeout(
        Duration::from_millis(450),
        leader.submit_transfer(&policy, &caller, absent),
    )
    .await;
    assert!(matches!(
        write,
        Err(_) | Ok(Err(_)) | Ok(Ok(Result::Unavailable))
    ));
    assert_eq!(leader.store.authority("resource-1").unwrap().epoch, 6);
    leader.shutdown().await;
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_submission_and_historical_disclosure_are_independent() {
    use AuthorityTransferResult as Result;
    for (submit, disclose) in [(true, false), (false, true), (true, true)] {
        let directory = directory();
        std::fs::create_dir_all(&directory).unwrap();
        let bootstrap = qualify_fixture_with_permissions(
            &directory.join("evidence.redb"),
            "holder-b",
            submit,
            disclose,
        );
        let (policy, caller) = transfer_auth(bootstrap.record());
        let nodes = start_transfer_cluster(&directory, &bootstrap).await;
        let leader = &nodes[0];
        // Create a well-shaped candidate even in the disclosure-only
        // case, where production proposal preparation rejects submission.
        let configured = bootstrap.record().configuration();
        let state = DecisionState {
            epoch: 0,
            fence: None,
        };
        let prepared = prepare_transfer(
            bootstrap.record(),
            &caller,
            "request-1".into(),
            state,
            |input| Ok(reference_recommendation(input, "evaluation-1".into())),
        );
        let binding = if submit {
            prepared.unwrap()
        } else {
            assert_eq!(prepared, Err(DecisionError::Unauthorized));
            let alternate = qualify_fixture(&directory.join("submit-evidence.redb"), "holder-b");
            let mut binding = proposal(alternate.record(), &caller, "request-1", 0, None);
            binding.configuration_fingerprint = bootstrap.record().fingerprint();
            binding.qualification = configured.qualification.clone();
            binding
        };
        let impostor =
            TrustedCallerContext::from_verified_transport(ConsumerIdentity("impostor".into()))
                .unwrap();
        assert_eq!(
            leader
                .submit_transfer(&policy, &impostor, binding.clone())
                .await
                .unwrap(),
            Result::Denied
        );
        assert_eq!(
            leader
                .reconcile_transfer(&policy, &impostor, &binding)
                .await,
            TransferReconciliation::Denied
        );
        for field in ["group", "resource", "domain", "namespace", "version"] {
            let mut forged = binding.clone();
            match field {
                "group" => forged.resource_group = "other".into(),
                "resource" => forged.resource = "other".into(),
                "domain" => forged.proposer_domain = "other".into(),
                "namespace" => {
                    forged.request_scope = "other".into();
                    forged.proposer_namespace = "other".into();
                }
                "version" => forged.proposer_grant_version += 1,
                _ => unreachable!(),
            }
            assert_eq!(
                leader
                    .submit_transfer(&policy, &caller, forged)
                    .await
                    .unwrap(),
                Result::Denied,
                "{field}"
            );
        }
        let result = leader
            .submit_transfer(&policy, &caller, binding.clone())
            .await
            .unwrap();
        match (submit, disclose, result) {
            (true, true, Result::Committed(receipt)) => {
                assert_eq!(
                    reconcile_with_quorum(leader, &policy, &caller, &binding).await,
                    TransferReconciliation::HistoricalReceipt(receipt)
                );
            }
            (true, false, Result::OrderedWithoutDisclosure) => {
                assert_eq!(
                    reconcile_with_quorum(leader, &policy, &caller, &binding).await,
                    TransferReconciliation::Denied
                );
                assert_eq!(
                    leader
                        .submit_transfer(&policy, &caller, binding)
                        .await
                        .unwrap(),
                    Result::OrderedWithoutDisclosure
                );
                assert_eq!(leader.store.authority("resource-1").unwrap().epoch, 1);
            }
            (false, true, Result::Denied | Result::Unavailable) => {
                assert_eq!(
                    reconcile_with_quorum(leader, &policy, &caller, &binding).await,
                    TransferReconciliation::NotFoundInConsistentSnapshot
                );
                assert_eq!(leader.store.authority("resource-1"), None);
            }
            actual => panic!("unexpected permission result {actual:?}"),
        }
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_rejects_invalid_advice_and_peer_command_semantics() {
    use AuthorityTransferResult as Result;
    let directory = directory();
    std::fs::create_dir_all(&directory).unwrap();
    let bootstrap = qualify_fixture(&directory.join("evidence.redb"), "holder-b");
    let record = bootstrap.record();
    let (policy, caller) = transfer_auth(record);
    let nodes = start_transfer_cluster(&directory, &bootstrap).await;
    let leader = &nodes[0];
    for advice in [
        Ok(AdvisoryRecommendationV1::Abstain),
        Err(EvaluationFailure::Timeout),
        Err(EvaluationFailure::Unavailable),
    ] {
        assert_eq!(
            prepare_transfer(
                record,
                &caller,
                "no-advice".into(),
                DecisionState {
                    epoch: 0,
                    fence: None,
                },
                |_| advice
            ),
            Err(DecisionError::NoRecommendation)
        );
    }
    assert_eq!(leader.store.authority("resource-1"), None);
    let valid = proposal(record, &caller, "request-1", 0, None);
    let mut malformed = valid.clone();
    let AdvisoryRecommendationV1::Ranked { ranked, .. } = &mut malformed.recommendation else {
        unreachable!()
    };
    *ranked = vec!["holder-a".into()];
    assert_eq!(
        leader
            .submit_transfer(&policy, &caller, malformed)
            .await
            .unwrap(),
        Result::Rejected(DecisionError::Malformed)
    );

    for (case, expected) in [
        ("fingerprint", Result::Rejected(DecisionError::Stale)),
        ("ineligible", Result::Rejected(DecisionError::Ineligible)),
        (
            "stale-evaluation",
            Result::Rejected(DecisionError::NoRecommendation),
        ),
        ("evidence", Result::Rejected(DecisionError::Stale)),
        (
            "abstention",
            Result::Rejected(DecisionError::NoRecommendation),
        ),
        ("unauthorized", Result::Denied),
    ] {
        let mut binding = valid.clone();
        match case {
            "fingerprint" => binding.configuration_fingerprint = [0; 32],
            "ineligible" => binding.intended_holder = "holder-a".into(),
            "stale-evaluation" => {
                let AdvisoryRecommendationV1::Ranked { evaluated_at, .. } =
                    &mut binding.recommendation
                else {
                    unreachable!()
                };
                evaluated_at.epoch = 1;
            }
            "evidence" => {
                let other = qualify_fixture(&directory.join("unrelated-evidence.redb"), "holder-a");
                binding.qualification = other.record().configuration().qualification.clone();
            }
            "abstention" => binding.recommendation = AdvisoryRecommendationV1::Abstain,
            "unauthorized" => binding.proposer = "caller-controlled".into(),
            _ => {}
        }
        let canonical = binding.canonical_bytes().unwrap();
        // Exercise the trusted-peer apply boundary directly. Ingress has
        // an independent C1 check and is covered via submit_transfer.
        let command = ReplicatedCommand::AuthorityTransfer(Box::new(AuthorityTransferCommand {
            version: 1,
            binding,
            canonical,
        }));
        let actual = leader.raft.client_write(command).await.unwrap().data;
        assert_eq!(
            actual,
            ReplicatedApplyResult::AuthorityTransfer(expected),
            "{case}"
        );
        assert_eq!(leader.store.authority("resource-1"), None);
    }
    let canonical = valid.canonical_bytes().unwrap();
    let envelope = AuthorityTransferCommand {
        version: 1,
        binding: valid.clone(),
        canonical,
    };
    for (field, corrupt) in [
        ("version", serde_json::json!(2)),
        ("canonical", serde_json::json!([0])),
        ("extension", serde_json::json!(true)),
    ] {
        let mut wire = serde_json::to_value(&envelope).unwrap();
        wire[field] = corrupt;
        assert!(
            serde_json::from_value::<AuthorityTransferCommand>(wire).is_err(),
            "{field}"
        );
    }
    let mut invalid_envelope = envelope;
    invalid_envelope.canonical.push(0);
    let mut candidate = leader.store.state.lock().unwrap().machine.clone();
    assert_eq!(
        apply_authority_transfer(&mut candidate, &invalid_envelope, 1),
        Result::Rejected(DecisionError::Malformed)
    );
    assert!(candidate.authorities.is_empty());
    assert_eq!(
        reconcile_with_quorum(leader, &policy, &caller, &valid).await,
        TransferReconciliation::NotFoundInConsistentSnapshot
    );
    assert!(
        leader
            .store
            .state
            .lock()
            .unwrap()
            .machine
            .requests
            .is_empty()
    );
    for voter in nodes {
        voter.shutdown().await;
    }
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn transfer_storage_faults_preserve_atomic_authority_and_typed_history() {
    for (fault, replaced) in [
        (PersistenceFault::FullWrite, false),
        (PersistenceFault::AfterRename, true),
    ] {
        let directory = directory();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("node.json");
        let mut store = AuthorityStore::open(&path).unwrap();
        let bootstrap = qualify_fixture(&directory.join("evidence.redb"), "holder-b");
        let record = bootstrap.record();
        let name = cluster_identity(Some(record.fingerprint()));
        store
            .initialize_node(&identity(1), &name, Some(&bootstrap))
            .unwrap();
        let (policy, caller) = transfer_auth(record);
        let binding = proposal(record, &caller, "request-1", 0, None);
        let canonical = binding.canonical_bytes().unwrap();
        let entry = Entry::<AuthorityRaftTypes> {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: EntryPayload::Normal(ReplicatedCommand::AuthorityTransfer(Box::new(
                AuthorityTransferCommand {
                    version: 1,
                    binding: binding.clone(),
                    canonical: canonical.clone(),
                },
            ))),
        };
        // Record the exact committed entry before arming the state-image
        // write fault. This isolated adapter has no background writes.
        store.append_json([entry.clone()]).unwrap();
        openraft::storage::RaftLogStorage::save_committed(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).0,
            Some(entry.log_id),
        )
        .await
        .unwrap();
        store.inject_persistence_fault(fault);
        let error = openraft::storage::RaftStateMachine::apply(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).1,
            [entry],
        )
        .await
        .unwrap_err();
        let diagnostic = format!("{error:?}");
        assert!(
            diagnostic.contains(if replaced {
                "after replacement rename"
            } else {
                "temporary-image write failure"
            }),
            "{diagnostic}"
        );
        assert_eq!(store.authority("resource-1"), None);
        assert_eq!(store.is_quarantined(), replaced);
        assert_eq!(
            store.reconcile_transfer_unchecked(&policy, &caller, &binding, &canonical),
            if replaced {
                TransferReconciliation::Unavailable
            } else {
                TransferReconciliation::NotFoundInConsistentSnapshot
            }
        );
        drop(store);
        let recovered = AuthorityStore::open(&path).unwrap();
        let observed =
            recovered.reconcile_transfer_unchecked(&policy, &caller, &binding, &canonical);
        if replaced {
            let TransferReconciliation::HistoricalReceipt(receipt) = observed else {
                panic!("replacement image must contain the receipt");
            };
            assert_eq!(receipt.binding, binding);
            assert_eq!(receipt.applied_log_index, 1);
            assert_eq!(
                recovered.authority("resource-1").unwrap().epoch,
                receipt.epoch
            );
            let replacement = std::fs::read(&path).unwrap();
            for case in ["epoch", "missing", "unknown-field"] {
                let mut image: serde_json::Value = serde_json::from_slice(&replacement).unwrap();
                match case {
                    "epoch" => {
                        image["machine"]["receipts"]["receipt-1"]["authority_transfer_v1"]["epoch"] =
                            2.into()
                    }
                    "missing" => image["machine"]["receipts"] = serde_json::json!({}),
                    _ => {
                        image["machine"]["receipts"]["receipt-1"]["authority_transfer_v1"]["binding"]
                            ["extension"] = true.into()
                    }
                }
                let corrupt = directory.join(format!("{case}.json"));
                std::fs::write(&corrupt, serde_json::to_vec(&image).unwrap()).unwrap();
                assert!(AuthorityStore::open(corrupt).is_err(), "{case}");
            }
            let mut adapter = recovered.clone();
            let snapshot = RaftSnapshotBuilder::build_snapshot(&mut adapter)
                .await
                .unwrap();
            let mut missing_history: PersistedSnapshot =
                serde_json::from_slice(snapshot.snapshot.bytes()).unwrap();
            missing_history.machine.requests.clear();
            missing_history.machine.receipts.clear();
            missing_history.machine.commit_sequence = 0;
            let data = Box::new(
                BoundedSnapshot::from_bytes(serde_json::to_vec(&missing_history).unwrap()).unwrap(),
            );
            assert!(
                openraft::storage::RaftStateMachine::install_snapshot(
                    &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).1,
                    &snapshot.meta,
                    data
                )
                .await
                .is_err(),
                "snapshot cannot discard an already retained transfer"
            );
            assert_eq!(recovered.authority("resource-1").unwrap().epoch, 1);
        } else {
            assert_eq!(recovered.authority("resource-1"), None);
            assert_eq!(
                observed,
                TransferReconciliation::NotFoundInConsistentSnapshot
            );
        }
        drop(recovered);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
