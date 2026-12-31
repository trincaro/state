use super::*;
use crate::history_conformance::{
    Advice, Claim, Decision, DecisionConfig, DecisionOutcome, DecisionReceipt, ImageObservation,
};

struct Campaign {
    name: &'static str,
    config: DecisionConfig,
    next: u64,
    history: Vec<HistoryInvocation>,
    faults: Vec<String>,
}

impl Campaign {
    fn new(
        name: &'static str,
        record: &DecisionConfigurationRecord,
        submit: bool,
        disclose: bool,
    ) -> Self {
        Self {
            name,
            config: DecisionConfig {
                identity: config_id(&record.fingerprint()),
                scope: "internal-control".into(),
                resource: "resource-1".into(),
                group: "group-v1".into(),
                domain: "reference".into(),
                proposer: "reference-proposer".into(),
                grant: "authority-transition-v1".into(),
                grant_version: 1,
                qualified_holder: "holder-b".into(),
                submit,
                disclose,
            },
            next: 1,
            history: Vec::new(),
            faults: Vec::new(),
        }
    }

    fn tick(&mut self) -> u64 {
        let tick = self.next;
        self.next += 1;
        tick
    }

    fn begin(&mut self, id: &str, operation: HistoryOperation) -> usize {
        let invoke = self.tick();
        self.history.push(HistoryInvocation {
            id: id.into(),
            invoke,
            complete: None,
            operation,
            observed: HistoryOutcome::Unknown,
        });
        self.history.len() - 1
    }

    fn finish(&mut self, op: usize, observed: HistoryOutcome) {
        let complete = self.tick();
        self.history[op].complete = Some(complete);
        self.history[op].observed = observed;
    }

    fn fault(&mut self, evidence: impl Into<String>) {
        let time = self.tick();
        self.faults.push(format!("{time}: {}", evidence.into()));
    }

    fn transfer(
        &mut self,
        id: &str,
        record: &DecisionConfigurationRecord,
        binding: &AuthorityTransferBindingV1,
        reconcile: bool,
        available: bool,
        principal: &str,
    ) -> usize {
        self.begin(
            id,
            HistoryOperation::Decision(Box::new(Decision {
                authenticated: Some(principal.into()),
                available,
                reconcile,
                claim: claim(record, binding),
                committed_by: None,
            })),
        )
    }

    fn ordered(
        &mut self,
        op: usize,
        record: &DecisionConfigurationRecord,
        outcome: AuthorityTransferResult,
    ) {
        use AuthorityTransferResult as Runtime;
        let outcome = match outcome {
            Runtime::Committed(receipt) => {
                DecisionOutcome::Committed(Box::new(observe_receipt(record, &receipt)))
            }
            Runtime::HistoricalReceipt(receipt) => {
                DecisionOutcome::Historical(Box::new(observe_receipt(record, &receipt)))
            }
            Runtime::OrderedWithoutDisclosure => DecisionOutcome::Opaque,
            Runtime::Denied => DecisionOutcome::Denied,
            Runtime::Rejected(DecisionError::Malformed) => DecisionOutcome::RefusedMalformed,
            Runtime::Rejected(DecisionError::Stale | DecisionError::QualificationMismatch) => {
                DecisionOutcome::RejectedStale
            }
            Runtime::Rejected(DecisionError::Ineligible) => DecisionOutcome::RejectedIneligible,
            Runtime::Rejected(DecisionError::NoRecommendation) => DecisionOutcome::RejectedNoAdvice,
            Runtime::Rejected(DecisionError::Unauthorized) => {
                panic!("unexpected ordered authorization class")
            }
            Runtime::BindingConflict => DecisionOutcome::Conflict,
            Runtime::Capacity => DecisionOutcome::Full,
            Runtime::Exhausted => DecisionOutcome::Exhausted,
            Runtime::Unavailable => DecisionOutcome::Unavailable,
        };
        self.finish(op, HistoryOutcome::Decision(outcome));
    }

    fn witnessed_commit(&mut self, op: usize) {
        let boundary = self.tick();
        assert!(self.history[op].complete.is_none());
        let HistoryOperation::Decision(decision) = &mut self.history[op].operation else {
            unreachable!()
        };
        decision.committed_by = Some(boundary);
    }

    #[allow(clippy::too_many_arguments)] // Records both client credentials and node availability.
    async fn read(
        &mut self,
        id: &str,
        node: &AuthorityNode,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        record: &DecisionConfigurationRecord,
        binding: &AuthorityTransferBindingV1,
        available: bool,
    ) {
        let op = self.transfer(id, record, binding, true, available, &caller.caller().0);
        let result = if available {
            reconcile_with_quorum(node, policy, caller, binding).await
        } else {
            tokio::time::timeout(
                Duration::from_secs(3),
                node.reconcile_transfer(policy, caller, binding),
            )
            .await
            .expect("unavailable read resolves")
        };
        let outcome = match result {
            TransferReconciliation::HistoricalReceipt(receipt) => {
                DecisionOutcome::Historical(Box::new(observe_receipt(record, &receipt)))
            }
            TransferReconciliation::NotFoundInConsistentSnapshot => DecisionOutcome::Absent,
            TransferReconciliation::BindingConflict => DecisionOutcome::Conflict,
            TransferReconciliation::Denied => DecisionOutcome::Denied,
            TransferReconciliation::Unavailable => DecisionOutcome::Unavailable,
        };
        self.finish(op, HistoryOutcome::Decision(outcome));
    }

    fn image(&mut self, id: &str, store: &AuthorityStore, record: &DecisionConfigurationRecord) {
        let state = store.state.lock().unwrap();
        let machine = &state.machine;
        let authority = machine.authorities.get("resource-1");
        let mut transfers = Vec::new();
        let mut effects = Vec::new();
        for receipt in machine.receipts.values() {
            match receipt {
                StoredReceipt::Transfer {
                    authority_transfer_v1,
                } => transfers.push(observe_receipt(record, authority_transfer_v1)),
                StoredReceipt::GuardedEffect(receipt) => effects.push((
                    receipt.request_scope.clone(),
                    receipt.request_id.clone(),
                    receipt.binding.clone(),
                )),
            }
        }
        let image = ImageObservation {
            configuration: config_id(
                &machine
                    .decision_configuration
                    .as_ref()
                    .unwrap()
                    .fingerprint(),
            ),
            state: HistoryStateObservation {
                holder: authority.map_or_else(String::new, |r| r.holder.clone()),
                epoch: authority.map_or(0, |r| r.epoch),
                highest_fence: machine
                    .fences
                    .get("resource-1")
                    .copied()
                    .unwrap_or_default(),
                resource: machine
                    .resources
                    .get("resource-1")
                    .copied()
                    .unwrap_or_default(),
                retained_requests: machine.requests.len(),
            },
            transfers,
            effects,
        };
        let op = self.begin(id, HistoryOperation::ObserveImage(Box::new(image)));
        self.finish(op, HistoryOutcome::ImageObserved);
    }

    fn check(&self) {
        let report = HistoryChecker::default().check_decisions(&self.history, self.config.clone());
        let evidence = serde_json::json!({
            "profile": self.name, "config": self.config, "history": self.history,
            "faults": self.faults, "report": report, "operation_limit": 12, "branch_budget": 20_000,
        });
        let location = std::env::var_os("TRINCARO_D1E1_HISTORY_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/d1e1-history")
            });
        std::fs::create_dir_all(&location).unwrap();
        std::fs::write(
            location.join(format!("{}.json", self.name)),
            serde_json::to_vec_pretty(&evidence).unwrap(),
        )
        .unwrap();
        assert!(
            matches!(report.verdict, HistoryVerdict::Pass { .. }),
            "{evidence:#}"
        );
        eprintln!(
            "{} operations={} branches={} {:?}",
            self.name,
            self.history.len(),
            report.explored,
            report.verdict
        );
    }
}

fn config_id(id: &[u8; 32]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn claim(record: &DecisionConfigurationRecord, binding: &AuthorityTransferBindingV1) -> Claim {
    let c = record.configuration();
    let advice = match &binding.recommendation {
        AdvisoryRecommendationV1::Abstain => Advice::Abstain,
        AdvisoryRecommendationV1::Ranked {
            ranked,
            evaluated_at,
            evidence_used,
            ..
        } => {
            if ranked.is_empty()
                || ranked
                    .iter()
                    .any(|holder| !binding.eligible_candidates.contains(holder))
                || ranked.iter().collect::<BTreeSet<_>>().len() != ranked.len()
            {
                Advice::Malformed
            } else {
                Advice::Ranked {
                    holders: ranked.clone(),
                    current: evaluated_at.epoch == binding.expected_epoch
                        && evaluated_at.fence == binding.expected_fence
                        && evaluated_at.configuration_fingerprint
                            == binding.configuration_fingerprint
                        && evidence_used == c.qualification.evidence_id(),
                }
            }
        }
    };
    Claim {
        scope: binding.request_scope.clone(),
        request: binding.request_id.clone(),
        proposer: binding.proposer.clone(),
        namespace: binding.proposer_namespace.clone(),
        domain: binding.proposer_domain.clone(),
        resource: binding.resource.clone(),
        group: binding.resource_group.clone(),
        grant: binding.proposer_grant.clone(),
        grant_version: binding.proposer_grant_version,
        configuration: config_id(&binding.configuration_fingerprint),
        holder: binding.intended_holder.clone(),
        epoch: binding.expected_epoch,
        fence: binding.expected_fence,
        qualified: binding.qualification == c.qualification,
        applicable_context: binding.configuration == "config-v1"
            && binding.observer == "reference-observer-v1"
            && binding.policy == "reference-authority-policy-v1"
            && binding.derivation == "reference-derivation-v1",
        eligible: binding.eligible_candidates.clone(),
        advice,
        semantic: serde_json::to_value(binding).unwrap(),
    }
}

fn observe_receipt(
    record: &DecisionConfigurationRecord,
    receipt: &AuthorityTransferReceipt,
) -> DecisionReceipt {
    assert!(receipt.applied_log_index > 0);
    DecisionReceipt {
        claim: claim(record, &receipt.binding),
        previous_holder: receipt.previous_holder.clone(),
        epoch: receipt.epoch,
        fence: receipt.fence,
        sequence: usize::try_from(receipt.commit_sequence).unwrap(),
    }
}

const PROPOSER: &str = "reference-proposer";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decision_campaign_advisory_isolation_and_epoch_exhaustion() {
    let dir = directory();
    std::fs::create_dir_all(&dir).unwrap();
    let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
    let record = bootstrap.record().clone();
    let (policy, caller) = transfer_auth(&record);
    let nodes = start_transfer_cluster(&dir, &bootstrap).await;
    let leader = &nodes[0];
    let eval_record = record.clone();
    let eval_caller = caller.clone();
    let (entered, waiting) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let evaluation = tokio::task::spawn_blocking(move || {
        prepare_transfer(
            &eval_record,
            &eval_caller,
            "delayed".into(),
            DecisionState {
                epoch: 0,
                fence: None,
            },
            |input| {
                entered.send(std::time::Instant::now()).unwrap();
                released.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(reference_recommendation(input, "late".into()))
            },
        )
    });
    let started = tokio::time::timeout(Duration::from_secs(3), waiting)
        .await
        .unwrap()
        .unwrap();
    let mut trace = Campaign::new("A-advisory-isolation", &record, true, true);
    let first = proposal(&record, &caller, "independent-transfer", 0, None);
    put(
        &mut trace,
        "unrelated-transfer",
        leader,
        &policy,
        &caller,
        &record,
        first.clone(),
    )
    .await;
    trace
        .read(
            "quorum-read-while-advising",
            leader,
            &policy,
            &caller,
            &record,
            &first,
            true,
        )
        .await;
    wait_for_authority(&nodes[1], 1, "holder-b").await;
    assert!(
        !evaluation.is_finished(),
        "evaluation remains blocked while Raft makes progress"
    );
    tokio::time::sleep_until(tokio::time::Instant::from_std(
        started + REFERENCE_EVALUATION_BUDGET + Duration::from_millis(5),
    ))
    .await;
    release.send(()).unwrap();
    assert_eq!(
        evaluation.await.unwrap(),
        Err(DecisionError::NoRecommendation)
    );
    trace.fault("held a private callback across independent quorum write, read and follower apply; late result discarded");
    let panicked = std::panic::catch_unwind(|| {
        prepare_transfer(
            &record,
            &caller,
            "panic".into(),
            DecisionState {
                epoch: 1,
                fence: None,
            },
            |_| panic!("injected advisory panic"),
        )
    });
    assert!(panicked.is_err());
    trace.fault("advisory panic unwound caller without poisoning store");
    let same_holder = proposal(&record, &caller, "same-holder", 1, None);
    put(
        &mut trace,
        "new-generation",
        leader,
        &policy,
        &caller,
        &record,
        same_holder.clone(),
    )
    .await;
    put(
        &mut trace,
        "exact-retry",
        leader,
        &policy,
        &caller,
        &record,
        same_holder,
    )
    .await;
    trace.image("generation-image", &leader.store, &record);
    trace.check();

    // Set the boundary in a detached scratch image. No production cluster
    // can reach the limit in the bounded test.
    let mut scratch = leader.store.state.lock().unwrap().machine.clone();
    scratch.authorities.get_mut("resource-1").unwrap().epoch = u64::MAX;
    let maximum = proposal(&record, &caller, "epoch-limit", u64::MAX, None);
    let command = AuthorityTransferCommand {
        version: 1,
        canonical: maximum.canonical_bytes().unwrap(),
        binding: maximum,
    };
    assert_eq!(
        apply_authority_transfer(&mut scratch, &command, 99),
        AuthorityTransferResult::Exhausted
    );
    assert_eq!(scratch.authorities["resource-1"].epoch, u64::MAX);
    assert_eq!(scratch.requests.len(), 2);
    for node in nodes {
        node.shutdown().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

async fn put(
    trace: &mut Campaign,
    id: &str,
    leader: &AuthorityNode,
    policy: &ConsumerAuthorizationPolicy,
    caller: &TrustedCallerContext,
    record: &DecisionConfigurationRecord,
    binding: AuthorityTransferBindingV1,
) {
    let op = trace.transfer(id, record, &binding, false, true, &caller.caller().0);
    let outcome = leader
        .submit_transfer(policy, caller, binding)
        .await
        .unwrap();
    trace.ordered(op, record, outcome);
}

async fn legacy_grant(trace: &mut Campaign, node: &AuthorityNode, holder: &str, epoch: u64) {
    let operation = trace.begin(
        "legacy-grant",
        HistoryOperation::Grant {
            holder: holder.into(),
            expected_epoch: epoch,
        },
    );
    let result = submit_grant(&node.raft, grant(holder, epoch))
        .await
        .unwrap();
    let AuthorityApplyResult::Granted { epoch, holder, .. } = result else {
        panic!("{result:?}");
    };
    trace.finish(operation, HistoryOutcome::GrantCommitted { epoch, holder });
}

async fn install(trace: &mut Campaign, node: &AuthorityNode, token: u64) {
    let operation = trace.begin("install-fence", HistoryOperation::Fence { token });
    let ReplicatedApplyResult::FenceInstalled { highest, .. } =
        install_fence(&node.raft, fence(token)).await.unwrap()
    else {
        panic!("fence install failed");
    };
    trace.finish(operation, HistoryOutcome::FenceInstalled { highest });
}

async fn guarded(
    trace: &mut Campaign,
    id: &str,
    node: &AuthorityNode,
    command: GuardedEffectCommand,
) {
    let operation = trace.begin(id, history_effect(&command));
    let outcome = submit_guarded_effect(&node.raft, command).await.unwrap();
    trace.finish(operation, history_effect_outcome(&outcome));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decision_campaign_concurrent_and_legacy() {
    let dir = directory();
    std::fs::create_dir_all(&dir).unwrap();
    let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
    let record = bootstrap.record();
    let (policy, caller) = transfer_auth(record);
    let nodes = start_transfer_cluster(&dir, &bootstrap).await;
    let leader = &nodes[0];
    let mut trace = Campaign::new("A-concurrent", record, true, true);
    install(&mut trace, leader, 7).await;
    let a = proposal(record, &caller, "first", 0, Some(7));
    let b = proposal(record, &caller, "second", 0, Some(7));
    let ai = trace.transfer("competing-a", record, &a, false, true, PROPOSER);
    let bi = trace.transfer("competing-b", record, &b, false, true, PROPOSER);
    let (ar, br) = tokio::join!(
        leader.submit_transfer(&policy, &caller, a.clone()),
        leader.submit_transfer(&policy, &caller, b.clone())
    );
    let (ar, br) = (ar.unwrap(), br.unwrap());
    let winner = match (&ar, &br) {
        (
            AuthorityTransferResult::Committed(_),
            AuthorityTransferResult::Rejected(DecisionError::Stale),
        ) => a,
        (
            AuthorityTransferResult::Rejected(DecisionError::Stale),
            AuthorityTransferResult::Committed(_),
        ) => b,
        other => panic!("competing outcomes: {other:?}"),
    };
    trace.ordered(ai, record, ar);
    trace.ordered(bi, record, br);
    let c = trace.transfer("exact-retry-one", record, &winner, false, true, PROPOSER);
    let d = trace.transfer("exact-retry-two", record, &winner, false, true, PROPOSER);
    let (cr, dr) = tokio::join!(
        leader.submit_transfer(&policy, &caller, winner.clone()),
        leader.submit_transfer(&policy, &caller, winner.clone())
    );
    trace.ordered(c, record, cr.unwrap());
    trace.ordered(d, record, dr.unwrap());
    let mut adversarial = proposal(record, &caller, "adversarial", 1, Some(7));
    adversarial.intended_holder = "holder-a".into();
    put(
        &mut trace,
        "ineligible-target",
        leader,
        &policy,
        &caller,
        record,
        adversarial,
    )
    .await;
    let mut adversarial_advice = proposal(record, &caller, "wrong-advice", 1, Some(7));
    if let AdvisoryRecommendationV1::Ranked { ranked, .. } = &mut adversarial_advice.recommendation
    {
        *ranked = vec!["holder-a".into()];
    }
    put(
        &mut trace,
        "out-of-set-advice",
        leader,
        &policy,
        &caller,
        record,
        adversarial_advice,
    )
    .await;
    trace.image("generation-one-image", &leader.store, record);
    trace.check();

    let mut legacy = Campaign::new("B-legacy-race", record, true, true);
    legacy.next = trace.next;
    legacy.history.extend(trace.history[..3].iter().cloned());
    let racing = proposal(record, &caller, "against-fence", 1, Some(7));
    let transfer = legacy.transfer("pending-transfer", record, &racing, false, true, PROPOSER);
    let fence_op = legacy.begin("competing-fence", HistoryOperation::Fence { token: 8 });
    let (tr, fr) = tokio::join!(
        leader.submit_transfer(&policy, &caller, racing),
        install_fence(&leader.raft, fence(8))
    );
    let tr = tr.unwrap();
    let epoch = match tr {
        AuthorityTransferResult::Committed(_) => 2,
        AuthorityTransferResult::Rejected(DecisionError::Stale) => 1,
        ref other => panic!("{other:?}"),
    };
    legacy.ordered(transfer, record, tr);
    let ReplicatedApplyResult::FenceInstalled { highest, .. } = fr.unwrap() else {
        panic!("racing fence");
    };
    legacy.finish(fence_op, HistoryOutcome::FenceInstalled { highest });
    let stale = proposal(record, &caller, "against-admin", epoch, Some(8));
    let grant_op = legacy.begin(
        "concurrent-legacy-grant",
        HistoryOperation::Grant {
            holder: "admin".into(),
            expected_epoch: epoch,
        },
    );
    let retry = legacy.transfer(
        "historical-races-grant",
        record,
        &winner,
        false,
        true,
        PROPOSER,
    );
    let (grant_result, retry_result) = tokio::join!(
        submit_grant(&leader.raft, grant("admin", epoch)),
        leader.submit_transfer(&policy, &caller, winner)
    );
    let AuthorityApplyResult::Granted {
        epoch: result_epoch,
        holder,
        ..
    } = grant_result.unwrap()
    else {
        panic!("legacy grant");
    };
    legacy.finish(
        grant_op,
        HistoryOutcome::GrantCommitted {
            epoch: result_epoch,
            holder,
        },
    );
    legacy.ordered(retry, record, retry_result.unwrap());
    put(
        &mut legacy,
        "obsolete-after-grant",
        leader,
        &policy,
        &caller,
        record,
        stale,
    )
    .await;
    let guarded_effect = effect(
        "new-authority-effect",
        b"legacy-guarded",
        ReplicatedGuard::CurrentAuthority {
            holder: "admin".into(),
            epoch: result_epoch,
        },
    );
    guarded(&mut legacy, "guarded-with-admin", leader, guarded_effect).await;
    legacy.image("post-race-image", &leader.store, record);
    legacy.check();
    for node in nodes {
        node.shutdown().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn process_identity() -> RaftNodeIdentity {
    RaftNodeIdentity {
        stable_node_identity: "process-node-1".into(),
        node_incarnation: "campaign-provision".into(),
        raft_node_id: 1,
    }
}

async fn start_child_cluster(
    dir: &Path,
    bootstrap: &ValidatedDecisionBootstrap,
) -> (TestChild, String, String, Vec<AuthorityNode>) {
    let path = dir.join("child.json");
    AuthorityStore::open(&path)
        .unwrap()
        .initialize_node(
            &process_identity(),
            &cluster_identity(Some(bootstrap.record().fingerprint())),
            Some(bootstrap),
        )
        .unwrap();
    let (mut child, ready) = spawn_process_node(1, LOOPBACK_EPHEMERAL, &path).await;
    let peer_endpoint = ready.raft;
    let control = ready.control;
    let mut peers = Vec::new();
    for id in 2..=3 {
        let peer = AuthorityNode::start_inner(
            identity(id),
            "127.0.0.1:0".into(),
            dir.join(format!("peer-{id}.json")),
            Some(bootstrap),
            false,
        )
        .await
        .unwrap();
        peers.push(peer);
    }
    let endpoints = std::iter::once((1, peer_endpoint.clone()))
        .chain(
            peers
                .iter()
                .map(|peer| (peer.identity.raft_node_id, peer.endpoint.clone())),
        )
        .collect();
    let fingerprints = std::iter::once(bootstrap.record().fingerprint())
        .chain(
            peers
                .iter()
                .map(|peer| peer.store.decision_fingerprint().unwrap()),
        )
        .collect();
    bootstrap_process(
        &mut child,
        &control,
        ProcessControl::BootstrapConfigured {
            endpoints,
            fingerprints,
        },
    )
    .await;
    (child, peer_endpoint, control, peers)
}

fn durable_tail(node: &AuthorityNode) -> Option<LogId<u64>> {
    let store = node.store.state.lock().unwrap();
    store
        .logs
        .last_key_value()
        .map(|(_, entry)| entry.log_id)
        .or(store.purged)
}

async fn replace_child_leader(peers: &[AuthorityNode]) -> &AuthorityNode {
    for peer in peers {
        peer.raft.runtime_config().elect(true);
    }
    let elected = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            for peer in peers {
                let term = peer.raft.metrics().borrow().current_term;
                if let Some(applied) = peer.store.applied_log_id()
                    && applied.leader_id.term == term
                    && has_applied_ledger_quorum(peers, peer, applied)
                {
                    return peer;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "replacement election: voters={:?}",
            read_barrier_observation(peers)
        )
    });
    eprintln!(
        "transfer-election elected={} voters={:?}",
        elected.identity.raft_node_id,
        read_barrier_observation(peers)
    );
    elected
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decision_campaign_response_loss_and_leader_replacement() {
    let _process = process_harness_lock().lock().await;
    let dir = directory();
    std::fs::create_dir_all(&dir).unwrap();
    let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
    let record = bootstrap.record();
    let (policy, caller) = transfer_auth(record);
    let (mut child, endpoint, control, peers) = start_child_cluster(&dir, &bootstrap).await;
    let mut trace = Campaign::new("C-response-loss", record, true, true);
    let binding = proposal(record, &caller, "lost-reply", 0, None);
    let competing = proposal(record, &caller, "competing", 0, None);
    let lost = trace.transfer("response-lost", record, &binding, false, true, PROPOSER);
    let concurrent = trace.transfer(
        "concurrent-proposal",
        record,
        &competing,
        false,
        true,
        PROPOSER,
    );
    let mut first = TcpStream::connect(&control).await.unwrap();
    write_control(
        &mut first,
        &serde_json::to_vec(&ControlRequest {
            id: TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            command: ProcessControl::Transfer {
                binding: Box::new(binding.clone()),
                lose_response: true,
            },
        })
        .unwrap(),
    )
    .await
    .unwrap();
    let (closed, other) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(3), read_control(&mut first)),
        process_control(
            &control,
            ProcessControl::Transfer {
                binding: Box::new(competing),
                lose_response: false
            }
        )
    );
    assert_eq!(
        closed.unwrap().unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
    let witness = std::fs::read_to_string(dir.join("child.delivery")).unwrap();
    let (request, index) = witness.trim().split_once(' ').unwrap();
    assert_eq!(request, binding.request_id);
    let witnessed_log_index: u64 = index.parse().unwrap();
    trace.witnessed_commit(lost);
    trace.fault(format!(
        "voter 1 pid {} suppressed committed reply at {}",
        child.id(),
        witness.trim()
    ));
    let ProcessControlReply::Transferred(Ok(result)) = other.unwrap() else {
        panic!("competing call response");
    };
    trace.ordered(concurrent, record, result);
    let read = trace.transfer(
        "found-before-election",
        record,
        &binding,
        true,
        true,
        PROPOSER,
    );
    let receipt = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match process_control(
                &control,
                ProcessControl::ReconcileTransfer(Box::new(binding.clone())),
            )
            .await
            .unwrap()
            {
                ProcessControlReply::TransferReconciled(TransferReconciliation::Unavailable) => {
                    tokio::task::yield_now().await
                }
                ProcessControlReply::TransferReconciled(
                    TransferReconciliation::HistoricalReceipt(receipt),
                ) => break receipt,
                other => panic!("expected historical receipt before election, got {other:?}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(receipt.applied_log_index, witnessed_log_index);
    trace.finish(
        read,
        HistoryOutcome::Decision(DecisionOutcome::Historical(Box::new(observe_receipt(
            record, &receipt,
        )))),
    );
    assert!(matches!(
        process_control(&control, ProcessControl::Shutdown)
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    assert!(child.exit().await.success());
    let leader = replace_child_leader(&peers).await;
    assert!(TcpStream::connect(endpoint).await.is_err());
    trace.fault(format!(
        "voter 1 offline, voter {} confirmed leader",
        leader.identity.raft_node_id
    ));
    trace
        .read(
            "found-after-election",
            leader,
            &policy,
            &caller,
            record,
            &binding,
            true,
        )
        .await;
    put(
        &mut trace,
        "retry",
        leader,
        &policy,
        &caller,
        record,
        binding.clone(),
    )
    .await;
    let mut changed = binding.clone();
    changed.observer = "different-observer".into();
    put(
        &mut trace,
        "changed-binding",
        leader,
        &policy,
        &caller,
        record,
        changed,
    )
    .await;
    trace.image("reconciled-image", &leader.store, record);
    trace.check();
    for node in peers {
        node.shutdown().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decision_campaign_correlated_process_crash_boundaries() {
    let _process = process_harness_lock().lock().await;
    for (phase, code, name) in [
        (TransferCrashPhase::DurableLog, 88, "D-durable-log"),
        (
            TransferCrashPhase::BeforeMachineReplacement,
            89,
            "D-before-machine",
        ),
        (TransferCrashPhase::DurableMachine, 90, "D-durable-machine"),
    ] {
        let dir = directory();
        std::fs::create_dir_all(&dir).unwrap();
        let evidence = dir.join("evidence.redb");
        let bootstrap = qualify_fixture(&evidence, "holder-b");
        let record = bootstrap.record();
        let (policy, caller) = transfer_auth(record);
        let (mut child, endpoint, control, mut peers) = start_child_cluster(&dir, &bootstrap).await;
        std::fs::remove_file(evidence).unwrap();
        let mut trace = Campaign::new(name, record, true, true);
        let binding = proposal(record, &caller, "crash-target", 1, None);
        let arm = format!("{}-{name}", child.id());
        let installed = process_control(
            &control,
            ProcessControl::ArmTransferCrash {
                arm_id: arm.clone(),
                binding: Box::new(binding.clone()),
                phase,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(installed, ProcessControlReply::CrashHookArmed { arm_id } if arm_id == arm)
        );
        trace.fault(format!("voter 1 arm acknowledged {arm}"));
        let operation = trace.begin(
            "non-target-grant",
            HistoryOperation::Grant {
                holder: "incumbent".into(),
                expected_epoch: 0,
            },
        );
        assert!(matches!(
            process_control(&control, ProcessControl::Grant(grant("incumbent", 0)))
                .await
                .unwrap(),
            ProcessControlReply::Apply(Ok(AuthorityApplyResult::Granted { epoch: 1, .. }))
        ));
        trace.finish(
            operation,
            HistoryOutcome::GrantCommitted {
                epoch: 1,
                holder: "incumbent".into(),
            },
        );
        assert!(!dir.join("child.crash-witness").exists());
        assert!(child.try_wait().unwrap().is_none());
        trace.fault("unrelated grant persisted and returned; arm still pending");
        // A stopped voter retains the immediately preceding committed grant.
        // The other survivor witnesses the transfer at the machine boundary.
        let stale_endpoint = if phase == TransferCrashPhase::DurableMachine {
            for peer in &peers {
                wait_for_authority(peer, 1, "incumbent").await;
            }
            let stale = peers.remove(0);
            let endpoint = stale.endpoint.clone();
            stale.shutdown().await;
            trace.fault("voter 2 stopped after applying the grant");
            Some(endpoint)
        } else {
            None
        };
        let uncertain = trace.transfer(
            "uncertain-transfer",
            record,
            &binding,
            false,
            true,
            PROPOSER,
        );
        let result = process_control(
            &control,
            ProcessControl::Transfer {
                binding: Box::new(binding.clone()),
                lose_response: false,
            },
        )
        .await;
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        assert_eq!(child.exit().await.code(), Some(code));
        let witness = std::fs::read_to_string(dir.join("child.crash-witness")).unwrap();
        assert!(witness.starts_with(&format!("{arm} {phase:?} ")));
        let index = witness
            .split_ascii_whitespace()
            .last()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        trace.fault(format!("{witness:?} child exited {code} without response"));
        let path = dir.join("child.json");
        let local = AuthorityStore::open(&path).unwrap();
        {
            let image = local.state.lock().unwrap();
            let entry = &image.logs[&index];
            assert!(
                matches!(&entry.payload, EntryPayload::Normal(ReplicatedCommand::AuthorityTransfer(command)) if command.binding == binding)
            );
            let was_applied = phase == TransferCrashPhase::DurableMachine;
            assert_eq!(
                image.machine.receipts.contains_key("receipt-1"),
                was_applied
            );
            assert_eq!(
                image.machine.authorities["resource-1"].epoch,
                1 + u64::from(was_applied)
            );
            assert_eq!(
                image.committed.is_some_and(|log| log.index >= index),
                phase != TransferCrashPhase::DurableLog
            );
            assert_eq!(
                image
                    .machine
                    .last_applied
                    .is_some_and(|log| log.index >= index),
                was_applied
            );
        }
        drop(local);
        if phase != TransferCrashPhase::DurableLog {
            trace.witnessed_commit(uncertain);
        }
        let mut expected = None;
        if let Some(stale_endpoint) = stale_endpoint {
            wait_for_authority(&peers[0], 2, "holder-b").await;
            let stale = AuthorityNode::start_inner(
                identity(2),
                stale_endpoint,
                dir.join("peer-2.json"),
                Some(&bootstrap),
                false,
            )
            .await
            .unwrap();
            let fresh = &peers[0];
            let stale_tail = durable_tail(&stale).unwrap();
            let fresh_tail = durable_tail(fresh).unwrap();
            assert!(stale_tail < fresh_tail);
            assert_eq!(fresh_tail.index, index);
            // The previous leader is already reaped. Wait out its existing
            // vote lease so the network vote reply exercises log freshness.
            tokio::time::sleep(Duration::from_millis(
                fresh.raft.config().election_timeout_max,
            ))
            .await;
            let prior_vote = fresh.raft.metrics().borrow().vote;
            let candidate = Vote::new(prior_vote.leader_id.term + 1, 2);
            let mut network = TcpNetwork {
                target: fresh.endpoint.clone(),
                decision_identity: Some(record.fingerprint()),
            };
            let denied = network
                .vote(
                    VoteRequest::new(candidate, Some(stale_tail)),
                    RPCOption::new(Duration::from_secs(2)),
                )
                .await
                .unwrap();
            assert!(!denied.vote_granted);
            assert_eq!(denied.last_log_id, Some(fresh_tail));
            assert_eq!(denied.vote, prior_vote);
            eprintln!(
                "transfer-election rejected={candidate} stale={stale_tail} fresh={fresh_tail} retained_vote={prior_vote}"
            );
            trace.fault(format!(
                "stale candidate {candidate} at {stale_tail} refused by voter 3 at {fresh_tail}"
            ));
            expected = Some(fresh.identity.raft_node_id);
            peers.insert(0, stale);
        }
        let leader = replace_child_leader(&peers).await;
        if let Some(expected) = expected {
            assert_eq!(leader.identity.raft_node_id, expected);
        }
        trace.fault(format!(
            "surviving majority elected voter {} without recovering prior leader",
            leader.identity.raft_node_id
        ));
        trace
            .read(
                "outcome-after-crash",
                leader,
                &policy,
                &caller,
                record,
                &binding,
                true,
            )
            .await;
        let recovered_epoch = match trace.history.last().unwrap().observed {
            HistoryOutcome::Decision(DecisionOutcome::Historical(_)) => 2,
            HistoryOutcome::Decision(DecisionOutcome::Absent)
                if phase == TransferCrashPhase::DurableLog =>
            {
                1
            }
            ref observation => panic!("unexpected recovered outcome {observation:?}"),
        };
        // Inspect the restarted voter only after its applied image catches up.
        let recovered = AuthorityNode::start(process_identity(), endpoint, path)
            .await
            .unwrap();
        recovered.raft.runtime_config().elect(false);
        wait_for_authority(
            &recovered,
            recovered_epoch,
            if recovered_epoch == 2 {
                "holder-b"
            } else {
                "incumbent"
            },
        )
        .await;
        trace.fault(format!("validated restart reached epoch {recovered_epoch}"));
        trace.image("restart-image", &recovered.store, record);
        if recovered_epoch == 2 {
            put(
                &mut trace,
                "historical-retry",
                leader,
                &policy,
                &caller,
                record,
                binding,
            )
            .await;
        }
        trace.check();
        recovered.shutdown().await;
        for node in peers {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decision_campaign_quarantine_and_persistent_corruption() {
    let dir = directory();
    std::fs::create_dir_all(&dir).unwrap();
    let evidence = dir.join("evidence.redb");
    let bootstrap = qualify_fixture(&evidence, "holder-b");
    let record = bootstrap.record();
    let (policy, caller) = transfer_auth(record);
    let mut nodes = start_transfer_cluster(&dir, &bootstrap).await;
    let mut trace = Campaign::new("E-quarantine-corruption", record, true, true);
    let first = proposal(record, &caller, "before-corruption", 0, None);
    put(
        &mut trace,
        "first",
        &nodes[0],
        &policy,
        &caller,
        record,
        first.clone(),
    )
    .await;
    for node in &nodes {
        wait_for_authority(node, 1, "holder-b").await;
    }
    let prior = nodes.remove(0);
    let endpoint = prior.endpoint.clone();
    prior.shutdown().await;
    std::fs::remove_file(evidence).unwrap();
    let path = dir.join("transfer-1.json");
    let mut image: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    image["machine"]["receipts"] = serde_json::json!({});
    let malformed = serde_json::to_vec(&image).unwrap();
    std::fs::write(&path, &malformed).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            AuthorityNode::start(identity(1), endpoint.clone(), path.clone()).await,
            Err(AuthorityRuntimeError::InconsistentStore(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), malformed);
    }
    assert!(TcpStream::connect(&endpoint).await.is_err());
    trace.fault("voter 1 offline, semantically invalid image rejected twice without rewriting");
    let leader = replace_child_leader(&nodes).await;
    let follower_index =
        usize::from(nodes[0].identity.raft_node_id == leader.identity.raft_node_id);
    let follower = &nodes[follower_index];
    trace.fault(format!(
        "voter {} elected while voter 1 storage remains unusable",
        leader.identity.raft_node_id
    ));
    let second = proposal(record, &caller, "after-corruption", 1, None);
    put(
        &mut trace,
        "majority-progress",
        leader,
        &policy,
        &caller,
        record,
        second.clone(),
    )
    .await;
    wait_for_authority(follower, 2, "holder-b").await;
    trace
        .read(
            "historical-after-failover",
            leader,
            &policy,
            &caller,
            record,
            &first,
            true,
        )
        .await;
    assert!(
        AuthorityNode::start(identity(1), endpoint, path.clone())
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(path).unwrap(), malformed);
    follower
        .store
        .inject_persistence_fault(PersistenceFault::AfterRename);
    let pending = proposal(record, &caller, "minority-candidate", 2, None);
    let op = trace.transfer(
        "fault-trigger-attempt",
        record,
        &pending,
        false,
        true,
        PROPOSER,
    );
    let result = tokio::time::timeout(
        Duration::from_millis(650),
        leader.submit_transfer(&policy, &caller, pending.clone()),
    )
    .await;
    if let Ok(Ok(outcome)) = result {
        trace.ordered(op, record, outcome);
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while !follower.store.is_quarantined() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("post-rename fault fired on the only other live voter");
    trace.fault(format!(
        "voter {} quarantined after replacement; voter {} now lacks a healthy quorum",
        follower.identity.raft_node_id, leader.identity.raft_node_id
    ));
    trace
        .read(
            "quarantined-probe",
            follower,
            &policy,
            &caller,
            record,
            &first,
            false,
        )
        .await;
    trace
        .read(
            "minority-absence-probe",
            leader,
            &policy,
            &caller,
            record,
            &pending,
            false,
        )
        .await;
    let op = trace.transfer(
        "quarantined-submit",
        record,
        &pending,
        false,
        false,
        PROPOSER,
    );
    trace.ordered(
        op,
        record,
        follower
            .submit_transfer(&policy, &caller, pending.clone())
            .await
            .unwrap(),
    );
    let recovered_id = follower.identity.raft_node_id;
    let quarantined = nodes.remove(follower_index);
    let endpoint = quarantined.endpoint.clone();
    quarantined.shutdown().await;
    let recovered = AuthorityNode::start(
        identity(recovered_id),
        endpoint,
        dir.join(format!("transfer-{recovered_id}.json")),
    )
    .await
    .unwrap();
    recovered.raft.runtime_config().elect(false);
    trace.fault(format!(
        "voter {recovered_id} rejoined through a fresh actor and validated store"
    ));
    let leader = &nodes[0];
    trace
        .read(
            "quorum-resolves-in-flight",
            leader,
            &policy,
            &caller,
            record,
            &pending,
            true,
        )
        .await;
    let epoch = match trace.history.last().unwrap().observed {
        HistoryOutcome::Decision(DecisionOutcome::Historical(_)) => 3,
        HistoryOutcome::Decision(DecisionOutcome::Absent) => 2,
        ref result => panic!("missing authoritative resolution of quarantine attempt: {result:?}"),
    };
    let next = proposal(record, &caller, "after-quarantine", epoch, None);
    put(
        &mut trace,
        "first-after-quarantine",
        leader,
        &policy,
        &caller,
        record,
        next,
    )
    .await;
    let restored_epoch = match trace.history.last().unwrap().observed {
        HistoryOutcome::Decision(DecisionOutcome::Committed(_)) => epoch + 1,
        HistoryOutcome::Decision(DecisionOutcome::RejectedStale) if epoch == 2 => {
            // A read can precede commitment of the old, still unresolved
            // log entry. Observe its receipt before starting another request.
            trace
                .read(
                    "late-commit-reconciled",
                    leader,
                    &policy,
                    &caller,
                    record,
                    &pending,
                    true,
                )
                .await;
            assert!(matches!(
                trace.history.last().unwrap().observed,
                HistoryOutcome::Decision(DecisionOutcome::Historical(_))
            ));
            let fresh = proposal(record, &caller, "after-late-commit", 3, None);
            put(
                &mut trace,
                "progress-after-late-commit",
                leader,
                &policy,
                &caller,
                record,
                fresh,
            )
            .await;
            assert!(matches!(
                trace.history.last().unwrap().observed,
                HistoryOutcome::Decision(DecisionOutcome::Committed(_))
            ));
            4
        }
        ref result => panic!("healthy quorum did not transfer: {result:?}"),
    };
    wait_for_authority(&recovered, restored_epoch, "holder-b").await;
    trace.image("catch-up-image", &recovered.store, record);
    trace.check();
    recovered.shutdown().await;
    for node in nodes {
        node.shutdown().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decision_campaign_full_ledger_snapshot_and_suffix_recovery() {
    let dir = directory();
    std::fs::create_dir_all(&dir).unwrap();
    let bootstrap = qualify_fixture(&dir.join("evidence.redb"), "holder-b");
    let record = bootstrap.record();
    let (policy, caller) = transfer_auth(record);
    let mut nodes = start_transfer_cluster(&dir, &bootstrap).await;
    let mut compacted = Campaign::new("G-compacted-full-history", record, true, true);
    let first = proposal(record, &caller, "retained", 0, None);
    put(
        &mut compacted,
        "first",
        &nodes[0],
        &policy,
        &caller,
        record,
        first.clone(),
    )
    .await;
    for node in &nodes {
        wait_for_authority(node, 1, "holder-b").await;
    }
    let prior = nodes.remove(0);
    let endpoint = prior.endpoint.clone();
    let lagged_at = prior.store.applied_log_id().unwrap();
    prior.shutdown().await;
    let leader = replace_child_leader(&nodes).await;
    compacted.fault(format!(
        "voter 1 offline, voter {} elected",
        leader.identity.raft_node_id
    ));
    for index in 1..8 {
        let name = format!("guarded-{index}");
        let mut command = effect(
            &name,
            name.as_bytes(),
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-b".into(),
                epoch: 1,
            },
        );
        command.request_scope = first.request_scope.clone();
        guarded(&mut compacted, &name, leader, command).await;
    }
    let mut full = Campaign::new("F-full-shared-ledger", record, true, true);
    full.next = compacted.next;
    full.history.clone_from(&compacted.history);
    full.faults.clone_from(&compacted.faults);
    put(
        &mut full,
        "new-transfer-full",
        leader,
        &policy,
        &caller,
        record,
        proposal(record, &caller, "new-transfer", 1, None),
    )
    .await;
    guarded(
        &mut full,
        "new-effect-full",
        leader,
        effect("new-effect", b"new-effect", ReplicatedGuard::NoAuthority),
    )
    .await;
    let mut collision = effect(
        "retained",
        b"effect-at-transfer-key",
        ReplicatedGuard::NoAuthority,
    );
    collision.request_scope = first.request_scope.clone();
    guarded(&mut full, "cross-operation-conflict", leader, collision).await;
    let mut changed = first.clone();
    changed.observer = "different-observer".into();
    put(
        &mut full,
        "changed-binding-conflict",
        leader,
        &policy,
        &caller,
        record,
        changed,
    )
    .await;
    full.check();

    let last = leader.store.applied_log_id().unwrap();
    leader.raft.trigger().snapshot().await.unwrap();
    let snapshot = tokio::time::timeout(Duration::from_secs(5), async {
        let mut metrics = leader.raft.metrics();
        loop {
            if let Some(snapshot) = metrics
                .borrow()
                .snapshot
                .filter(|log| log.index >= last.index)
            {
                break snapshot;
            }
            metrics.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(snapshot.index > lagged_at.index);
    // Keep an intact, independent observation of the actual leader snapshot.
    // The restarted member below must obtain it through Raft transport.
    let intact = leader.raft.get_snapshot().await.unwrap().unwrap();
    let intact_snapshot: PersistedSnapshot =
        serde_json::from_slice(intact.snapshot.bytes()).unwrap();
    let mut regressive: PersistedSnapshot =
        serde_json::from_slice(intact.snapshot.bytes()).unwrap();
    regressive
        .machine
        .requests
        .remove(&request_key(&first.request_scope, &first.request_id));
    regressive.machine.receipts.remove("receipt-1");
    // Renumber the remaining records to make the malformed snapshot pass
    // standalone validation, so installation must enforce retained history.
    for sequence in 2..=8 {
        let StoredReceipt::GuardedEffect(mut receipt) = regressive
            .machine
            .receipts
            .remove(&receipt_key(sequence))
            .unwrap()
        else {
            unreachable!()
        };
        receipt.commit_sequence -= 1;
        let key = receipt_key(sequence - 1);
        regressive
            .machine
            .requests
            .get_mut(&request_key(&receipt.request_scope, &receipt.request_id))
            .unwrap()
            .receipt_key = key.clone();
        regressive
            .machine
            .receipts
            .insert(key, StoredReceipt::GuardedEffect(receipt));
    }
    regressive.machine.commit_sequence = 7;
    AuthorityStore::validate_machine(&regressive.machine).unwrap();
    let local = (*leader.store).clone();
    let bytes = serde_json::to_vec(&regressive).unwrap();
    let incoming = Box::new(BoundedSnapshot::from_bytes(bytes).unwrap());
    let error = openraft::storage::RaftStateMachine::install_snapshot(
        &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(local.clone()).1,
        &intact.meta,
        incoming,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("snapshot lost retained request history"),
        "{error:?}"
    );
    drop(local);
    compacted.fault("equal-position snapshot with valid standalone shape but missing retained transfer was rejected");
    let mut missing_effect: PersistedSnapshot =
        serde_json::from_slice(intact.snapshot.bytes()).unwrap();
    missing_effect
        .machine
        .requests
        .remove(&request_key(&first.request_scope, "guarded-7"))
        .unwrap();
    missing_effect.machine.receipts.remove("receipt-8").unwrap();
    missing_effect.machine.commit_sequence = 7;
    AuthorityStore::validate_machine(&missing_effect.machine).unwrap();
    let mut restarted_image = leader.store.state.lock().unwrap().clone();
    restarted_image.snapshot = Some(intact_snapshot);
    restarted_image.machine = missing_effect.machine.clone();
    let bad_restart = dir.join("regressive-mixed-ledger.json");
    std::fs::write(&bad_restart, serde_json::to_vec(&restarted_image).unwrap()).unwrap();
    assert!(matches!(
        AuthorityStore::open(&bad_restart),
        Err(AuthorityRuntimeError::InconsistentStore(message)) if message.contains("retained history")
    ));
    let incoming = Box::new(
        BoundedSnapshot::from_bytes(serde_json::to_vec(&missing_effect).unwrap()).unwrap(),
    );
    let local = (*leader.store).clone();
    let error = openraft::storage::RaftStateMachine::install_snapshot(
        &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(local.clone()).1,
        &intact.meta,
        incoming,
    )
    .await
    .expect_err("configured snapshot must preserve the shared guarded-effect history");
    assert!(error.to_string().contains("snapshot lost retained"));
    drop(local);
    compacted.fault("equal-position snapshot dropping a retained guarded effect was rejected");
    leader
        .raft
        .trigger()
        .purge_log(snapshot.index)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while leader
            .store
            .purged_log_id()
            .is_none_or(|log| log.index < snapshot.index)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    compacted.fault(format!("leader durably purged through {}", snapshot.index));
    legacy_grant(&mut compacted, leader, "after-snapshot", 1).await;
    let path = dir.join("transfer-1.json");
    let recovered = AuthorityNode::start(identity(1), endpoint.clone(), path.clone())
        .await
        .unwrap();
    recovered.raft.runtime_config().elect(false);
    wait_for_authority(&recovered, 2, "after-snapshot").await;
    assert!(recovered.store.snapshot_installation_count() > 0);
    assert!(recovered.store.purged_log_id().unwrap().index >= snapshot.index);
    compacted.fault("voter 1 installed remote image and applied legacy grant suffix");
    recovered.shutdown().await;
    let reopened = AuthorityNode::start(identity(1), endpoint, path)
        .await
        .unwrap();
    reopened.raft.runtime_config().elect(false);
    compacted.image("reopened-image", &reopened.store, record);
    put(
        &mut compacted,
        "retry-full-after-recovery",
        leader,
        &policy,
        &caller,
        record,
        first.clone(),
    )
    .await;
    compacted
        .read(
            "historical-authoritative",
            leader,
            &policy,
            &caller,
            record,
            &first,
            true,
        )
        .await;
    compacted.check();
    reopened.shutdown().await;
    for node in nodes {
        node.shutdown().await;
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decision_campaign_disclosure_permissions_after_failover() {
    for (name, submit, disclose) in [
        ("H-submit-only", true, false),
        ("H-disclose-only", false, true),
        ("H-full-permissions", true, true),
    ] {
        let dir = directory();
        std::fs::create_dir_all(&dir).unwrap();
        let bootstrap = qualify_fixture_with_permissions(
            &dir.join("evidence.redb"),
            "holder-b",
            submit,
            disclose,
        );
        let record = bootstrap.record();
        let (policy, caller) = transfer_auth(record);
        let mut trace = Campaign::new(name, record, submit, disclose);
        let mut nodes = start_transfer_cluster(&dir, &bootstrap).await;
        // A disclosure-only input must have valid structure, and is never
        // produced by the authorized proposal preparation function.
        let permissive = qualify_fixture(&dir.join("shape.redb"), "holder-b");
        let mut binding = proposal(permissive.record(), &caller, "owned", 0, None);
        binding.configuration_fingerprint = record.fingerprint();
        if let AdvisoryRecommendationV1::Ranked { evaluated_at, .. } = &mut binding.recommendation {
            evaluated_at.configuration_fingerprint = record.fingerprint();
        }
        put(
            &mut trace,
            "initial",
            &nodes[0],
            &policy,
            &caller,
            record,
            binding.clone(),
        )
        .await;
        if submit {
            for node in &nodes {
                wait_for_authority(node, 1, "holder-b").await;
            }
        }
        nodes.remove(0).shutdown().await;
        let leader = replace_child_leader(&nodes).await;
        trace.fault(format!(
            "voter {} elected with previous leader offline",
            leader.identity.raft_node_id
        ));
        let impostor =
            TrustedCallerContext::from_verified_transport(ConsumerIdentity("impostor".into()))
                .unwrap();
        trace
            .read(
                "wrong-owner",
                leader,
                &policy,
                &impostor,
                record,
                &binding,
                true,
            )
            .await;
        let mut wrong_scope = binding.clone();
        wrong_scope.proposer_domain = "other-domain".into();
        trace
            .read(
                "wrong-scope",
                leader,
                &policy,
                &caller,
                record,
                &wrong_scope,
                true,
            )
            .await;
        trace
            .read("own-read", leader, &policy, &caller, record, &binding, true)
            .await;
        if submit {
            put(
                &mut trace,
                "retained-retry",
                leader,
                &policy,
                &caller,
                record,
                binding.clone(),
            )
            .await;
        }
        trace.image("post-election-image", &leader.store, record);
        trace.check();
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
