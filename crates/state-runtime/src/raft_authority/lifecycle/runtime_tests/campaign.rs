use super::*;
use crate::history_conformance::lifecycle::live::{Event, Input, Output, Recorder};

pub(in crate::raft_authority) fn capture(result: ResultKind) -> Output {
    match result {
        ResultKind::Committed(ref receipt) | ResultKind::Historical(ref receipt) => {
            let r = observe_receipt(receipt);
            Output::Receipt {
                historical: matches!(result, ResultKind::Historical(_)),
                generation: r.generation,
                slot: r.slot,
                lifetime: r.lifetime,
                position: (r.term, r.leader, r.index),
                value: r.value,
                epoch: r.epoch,
            }
        }
        ResultKind::Status(s) => Output::Status(s.generation, s.sealed, s.retired),
        ResultKind::Acknowledged => Output::Acknowledged,
        ResultKind::OpenAbsent => Output::OpenAbsent,
        ResultKind::SealedUnapplied => Output::Sealed,
        ResultKind::Retired => Output::Retired,
        ResultKind::ClosedGeneration => Output::Closed,
        ResultKind::OutsideWindow => Output::Outside,
        ResultKind::Conflict => Output::Conflict,
        ResultKind::Unavailable => Output::Unavailable,
        other => panic!("unexpected observed result: {other:?}"),
    }
}

struct Driver<'a> {
    node: &'a AuthorityNode,
    policy: &'a ConsumerAuthorizationPolicy,
    caller: &'a TrustedCallerContext,
    ticks: &'a AtomicU64,
}

impl Driver<'_> {
    fn tick(&self) -> u64 {
        self.ticks.fetch_add(1, Ordering::Relaxed)
    }

    async fn ordered(&self, action: Action, input: Input) -> (Event, ResultKind) {
        let invoke = self.tick();
        let (log, result) = self
            .node
            .order_lifecycle_observed(self.policy, self.caller, action)
            .await
            .unwrap();
        let completion = self.tick();
        let event = Event {
            id: invoke,
            invoke,
            end: Some(completion),
            applied_by: None,
            position: Some(position(log.expect("actual Raft applied position"))),
            barrier: false,
            input,
            output: capture(result.clone()),
        };
        (event, result)
    }

    async fn order(&self, recorder: &mut Recorder, action: Action, input: Input) -> ResultKind {
        let (event, result) = self.ordered(action, input).await;
        recorder.observe(event);
        result
    }

    async fn wait_for_quorum_sample(&self) {
        let node = self.node;
        let expected = node.identity.raft_node_id;
        let target = node.store.applied_log_id();
        let mut metrics = node.raft.metrics();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let ready = {
                    let sample = metrics.borrow_and_update();
                    sample.current_leader == Some(expected)
                        && sample.state == openraft::ServerState::Leader
                        && sample.millis_since_quorum_ack.is_some_and(|age| age <= 50)
                        && sample.last_applied >= target
                };
                if ready {
                    break;
                }
                metrics.changed().await.unwrap();
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "fixture quorum readiness: {} target={target:?}",
                *metrics.borrow()
            )
        });
    }

    async fn barrier(&self, recorder: &mut Recorder) {
        self.wait_for_quorum_sample().await;
        let node = self.node;
        let metrics = node.raft.metrics();
        let target = node.store.applied_log_id();
        let invoke = self.tick();
        let (barrier, status) = self
            .node
            .lifecycle_read_observed(self.policy, self.caller, None)
            .await;
        let end = self.tick();
        assert!(
            matches!(status, ResultKind::Status(_)),
            "authoritative seam: {status:?} role={} target={target:?}",
            *metrics.borrow()
        );
        recorder.observe(Event {
            id: invoke,
            invoke,
            end: Some(end),
            applied_by: None,
            position: None,
            barrier,
            input: Input::Status,
            output: capture(status),
        });
        recorder.seal_segment();
    }

    async fn read(
        &self,
        recorder: &mut Recorder,
        key: &RequestKey,
        intent: &Intent,
        bind: Input,
    ) -> ResultKind {
        let invoke = self.tick();
        let (barrier, result) = self
            .node
            .lifecycle_read_observed(self.policy, self.caller, Some((key, intent)))
            .await;
        let end = self.tick();
        recorder.observe(Event {
            id: invoke,
            invoke,
            end: Some(end),
            applied_by: None,
            position: None,
            barrier,
            input: Input::Reconcile(Box::new(bind)),
            output: capture(result.clone()),
        });
        result
    }
}

use crate::raft_authority::peer_trust::tests::SecureFixture;

struct Group {
    secure: Option<SecureFixture>,
    directory: TestDirectory,
    bootstrap: ValidatedDecisionBootstrap,
    registration: Registration,
    nodes: Vec<AuthorityNode>,
}

impl Group {
    async fn start() -> Self {
        Self::start_with(ALL_PERMISSIONS).await
    }

    async fn start_with(permissions: u16) -> Self {
        Self::start_mode(permissions, false).await
    }

    async fn start_mode(permissions: u16, secure: bool) -> Self {
        let directory = TestDirectory::new();
        let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
        let mut registration = registration(&bootstrap);
        registration.permissions = permissions;
        let mut nodes = Vec::new();
        let secure = if secure {
            let (provision, reservations) = SecureFixture::reserve(
                registration.peer_identity(bootstrap.record().fingerprint()),
            )
            .await;
            for (index, socket) in reservations.into_iter().enumerate() {
                let id = (index + 1) as u64;
                drop(socket);
                nodes.push(
                    provision
                        .start(
                            id,
                            directory.path().join(format!("node-{id}.json")),
                            Some(&bootstrap),
                            Some(&registration),
                            id == 1,
                        )
                        .await,
                );
            }
            nodes[0].initialize_secure().await.unwrap();
            wait_for_leader(&nodes[0].raft, 1).await.unwrap();
            until(|| {
                nodes[0]
                    .store
                    .applied_log_id()
                    .is_some_and(|id| id.index >= 1)
            })
            .await;
            Some(provision)
        } else {
            for id in 1..=3 {
                nodes.push(
                    AuthorityNode::start_versioned(
                        identity(id),
                        "127.0.0.1:0".into(),
                        directory.path().join(format!("node-{id}.json")),
                        Some(&bootstrap),
                        Some(&registration),
                        id == 1,
                    )
                    .await
                    .unwrap(),
                );
            }
            bootstrap_static_group(&nodes).await.unwrap();
            None
        };
        Self {
            secure,
            directory,
            bootstrap,
            registration,
            nodes,
        }
    }

    async fn reopen(&self, id: u64, endpoint: String) -> AuthorityNode {
        let path = self.directory.path().join(format!("node-{id}.json"));
        if let Some(provision) = &self.secure {
            provision.start(id, path, None, None, false).await
        } else {
            AuthorityNode::start_versioned(identity(id), endpoint, path, None, None, false)
                .await
                .unwrap()
        }
    }

    async fn finish(self) {
        for node in self.nodes {
            node.shutdown().await;
        }
    }
}

fn submit(key: &RequestKey, intent: &Intent) -> Action {
    Action::Submit {
        key: key.clone(),
        intent: intent.clone(),
    }
}

fn drain_ack(receipt: &Receipt, input: Input) -> Input {
    Input::Ack {
        submit: Box::new(input),
        lifetime: receipt.reference.sequence,
        position: position(receipt.reference.applied),
    }
}

#[derive(Default, Debug, serde::Serialize)]
struct Sizes {
    pairs: usize,
    binding: usize,
    semantic_receipt: usize,
    encoded_receipt: usize,
    metadata: usize,
    machine: usize,
    snapshot: usize,
    log: usize,
    store: u64,
    #[cfg(unix)]
    allocated: u64,
}

impl Sizes {
    fn sample(&mut self, node: &AuthorityNode) {
        let state = node.store.state.lock().unwrap();
        self.pairs = self.pairs.max(state.machine.lifecycle_pairs.len());
        assert!(state.machine.lifecycle_pairs.len() <= D1C_REQUEST_CAPACITY);
        self.metadata = self
            .metadata
            .max(encoded_size(state.machine.lifecycle.as_ref().unwrap()).unwrap());
        self.machine = self.machine.max(encoded_size(&state.machine).unwrap());
        self.snapshot = self
            .snapshot
            .max(state.snapshot.as_ref().and_then(encoded_size).unwrap_or(0));
        self.log = self.log.max(encoded_size(&state.logs).unwrap());
        for pair in &state.machine.lifecycle_pairs {
            self.binding = self
                .binding
                .max(pair.receipt.intent.canonical().unwrap().len());
            let encoded = encoded_size(&pair.receipt).unwrap();
            self.encoded_receipt = self.encoded_receipt.max(encoded);
            let semantic = match &pair.receipt.intent {
                Intent::Effect(command) => {
                    encoded - encoded_octets_size(&command.binding) + command.binding.len()
                }
                Intent::Transfer(_) => encoded,
            };
            self.semantic_receipt = self.semantic_receipt.max(semantic);
        }
        let metadata = std::fs::metadata(node.store.path.as_ref()).unwrap();
        self.store = self.store.max(metadata.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.allocated = self.allocated.max(metadata.blocks() * 512);
        }
    }
}

pub(in crate::raft_authority) fn assert_linked(
    recorder: Recorder,
    node: &AuthorityNode,
) -> serde_json::Value {
    let state = node.store.state.lock().unwrap();
    let image = &state.machine;
    assert!(validate_machine(image));
    let metadata = image.lifecycle.as_ref().unwrap();
    let resource = &metadata.registration.resource;
    let authority = image.authorities.get(resource);
    let holder = authority.map_or(0, |row| {
        assert_eq!(row.holder, "holder-b");
        9
    });
    recorder.finish(
        image.resources.get(resource).copied().unwrap_or_default(),
        holder,
        authority.map_or(0, |row| row.epoch),
        image.fences.get(resource).copied().unwrap_or_default(),
        [
            metadata.generation,
            metadata.sealed,
            metadata.retired,
            image.commit_sequence,
            metadata.retired_successes,
        ],
        &image
            .lifecycle_pairs
            .iter()
            .map(|p| {
                let key = &p.receipt.reference.key;
                (key.generation, key.sequence)
            })
            .collect::<Vec<_>>(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_live_128_successes_have_one_linked_witness() {
    sustained_lifecycle(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_sustained_live_128_successes_have_one_linked_witness() {
    sustained_lifecycle(true).await;
}

async fn sustained_lifecycle(secure: bool) {
    let mut group = Group::start_mode(ALL_PERMISSIONS, secure).await;
    let (policy, caller) = auth(&group.registration);
    let ticks = AtomicU64::new(1);
    let mut recorder = Recorder::new();
    let mut distinct = BTreeSet::new();
    let mut sizes = Sizes::default();
    let mut epoch = 0;
    let mut former = None;
    let mut measurements = Vec::new();
    for window in 0..16 {
        if secure {
            crate::raft_authority::peer_trust::rpc_phase(if former.is_some() { 2 } else { 1 });
        }
        let generation = 1 + window / 8;
        let base = (window % 8) * 8;
        let lead = &group.nodes[0];
        let driver = Driver {
            node: lead,
            policy: &policy,
            caller: &caller,
            ticks: &ticks,
        };
        let mut receipts = BTreeMap::new();
        for offset in [2, 1, 4, 3, 6, 5, 8, 7] {
            let slot = base + offset;
            let key = key(&group.registration, generation, slot);
            let (intent, input) = if offset == 1 {
                let binding = transfer(&group.bootstrap, &caller, &key, epoch);
                let input = Input::Transfer {
                    generation,
                    slot,
                    epoch,
                };
                epoch += 1;
                (binding, input)
            } else {
                (
                    effect(&group.registration, &key, 1),
                    Input::Effect {
                        generation,
                        slot,
                        delta: 1,
                    },
                )
            };
            let r = commit(
                driver
                    .order(&mut recorder, submit(&key, &intent), input.clone())
                    .await,
            );
            assert!(distinct.insert((generation, slot)));
            assert_eq!(r.reference.sequence, distinct.len() as u64);
            receipts.insert(slot, (key, intent, input, r));
            sizes.sample(lead);
        }
        let (retired_key, retired_intent, retired_input, r) = &receipts[&(base + 1)];
        assert_eq!(
            driver
                .order(
                    &mut recorder,
                    submit(retired_key, retired_intent),
                    retired_input.clone()
                )
                .await,
            ResultKind::Historical(Box::new(r.clone()))
        );
        driver.barrier(&mut recorder).await;
        for through in [base + 4, base + 8] {
            let first = through - 3;
            driver
                .order(
                    &mut recorder,
                    Action::Seal {
                        generation,
                        through,
                    },
                    Input::Seal(generation, through),
                )
                .await;
            for slot in first..=through {
                let (_, _, input, receipt) = &receipts[&slot];
                assert_eq!(
                    driver
                        .order(
                            &mut recorder,
                            receipt.ack().unwrap(),
                            drain_ack(receipt, input.clone())
                        )
                        .await,
                    ResultKind::Acknowledged
                );
            }
            driver
                .order(
                    &mut recorder,
                    Action::Retire {
                        generation,
                        through,
                    },
                    Input::Retire(generation, through),
                )
                .await;
            assert_eq!(
                driver
                    .order(
                        &mut recorder,
                        submit(retired_key, retired_intent),
                        retired_input.clone()
                    )
                    .await,
                ResultKind::Retired
            );
            sizes.sample(lead);
            driver.barrier(&mut recorder).await;
        }
        if window == 7 {
            driver
                .order(
                    &mut recorder,
                    Action::Advance { generation },
                    Input::Advance(generation),
                )
                .await;
            assert_eq!(
                driver
                    .order(
                        &mut recorder,
                        submit(retired_key, retired_intent),
                        retired_input.clone()
                    )
                    .await,
                ResultKind::ClosedGeneration
            );
            driver.barrier(&mut recorder).await;
            let applied = lead.store.applied_log_id().unwrap().index;
            for node in &group.nodes {
                until(|| {
                    node.store
                        .applied_log_id()
                        .is_some_and(|id| id.index >= applied)
                })
                .await;
            }
            if secure {
                crate::raft_authority::peer_trust::rpc_phase(2);
            }
            let old = group.nodes.remove(0);
            let address = old.endpoint.clone();
            old.shutdown().await;
            former = Some(address);
            std::fs::remove_file(group.directory.path().join("evidence.redb")).unwrap();
            group.nodes[0].raft.runtime_config().elect(true);
            wait_for_leader(&group.nodes[0].raft, 2).await.unwrap();
            continue;
        }
        if window == 11 {
            if secure {
                crate::raft_authority::peer_trust::rpc_phase(3);
            }
            let mut before = Sizes::default();
            before.sample(lead);
            let target = lead.store.applied_log_id().unwrap().index;
            lead.raft.trigger().snapshot().await.unwrap();
            until(|| {
                lead.raft
                    .metrics()
                    .borrow()
                    .snapshot
                    .is_some_and(|id| id.index >= target)
            })
            .await;
            lead.raft.trigger().purge_log(target).await.unwrap();
            until(|| {
                lead.store
                    .purged_log_id()
                    .is_some_and(|id| id.index >= target)
            })
            .await;
            let mut after = Sizes::default();
            after.sample(lead);
            sizes.sample(lead);
            measurements.push(serde_json::json!({"cut":"purge", "before":before,"after":after}));
            let restarted = group.reopen(1, former.take().unwrap()).await;
            until(|| restarted.store.snapshot_installation_count() > 0).await;
            group.nodes.push(restarted);
        }
    }
    assert_eq!(distinct.len(), 128);
    assert_eq!(sizes.pairs, 8);
    assert_eq!(epoch, 16);
    let mut evidence = assert_linked(recorder, &group.nodes[0]);
    evidence["measurements"] = serde_json::json!({"peaks":sizes,"cuts":measurements});
    evidence["successes"] = 128.into();
    eprintln!(
        "sustained lifecycle segments={} branches={} measurements={}",
        evidence["segments"], evidence["branches"], evidence["measurements"]
    );
    let output = if secure {
        "TRINCARO_TEST_SECURE_SUSTAINED_OUT"
    } else {
        "TRINCARO_TEST_LIFECYCLE_EVIDENCE_OUT"
    };
    if let Some(path) = std::env::var_os(output) {
        std::fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap()).unwrap();
    }
    if secure {
        crate::raft_authority::peer_trust::rpc_phase(4);
    }
    group.finish().await;
    if secure {
        read_barrier_trace::flush("secure-sustained");
        crate::raft_authority::peer_trust::report_rpc_campaign();
    }
}

#[test]
fn typed_intent_reconstruction_matches_independent_vectors() {
    let directory = TestDirectory::new();
    let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
    let registration = registration(&bootstrap);
    let key = key(&registration, 1, 2);
    let effect = effect(&registration, &key, 1);
    let transfer = Intent::Transfer(Box::new(
        crate::authority_decision::tests::independent_transfer_vector_fixture(),
    ));
    let hex =
        include_str!("../../../../../../docs/verification/evidence/r4id1f1-effect-binding-v1.hex")
            .trim();
    let (octets, tail) = hex.as_bytes().as_chunks::<2>();
    assert!(tail.is_empty());
    let effect_vector = octets
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let mut malformed = serde_json::to_value(&effect).unwrap();
    malformed["Effect"]["unbound"] = serde_json::json!(true);
    assert!(serde_json::from_value::<Intent>(malformed).is_err());
    let mut malformed = serde_json::to_value(&effect).unwrap();
    malformed["Effect"]["guard"] = serde_json::json!({"MonotonicFence":{"token":1,"unbound":true}});
    assert!(serde_json::from_value::<Intent>(malformed).is_err());
    for (intent, vector) in [
        (effect, effect_vector),
        (
            transfer,
            crate::authority_decision_oracle::abstaining_binding_vector(),
        ),
    ] {
        let serialized = serde_json::to_vec(&intent).unwrap();
        assert_eq!(encode_json(&intent).unwrap(), serialized);
        if let Intent::Effect(command) = &intent {
            let mut array_json = b"{\"Effect\":".to_vec();
            array_json.extend(serde_json::to_vec(command).unwrap());
            array_json.push(b'}');
            assert_eq!(serialized, array_json);
        }
        let recovered: Intent = serde_json::from_slice(&serialized).unwrap();
        assert_eq!(recovered.canonical().unwrap(), vector);
        assert_eq!(intent, recovered);
        let mut changed = recovered;
        match &mut changed {
            Intent::Effect(command) => command.expected_value = Some(0),
            Intent::Transfer(binding) => binding.expected_fence = None,
        }
        assert_ne!(changed.canonical().unwrap(), vector);
        let mut trailing = serialized;
        trailing.extend_from_slice(b"{}");
        assert!(serde_json::from_slice::<Intent>(&trailing).is_err());
    }
}

#[test]
fn lifecycle_snapshot_relation_rejects_regressive_identity_and_ack() {
    let directory = TestDirectory::new();
    let bootstrap = qualify_fixture(&directory.path().join("evidence.redb"), "holder-b");
    let reg = registration(&bootstrap);
    let mut image = PersistedAuthorityMachine {
        decision_configuration: Some(bootstrap.record().clone()),
        lifecycle: Some(Metadata::new(reg.clone())),
        ..Default::default()
    };
    let first = key(&reg, 1, 1);
    let first_intent = effect(&reg, &first, 1);
    let receipt = commit(issue(&mut image, &reg, submit(&first, &first_intent)));
    issue(
        &mut image,
        &reg,
        Action::Seal {
            generation: 1,
            through: 2,
        },
    );
    let sealed = image.clone();
    issue(&mut image, &reg, receipt.ack().unwrap());
    let previous = image.clone();
    issue(
        &mut image,
        &reg,
        Action::Retire {
            generation: 1,
            through: 2,
        },
    );
    issue(&mut image, &reg, Action::Advance { generation: 1 });
    assert!(preserves(&previous, &image));
    let mut wrong_log = previous.clone();
    wrong_log.last_applied.as_mut().unwrap().leader_id = openraft::CommittedLeaderId::new(1, 2);
    assert!(!preserves(&previous, &wrong_log));
    assert!(!preserves(&image, &previous));
    let mut ack_regressed = previous.clone();
    ack_regressed.last_applied = Some(log(4));
    ack_regressed.lifecycle_pairs[0].acknowledged = false;
    assert!(!preserves(&previous, &ack_regressed));
    let mut revive = sealed.clone();
    let second = key(&reg, 1, 2);
    revive.lifecycle.as_mut().unwrap().sealed = 0;
    commit(issue(
        &mut revive,
        &reg,
        submit(&second, &effect(&reg, &second, 2)),
    ));
    revive.lifecycle.as_mut().unwrap().sealed = 2;
    assert!(validate_machine(&revive));
    assert!(!preserves(&sealed, &revive));
    let mut missing = previous.clone();
    missing.last_applied = Some(log(4));
    missing.lifecycle_pairs.clear();
    missing.lifecycle.as_mut().unwrap().retired_successes = 1;
    assert!(!preserves(&previous, &missing));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_closure_retirement_and_retry_have_a_legal_witness() {
    concurrent_closure_retirement_and_retry(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_concurrent_closure_retirement_and_retry_have_a_legal_witness() {
    concurrent_closure_retirement_and_retry(true).await;
}

async fn concurrent_closure_retirement_and_retry(secure: bool) {
    let group = Group::start_mode(ALL_PERMISSIONS, secure).await;
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let ticks = AtomicU64::new(1);
    let driver = Driver {
        node: &group.nodes[0],
        policy: &policy,
        caller: &caller,
        ticks: &ticks,
    };
    let mut recorder = Recorder::new();
    let first = key(reg, 1, 1);
    let second = key(reg, 1, 2);
    let effect_intent = effect(reg, &first, 1);
    let effect_input = Input::Effect {
        generation: 1,
        slot: 1,
        delta: 1,
    };
    let transfer_intent = transfer(&group.bootstrap, &caller, &second, 0);
    let transfer_input = Input::Transfer {
        generation: 1,
        slot: 2,
        epoch: 0,
    };
    // Pending caller intent has not submitted to Raft yet, so open absence
    // is legal and does not affect the later ordered mutation.
    let delayed_invoke = driver.tick();
    assert_eq!(
        driver
            .read(&mut recorder, &first, &effect_intent, effect_input.clone())
            .await,
        ResultKind::OpenAbsent
    );
    let (mut arrived, result) = driver
        .ordered(submit(&first, &effect_intent), effect_input.clone())
        .await;
    arrived.id = delayed_invoke;
    arrived.invoke = delayed_invoke;
    recorder.observe(arrived);
    let receipt = commit(result);
    driver
        .order(
            &mut recorder,
            Action::Seal {
                generation: 1,
                through: 2,
            },
            Input::Seal(1, 2),
        )
        .await;
    assert_eq!(
        driver
            .order(
                &mut recorder,
                submit(&second, &transfer_intent),
                transfer_input.clone()
            )
            .await,
        ResultKind::SealedUnapplied
    );
    assert_eq!(
        driver
            .read(&mut recorder, &second, &transfer_intent, transfer_input)
            .await,
        ResultKind::SealedUnapplied
    );
    assert_eq!(
        driver
            .order(
                &mut recorder,
                submit(&first, &effect_intent),
                effect_input.clone()
            )
            .await,
        ResultKind::Historical(Box::new(receipt.clone()))
    );
    assert_eq!(
        driver
            .order(
                &mut recorder,
                Action::Retire {
                    generation: 1,
                    through: 2
                },
                Input::Retire(1, 2)
            )
            .await,
        ResultKind::Status(Status {
            generation: 1,
            sealed: 2,
            retired: 0
        })
    );
    driver.barrier(&mut recorder).await;
    let changed = effect(reg, &first, 2);
    let (ack, retry) = tokio::join!(
        driver.ordered(
            receipt.ack().unwrap(),
            drain_ack(&receipt, effect_input.clone())
        ),
        driver.ordered(
            submit(&first, &changed),
            Input::Effect {
                generation: 1,
                slot: 1,
                delta: 2
            }
        ),
    );
    let mut overlapping = [ack.0, retry.0];
    overlapping.sort_by_key(|event| event.position.unwrap().2);
    for event in overlapping {
        recorder.observe(event);
    }
    let (retire, retry) = tokio::join!(
        driver.ordered(
            Action::Retire {
                generation: 1,
                through: 2
            },
            Input::Retire(1, 2)
        ),
        driver.ordered(submit(&first, &effect_intent), effect_input.clone()),
    );
    let mut overlapping = [retire.0, retry.0];
    overlapping.sort_by_key(|event| event.position.unwrap().2);
    for event in overlapping {
        recorder.observe(event);
    }
    assert_eq!(
        driver
            .order(&mut recorder, submit(&first, &effect_intent), effect_input)
            .await,
        ResultKind::Retired
    );
    driver.barrier(&mut recorder).await;
    let evidence = assert_linked(recorder, driver.node);
    eprintln!(
        "closure/retirement segments={} branches={} witness={}",
        evidence["segments"], evidence["branches"], evidence["witness"]
    );
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_former_leader_does_not_block_reclamation() {
    let mut group = Group::start().await;
    let (policy, caller) = auth(&group.registration);
    let ticks = AtomicU64::new(1);
    let key = key(&group.registration, 1, 1);
    let intent = effect(&group.registration, &key, 1);
    let first = &group.nodes[0];
    let r = commit(
        first
            .order_lifecycle(&policy, &caller, submit(&key, &intent))
            .await
            .unwrap(),
    );
    for node in &group.nodes {
        until(|| {
            node.store
                .applied_log_id()
                .is_some_and(|id| id.index >= r.reference.applied.index)
        })
        .await;
    }
    let old = group.nodes.remove(0);
    let address = old.endpoint.clone();
    old.shutdown().await;
    let path = group.directory.path().join("node-1.json");
    let mut disk: PersistedRaftStore =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    disk.machine.commit_sequence += 1;
    let invalid = serde_json::to_vec(&disk).unwrap();
    std::fs::write(&path, &invalid).unwrap();
    std::fs::remove_file(group.directory.path().join("evidence.redb")).unwrap();
    for _ in 0..3 {
        let error = AuthorityNode::start_versioned(
            identity(1),
            address.clone(),
            path.clone(),
            None,
            None,
            false,
        )
        .await;
        assert!(matches!(
            error,
            Err(AuthorityRuntimeError::InconsistentStore(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), invalid);
    }
    let lead = &group.nodes[0];
    lead.raft.runtime_config().elect(true);
    wait_for_leader(&lead.raft, 2).await.unwrap();
    let driver = Driver {
        node: lead,
        policy: &policy,
        caller: &caller,
        ticks: &ticks,
    };
    assert_eq!(
        driver
            .ordered(
                Action::Seal {
                    generation: 1,
                    through: 1
                },
                Input::Seal(1, 1)
            )
            .await
            .1,
        ResultKind::Status(Status {
            generation: 1,
            sealed: 1,
            retired: 0
        })
    );
    assert_eq!(
        driver
            .ordered(
                r.ack().unwrap(),
                drain_ack(
                    &r,
                    Input::Effect {
                        generation: 1,
                        slot: 1,
                        delta: 1
                    }
                )
            )
            .await
            .1,
        ResultKind::Acknowledged
    );
    assert_eq!(
        driver
            .ordered(
                Action::Retire {
                    generation: 1,
                    through: 1
                },
                Input::Retire(1, 1)
            )
            .await
            .1,
        ResultKind::Status(Status {
            generation: 1,
            sealed: 1,
            retired: 1
        })
    );
    assert_eq!(
        lead.reconcile_lifecycle(&policy, &caller, &key, &intent)
            .await,
        ResultKind::Retired
    );
    assert_eq!(std::fs::read(&path).unwrap(), invalid);
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_local_permits_release_after_cancellation_and_consensus_progress() {
    let group = Group::start().await;
    let (policy, caller) = auth(&group.registration);
    let lead = &group.nodes[0];
    let both = lead.lifecycle_permits.try_acquire_many(2).unwrap();
    assert_eq!(
        lead.lifecycle_status(&policy, &caller).await,
        ResultKind::Unavailable
    );
    assert_eq!(
        lead.order_lifecycle(
            &policy,
            &caller,
            Action::Seal {
                generation: 1,
                through: 1
            }
        )
        .await
        .unwrap(),
        ResultKind::Unavailable
    );
    drop(both);
    assert_eq!(read_status(lead, &policy, &caller).await.generation, 1);

    let key = key(&group.registration, 1, 1);
    let intent = effect(&group.registration, &key, 1);
    let held = lead.lifecycle_response_gate.hold();
    {
        let operation = lead.order_lifecycle(&policy, &caller, submit(&key, &intent));
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => panic!("write returned before the caller gate: {result:?}"),
            () = until(|| held.entered.load(Ordering::Acquire) == 1) => {}
        }
        assert_eq!(lead.mutation_permits.available_permits(), 7);
    }
    assert_eq!(lead.mutation_permits.available_permits(), 8);
    lead.lifecycle_response_gate.release();
    until(|| lead.store.protected_value(&group.registration.resource) == Some(1)).await;
    assert!(matches!(
        lead.reconcile_lifecycle(&policy, &caller, &key, &intent)
            .await,
        ResultKind::Historical(_)
    ));
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_lifecycle_read_releases_its_permit_while_barrier_is_pending() {
    let group = Group::start().await;
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let leader = &group.nodes[0];
    let request = key(reg, 1, 1);
    let intent = effect(reg, &request, 1);
    let receipt = commit(
        leader
            .order_lifecycle(&policy, &caller, submit(&request, &intent))
            .await
            .unwrap(),
    );
    for follower in &group.nodes[1..] {
        until(|| follower.store.applied_log_id() >= Some(receipt.reference.applied)).await;
        follower.peer_heartbeat_gate.hold();
    }
    let before = leader.store.applied_log_id();
    {
        let mut read =
            std::pin::pin!(leader.reconcile_lifecycle(&policy, &caller, &request, &intent));
        // No await precedes the authorized OpenRaft barrier. Poll exactly
        // once and drop the suspended caller, without a race with the peer deadline.
        std::future::poll_fn(|context| {
            assert!(
                read.as_mut().poll(context).is_pending(),
                "read already returned instead of suspending in the barrier"
            );
            assert_eq!(leader.lifecycle_permits.available_permits(), 1);
            std::task::Poll::Ready(())
        })
        .await;
    }
    assert_eq!(leader.lifecycle_permits.available_permits(), 2);
    for follower in &group.nodes[1..] {
        follower.peer_heartbeat_gate.release();
    }
    assert_eq!(leader.store.applied_log_id(), before);
    assert_eq!(
        leader
            .reconcile_lifecycle(&policy, &caller, &request, &intent)
            .await,
        ResultKind::Historical(Box::new(receipt))
    );
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independently_scoped_lifecycle_disclosure_survives_failover() {
    let mut group = Group::start_with(ISSUE | EFFECT | DISCLOSE_EFFECT | ACK | SEAL).await;
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let first = key(reg, 1, 1);
    let gap = key(reg, 1, 2);
    let intent = effect(reg, &first, 1);
    let absent = effect(reg, &gap, 1);
    let lead = &group.nodes[0];
    let retained = commit(
        lead.order_lifecycle(&policy, &caller, submit(&first, &intent))
            .await
            .unwrap(),
    );
    assert_eq!(
        lead.reconcile_lifecycle(&policy, &caller, &gap, &absent)
            .await,
        ResultKind::Opaque
    );
    assert_eq!(
        lead.lifecycle_status(&policy, &caller).await,
        ResultKind::Denied
    );
    assert_eq!(
        lead.order_lifecycle(
            &policy,
            &caller,
            Action::Seal {
                generation: 1,
                through: 2
            }
        )
        .await
        .unwrap(),
        ResultKind::Opaque
    );
    assert_eq!(
        lead.order_lifecycle(&policy, &caller, retained.ack().unwrap())
            .await
            .unwrap(),
        ResultKind::Acknowledged
    );
    assert_eq!(
        lead.order_lifecycle(
            &policy,
            &caller,
            Action::Retire {
                generation: 1,
                through: 2
            }
        )
        .await
        .unwrap(),
        ResultKind::Denied
    );
    let mut wrong = reg.clone();
    wrong.grant_version += 1;
    let (wrong_policy, _) = auth(&wrong);
    assert_eq!(
        lead.reconcile_lifecycle(&wrong_policy, &caller, &first, &intent)
            .await,
        ResultKind::Denied
    );
    let committed = lead.store.applied_log_id().unwrap().index;
    for node in &group.nodes {
        until(|| {
            node.store
                .applied_log_id()
                .is_some_and(|id| id.index >= committed)
        })
        .await;
    }
    let old = group.nodes.remove(0);
    let address = old.endpoint.clone();
    old.shutdown().await;
    let lead = &group.nodes[0];
    lead.raft.runtime_config().elect(true);
    wait_for_leader(&lead.raft, 2).await.unwrap();
    // A leader sample alone does not establish that the new term is ready
    // to confirm an authoritative read. Order the already-covered seal using
    // the same independently scoped grant before checking disclosure.
    assert_eq!(
        lead.order_lifecycle(
            &policy,
            &caller,
            Action::Seal {
                generation: 1,
                through: 2
            }
        )
        .await
        .unwrap(),
        ResultKind::Opaque
    );
    assert_eq!(
        lead.reconcile_lifecycle(&policy, &caller, &first, &intent)
            .await,
        ResultKind::Historical(Box::new(retained))
    );
    assert_eq!(
        lead.reconcile_lifecycle(&policy, &caller, &gap, &absent)
            .await,
        ResultKind::Opaque
    );
    let reopened = AuthorityNode::start_versioned(
        identity(1),
        address,
        group.directory.path().join("node-1.json"),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        reopened.lifecycle_status(&policy, &caller).await,
        ResultKind::Denied
    );
    reopened.shutdown().await;
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovered_lifecycle_grant_preserves_owned_and_shared_key_disclosure() {
    let mut group =
        Group::start_with(ISSUE | EFFECT | TRANSFER | DISCLOSE_BOTH | ACK | SEAL | STATUS).await;
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let first = key(reg, 1, 1);
    let second = key(reg, 1, 2);
    let gap = key(reg, 1, 3);
    let effect_intent = effect(reg, &first, 1);
    let transfer_intent = transfer(&group.bootstrap, &caller, &second, 0);
    let leader = &group.nodes[0];
    let captured = [
        commit(
            leader
                .order_lifecycle(&policy, &caller, submit(&first, &effect_intent))
                .await
                .unwrap(),
        ),
        commit(
            leader
                .order_lifecycle(&policy, &caller, submit(&second, &transfer_intent))
                .await
                .unwrap(),
        ),
    ];
    let seal = Action::Seal {
        generation: 1,
        through: 3,
    };
    let sealed = ResultKind::Status(Status {
        generation: 1,
        sealed: 3,
        retired: 0,
    });
    for receipt in &captured {
        assert_eq!(
            leader
                .order_lifecycle(&policy, &caller, receipt.ack().unwrap())
                .await
                .unwrap(),
            ResultKind::Acknowledged
        );
    }
    assert_eq!(
        leader
            .order_lifecycle(&policy, &caller, seal.clone())
            .await
            .unwrap(),
        sealed
    );
    let cut = leader.store.applied_log_id().unwrap();
    for replica in &group.nodes[1..] {
        until(|| replica.store.applied_log_id() >= Some(cut)).await;
    }
    let follower = group.nodes.remove(1);
    let endpoint = follower.endpoint.clone();
    follower.shutdown().await;
    let recovered = AuthorityNode::start_versioned(
        identity(2),
        endpoint,
        group.directory.path().join("node-2.json"),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    group.nodes.remove(0).shutdown().await;
    recovered.raft.runtime_config().elect(true);
    wait_for_leader(&recovered.raft, 2).await.unwrap();
    assert_eq!(
        recovered
            .order_lifecycle(&policy, &caller, seal)
            .await
            .unwrap(),
        sealed
    );
    for (key, intent, receipt) in [
        (&first, &effect_intent, &captured[0]),
        (&second, &transfer_intent, &captured[1]),
    ] {
        assert_eq!(
            recovered
                .reconcile_lifecycle(&policy, &caller, key, intent)
                .await,
            ResultKind::Historical(Box::new(receipt.clone()))
        );
    }
    assert_eq!(
        recovered
            .reconcile_lifecycle(&policy, &caller, &second, &effect(reg, &second, 1))
            .await,
        ResultKind::Conflict
    );
    assert_eq!(
        recovered
            .reconcile_lifecycle(&policy, &caller, &gap, &effect(reg, &gap, 1))
            .await,
        ResultKind::SealedUnapplied
    );
    let absent = key(reg, 1, 4);
    assert_eq!(
        recovered
            .reconcile_lifecycle(&policy, &caller, &absent, &effect(reg, &absent, 1))
            .await,
        ResultKind::OpenAbsent
    );
    let other = TrustedCallerContext::from_verified_transport(ConsumerIdentity(
        "unauthorized-lifecycle".into(),
    ))
    .unwrap();
    assert_eq!(
        recovered
            .reconcile_lifecycle(&policy, &other, &first, &effect_intent)
            .await,
        ResultKind::Denied
    );
    let before = recovered.store.applied_log_id();
    assert_eq!(
        recovered
            .order_lifecycle(
                &policy,
                &caller,
                Action::Retire {
                    generation: 1,
                    through: 3
                }
            )
            .await
            .unwrap(),
        ResultKind::Denied
    );
    assert_eq!(recovered.store.applied_log_id(), before);
    assert_eq!(read_status(&recovered, &policy, &caller).await.retired, 0);
    recovered.shutdown().await;
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rollover_and_pending_mutation_are_checked_in_actual_order() {
    rollover_and_pending_mutation(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_rollover_and_pending_mutation_are_checked_in_actual_order() {
    rollover_and_pending_mutation(true).await;
}

async fn rollover_and_pending_mutation(secure: bool) {
    let group = Group::start_mode(ALL_PERMISSIONS, secure).await;
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let ticks = AtomicU64::new(1);
    let driver = Driver {
        node: &group.nodes[0],
        policy: &policy,
        caller: &caller,
        ticks: &ticks,
    };
    let mut recorder = Recorder::new();
    let old = key(reg, 1, 1);
    let intent = effect(reg, &old, 1);
    let input = Input::Effect {
        generation: 1,
        slot: 1,
        delta: 1,
    };
    assert_eq!(
        driver
            .order(
                &mut recorder,
                Action::Seal {
                    generation: 1,
                    through: 1
                },
                Input::Seal(1, 1)
            )
            .await,
        ResultKind::Status(Status {
            generation: 1,
            sealed: 1,
            retired: 0
        })
    );
    assert_eq!(
        driver
            .order(
                &mut recorder,
                Action::Advance { generation: 1 },
                Input::Advance(1)
            )
            .await,
        ResultKind::Status(Status {
            generation: 1,
            sealed: 1,
            retired: 0
        })
    );
    driver
        .order(
            &mut recorder,
            Action::Retire {
                generation: 1,
                through: 1,
            },
            Input::Retire(1, 1),
        )
        .await;
    let second = key(reg, 1, 2);
    let second_intent = effect(reg, &second, 1);
    let second_input = Input::Effect {
        generation: 1,
        slot: 2,
        delta: 1,
    };
    let (rollover, pending) = tokio::join!(
        driver.ordered(Action::Advance { generation: 1 }, Input::Advance(1)),
        driver.ordered(submit(&second, &second_intent), second_input.clone()),
    );
    let applied = match pending.1 {
        ResultKind::Committed(receipt) => Some(receipt),
        ResultKind::ClosedGeneration => None,
        other => panic!("rollover race: {other:?}"),
    };
    let mut observed = [rollover.0, pending.0];
    observed.sort_by_key(|event| event.position.unwrap().2);
    for event in observed {
        recorder.observe(event);
    }
    if let Some(receipt) = applied {
        driver
            .order(
                &mut recorder,
                Action::Seal {
                    generation: 1,
                    through: 2,
                },
                Input::Seal(1, 2),
            )
            .await;
        driver
            .order(
                &mut recorder,
                receipt.ack().unwrap(),
                drain_ack(&receipt, second_input),
            )
            .await;
        driver
            .order(
                &mut recorder,
                Action::Retire {
                    generation: 1,
                    through: 2,
                },
                Input::Retire(1, 2),
            )
            .await;
        driver
            .order(
                &mut recorder,
                Action::Advance { generation: 1 },
                Input::Advance(1),
            )
            .await;
    }
    driver.barrier(&mut recorder).await;
    assert_eq!(
        driver
            .order(
                &mut recorder,
                Action::Advance { generation: 1 },
                Input::Advance(1)
            )
            .await,
        ResultKind::Status(Status {
            generation: 2,
            sealed: 0,
            retired: 0
        })
    );
    assert_eq!(
        driver
            .order(&mut recorder, submit(&old, &intent), input)
            .await,
        ResultKind::ClosedGeneration
    );
    driver
        .order(
            &mut recorder,
            Action::Seal {
                generation: 1,
                through: 2,
            },
            Input::Seal(1, 2),
        )
        .await;
    driver
        .order(
            &mut recorder,
            Action::Retire {
                generation: 1,
                through: 2,
            },
            Input::Retire(1, 2),
        )
        .await;
    let fresh = key(reg, 2, 1);
    commit(
        driver
            .order(
                &mut recorder,
                submit(&fresh, &effect(reg, &fresh, 1)),
                Input::Effect {
                    generation: 2,
                    slot: 1,
                    delta: 1,
                },
            )
            .await,
    );
    driver.barrier(&mut recorder).await;
    let evidence = assert_linked(recorder, driver.node);
    eprintln!("rollover race witness={}", evidence["witness"]);
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_lifecycle_peer_rejects_bad_frames_and_accepts_repeated_maximal_binding() {
    let mut group = Group::start().await;
    let (policy, caller) = auth(&group.registration);
    let endpoint = group.nodes[2].endpoint.clone();
    let revision = group.nodes[2].store.applied_log_id();
    let mut oversized = TcpStream::connect(&endpoint).await.unwrap();
    oversized
        .write_u32((D1D1_MAX_WIRE_BYTES + 1) as u32)
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), oversized.read_u32()).await,
        Ok(Err(_))
    ));
    let mut bad = TcpStream::connect(&endpoint).await.unwrap();
    bad.write_u32(2).await.unwrap();
    bad.write_all(b"{}").await.unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(3), bad.read_u32()).await,
        Ok(Err(_))
    ));
    // Wait for the settled membership before comparing mutation positions.
    let mut intent = effect(&group.registration, &key(&group.registration, 1, 1), 1);
    let padding = MAX_BINDING_BYTES - intent.canonical().unwrap().len();
    let Intent::Effect(command) = &mut intent else {
        unreachable!()
    };
    command.binding.resize(1 + padding, 255);
    assert_eq!(intent.canonical().unwrap().len(), MAX_BINDING_BYTES);
    let key = key(&group.registration, 1, 1);
    let retired_voter = group.nodes.pop().unwrap();
    retired_voter.shutdown().await;
    let first = &group.nodes[0];
    let receipt = commit(
        first
            .order_lifecycle(&policy, &caller, submit(&key, &intent))
            .await
            .unwrap(),
    );
    let mut max_batch = Vec::new();
    for _ in 0..MAX_BATCH {
        let (position, result) = first
            .order_lifecycle_observed(&policy, &caller, submit(&key, &intent))
            .await
            .unwrap();
        assert_eq!(result, ResultKind::Historical(Box::new(receipt.clone())));
        max_batch.push(position.unwrap());
    }
    let restored = AuthorityNode::start_versioned(
        identity(3),
        endpoint,
        group.directory.path().join("node-3.json"),
        None,
        None,
        false,
    )
    .await
    .unwrap();
    let expected = *max_batch.last().unwrap();
    let mut metrics = restored.raft.metrics();
    let catchup = tokio::time::timeout(Duration::from_secs(8), async {
        while restored
            .store
            .applied_log_id()
            .is_none_or(|id| id.index < expected.index)
        {
            metrics.changed().await.unwrap();
        }
    })
    .await;
    read_barrier_trace::flush("maximal-binding catch-up");
    assert!(
        catchup.is_ok(),
        "maximal catch-up expected {expected}, follower {}, leader {}, durable follower {:?}",
        *metrics.borrow(),
        *first.raft.metrics().borrow(),
        restored.store.applied_log_id()
    );
    let (network, request) = {
        let state = first.store.state.lock().unwrap();
        let first = max_batch[0].index;
        let last = max_batch.last().unwrap().index;
        (
            TcpNetwork {
                target: restored.endpoint.clone(),
                decision_identity: peer_identity(&state.machine),
            },
            AppendEntriesRequest {
                vote: state.vote.unwrap(),
                prev_log_id: state.logs.get(&(first - 1)).map(|entry| entry.log_id),
                entries: state
                    .logs
                    .range(first..=last)
                    .map(|(_, entry)| entry.clone())
                    .collect(),
                leader_commit: state.committed,
            },
        )
    };
    assert_eq!(request.entries.len(), MAX_BATCH);
    let frame = ConfiguredPeerRequest {
        decision_identity: network.decision_identity.unwrap(),
        request: WireRequest::Append(request.clone()),
    };
    let bytes = encoded_size(&frame).unwrap();
    assert!(bytes < D1D1_MAX_WIRE_BYTES);
    for _ in 0..2 {
        let result = network
            .send(WireRequest::Append(request.clone()))
            .await
            .unwrap();
        assert!(matches!(
            result,
            WireResponse::Append(AppendEntriesResponse::Success)
        ));
    }
    assert_eq!(
        restored.store.protected_value(&group.registration.resource),
        Some(1)
    );
    assert!(revision.is_none_or(|id| restored.store.applied_log_id().unwrap().index > id.index));
    eprintln!(
        "actual lifecycle maximal-binding batch bytes={bytes}, exact repeated peer requests=2"
    );
    restored.shutdown().await;
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_snapshot_preserves_mixed_ack_state_after_retirement_and_rollover() {
    mixed_snapshot(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_remote_snapshot_preserves_mixed_ack_state_after_retirement_and_rollover() {
    mixed_snapshot(true).await;
}

async fn mixed_snapshot(secure: bool) {
    let mut group = Group::start_mode(ALL_PERMISSIONS, secure).await;
    let lagging = group.nodes.pop().unwrap();
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let ticks = AtomicU64::new(1);
    let driver = Driver {
        node: &group.nodes[0],
        policy: &policy,
        caller: &caller,
        ticks: &ticks,
    };
    let mut recorder = Recorder::new();
    let old = key(reg, 1, 1);
    let old_intent = effect(reg, &old, 1);
    let old_input = Input::Effect {
        generation: 1,
        slot: 1,
        delta: 1,
    };
    let old_receipt = commit(
        driver
            .order(&mut recorder, submit(&old, &old_intent), old_input.clone())
            .await,
    );
    until(|| lagging.store.applied_log_id() >= Some(old_receipt.reference.applied)).await;
    {
        let state = lagging.store.state.lock().unwrap();
        assert_eq!(
            state.machine.lifecycle_pairs[find(&state.machine, &old).unwrap()].receipt,
            old_receipt
        );
    }
    let endpoint = lagging.endpoint.clone();
    lagging.shutdown().await;
    driver.barrier(&mut recorder).await;
    for (action, input) in [
        (
            Action::Seal {
                generation: 1,
                through: 1,
            },
            Input::Seal(1, 1),
        ),
        (
            old_receipt.ack().unwrap(),
            drain_ack(&old_receipt, old_input.clone()),
        ),
        (
            Action::Retire {
                generation: 1,
                through: 1,
            },
            Input::Retire(1, 1),
        ),
        (Action::Advance { generation: 1 }, Input::Advance(1)),
        (
            Action::Seal {
                generation: 2,
                through: 1,
            },
            Input::Seal(2, 1),
        ),
        (
            Action::Retire {
                generation: 2,
                through: 1,
            },
            Input::Retire(2, 1),
        ),
    ] {
        driver.order(&mut recorder, action, input).await;
    }
    driver.barrier(&mut recorder).await;
    let mut retained = Vec::new();
    for (slot, (is_transfer, acknowledged)) in
        [(false, true), (true, true), (false, false), (true, false)]
            .into_iter()
            .enumerate()
    {
        let slot = (slot + 2) as u64;
        let key = key(reg, 2, slot);
        let (intent, input) = if is_transfer {
            let epoch = u64::from(slot == 5);
            (
                transfer(&group.bootstrap, &caller, &key, epoch),
                Input::Transfer {
                    generation: 2,
                    slot,
                    epoch,
                },
            )
        } else {
            (
                effect(reg, &key, 1),
                Input::Effect {
                    generation: 2,
                    slot,
                    delta: 1,
                },
            )
        };
        let receipt = commit(
            driver
                .order(&mut recorder, submit(&key, &intent), input.clone())
                .await,
        );
        if acknowledged {
            assert_eq!(
                driver
                    .order(
                        &mut recorder,
                        receipt.ack().unwrap(),
                        drain_ack(&receipt, input.clone())
                    )
                    .await,
                ResultKind::Acknowledged
            );
        }
        retained.push((key, intent, input, receipt, acknowledged));
    }
    assert_eq!(
        driver
            .order(
                &mut recorder,
                Action::Seal {
                    generation: 2,
                    through: 5
                },
                Input::Seal(2, 5)
            )
            .await,
        ResultKind::Status(Status {
            generation: 2,
            sealed: 5,
            retired: 1
        })
    );
    driver.barrier(&mut recorder).await;
    let leader = driver.node;
    let snapshot = leader.store.applied_log_id().unwrap();
    leader.raft.trigger().snapshot().await.unwrap();
    until(|| leader.raft.metrics().borrow().snapshot >= Some(snapshot)).await;
    leader
        .raft
        .trigger()
        .purge_log(snapshot.index)
        .await
        .unwrap();
    until(|| leader.store.purged_log_id() >= Some(snapshot)).await;

    let suffix = key(reg, 2, 6);
    let suffix_receipt = commit(
        driver
            .order(
                &mut recorder,
                submit(&suffix, &effect(reg, &suffix, 1)),
                Input::Effect {
                    generation: 2,
                    slot: 6,
                    delta: 1,
                },
            )
            .await,
    );
    let restored = group.reopen(3, endpoint.clone()).await;
    until(|| restored.store.applied_log_id() >= Some(suffix_receipt.reference.applied)).await;
    assert!(
        restored
            .store
            .snapshot_installations
            .load(Ordering::Acquire)
            > 0
    );
    {
        let state = restored.store.state.lock().unwrap();
        let image = &state.snapshot.as_ref().unwrap().machine;
        if secure {
            let lead = leader.store.state.lock().unwrap();
            assert!(image.peer_trust.is_some());
            assert_eq!(image.peer_trust, lead.machine.peer_trust);
            assert_eq!(state.machine.peer_trust, image.peer_trust);
        }
        assert_eq!(image.last_applied, Some(snapshot));
        assert_eq!(image.lifecycle_pairs.len(), 4);
        for (key, intent, _, receipt, acknowledged) in &retained {
            for machine in [image, &state.machine] {
                let pair = &machine.lifecycle_pairs[find(machine, key).unwrap()];
                assert_eq!(pair.acknowledged, *acknowledged);
                assert_eq!(pair.receipt, *receipt);
                assert_eq!(pair.receipt.intent.canonical(), intent.canonical());
            }
        }
        assert_eq!(
            state.machine.lifecycle_pairs[find(&state.machine, &suffix).unwrap()].receipt,
            suffix_receipt
        );
    }
    restored.shutdown().await;
    let reopened = group.reopen(3, endpoint).await;
    let previous_index = leader.store.applied_log_id().unwrap();
    until(|| group.nodes[1].store.applied_log_id() >= Some(previous_index)).await;
    group.nodes.remove(0).shutdown().await;
    reopened.raft.runtime_config().elect(true);
    wait_for_leader(&reopened.raft, 3).await.unwrap();
    let recovered = Driver {
        node: &reopened,
        policy: &policy,
        caller: &caller,
        ticks: &ticks,
    };
    // A leader sample can precede commitment of the new term's blank entry.
    // Order an idempotent seal, then require application by the surviving quorum.
    assert_eq!(
        recovered
            .order(
                &mut recorder,
                Action::Seal {
                    generation: 2,
                    through: 5
                },
                Input::Seal(2, 5)
            )
            .await,
        ResultKind::Status(Status {
            generation: 2,
            sealed: 5,
            retired: 1
        })
    );
    let cut = reopened.store.applied_log_id().unwrap();
    until(|| group.nodes[0].store.applied_log_id() >= Some(cut)).await;
    for (key, intent, input, receipt, _) in &retained {
        recovered.wait_for_quorum_sample().await;
        assert_eq!(
            recovered
                .read(&mut recorder, key, intent, input.clone())
                .await,
            ResultKind::Historical(Box::new(receipt.clone()))
        );
    }
    assert_eq!(
        recovered
            .order(&mut recorder, submit(&old, &old_intent), old_input)
            .await,
        ResultKind::ClosedGeneration
    );
    let gap = key(reg, 2, 1);
    until(|| group.nodes[0].store.applied_log_id() >= reopened.store.applied_log_id()).await;
    recovered.wait_for_quorum_sample().await;
    assert_eq!(
        recovered
            .read(
                &mut recorder,
                &gap,
                &effect(reg, &gap, 1),
                Input::Effect {
                    generation: 2,
                    slot: 1,
                    delta: 1
                }
            )
            .await,
        ResultKind::Retired
    );
    recovered.barrier(&mut recorder).await;
    let retirement = Action::Retire {
        generation: 2,
        through: 5,
    };
    assert_eq!(
        recovered
            .order(&mut recorder, retirement.clone(), Input::Retire(2, 5))
            .await,
        ResultKind::Status(Status {
            generation: 2,
            sealed: 5,
            retired: 1
        })
    );
    for (_, _, input, receipt, acknowledged) in &retained {
        if !acknowledged {
            assert_eq!(
                recovered
                    .order(
                        &mut recorder,
                        receipt.ack().unwrap(),
                        drain_ack(receipt, input.clone())
                    )
                    .await,
                ResultKind::Acknowledged
            );
        }
    }
    assert_eq!(
        recovered
            .order(&mut recorder, retirement, Input::Retire(2, 5))
            .await,
        ResultKind::Status(Status {
            generation: 2,
            sealed: 5,
            retired: 5
        })
    );
    for (key, intent, input, _, _) in retained {
        assert_eq!(
            recovered
                .order(&mut recorder, submit(&key, &intent), input)
                .await,
            ResultKind::Retired
        );
    }
    recovered.barrier(&mut recorder).await;
    let evidence = assert_linked(recorder, &reopened);
    eprintln!(
        "mixed snapshot applied={snapshot} suffix={} linked segments={} branches={} witness={}",
        suffix_receipt.reference.applied,
        evidence["segments"],
        evidence["branches"],
        evidence["witness"]
    );
    reopened.shutdown().await;
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_control_and_status_do_not_grant_receipt_disclosure() {
    let mut group = Group::start_with(ISSUE | EFFECT | ACK | SEAL | RETIRE | STATUS).await;
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let node = &group.nodes[0];
    let request = key(reg, 1, 1);
    let intent = effect(reg, &request, 1);
    assert_eq!(
        node.order_lifecycle(&policy, &caller, submit(&request, &intent))
            .await
            .unwrap(),
        ResultKind::Opaque
    );
    for (key, input) in [
        (request.clone(), intent.clone()),
        (request.clone(), effect(reg, &request, 2)),
        (key(reg, 1, 2), effect(reg, &key(reg, 1, 2), 1)),
    ] {
        assert_eq!(
            node.reconcile_lifecycle(&policy, &caller, &key, &input)
                .await,
            ResultKind::Denied
        );
    }
    // Read the stored reference only as test input. The caller has no grant to
    // learn it from the consumer path, and possession must not permit release.
    let reference = {
        let state = node.store.state.lock().unwrap();
        state.machine.lifecycle_pairs[find(&state.machine, &request).unwrap()]
            .receipt
            .ack()
            .unwrap()
    };
    assert_eq!(
        node.order_lifecycle(&policy, &caller, reference)
            .await
            .unwrap(),
        ResultKind::Denied
    );
    {
        let state = node.store.state.lock().unwrap();
        assert!(
            !state.machine.lifecycle_pairs[find(&state.machine, &request).unwrap()].acknowledged
        );
    }
    node.order_lifecycle(
        &policy,
        &caller,
        Action::Seal {
            generation: 1,
            through: 2,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        node.order_lifecycle(
            &policy,
            &caller,
            Action::Retire {
                generation: 1,
                through: 2
            }
        )
        .await
        .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 2,
            retired: 0
        })
    );
    let gap = key(reg, 1, 2);
    assert_eq!(
        node.reconcile_lifecycle(&policy, &caller, &gap, &effect(reg, &gap, 1))
            .await,
        ResultKind::Denied
    );
    assert_eq!(
        node.lifecycle_status(&policy, &caller).await,
        ResultKind::Status(Status {
            generation: 1,
            sealed: 2,
            retired: 0
        })
    );
    let bad_scope = key(
        &Registration {
            domain: "foreign-domain".into(),
            ..reg.clone()
        },
        1,
        1,
    );
    assert_eq!(
        node.order_lifecycle(&policy, &caller, submit(&bad_scope, &intent))
            .await
            .unwrap(),
        ResultKind::Invalid
    );
    let applied = node.store.applied_log_id().unwrap();
    until(|| group.nodes[1].store.applied_log_id() >= Some(applied)).await;
    until(|| group.nodes[2].store.applied_log_id() >= Some(applied)).await;
    group.nodes.remove(0).shutdown().await;
    let replacement = &group.nodes[0];
    replacement.raft.runtime_config().elect(true);
    wait_for_leader(&replacement.raft, 2).await.unwrap();
    assert_eq!(
        replacement
            .order_lifecycle(
                &policy,
                &caller,
                Action::Retire {
                    generation: 1,
                    through: 2,
                }
            )
            .await
            .unwrap(),
        ResultKind::Status(Status {
            generation: 1,
            sealed: 2,
            retired: 0
        })
    );
    assert_eq!(
        replacement
            .reconcile_lifecycle(&policy, &caller, &request, &intent)
            .await,
        ResultKind::Denied
    );
    assert_eq!(read_status(replacement, &policy, &caller).await.retired, 0);
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_single_purpose_grants_remain_separate() {
    single_purpose_grants(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_lifecycle_single_purpose_grants_remain_separate() {
    single_purpose_grants(true).await;
}

async fn single_purpose_grants(secure: bool) {
    for permissions in [ISSUE | EFFECT, SEAL | RETIRE | ADVANCE, STATUS] {
        let group = Group::start_mode(permissions, secure).await;
        let reg = &group.registration;
        let (policy, caller) = auth(reg);
        let leader = &group.nodes[0];
        let request = key(reg, 1, 1);
        let intent = effect(reg, &request, 1);
        assert_eq!(
            leader
                .order_lifecycle(&policy, &caller, submit(&request, &intent))
                .await
                .unwrap(),
            if permissions & EFFECT != 0 {
                ResultKind::Opaque
            } else {
                ResultKind::Denied
            }
        );
        assert_eq!(
            leader
                .reconcile_lifecycle(&policy, &caller, &request, &intent)
                .await,
            ResultKind::Denied
        );
        assert_eq!(
            leader
                .order_lifecycle(
                    &policy,
                    &caller,
                    Action::Seal {
                        generation: 1,
                        through: 1
                    }
                )
                .await
                .unwrap(),
            if permissions & SEAL != 0 {
                ResultKind::Opaque
            } else {
                ResultKind::Denied
            }
        );
        assert_eq!(
            leader.lifecycle_status(&policy, &caller).await,
            if permissions & STATUS != 0 {
                ResultKind::Status(Status {
                    generation: 1,
                    sealed: 0,
                    retired: 0,
                })
            } else {
                ResultKind::Denied
            }
        );
        group.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_cancelled_append_reply_preserves_remote_durable_log() {
    let group = Group::start_mode(ALL_PERMISSIONS, true).await;
    let (policy, caller) = auth(&group.registration);
    let leader = &group.nodes[0];
    let follower = &group.nodes[2];
    let held = follower.secure_append_response_gate.hold();
    let key = key(&group.registration, 1, 1);
    let intent = effect(&group.registration, &key, 1);
    let receipt = commit(
        leader
            .order_lifecycle(&policy, &caller, submit(&key, &intent))
            .await
            .unwrap(),
    );
    until(|| held.entered.load(Ordering::Acquire) > 0).await;
    let entry = receipt.reference.applied;
    {
        let state = follower.store.state.lock().unwrap();
        assert_eq!(state.logs.get(&entry.index).unwrap().log_id, entry);
    }
    // The pinned 50 ms sender budget expires with the reply still withheld.
    // The witness is durable log acceptance, which can precede application.
    tokio::time::sleep(Duration::from_millis(100)).await;
    follower.secure_append_response_gate.release();
    until(|| follower.store.applied_log_id() >= Some(entry)).await;
    assert_eq!(
        leader
            .reconcile_lifecycle(&policy, &caller, &key, &intent)
            .await,
        ResultKind::Historical(Box::new(receipt)),
    );
    group.finish().await;
    crate::raft_authority::peer_trust::report_rpc_campaign();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ambiguous_follower_replacement_preserves_lifecycle_progress() {
    ambiguous_follower_replacement(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_ambiguous_follower_replacement_preserves_lifecycle_progress() {
    ambiguous_follower_replacement(true).await;
}

async fn ambiguous_follower_replacement(secure: bool) {
    let mut group = Group::start_mode(ALL_PERMISSIONS, secure).await;
    let follower = group.nodes.pop().unwrap();
    let reg = &group.registration;
    let (policy, caller) = auth(reg);
    let ticks = AtomicU64::new(1);
    let driver = Driver {
        node: &group.nodes[0],
        policy: &policy,
        caller: &caller,
        ticks: &ticks,
    };
    let mut recorder = Recorder::new();
    let request = key(reg, 1, 1);
    let intent = effect(reg, &request, 1);
    let input = Input::Effect {
        generation: 1,
        slot: 1,
        delta: 1,
    };
    let receipt = commit(
        driver
            .order(&mut recorder, submit(&request, &intent), input.clone())
            .await,
    );
    until(|| follower.store.applied_log_id() >= Some(receipt.reference.applied)).await;
    let seal = Action::Seal {
        generation: 1,
        through: 1,
    };
    let ack = receipt.ack().unwrap();
    driver
        .order(&mut recorder, seal.clone(), Input::Seal(1, 1))
        .await;
    driver
        .order(&mut recorder, ack, drain_ack(&receipt, input.clone()))
        .await;
    let acked = driver.node.store.applied_log_id().unwrap();
    until(|| follower.store.applied_log_id() >= Some(acked)).await;
    let retire = Action::Retire {
        generation: 1,
        through: 1,
    };
    // Persist to the actual adapter, then lose the acknowledgment of the
    // replacement. Either its append/commit metadata or the retired machine
    // can be the durable image. A separate healthy majority decides the order.
    follower
        .store
        .inject_persistence_fault(PersistenceFault::AfterRename);
    let (retired, observed) = driver.ordered(retire, Input::Retire(1, 1)).await;
    assert_eq!(
        observed,
        ResultKind::Status(Status {
            generation: 1,
            sealed: 1,
            retired: 1
        })
    );
    let retired_index = retired.position.unwrap().2;
    recorder.observe(retired);
    until(|| follower.store.is_quarantined()).await;
    assert_eq!(
        follower.lifecycle_status(&policy, &caller).await,
        ResultKind::Unavailable
    );
    assert_eq!(
        follower
            .reconcile_lifecycle(&policy, &caller, &request, &intent)
            .await,
        ResultKind::Unavailable
    );
    assert_eq!(
        follower
            .order_lifecycle(&policy, &caller, seal)
            .await
            .unwrap(),
        ResultKind::Unavailable
    );
    assert_eq!(
        driver.read(&mut recorder, &request, &intent, input).await,
        ResultKind::Retired
    );
    let endpoint = follower.endpoint.clone();
    follower.shutdown().await;
    let reopened = group.reopen(3, endpoint).await;
    until(|| {
        reopened
            .store
            .applied_log_id()
            .is_some_and(|id| id.index >= retired_index)
    })
    .await;
    assert!(!reopened.store.is_quarantined());
    let fresh = key(reg, 1, 2);
    let fresh_receipt = commit(
        driver
            .order(
                &mut recorder,
                submit(&fresh, &effect(reg, &fresh, 1)),
                Input::Effect {
                    generation: 1,
                    slot: 2,
                    delta: 1,
                },
            )
            .await,
    );
    until(|| reopened.store.applied_log_id() >= Some(fresh_receipt.reference.applied)).await;
    let metadata = reopened
        .store
        .state
        .lock()
        .unwrap()
        .machine
        .lifecycle
        .clone()
        .unwrap();
    assert_eq!((metadata.retired, metadata.retired_successes), (1, 1));
    driver.barrier(&mut recorder).await;
    let evidence = assert_linked(recorder, driver.node);
    eprintln!(
        "quarantine observed before reopen, retirement index={retired_index}, fresh={}, branches={} witness={}",
        fresh_receipt.reference.applied, evidence["branches"], evidence["witness"]
    );
    reopened.shutdown().await;
    group.finish().await;
}
