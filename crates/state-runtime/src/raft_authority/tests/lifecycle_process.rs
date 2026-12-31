use super::*;
use crate::raft_authority::lifecycle::{
    Action, Command as LifecycleCommand, ResultKind, Status, runtime_tests as fixture,
};
use crate::raft_authority::peer_trust::tests::SecureFixture;

use crate::history_conformance::lifecycle::live::{Event, Input, Output, Recorder};

fn at(log: LogId<u64>) -> (u64, u64, u64) {
    (log.leader_id.term, log.leader_id.node_id, log.index)
}

fn event(clock: &mut u64, input: Input, output: Output, position: Option<LogId<u64>>) -> Event {
    *clock += 3;
    Event {
        id: *clock,
        invoke: *clock,
        end: (!matches!(output, Output::Unknown)).then_some(*clock + 1),
        applied_by: matches!(output, Output::Unknown).then_some(*clock + 1),
        position: position.map(at),
        barrier: matches!(input, Input::Status),
        input,
        output,
    }
}

struct Cluster {
    root: PathBuf,
    children: Vec<Option<TestChild>>,
    peers: [String; 3],
    controls: [String; 3],
    evidence: Vec<PathBuf>,
    provisions: [Option<PathBuf>; 3],
    d2: bool,
}

impl Cluster {
    async fn start_mode(secure: bool) -> Self {
        Self::start_profile(secure, false).await
    }

    async fn start_profile(secure: bool, d2: bool) -> Self {
        let root = directory();
        std::fs::create_dir_all(&root).unwrap();
        let mut group = Self {
            root,
            children: Vec::new(),
            peers: Default::default(),
            controls: Default::default(),
            evidence: Vec::new(),
            provisions: Default::default(),
            d2,
        };
        let mut provision = if secure {
            let bootstrap = qualify_fixture(
                &group.root.join("peer-descriptor-evidence.redb"),
                "holder-b",
            );
            Some(
                SecureFixture::reserve(
                    fixture::registration(&bootstrap)
                        .peer_identity(bootstrap.record().fingerprint()),
                )
                .await,
            )
        } else {
            None
        };
        if secure {
            std::fs::remove_file(group.root.join("peer-descriptor-evidence.redb")).unwrap();
        }
        let mut identities = Vec::new();
        for voter in 0..3 {
            let evidence = group.root.join(format!("evidence-{voter}.redb"));
            let store = group.store(voter);
            let id = (voter + 1) as u64;
            let mut reserved = None;
            let endpoint = if let Some((fixture, reservations)) = &mut provision {
                let path = group.root.join(format!("peer-{id}.test-credential"));
                fixture.write_process_provision(id, &path);
                if id == 3 && std::env::var_os("TRINCARO_TEST_D2E_QUARANTINE").is_some() {
                    fixture.write_process_provision(
                        id,
                        &group.root.join("peer-3-renewed.test-credential"),
                    );
                }

                group.provisions[voter] = Some(path);
                if d2 {
                    reserved = Some(reservations.remove(0));
                } else {
                    drop(reservations.remove(0));
                }
                fixture.route(id)
            } else {
                LOOPBACK_EPHEMERAL
            };
            let (child, ready) = spawn_profiled_process_node(
                id,
                endpoint,
                &store,
                Some(&evidence),
                group.provisions[voter].as_deref(),
                d2,
                reserved,
            )
            .await;
            group.children.push(Some(child));
            group.peers[voter] = ready.raft;
            group.controls[voter] = ready.control;
            group.evidence.push(evidence);
            identities.push(group.image(voter).node_identity.unwrap().cluster_name);
        }
        let command = if secure {
            ProcessControl::BootstrapSecure
        } else {
            ProcessControl::BootstrapLifecycle {
                endpoints: process_members(&group.peers),
                identities,
            }
        };
        bootstrap_process(
            group.children[0].as_mut().unwrap(),
            &group.controls[0],
            command,
        )
        .await;
        if secure {
            // Formation is ready only after the current term is committed.
            let leader = process_leader(&group.controls).await;
            assert_eq!(leader, 1);
            let image = group.image(0);
            let first = image.logs.range(1..).next().map(|(_, entry)| entry.log_id);
            let first = if let Some(first) = first {
                first
            } else {
                tokio::time::timeout(Duration::from_secs(8), async {
                    loop {
                        if let Some(position) = group.image(0).machine.last_applied
                            && position.index >= 1
                        {
                            break position;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .unwrap()
            };
            for voter in 0..3 {
                group.wait_applied(voter, first).await;
                assert_eq!(
                    group.image(voter).format_version,
                    if d2 { super::d2::IMAGE_VERSION } else { 5 }
                );
            }
        }
        group
    }

    fn store(&self, voter: usize) -> PathBuf {
        self.root.join(format!("lifecycle-{voter}.json"))
    }

    fn image(&self, voter: usize) -> PersistedRaftStore {
        serde_json::from_slice(&std::fs::read(self.store(voter)).unwrap()).unwrap()
    }

    async fn action(&self, voter: usize, action: Action) -> (LogId<u64>, ResultKind) {
        match self.try_action(voter, action, None).await {
            Ok(ProcessControlReply::Lifecycle(Ok((Some(position), result)))) => (position, result),
            actual => panic!("ordered lifecycle action: {actual:?}"),
        }
    }

    async fn try_action(
        &self,
        voter: usize,
        action: Action,
        suppress: Option<String>,
    ) -> std::io::Result<ProcessControlReply> {
        process_control(
            &self.controls[voter],
            ProcessControl::Lifecycle {
                action: Box::new(action),
                suppress,
            },
        )
        .await
    }

    async fn status(&self, voter: usize) -> ResultKind {
        match process_control(&self.controls[voter], ProcessControl::LifecycleStatus).await {
            Ok(ProcessControlReply::LifecycleStatus(result)) => result,
            other => panic!("lifecycle status: {other:?}"),
        }
    }

    async fn wait_applied(&self, voter: usize, position: LogId<u64>) {
        tokio::time::timeout(Duration::from_secs(8), async {
            while self
                .image(voter)
                .machine
                .last_applied
                .is_none_or(|last| last.index < position.index)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("durable applied observation");
    }

    async fn restart(&mut self, voter: usize) {
        let (child, ready) = spawn_profiled_process_node(
            (voter + 1) as u64,
            &self.peers[voter],
            &self.store(voter),
            None,
            self.provisions[voter].as_deref(),
            self.d2,
            None,
        )
        .await;
        self.controls[voter] = ready.control;
        self.children[voter] = Some(child);
    }

    async fn stop(&mut self, voter: usize) {
        let Some(mut child) = self.children[voter].take() else {
            return;
        };
        assert!(matches!(
            process_control(&self.controls[voter], ProcessControl::Shutdown).await,
            Ok(ProcessControlReply::Done)
        ));
        assert!(child.exit().await.success());
    }

    async fn finish(mut self) {
        for voter in 0..3 {
            self.stop(voter).await;
        }
        std::fs::remove_dir_all(self.root).unwrap();
    }
}

fn write_secure_history(name: &str, evidence: &serde_json::Value) {
    if let Some(directory) = std::env::var_os("TRINCARO_TEST_SECURE_FAULT_OUT") {
        let path = PathBuf::from(directory).join(format!("{name}.json"));
        std::fs::write(path, serde_json::to_vec_pretty(evidence).unwrap()).unwrap();
    }
}

fn assert_unknown(error: std::io::Error) {
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof, "{error}");
    assert!(
        error
            .to_string()
            .contains("read response (command outcome unknown)"),
        "{error}"
    );
}

fn status(generation: u64, sealed: u64, retired: u64) -> ResultKind {
    ResultKind::Status(Status {
        generation,
        sealed,
        retired,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifecycle_process_withholds_four_actual_ordered_responses() {
    withhold_four_responses(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_lifecycle_process_withholds_four_actual_ordered_responses() {
    withhold_four_responses(true).await;
}

async fn withhold_four_responses(secure: bool) {
    let _exclusive = process_harness_lock().lock().await;
    let group = Cluster::start_mode(secure).await;
    let registration = group.image(0).machine.lifecycle.unwrap().registration;
    let key = fixture::key(&registration, 1, 1);
    let submit = Action::Submit {
        key: key.clone(),
        intent: fixture::effect(&registration, &key, 1),
    };
    let (applied, ResultKind::Committed(receipt)) = group.action(0, submit.clone()).await else {
        panic!("committed fixture")
    };
    let mut recorder = Recorder::new();
    let mut clock = 0;
    let submitted = Input::Effect {
        generation: 1,
        slot: 1,
        delta: 1,
    };
    recorder.observe(event(
        &mut clock,
        submitted.clone(),
        Output::Receipt {
            historical: false,
            generation: 1,
            slot: 1,
            lifetime: 1,
            position: at(applied),
            value: Some(1),
            epoch: None,
        },
        Some(applied),
    ));
    let inputs = [
        Input::Seal(1, 1),
        Input::Ack {
            submit: Box::new(submitted),
            lifetime: 1,
            position: at(applied),
        },
        Input::Retire(1, 1),
        Input::Advance(1),
    ];
    let observations = [
        (
            Action::Seal {
                generation: 1,
                through: 1,
            },
            status(1, 1, 0),
            status(1, 1, 0),
        ),
        (
            receipt.ack().unwrap(),
            ResultKind::Acknowledged,
            status(1, 1, 0),
        ),
        (
            Action::Retire {
                generation: 1,
                through: 1,
            },
            status(1, 1, 1),
            status(1, 1, 1),
        ),
        (
            Action::Advance { generation: 1 },
            status(2, 0, 0),
            status(2, 0, 0),
        ),
    ];
    for (number, (action, retry, boundary)) in observations.into_iter().enumerate() {
        let token = format!("lifecycle-withheld-{number}");
        assert_unknown(
            group
                .try_action(0, action.clone(), Some(token.clone()))
                .await
                .unwrap_err(),
        );
        let witness: (String, u64, LogId<u64>, Action) = serde_json::from_slice(
            &std::fs::read(
                group
                    .store(0)
                    .with_extension(format!("lifecycle-delivery-{token}")),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!((witness.0, witness.3), (token, action.clone()));
        assert!(
            group
                .image(0)
                .machine
                .last_applied
                .is_some_and(|last| last.index >= witness.2.index)
        );
        eprintln!(
            "observed lifecycle reply suppression call={} at {:?} action={action:?}",
            witness.1, witness.2
        );
        let input = inputs[number].clone();
        recorder.observe(event(
            &mut clock,
            input.clone(),
            Output::Unknown,
            Some(witness.2),
        ));
        let observed = group.status(0).await;
        assert_eq!(observed, boundary);
        let ResultKind::Status(s) = observed else {
            unreachable!()
        };
        if number == 3 {
            recorder.observe(event(
                &mut clock,
                Input::Status,
                Output::Status(s.generation, s.sealed, s.retired),
                None,
            ));
        }
        let (position, result) = group.action(0, action).await;
        assert_eq!(result, retry);
        let result = if number == 1 {
            Output::Acknowledged
        } else {
            Output::Status(s.generation, s.sealed, s.retired)
        };
        recorder.observe(event(&mut clock, input, result, Some(position)));
    }
    let (position, outcome) = group.action(0, submit).await;
    assert_eq!(outcome, ResultKind::ClosedGeneration);
    recorder.observe(event(
        &mut clock,
        Input::Effect {
            generation: 1,
            slot: 1,
            delta: 1,
        },
        Output::Closed,
        Some(position),
    ));
    // Retain every uncertain action and retry in one bounded history, with
    // the final status observation as an independent barrier anchor.
    recorder.seal_segment();
    let state = group.image(0).machine;
    assert_eq!(state.commit_sequence, 1);
    let evidence = recorder.finish(1, 0, 0, 0, [2, 0, 0, 1, 1], &[]);
    if secure {
        write_secure_history("withheld", &evidence);
    }
    eprintln!("lost lifecycle linked evidence {}", evidence["witness"]);
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retirement_crashes_cover_exact_durable_boundaries() {
    retirement_crashes(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_retirement_crashes_cover_exact_durable_boundaries() {
    retirement_crashes(true).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_retirement_asymmetric_survivors() {
    retirement_cases(
        true,
        &[
            (TransferCrashPhase::BeforeMachineReplacement, 92, Some(1)),
            (TransferCrashPhase::BeforeMachineReplacement, 92, Some(2)),
        ],
    )
    .await;
}

async fn retirement_crashes(secure: bool) {
    retirement_cases(
        secure,
        &[
            (TransferCrashPhase::DurableLog, 91, None),
            (TransferCrashPhase::BeforeMachineReplacement, 92, None),
            (TransferCrashPhase::DurableMachine, 93, None),
        ],
    )
    .await;
}

async fn retirement_cases(secure: bool, cases: &[(TransferCrashPhase, i32, Option<usize>)]) {
    let _exclusive = process_harness_lock().lock().await;
    for &(phase, exit, lagging) in cases {
        let mut group = Cluster::start_mode(secure).await;
        let registration = group.image(0).machine.lifecycle.unwrap().registration;
        let key = fixture::key(&registration, 1, 1);
        let submit = Action::Submit {
            key: key.clone(),
            intent: fixture::effect(&registration, &key, 1),
        };
        let (submitted, ResultKind::Committed(receipt)) = group.action(0, submit.clone()).await
        else {
            panic!("committed fixture")
        };
        let mut fill = Vec::new();
        for slot in 2..=8 {
            let key = fixture::key(&registration, 1, slot);
            let (position, result) = group
                .action(
                    0,
                    Action::Submit {
                        key: key.clone(),
                        intent: fixture::effect(&registration, &key, 1),
                    },
                )
                .await;
            let ResultKind::Committed(receipt) = result else {
                panic!("fill: {result:?}");
            };
            fill.push((slot, position, receipt));
        }
        assert_eq!(group.image(0).machine.lifecycle_pairs.len(), 8);
        let pre_seal = group.status(0).await;
        assert_eq!(pre_seal, status(1, 0, 0));
        let (sealed_at, _) = group
            .action(
                0,
                Action::Seal {
                    generation: 1,
                    through: 1,
                },
            )
            .await;
        let (acked, ResultKind::Acknowledged) = group.action(0, receipt.ack().unwrap()).await
        else {
            panic!("acknowledged fixture")
        };
        group.wait_applied(1, acked).await;
        group.wait_applied(2, acked).await;
        let target = Action::Retire {
            generation: 1,
            through: 1,
        };
        let arm = format!("retirement-{exit}");
        let response = process_control(
            &group.controls[0],
            ProcessControl::ArmRetirementCrash {
                arm_id: arm.clone(),
                action: Box::new(target.clone()),
                phase,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(response, ProcessControlReply::CrashHookArmed { arm_id } if arm_id == arm)
        );
        let (idempotent, sealed_again) = group
            .action(
                0,
                Action::Seal {
                    generation: 1,
                    through: 1,
                },
            )
            .await;
        assert_eq!(sealed_again, status(1, 1, 0));
        assert!(!group.store(0).with_extension("retirement-crash").exists());
        if let Some(short) = lagging {
            // Complete the identical prefix before filtering only source 1 at one follower.
            for voter in [1, 2] {
                group.wait_applied(voter, idempotent).await;
            }
            assert!(matches!(
                process_control(
                    &group.controls[short],
                    ProcessControl::D2IsolateRaftSource(1)
                )
                .await,
                Ok(ProcessControlReply::Done)
            ));
        }
        let request = group.try_action(0, target.clone(), None).await.unwrap_err();
        assert_unknown(request);
        let mut child = group.children[0].take().unwrap();
        assert_eq!(child.exit().await.code(), Some(exit));
        let witness: (String, TransferCrashPhase, LogId<u64>, LifecycleCommand) =
            serde_json::from_slice(
                &std::fs::read(group.store(0).with_extension("retirement-crash")).unwrap(),
            )
            .unwrap();
        assert_eq!(
            (witness.0, witness.1, witness.3),
            (
                arm,
                phase,
                LifecycleCommand::retirement(&registration, target.clone()).unwrap()
            )
        );
        let crashed = group.image(0);
        assert!(
            crashed
                .logs
                .get(&witness.2.index)
                .is_some_and(|entry| entry.log_id == witness.2)
        );
        let replaced = phase == TransferCrashPhase::DurableMachine;
        assert_eq!(
            crashed.machine.lifecycle_pairs.len(),
            if replaced { 7 } else { 8 }
        );
        assert_eq!(
            crashed
                .machine
                .last_applied
                .is_some_and(|id| id.index >= witness.2.index),
            replaced
        );
        assert_eq!(crashed.machine.commit_sequence, 8);
        if phase != TransferCrashPhase::DurableLog {
            assert!(
                crashed
                    .committed
                    .is_some_and(|position| position.index >= witness.2.index)
            );
        }
        eprintln!(
            "retirement boundary={phase:?} exit={exit} target={:?} durable_commit={:?} durable_apply={:?}",
            witness.2, crashed.committed, crashed.machine.last_applied
        );
        for evidence in &group.evidence {
            std::fs::remove_file(evidence).unwrap();
        }
        if let Some(short) = lagging {
            let fresh = 3 - short;
            let tail = |i| group.image(i).logs.last_key_value().unwrap().1.log_id;
            assert_eq!(tail(short), idempotent);
            assert_eq!(tail(fresh), witness.2);
            assert_eq!(idempotent.index + 1, witness.2.index);
            assert!(matches!(
                process_control(
                    &group.controls[short],
                    ProcessControl::D2IsolateRaftSource(0)
                )
                .await,
                Ok(ProcessControlReply::Done)
            ));
            let prior = group.image(fresh).vote.unwrap();
            let candidate = Vote::new(prior.leader_id.term + 1, short as u64 + 1);
            let request = VoteRequest::new(candidate, Some(idempotent));
            let Ok(ProcessControlReply::RetirementVote(reply)) = process_control(
                &group.controls[fresh],
                ProcessControl::ProbeRetirementVote(request),
            )
            .await
            else {
                panic!("missing vote response")
            };
            assert!(!reply.vote_granted);
            assert_eq!(reply.last_log_id, Some(witness.2));
            assert_eq!(reply.vote, prior);
            eprintln!(
                "short={} tail={idempotent} fresh={} tail={} refused={candidate}",
                short + 1,
                fresh + 1,
                witness.2
            );
        }
        // Either survivor may hold the only remaining copy of the retirement.
        for endpoint in &group.controls[1..] {
            assert!(matches!(
                process_control(endpoint, ProcessControl::EnableElection).await,
                Ok(ProcessControlReply::Done)
            ));
        }
        let leader = process_leader_excluding(&group.controls[1..], 1).await as usize - 1;
        if let Some(short) = lagging {
            assert_eq!(leader, 3 - short);
            eprintln!("both enabled, elected={}", leader + 1);
        }
        // Quorum may have accepted the earlier append. Reissue the exact
        // retirement target and verify its boundary, independent of delivery.
        let (retry_at, retry_result) = group.action(leader, target).await;
        assert_eq!(retry_result, status(1, 1, 1));
        // A leader sample and a returned write aren't a quorum-readiness
        // witness. Ensure both surviving voters applied the ordered retry,
        // then require one real linearizable status operation.
        for voter in 1..=2 {
            group.wait_applied(voter, retry_at).await;
        }
        assert_eq!(group.status(leader).await, status(1, 1, 1));
        let (delayed_at, delayed_result) = group.action(leader, submit).await;
        assert_eq!(delayed_result, ResultKind::Retired);
        let mut history = Recorder::new();
        let mut clock = 0;
        let input = Input::Effect {
            generation: 1,
            slot: 1,
            delta: 1,
        };
        history.observe(event(
            &mut clock,
            input.clone(),
            Output::Receipt {
                historical: false,
                generation: 1,
                slot: 1,
                lifetime: 1,
                position: at(submitted),
                value: Some(1),
                epoch: None,
            },
            Some(submitted),
        ));
        for (slot, position, receipt) in fill {
            history.observe(event(
                &mut clock,
                Input::Effect {
                    generation: 1,
                    slot,
                    delta: 1,
                },
                Output::Receipt {
                    historical: false,
                    generation: 1,
                    slot,
                    lifetime: receipt.reference().0,
                    position: at(receipt.reference().1),
                    value: receipt.effect_value(),
                    epoch: None,
                },
                Some(position),
            ));
        }
        history.observe(event(
            &mut clock,
            Input::Status,
            Output::Status(1, 0, 0),
            None,
        ));
        history.seal_segment();
        history.observe(event(
            &mut clock,
            Input::Seal(1, 1),
            Output::Status(1, 1, 0),
            Some(sealed_at),
        ));
        history.observe(event(
            &mut clock,
            Input::Ack {
                submit: Box::new(input.clone()),
                lifetime: 1,
                position: at(submitted),
            },
            Output::Acknowledged,
            Some(acked),
        ));
        history.observe(event(
            &mut clock,
            Input::Seal(1, 1),
            Output::Status(1, 1, 0),
            Some(idempotent),
        ));
        let mut unknown = event(
            &mut clock,
            Input::Retire(1, 1),
            Output::Unknown,
            Some(witness.2),
        );
        // A log replacement on the old leader is not an application witness.
        // Inspect the surviving leader's actual log before choosing the branch
        // used to prepare the independent seam image.
        let survived = group
            .image(leader)
            .logs
            .get(&witness.2.index)
            .is_some_and(|entry| entry.log_id == witness.2);
        if survived && phase != TransferCrashPhase::DurableLog {
            history.observe(unknown);
        } else {
            unknown.applied_by = None;
            history.observe_omitted(unknown);
        }
        history.observe(event(
            &mut clock,
            Input::Retire(1, 1),
            Output::Status(1, 1, 1),
            Some(retry_at),
        ));
        history.observe(event(
            &mut clock,
            Input::Status,
            Output::Status(1, 1, 1),
            None,
        ));
        history.observe(event(&mut clock, input, Output::Retired, Some(delayed_at)));
        history.seal_segment();
        let survivors = (2..=8).map(|slot| (1, slot)).collect::<Vec<_>>();
        let evidence = history.finish(8, 0, 0, 0, [1, 1, 1, 8, 1], &survivors);
        if secure {
            write_secure_history(
                &match lagging {
                    Some(i) => format!("retirement-{exit}-short-{}", i + 1),
                    None => format!("retirement-{exit}"),
                },
                &serde_json::json!({
                    "phase": format!("{phase:?}"),
                    "exit": exit,
                    "position": at(witness.2),
                    "history": evidence,
                }),
            );
        }
        eprintln!(
            "retirement crash witness exit={exit} survived={survived} history={}",
            evidence["witness"]
        );
        group.restart(0).await;
        let head = group.image(leader).machine.last_applied.unwrap();
        group.wait_applied(0, head).await;
        assert_eq!(group.image(0).machine.lifecycle_pairs.len(), 7);
        assert_eq!(group.image(0).machine.commit_sequence, 8);
        group.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_mutation_seal_and_actual_lost_reply_have_one_legal_history() {
    pending_mutation_and_seal(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_pending_mutation_seal_and_actual_lost_reply_have_one_legal_history() {
    pending_mutation_and_seal(true).await;
}

async fn pending_mutation_and_seal(secure: bool) {
    let _exclusive = process_harness_lock().lock().await;
    let group = Cluster::start_mode(secure).await;
    let registration = group.image(0).machine.lifecycle.unwrap().registration;
    let key = fixture::key(&registration, 1, 1);
    let intent = fixture::effect(&registration, &key, 1);
    let submit = Action::Submit {
        key: key.clone(),
        intent: intent.clone(),
    };
    let input = Input::Effect {
        generation: 1,
        slot: 1,
        delta: 1,
    };
    let reconcile = || async {
        match process_control(
            &group.controls[0],
            ProcessControl::ReconcileLifecycle(Box::new((key.clone(), intent.clone()))),
        )
        .await
        {
            Ok(ProcessControlReply::LifecycleReconciled(true, result)) => result,
            result => panic!("expected authoritative reconciliation: {result:?}"),
        }
    };
    let call = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let token = format!("combined-lost-{call}");
    let request = serde_json::to_vec(&ControlRequest {
        id: call,
        command: ProcessControl::Lifecycle {
            action: Box::new(submit.clone()),
            suppress: Some(token.clone()),
        },
    })
    .unwrap();
    // Invoke the caller and hold transmission until the open read completes.
    // The test releases a real TCP submission, then orders the seal before
    // receiving the first connection's deliberately suppressed response.
    let (release, transmit) = oneshot::channel();
    let (sent, wait_sent) = oneshot::channel();
    let endpoint = group.controls[0].clone();
    let mut pending = Box::pin(async move {
        transmit.await.unwrap();
        let mut stream = TcpStream::connect(endpoint).await.unwrap();
        write_control(&mut stream, &request).await.unwrap();
        sent.send(()).unwrap();
        stream
    });
    let mut recorder = Recorder::new();
    tokio::select! {
        _ = &mut pending => panic!("submission passed the held send boundary"),
        read = reconcile() => assert_eq!(read, ResultKind::OpenAbsent),
    }
    recorder.observe(Event {
        id: 2,
        invoke: 2,
        end: Some(3),
        applied_by: None,
        position: None,
        barrier: true,
        input: Input::Reconcile(Box::new(input.clone())),
        output: Output::OpenAbsent,
    });
    release.send(()).unwrap();
    let (mut pending, sent) = tokio::join!(pending, wait_sent);
    sent.unwrap();
    let witness = group
        .store(0)
        .with_extension(format!("lifecycle-delivery-{token}"));
    // The same server handles one accepted control at a time. Establish
    // submission order via its application witness before issuing the seal.
    // The caller still has no result from the first connection.
    tokio::time::timeout(Duration::from_secs(3), async {
        while !witness.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("child witnessed application before seal");
    let (sealed_at, sealed) = group
        .action(
            0,
            Action::Seal {
                generation: 1,
                through: 1,
            },
        )
        .await;
    assert_eq!(sealed, status(1, 1, 0));
    let lost = tokio::time::timeout(Duration::from_secs(3), read_control(&mut pending))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(lost.kind(), std::io::ErrorKind::UnexpectedEof, "{lost}");
    let applied: (String, u64, LogId<u64>, Action) =
        serde_json::from_slice(&std::fs::read(witness).unwrap()).unwrap();
    assert_eq!(
        (applied.0, applied.1, applied.3),
        (token, call, submit.clone())
    );
    assert!(applied.2.index < sealed_at.index);
    recorder.observe(Event {
        id: 1,
        invoke: 1,
        end: None,
        applied_by: Some(6),
        position: Some(at(applied.2)),
        barrier: false,
        input: input.clone(),
        output: Output::Unknown,
    });
    recorder.observe(Event {
        id: 4,
        invoke: 4,
        end: Some(6),
        applied_by: None,
        position: Some(at(sealed_at)),
        barrier: false,
        input: Input::Seal(1, 1),
        output: Output::Status(1, 1, 0),
    });
    let ResultKind::Historical(receipt) = reconcile().await else {
        panic!("sealed request retains its receipt")
    };
    assert_eq!(receipt.reference(), (1, applied.2));
    assert_eq!(receipt.effect_value(), Some(1));
    let receipt_output = Output::Receipt {
        historical: true,
        generation: 1,
        slot: 1,
        lifetime: 1,
        position: at(applied.2),
        value: receipt.effect_value(),
        epoch: None,
    };
    recorder.observe(Event {
        id: 8,
        invoke: 8,
        end: Some(9),
        applied_by: None,
        position: None,
        barrier: true,
        input: Input::Reconcile(Box::new(input.clone())),
        output: receipt_output.clone(),
    });
    let (retried_at, retried) = group.action(0, submit).await;
    assert_eq!(retried, ResultKind::Historical(receipt));
    let mut clock = 9;
    recorder.observe(event(&mut clock, input, receipt_output, Some(retried_at)));
    let boundary = group.status(0).await;
    assert_eq!(boundary, status(1, 1, 0));
    recorder.observe(event(
        &mut clock,
        Input::Status,
        Output::Status(1, 1, 0),
        None,
    ));
    recorder.seal_segment();
    let observed = group.image(0).machine;
    assert_eq!(observed.commit_sequence, 1);
    assert_eq!(observed.lifecycle_pairs.len(), 1);
    assert_eq!(observed.resources["resource-1"], 1);
    let evidence = recorder.finish(1, 0, 0, 0, [1, 1, 0, 1, 0], &[(1, 1)]);
    assert_eq!(evidence["verdict"], "PASS");
    let output = if secure {
        "TRINCARO_TEST_SECURE_COMBINED_OUT"
    } else {
        "TRINCARO_TEST_LIFECYCLE_COMBINED_EVIDENCE"
    };
    if let Some(path) = std::env::var_os(output) {
        std::fs::write(path, serde_json::to_vec_pretty(&evidence).unwrap()).unwrap();
    }
    eprintln!(
        "pending mutation call={call} applied={} lost=EOF seal={sealed_at} branches={} witness={}",
        applied.2, evidence["branches"], evidence["witness"]
    );
    group.finish().await;
}

// Independent reader for the observed command and replicated row. In this
// fixture both registered names are known. Check byte offsets from the
// contract, without decoding through Command or its production accessors.
fn inspect_d2_approval(
    command: &d2::Command,
    candidate: u64,
    expected: u64,
    witness_kind: u8,
) -> [u8; 16] {
    fn number(bytes: &mut &[u8]) -> u64 {
        let (head, rest) = bytes.split_at(8);
        *bytes = rest;
        u64::from_be_bytes(head.try_into().unwrap())
    }

    fn peer(bytes: &mut &[u8]) -> String {
        let (len, rest) = bytes.split_first().unwrap();
        let (label, tail) = rest.split_at(*len as usize);
        *bytes = tail;
        String::from_utf8(label.to_vec()).unwrap()
    }

    let wire: Vec<u8> = serde_json::from_value(serde_json::to_value(command).unwrap()).unwrap();
    let after_tag = wire.strip_prefix(b"trincaro-d2-admission-v1\0").unwrap();
    let mut fields = &after_tag[32..];
    assert_eq!(&fields[..4], &[0, 0, 0, 1]);
    fields = &fields[4..];
    let name = peer(&mut fields);
    assert_eq!(number(&mut fields), candidate);
    assert_eq!(number(&mut fields), expected);
    let nonce = fields[..16].try_into().unwrap();
    assert_ne!(nonce, [0; 16]);
    assert_eq!(fields[16], witness_kind);
    fields = &fields[17..];
    let approver = peer(&mut fields);
    assert_eq!(name == approver, witness_kind == 1);
    assert_eq!(number(&mut fields), 1);
    assert_eq!(number(&mut fields), 1);
    assert!(fields.is_empty());
    nonce
}

#[derive(Default)]
struct LiveAdmissionLedger {
    latest: BTreeMap<u64, (u64, d2::Command, LogId<u64>)>,
}

impl LiveAdmissionLedger {
    fn applied(&mut self, peer: u64, expected: u64, command: &d2::Command, at: LogId<u64>) {
        let prior = self.latest.get(&peer);
        assert_eq!(prior.map_or(0, |row| row.0), expected);
        if let Some((_, _, previous)) = prior {
            assert!(at.index > previous.index);
        }
        let generation = expected.checked_add(1).unwrap();
        self.latest.insert(peer, (generation, command.clone(), at));
    }

    fn assert_image(&self, image: &PersistedRaftStore) {
        let stored = serde_json::to_value(image.machine.peer_admissions.as_ref().unwrap()).unwrap();
        let rows = stored["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for (i, row) in rows.iter().enumerate() {
            match self.latest.get(&((i + 1) as u64)) {
                None => assert!(row.is_null()),
                Some((_, command, position)) => {
                    assert_eq!(row["command"], serde_json::to_value(command).unwrap());
                    assert_eq!(row["position"], serde_json::to_value(position).unwrap());
                    assert!(
                        image
                            .machine
                            .last_applied
                            .is_some_and(|at| at.index >= position.index)
                    );
                }
            }
        }
    }
}

async fn prepare_d2_remote(control: &str, target: u64, slot: usize) -> d2::Command {
    match process_control(control, ProcessControl::D2PrepareRemote { target, slot })
        .await
        .unwrap()
    {
        ProcessControlReply::D2Approval(Some((binding, None))) => binding,
        other => panic!("expected an exact approved remote offer: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_distinct_lifetimes_compete_for_one_peer_generation() {
    let _process = process_harness_lock().lock().await;
    let mut group = Cluster::start_profile(true, true).await;
    let mut offers = Vec::new();
    for slot in 0..2 {
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Generation(2))
                .await
                .unwrap(),
            ProcessControlReply::D2Generation(Some(0))
        ));
        assert!(matches!(
            process_control(&group.controls[1], ProcessControl::D2Bind(0))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        offers.push(prepare_d2_remote(&group.controls[0], 2, slot).await);
        if slot == 0 {
            group.stop(1).await;
            group.restart(1).await;
        }
    }
    assert_ne!(
        inspect_d2_approval(&offers[0], 2, 0, 2),
        inspect_d2_approval(&offers[1], 2, 0, 2),
    );

    use super::d2_history::{self as history, Call, Offer, ResultAt, Seam, Verdict};
    let submit = |slot| process_control(&group.controls[0], ProcessControl::D2SubmitPrepared(slot));
    let clock = AtomicU64::new(1);
    let observed = async |slot| {
        let start = clock.fetch_add(1, Ordering::SeqCst);
        let reply = submit(slot).await.unwrap();
        (start, clock.fetch_add(1, Ordering::SeqCst), reply)
    };
    let (a, b) = tokio::join!(observed(0), observed(1));
    let observations = [a, b];
    assert!(observations[0].0 < observations[1].1 && observations[1].0 < observations[0].1);
    let calls: Vec<_> = observations
        .iter()
        .enumerate()
        .map(|(slot, (start, end, reply))| {
            let result = match reply {
                ProcessControlReply::D2Applied(Some(d2::ApplyResult::Admitted(at))) => {
                    ResultAt::Applied(*at)
                }
                ProcessControlReply::D2Applied(Some(d2::ApplyResult::Conflict)) => {
                    ResultAt::Conflict
                }
                other => panic!("unexpected admission race result: {other:?}"),
            };
            Call {
                id: slot as u64,
                start: *start,
                end: Some(*end),
                offer: Offer::observed(&offers[slot], 2, 0, 1, 1),
                locally_approved: true,
                result,
            }
        })
        .collect();
    let (winner, position) = calls
        .iter()
        .enumerate()
        .find_map(|(slot, call)| match call.result {
            ResultAt::Applied(at) => Some((slot, at)),
            _ => None,
        })
        .expect("one competing approval advanced the row");
    let Verdict::Pass(seam) = history::check(&calls, Seam::default(), None, 20_000) else {
        panic!("no independent overlapping admission witness");
    };
    assert!(matches!(
        history::check(&calls, Seam::default(), Some(&Seam::default()), 20_000),
        Verdict::Fail
    ));
    assert!(matches!(
        history::check(&calls, Seam::default(), None, 0),
        Verdict::Inconclusive
    ));
    let late = [
        Call {
            id: 5,
            start: 0,
            end: None,
            offer: calls[winner].offer.clone(),
            locally_approved: true,
            result: ResultAt::Suppressed(position),
        },
        Call {
            id: 6,
            start: 1,
            end: Some(2),
            offer: calls[winner].offer.clone(),
            locally_approved: false,
            result: ResultAt::NotYet,
        },
        Call {
            id: 7,
            start: 3,
            end: Some(4),
            offer: calls[winner].offer.clone(),
            locally_approved: false,
            result: ResultAt::Exact(position),
        },
    ];
    assert!(matches!(
        history::check(&late, Seam::default(), Some(&seam), 20_000),
        Verdict::Pass(_)
    ));
    let mut fabricated = Call {
        id: 8,
        start: 5,
        end: Some(6),
        offer: calls[winner].offer.clone(),
        locally_approved: false,
        result: ResultAt::Applied(position),
    };
    assert!(matches!(
        history::check(
            std::slice::from_ref(&fabricated),
            Seam::default(),
            None,
            20_000
        ),
        Verdict::Fail
    ));
    fabricated.locally_approved = true;
    assert!(matches!(
        history::check(
            std::slice::from_ref(&fabricated),
            (*seam).clone(),
            None,
            20_000
        ),
        Verdict::Fail
    ));
    fabricated.id = 9;
    fabricated.end = None;
    fabricated.result = ResultAt::Unresolved(position);
    let Verdict::Pass(skipped) = history::check(
        std::slice::from_ref(&fabricated),
        Seam::default(),
        None,
        20_000,
    ) else {
        panic!("unresolved call may be omitted");
    };
    let read = Call {
        id: 10,
        start: 7,
        end: Some(8),
        offer: fabricated.offer.clone(),
        locally_approved: false,
        result: ResultAt::Exact(position),
    };
    assert!(matches!(
        history::check(std::slice::from_ref(&read), *skipped, None, 20_000),
        Verdict::Fail
    ));
    let pending = Seam::carrying(&fabricated);
    assert!(matches!(
        history::check(
            std::slice::from_ref(&fabricated),
            Seam::default(),
            Some(&pending),
            20_000
        ),
        Verdict::Pass(_)
    ));
    assert!(matches!(
        history::check(&[read], pending, None, 20_000),
        Verdict::Pass(_)
    ));
    assert!(matches!(submit(winner).await.unwrap(),
        ProcessControlReply::D2Applied(Some(d2::ApplyResult::ExactRetry(at))) if at == position));
    assert!(matches!(
        process_control(
            &group.controls[0],
            ProcessControl::D2Reconcile(offers[1 - winner].clone())
        )
        .await
        .unwrap(),
        ProcessControlReply::D2Reconciled(d2::ReadResult::Conflict)
    ));
    let mut ledger = LiveAdmissionLedger::default();
    ledger.applied(2, 0, &offers[winner], position);
    for voter in 0..3 {
        group.wait_applied(voter, position).await;
        ledger.assert_image(&group.image(voter));
        seam.assert_image(&group.image(voter));
    }
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2Active).await.unwrap(),
        ProcessControlReply::D2Flag(active) if active == (winner == 1)
    ));
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2Bind(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    group.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_process_hello_commit_replay_and_rejoin() {
    let _process = process_harness_lock().lock().await;
    let mut group = Cluster::start_profile(true, true).await;
    use super::d2_history::{Linked, ResultAt};
    let mut linked = Linked::default();
    let mut ledger = LiveAdmissionLedger::default();
    let mut replacement_replay = None;
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Active)
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    for voter in [0, 1] {
        let expected = match process_control(
            &group.controls[0],
            ProcessControl::D2Generation((voter + 1) as u64),
        )
        .await
        .unwrap()
        {
            ProcessControlReply::D2Generation(Some(expected)) => expected,
            other => panic!("authoritative generation unavailable: {other:?}"),
        };
        assert_eq!(expected, 0);
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2Bind(expected))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
    }
    for (voter, target) in [(0, None), (1, Some(2))] {
        let response = process_control(
            &group.controls[0],
            ProcessControl::D2Approve {
                target,
                revision: 1,
                suppress: false,
            },
        )
        .await
        .unwrap();
        let ProcessControlReply::D2Approval(Some((
            binding,
            Some(d2::ApplyResult::Admitted(position)),
        ))) = response
        else {
            panic!("expected first admission from scoped operator: {response:?}");
        };
        let old_nonce = inspect_d2_approval(
            &binding,
            (voter + 1) as u64,
            0,
            if voter == 0 { 1 } else { 2 },
        );
        linked.observe(
            &binding,
            (voter + 1) as u64,
            0,
            1,
            true,
            ResultAt::Applied(position),
        );
        ledger.applied((voter + 1) as u64, 0, &binding, position);
        for follower in 0..3 {
            group.wait_applied(follower, position).await;
            ledger.assert_image(&group.image(follower));
            assert_eq!(
                group.image(follower).machine.peer_admissions,
                group.image(0).machine.peer_admissions
            );
        }
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2Active)
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Replay).await.unwrap(),
            ProcessControlReply::D2Applied(Some(d2::ApplyResult::ExactRetry(at))) if at == position
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Reconcile(binding.clone())).await.unwrap(),
            ProcessControlReply::D2Reconciled(d2::ReadResult::ExactCurrent(at)) if at == position
        ));
        linked.observe(
            &binding,
            (voter + 1) as u64,
            0,
            1,
            true,
            ResultAt::Retry(position),
        );
        if voter == 0 {
            continue;
        }
        group.stop(voter).await;
        group.restart(voter).await;
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2Active)
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(false)
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Generation(2))
                .await
                .unwrap(),
            ProcessControlReply::D2Generation(Some(1))
        ));
        group.wait_applied(voter, position).await;
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2Bind(1))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2Bind(0))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(false)
        ));
        let lost = process_control(
            &group.controls[0],
            ProcessControl::D2Approve {
                target: Some(2),
                revision: 1,
                suppress: true,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(lost.kind(), std::io::ErrorKind::UnexpectedEof);
        let (_, new_binding, result): (u64, d2::Command, Option<d2::ApplyResult>) =
            serde_json::from_slice(
                &std::fs::read(group.store(0).with_extension("d2-delivery")).unwrap(),
            )
            .unwrap();
        let Some(d2::ApplyResult::Admitted(next)) = result else {
            panic!("{result:?}")
        };
        linked.observe(&new_binding, 2, 1, 1, true, ResultAt::Suppressed(next));
        assert!(next.index > position.index);
        assert_ne!(new_binding, binding);
        assert_ne!(inspect_d2_approval(&new_binding, 2, 1, 2), old_nonce);
        assert!(matches!(
            process_control(
                &group.controls[0],
                ProcessControl::D2Reconcile(binding.clone())
            )
            .await
            .unwrap(),
            ProcessControlReply::D2Reconciled(d2::ReadResult::SupersededUnknown)
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Reconcile(new_binding.clone())).await.unwrap(),
            ProcessControlReply::D2Reconciled(d2::ReadResult::ExactCurrent(at)) if at == next
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2ReconcileWithWitness(binding.clone(), Some(2))).await.unwrap(),
            ProcessControlReply::D2Reconciled(d2::ReadResult::ExactHistorical(at)) if at == position
        ));
        linked.observe(&binding, 2, 0, 1, false, ResultAt::UnknownHistorical);
        linked.observe(
            &binding,
            2,
            0,
            1,
            false,
            ResultAt::WitnessedHistorical(position),
        );
        ledger.applied(2, 1, &new_binding, next);
        replacement_replay = Some((new_binding, next));
        group.wait_applied(voter, next).await;
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2Active)
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
    }
    let (binding, last) = replacement_replay.expect("witnessed suppressed admission");
    for voter in 0..3 {
        group.wait_applied(voter, last).await;
        ledger.assert_image(&group.image(voter));
    }
    group.stop(0).await;
    for voter in [1, 2] {
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::EnableElection)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    let replacement = process_leader_excluding(&group.controls, 1).await as usize - 1;
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let at = group.image(replacement).machine.last_applied;
            if at.is_some_and(|at| {
                at.leader_id.term > last.leader_id.term
                    && at.leader_id.node_id == (replacement + 1) as u64
            }) && [1, 2]
                .into_iter()
                .all(|i| group.image(i).machine.last_applied == at)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replacement current-term entry applied by surviving quorum");
    assert!(matches!(
        process_control(&group.controls[replacement], ProcessControl::D2ReplayCommitted(binding.clone()))
            .await.unwrap(),
        ProcessControlReply::D2Applied(Some(d2::ApplyResult::ExactRetry(at))) if at == last
    ));
    linked.observe(&binding, 2, 1, 1, false, ResultAt::Exact(last));
    linked.seal(&group.image(replacement));
    group.restart(0).await;
    group.wait_applied(0, last).await;
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Active)
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    for voter in 0..3 {
        ledger.assert_image(&group.image(voter));
    }
    assert!(matches!(
        process_control(
            &group.controls[replacement],
            ProcessControl::D2Generation(1)
        )
        .await
        .unwrap(),
        ProcessControlReply::D2Generation(Some(1))
    ));
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Bind(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let rejoin = prepare_d2_remote(&group.controls[replacement], 1, 0).await;
    let failed = 3 - replacement;
    let id = "linked-rejoin-follower";
    let phase = AdmissionCrashPhase::BeforeMachine;
    assert!(matches!(
        process_control(&group.controls[failed], ProcessControl::D2ArmFollower {
            id: id.into(), phase, command: rejoin.clone(),
        }).await.unwrap(),
        ProcessControlReply::CrashHookArmed { arm_id } if arm_id == id
    ));
    let response = process_control(
        &group.controls[replacement],
        ProcessControl::D2SubmitPrepared(0),
    )
    .await
    .unwrap();
    let ProcessControlReply::D2Applied(Some(d2::ApplyResult::Admitted(at))) = response else {
        panic!("remote approval after replacement: {response:?}");
    };
    assert_eq!(
        group.children[failed].take().unwrap().exit().await.code(),
        Some(96)
    );
    let (armed, exit_phase, appended, command): (
        String,
        AdmissionCrashPhase,
        LogId<u64>,
        d2::Command,
    ) = serde_json::from_slice(
        &std::fs::read(group.store(failed).with_extension("d2-crash")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (armed.as_str(), exit_phase, appended, &command),
        (id, phase, at, &rejoin)
    );
    let before_recovery = group.image(failed);
    assert!(
        before_recovery
            .committed
            .is_some_and(|committed| committed.index >= at.index)
    );
    assert!(
        before_recovery
            .machine
            .last_applied
            .is_some_and(|applied| applied.index < at.index)
    );
    ledger.assert_image(&before_recovery);
    linked.observe(
        &rejoin,
        1,
        1,
        replacement as u64 + 1,
        true,
        ResultAt::Applied(at),
    );
    ledger.applied(1, 1, &rejoin, at);
    group.restart(failed).await;
    for voter in 0..3 {
        group.wait_applied(voter, at).await;
        ledger.assert_image(&group.image(voter));
    }
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Active)
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    linked.seal(&group.image(0));
    for voter in 0..3 {
        group.stop(voter).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_process_crash_boundaries_preserve_the_exact_ordered_row() {
    let _process = process_harness_lock().lock().await;
    let phases = [
        (AdmissionCrashPhase::BeforeAppend, 94),
        (AdmissionCrashPhase::DurableAppend, 95),
        (AdmissionCrashPhase::BeforeMachine, 96),
        (AdmissionCrashPhase::DurableMachine, 97),
    ];
    for (phase, exit) in phases {
        let mut group = Cluster::start_profile(true, true).await;
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Generation(1))
                .await
                .unwrap(),
            ProcessControlReply::D2Generation(Some(0))
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Bind(0))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        let arm = format!("admission-{exit}");
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Arm {id: arm.clone(), phase}).await.unwrap(),
            ProcessControlReply::CrashHookArmed {arm_id} if arm_id == arm
        ));
        let unknown = process_control(&group.controls[0], ProcessControl::D2Replay)
            .await
            .unwrap_err();
        assert_eq!(unknown.kind(), std::io::ErrorKind::UnexpectedEof);
        let mut child = group.children[0].take().unwrap();
        assert_eq!(child.exit().await.code(), Some(exit));
        let (actual_arm, actual_phase, position, binding): (
            String,
            AdmissionCrashPhase,
            LogId<u64>,
            d2::Command,
        ) = serde_json::from_slice(
            &std::fs::read(group.store(0).with_extension("d2-crash")).unwrap(),
        )
        .unwrap();
        assert_eq!((actual_arm, actual_phase), (arm, phase));
        let recovered = group.image(0);
        let present = recovered.logs.get(&position.index).is_some_and(|entry| {
            entry.log_id == position && matches!(&entry.payload,
                EntryPayload::Normal(ReplicatedCommand::PeerAdmissionV1(command)) if *command == binding)
        });
        assert_eq!(present, exit != 94);
        assert_eq!(recovered.machine.last_applied == Some(position), exit == 97);
        if exit >= 96 {
            assert!(
                recovered
                    .committed
                    .is_some_and(|at| at.index >= position.index)
            );
        }
        let survived = if exit <= 95 { 0 } else { 1 };
        for voter in [1, 2] {
            assert!(matches!(
                process_control(&group.controls[voter], ProcessControl::EnableElection)
                    .await
                    .unwrap(),
                ProcessControlReply::Done
            ));
        }
        let leader = process_leader_excluding(&group.controls, 1).await as usize - 1;
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let left = group.image(1);
                let right = group.image(2);
                if let Some(at) = left.machine.last_applied
                    && at.leader_id.term > position.leader_id.term
                    && at.leader_id.node_id == (leader + 1) as u64
                    && right.machine.last_applied == Some(at)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("replacement leader current-term entry applied by healthy quorum");
        let read = process_control(
            &group.controls[leader],
            ProcessControl::D2Reconcile(binding.clone()),
        )
        .await
        .unwrap();
        match read {
            ProcessControlReply::D2Reconciled(d2::ReadResult::ExactCurrent(at)) => {
                assert_ne!(exit, 94);
                assert_eq!(at, position);
                assert!(matches!(
                    process_control(&group.controls[leader], ProcessControl::D2ReplayCommitted(binding))
                        .await.unwrap(),
                    ProcessControlReply::D2Applied(Some(d2::ApplyResult::ExactRetry(original)))
                        if original == position
                ));
            }
            ProcessControlReply::D2Reconciled(d2::ReadResult::NonCommitThrough(boundary)) => {
                assert_eq!(survived, 0);
                assert!(boundary.leader_id.term > position.leader_id.term);
                // The exact canonical bytes observed at the former leader
                // cannot recreate that process's private approval.
                for _ in 0..2 {
                    assert!(matches!(
                        process_control(
                            &group.controls[leader],
                            ProcessControl::D2ReplayCommitted(binding.clone())
                        )
                        .await
                        .unwrap(),
                        ProcessControlReply::D2Applied(None)
                    ));
                }
                assert!(matches!(
                    process_control(&group.controls[leader], ProcessControl::D2Generation(1))
                        .await
                        .unwrap(),
                    ProcessControlReply::D2Generation(Some(0))
                ));
            }
            other => panic!("authoritative recovery at {phase:?}: {other:?}"),
        }
        group.restart(0).await;
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Active)
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(false)
        ));
        group.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_process_snapshot_preserves_admission_after_covered_purge_and_suffix() {
    let _process = process_harness_lock().lock().await;
    let mut group = Cluster::start_profile(true, true).await;
    group.stop(2).await;
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Generation(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Generation(Some(0))
    ));
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Bind(0))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let response = process_control(
        &group.controls[0],
        ProcessControl::D2Approve {
            target: None,
            revision: 1,
            suppress: false,
        },
    )
    .await
    .unwrap();
    let ProcessControlReply::D2Approval(Some((binding, Some(d2::ApplyResult::Admitted(position))))) =
        response
    else {
        panic!("{response:?}");
    };
    assert!(matches!(
        process_control(
            &group.controls[0],
            ProcessControl::D2SnapshotPurge(position.index)
        )
        .await
        .unwrap(),
        ProcessControlReply::Done
    ));
    let (suffix, _) = group
        .action(
            0,
            Action::Seal {
                generation: 1,
                through: 1,
            },
        )
        .await;
    assert!(suffix.index > position.index);
    group.restart(2).await;
    group.wait_applied(2, suffix).await;
    let remote = group.image(2);
    assert_eq!(
        remote.machine.peer_admissions,
        group.image(0).machine.peer_admissions
    );
    assert_eq!(remote.machine.last_applied, Some(suffix));
    assert!(remote.purged.is_some_and(|at| at.index >= position.index));
    let installed = remote.snapshot.expect("actual remote snapshot");
    assert_eq!(installed.format_version, d2::IMAGE_VERSION);
    assert_eq!(installed.meta.last_log_id, Some(position));
    assert_eq!(
        installed.machine.peer_admissions,
        remote.machine.peer_admissions
    );
    group.stop(2).await;
    group.restart(2).await;
    assert_eq!(
        group.image(2).machine.peer_admissions,
        remote.machine.peer_admissions
    );
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Reconcile(binding)).await.unwrap(),
        ProcessControlReply::D2Reconciled(d2::ReadResult::ExactCurrent(at)) if at == position
    ));
    group.finish().await;
}

#[test]
fn d2_store_lock_excludes_a_second_opener_until_release() {
    let directory = directory();
    let path = directory.join("authority.json");
    let owner = lock_d2_store(&path).unwrap();
    assert!(matches!(
        lock_d2_store(&path),
        Err(AuthorityRuntimeError::IdentityConflict(_))
    ));
    assert!(!path.exists());
    drop(owner);
    lock_d2_store(&path).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2_follower_exits_preserve_current_admission_and_rejoin() {
    let _process = process_harness_lock().lock().await;
    for (phase, exit) in [
        (AdmissionCrashPhase::BeforeAppend, 94),
        (AdmissionCrashPhase::DurableAppend, 95),
        (AdmissionCrashPhase::BeforeMachine, 96),
        (AdmissionCrashPhase::DurableMachine, 97),
    ] {
        let mut group = Cluster::start_profile(true, true).await;
        let mut ledger = LiveAdmissionLedger::default();
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Generation(1))
                .await
                .unwrap(),
            ProcessControlReply::D2Generation(Some(0))
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Bind(0))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        let ProcessControlReply::D2Approval(Some((binding, None))) =
            process_control(&group.controls[0], ProcessControl::D2PrepareLocal)
                .await
                .unwrap()
        else {
            panic!("expected prepared exact local approval")
        };
        let id = format!("follower-{exit}");
        assert!(matches!(
            process_control(&group.controls[2], ProcessControl::D2ArmFollower {
                id: id.clone(), phase, command: binding.clone(),
            }).await.unwrap(),
            ProcessControlReply::CrashHookArmed { arm_id } if arm_id == id
        ));
        let ProcessControlReply::D2Applied(Some(d2::ApplyResult::Admitted(at))) =
            process_control(&group.controls[0], ProcessControl::D2Replay)
                .await
                .unwrap()
        else {
            panic!("healthy pair did not commit")
        };
        assert_eq!(
            group.children[2].take().unwrap().exit().await.code(),
            Some(exit)
        );
        let (actual, boundary, log, command): (
            String,
            AdmissionCrashPhase,
            LogId<u64>,
            d2::Command,
        ) = serde_json::from_slice(
            &std::fs::read(group.store(2).with_extension("d2-crash")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            (actual, boundary, log, command),
            (id, phase, at, binding.clone())
        );
        let failed = group.image(2);
        assert_eq!(failed.logs.contains_key(&at.index), exit >= 95);
        assert_eq!(failed.machine.last_applied == Some(at), exit == 97);
        if exit >= 96 {
            assert!(
                failed
                    .committed
                    .is_some_and(|committed| committed.index >= at.index)
            );
        }
        ledger.applied(1, 0, &binding, at);
        ledger.assert_image(&group.image(0));
        if exit == 94 {
            assert!(matches!(
                process_control(
                    &group.controls[0],
                    ProcessControl::D2SnapshotPurge(at.index)
                )
                .await
                .unwrap(),
                ProcessControlReply::Done
            ));
        }
        let (suffix, status) = group
            .action(
                0,
                Action::Seal {
                    generation: 1,
                    through: 1,
                },
            )
            .await;
        assert!(matches!(status, ResultKind::Status(_)));
        assert!(suffix.index > at.index);
        group.restart(2).await;
        group.wait_applied(2, suffix).await;
        assert_eq!(
            group.image(2).machine.peer_admissions,
            group.image(0).machine.peer_admissions
        );
        let recovered = group.image(2);
        ledger.assert_image(&recovered);
        if exit == 94 {
            let installed = recovered.snapshot.expect("actual authenticated snapshot");
            assert_eq!(installed.meta.last_log_id, Some(at));
            assert_eq!(recovered.machine.last_applied, Some(suffix));
        }
        assert!(matches!(
            process_control(&group.controls[2], ProcessControl::D2Active)
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(false)
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Reconcile(binding)).await.unwrap(),
            ProcessControlReply::D2Reconciled(d2::ReadResult::ExactCurrent(original)) if original == at
        ));
        group.finish().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn d2c_process_topology_uses_only_applied_admissions() {
    let _process = process_harness_lock().lock().await;
    if let Some(root) = std::env::var_os("TRINCARO_TEST_D2E_GUEST_RESUME") {
        resume_d2e_guest(PathBuf::from(root)).await;
        return;
    }
    let mut group = Cluster::start_profile(true, true).await;
    for control in &group.controls {
        assert!(matches!(
            process_control(control, ProcessControl::D2TopologyPaused(true))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
        assert!(matches!(
            process_control(control, ProcessControl::D2Topology(Some(2)))
                .await
                .unwrap(),
            ProcessControlReply::D2Topology(None)
        ));
        assert!(matches!(
            process_control(control, ProcessControl::D2Bind(0))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
    }
    if std::env::var_os("TRINCARO_TEST_D2E_GUEST_SAVE").is_some() {
        let leader = d2e_replacement(&group, LogId::default(), None).await;
        assert_eq!(leader, 0, "fresh fixture retains its initial leader");
        assert_eq!(group.status(leader).await, status(1, 0, 0));
    }
    for target in [None, Some(2), Some(3)] {
        let reply = process_control(
            &group.controls[0],
            ProcessControl::D2Approve {
                target,
                revision: 1,
                suppress: false,
            },
        )
        .await
        .unwrap();
        let ProcessControlReply::D2Approval(Some((_, Some(d2::ApplyResult::Admitted(at))))) = reply
        else {
            panic!("operator approval: {reply:?}");
        };
        for voter in 0..3 {
            group.wait_applied(voter, at).await;
        }
    }
    if let Some(path) = std::env::var_os("TRINCARO_TEST_D2E_GUEST_SAVE") {
        for control in &group.controls {
            assert!(matches!(
                process_control(control, ProcessControl::D2TopologyPaused(false))
                    .await
                    .unwrap(),
                ProcessControlReply::Done
            ));
        }
        wait_d2e_views(&group, &[0, 1, 2]).await;
        let registration = group.image(0).machine.lifecycle.unwrap().registration;
        let retired = fixture::key(&registration, 1, 1);
        let (_, result) = group
            .action(
                0,
                Action::Submit {
                    intent: fixture::effect(&registration, &retired, 1),
                    key: retired,
                },
            )
            .await;
        let ResultKind::Committed(retired_receipt) = result else {
            panic!("pre-reboot retired receipt")
        };
        assert_eq!(
            group
                .action(
                    0,
                    Action::Seal {
                        generation: 1,
                        through: 1
                    }
                )
                .await
                .1,
            status(1, 1, 0)
        );
        assert_eq!(
            group.action(0, retired_receipt.ack().unwrap()).await.1,
            ResultKind::Acknowledged
        );
        assert_eq!(
            group
                .action(
                    0,
                    Action::Retire {
                        generation: 1,
                        through: 1
                    }
                )
                .await
                .1,
            status(1, 1, 1)
        );
        let key = fixture::key(&registration, 1, 2);
        let intent = fixture::effect(&registration, &key, 1);
        let (position, result) = group.action(0, Action::Submit { key, intent }).await;
        let ResultKind::Committed(receipt) = result else {
            panic!("pre-reboot retained receipt")
        };
        for voter in 0..3 {
            group.wait_applied(voter, position).await;
        }
        for voter in 0..3 {
            group.stop(voter).await;
        }
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        let data = (
            &group.root,
            &group.peers,
            &group.provisions,
            boot.trim(),
            &receipt,
        );
        std::fs::write(path, serde_json::to_vec(&data).unwrap()).unwrap();
        eprintln!("d2e_guest_before boot={} applied={position}", boot.trim());
        return;
    }
    use crate::peer_lifecycle::observation::Reason;
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2HoldProbeFrom(1))
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2RunProbe)
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    let ProcessControlReply::D2Topology(Some(observer)) =
        process_control(&group.controls[0], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing observer view");
    };
    let ProcessControlReply::D2Topology(Some(helper)) =
        process_control(&group.controls[2], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing helper view");
    };
    assert_eq!(
        observer.observations,
        vec![(2, Reason::Timeout, Some((3, Reason::Direct)), false, true)]
    );
    assert_eq!(
        helper.observations,
        vec![(2, Reason::Direct, None, false, true)]
    );
    // A receives C's independently produced sample of B without replacing
    // its own attributed observation of B. Repeat the exact pull.
    for _ in 0..2 {
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Pull(3))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(&group.controls[0], ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("missing receiving view");
        };
        assert_eq!(view.observations, observer.observations);
        assert_eq!(
            view.imports,
            vec![(3, 2, 1, false, Some((Reason::Direct, None)))]
        );
    }
    // B pulls A's stream. A can export its attributed result about B,
    // while C's observation remains owned and exportable only by C.
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2Pull(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2Topology(Some(view)) =
        process_control(&group.controls[1], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing receiving view");
    };
    assert_eq!(
        view.imports,
        vec![(1, 2, 1, false, Some((Reason::Timeout, Some(3))))]
    );
    let composed_wire = std::env::var_os("TRINCARO_TEST_D2E_WIRE").is_some();
    let mut wire_receipt = None;
    if composed_wire || std::env::var_os("TRINCARO_TEST_D2D_WIRE").is_some() {
        // Keep the admitted lifetime and route stable while the control lane
        // is unavailable, then resume pulls through the same authenticated origin.
        if composed_wire {
            let registration = group.image(0).machine.lifecycle.unwrap().registration;
            let key = fixture::key(&registration, 1, 1);
            let intent = fixture::effect(&registration, &key, 1);
            let (_, result) = group
                .action(
                    0,
                    Action::Submit {
                        key: key.clone(),
                        intent: intent.clone(),
                    },
                )
                .await;
            let ResultKind::Committed(receipt) = result else {
                panic!("pre-control-fault receipt")
            };
            wire_receipt = Some((key, intent, receipt));
        }
        let before = group.image(0).machine;
        assert!(matches!(
            process_control(&group.controls[2], ProcessControl::D2HoldControl(true))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Pull(3))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(false)
        ));
        assert!(matches!(
            process_control(&group.controls[2], ProcessControl::D2HoldControl(false))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
        assert_eq!(before, group.image(0).machine);
        // The origin remains an enrolled authenticated process. Only this
        // focused fixture edits the sample on its next pull response.
        for (offered, alternate, retained, conflict, payload) in [
            (2, false, 2, false, Some((Reason::Direct, None))),
            (1, false, 2, false, Some((Reason::Direct, None))),
            (2, true, 2, true, None),
            (2, false, 2, true, None),
            (3, false, 3, false, Some((Reason::Direct, None))),
        ] {
            assert!(matches!(
                process_control(
                    &group.controls[2],
                    ProcessControl::D2PullFixture(offered, alternate)
                )
                .await
                .unwrap(),
                ProcessControlReply::Done
            ));
            assert!(matches!(
                process_control(&group.controls[0], ProcessControl::D2Pull(3))
                    .await
                    .unwrap(),
                ProcessControlReply::D2Flag(true)
            ));
            let ProcessControlReply::D2Topology(Some(view)) =
                process_control(&group.controls[0], ProcessControl::D2Topology(None))
                    .await
                    .unwrap()
            else {
                panic!("missing receiving view");
            };
            assert_eq!(view.imports, vec![(3, 2, retained, conflict, payload)]);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2Pull(3))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(&group.controls[0], ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("missing receiving view after expiry");
        };
        assert_eq!(view.imports, vec![(3, 2, 3, false, None)]);
        if composed_wire {
            assert!(matches!(
                process_control(&group.controls[2], ProcessControl::D2PullFixture(4, false))
                    .await
                    .unwrap(),
                ProcessControlReply::Done
            ));
            assert!(matches!(
                process_control(&group.controls[0], ProcessControl::D2Pull(3))
                    .await
                    .unwrap(),
                ProcessControlReply::D2Flag(true)
            ));
            let ProcessControlReply::D2Topology(Some(view)) =
                process_control(&group.controls[0], ProcessControl::D2Topology(None))
                    .await
                    .unwrap()
            else {
                panic!("fresh view")
            };
            assert_eq!(
                view.imports,
                vec![(3, 2, 4, false, Some((Reason::Direct, None)))]
            );
        }
    }
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2HoldProbeFrom(0))
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    // Two joiners use the same contact in succession. Make the walk and
    // pending direct NEIGHBOR deterministic without bypassing the wire.
    for voter in [1, 2, 0, 1] {
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2RunTopology)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    for (index, control) in group.controls.iter().enumerate() {
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(control, ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("missing local topology");
        };
        let expected = (1..=3)
            .filter(|id| *id != index as u64 + 1)
            .collect::<Vec<_>>();
        assert_eq!(view.active, expected);
    }
    for control in &group.controls {
        assert!(matches!(
            process_control(control, ProcessControl::D2TopologyPaused(false))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    let before = group.image(0).machine;
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let mut ready = true;
            for (index, control) in group.controls.iter().enumerate() {
                let ProcessControlReply::D2Topology(Some(view)) =
                    process_control(control, ProcessControl::D2Topology(None))
                        .await
                        .unwrap()
                else {
                    panic!("admitted process must expose a local view");
                };
                assert!(
                    view.active.len() <= 2 && view.passive.len() <= 1 && view.pending.len() <= 2
                );
                assert!(
                    view.active
                        .iter()
                        .all(|id| *id != index as u64 + 1 && !view.passive.contains(id))
                );
                ready &= view.active.len() == 2
                    && view
                        .observations
                        .iter()
                        .any(|entry| entry.1 == crate::peer_lifecycle::observation::Reason::Direct);
            }
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("admitted processes establish authenticated relationships and probe directly");
    let after = group.image(0).machine;
    assert_eq!(before.peer_admissions, after.peer_admissions);
    assert_eq!(before.membership, after.membership);
    assert_eq!(before.authorities, after.authorities);
    assert_eq!(before.fences, after.fences);
    assert_eq!(before.resources, after.resources);
    assert_eq!(before.requests, after.requests);
    assert_eq!(before.receipts, after.receipts);
    if let Some((key, intent, receipt)) = wire_receipt {
        assert!(
            matches!(process_control(&group.controls[0],ProcessControl::ReconcileLifecycle(Box::new((key,intent))))
            .await.unwrap(),ProcessControlReply::LifecycleReconciled(true,ResultKind::Historical(found)) if found == receipt)
        );
        eprintln!(
            "d2e_wire control_timeout=true conflict=true expired_floor=true higher_restoration=true topology_rebuilt=true exact_receipt=true"
        );
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2E_CONTENTION").is_some() {
        exercise_d2e_contention(&group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2E_QUARANTINE").is_some() {
        exercise_d2e_quarantine(&mut group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2E_EXPIRY").is_some() {
        exercise_d2e_expiry(&group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2E_ADMISSION_RECOVERY").is_some() {
        exercise_d2e_admission_recovery(&mut group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2E_CONNECTED").is_some() {
        exercise_d2e_connected(&group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2E_COMPOSED").is_some() {
        exercise_d2e_composed(&mut group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_HELPER").is_some() {
        exercise_d2c_helper(&group).await;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_GAP_REPAIR").is_some() {
        exercise_d2c_gap_repair(&group).await;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_PERIODIC").is_some() {
        exercise_d2c_periodic(&group).await;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_SUPERSESSION").is_some() {
        exercise_d2c_publication_races(&mut group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2D_SUPERSESSION").is_some() {
        exercise_d2c_publication_races(&mut group).await;
        exercise_d2d_receiver_restart(&mut group).await;
        group.finish().await;
        return;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_TOPOLOGY_WIRE").is_some() {
        exercise_d2c_topology_wire(&group).await;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_ADVERSE").is_some() {
        measure_d2c_adverse(&group).await;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_COMPARE").is_some()
        || std::env::var_os("TRINCARO_TEST_D2D_COMPARE").is_some()
    {
        measure_d2c_maintenance(&group).await;
    }
    if std::env::var_os("TRINCARO_TEST_D2C_RECOVERY").is_some() {
        exercise_d2c_restart(&mut group).await;
    }
    group.finish().await;
}

async fn resume_d2e_guest(checkpoint: PathBuf) {
    type Checkpoint = (
        PathBuf,
        [String; 3],
        [Option<PathBuf>; 3],
        String,
        Box<crate::raft_authority::lifecycle::Receipt>,
    );
    let (root, peers, provisions, previous_boot, receipt): Checkpoint =
        serde_json::from_slice(&std::fs::read(checkpoint).unwrap()).unwrap();
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    assert_ne!(boot.trim(), previous_boot);
    let mut group = Cluster {
        root,
        peers,
        provisions,
        d2: true,
        children: vec![None, None, None],
        controls: Default::default(),
        evidence: Vec::new(),
    };
    let before = group.image(0).machine;
    for voter in 0..3 {
        group.restart(voter).await;
        assert!(matches!(
            process_control(
                &group.controls[voter],
                ProcessControl::D2TopologyPaused(true)
            )
            .await
            .unwrap(),
            ProcessControlReply::Done
        ));
        assert!(matches!(
            process_control(&group.controls[voter], ProcessControl::D2Topology(None))
                .await
                .unwrap(),
            ProcessControlReply::D2Topology(None)
        ));
    }
    enable_process_elections(&group.controls).await;
    let (_, position) = receipt.reference();
    let leader = d2e_replacement(&group, position, None).await;
    for control in &group.controls {
        assert!(matches!(
            process_control(control, ProcessControl::D2Bind(1))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
    }
    for voter in std::iter::once(leader).chain((0..3).filter(|voter| *voter != leader)) {
        let target = (voter != leader).then_some(voter as u64 + 1);
        let reply = process_control(
            &group.controls[leader],
            ProcessControl::D2Approve {
                target,
                revision: 1,
                suppress: false,
            },
        )
        .await
        .unwrap();
        let ProcessControlReply::D2Approval(Some((_, Some(d2::ApplyResult::Admitted(at))))) = reply
        else {
            panic!("post-reboot admission at voter {voter} leader {leader}: {reply:?}");
        };
        for peer in 0..3 {
            group.wait_applied(peer, at).await;
        }
    }
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let key = fixture::key(&registration, 1, 2);
    let intent = fixture::effect(&registration, &key, 1);
    assert!(
        matches!(process_control(&group.controls[leader], ProcessControl::ReconcileLifecycle(Box::new((key,intent)))).await.unwrap(),
        ProcessControlReply::LifecycleReconciled(true, ResultKind::Historical(found)) if found == receipt)
    );
    let after = group.image(leader).machine;
    assert_d2e_authoritative(&before, &after);
    assert_eq!(before.lifecycle_pairs, after.lifecycle_pairs);
    assert_ne!(before.peer_admissions, after.peer_admissions);
    for control in &group.controls {
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(control, ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("post-reboot admitted view")
        };
        assert!(
            view.active.is_empty()
                && view.passive.is_empty()
                && view.pending.is_empty()
                && view.observations.is_empty()
                && view.imports.is_empty()
        );
        assert!(matches!(
            process_control(control, ProcessControl::D2TopologyPaused(false))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    wait_d2e_views(&group, &[0, 1, 2]).await;
    let retired = fixture::key(&registration, 1, 1);
    let intent = fixture::effect(&registration, &retired, 1);
    assert!(matches!(
        process_control(
            &group.controls[leader],
            ProcessControl::ReconcileLifecycle(Box::new((retired.clone(), intent.clone())))
        )
        .await
        .unwrap(),
        ProcessControlReply::LifecycleReconciled(true, ResultKind::Retired)
    ));
    assert_eq!(
        group
            .action(
                leader,
                Action::Submit {
                    key: retired,
                    intent
                }
            )
            .await
            .1,
        ResultKind::Retired
    );
    let key = fixture::key(&registration, 1, 3);
    let (position, result) = group
        .action(
            leader,
            Action::Submit {
                intent: fixture::effect(&registration, &key, 1),
                key,
            },
        )
        .await;
    assert!(matches!(result, ResultKind::Committed(_)));
    eprintln!(
        "d2e_guest_after boot={} previous_boot={previous_boot} applied={position} exact_receipt=true retired_refused=true rebuilt=true",
        boot.trim()
    );
    group.finish().await;
}

async fn d2e_replacement(group: &Cluster, prior: LogId<u64>, excluded: Option<u64>) -> usize {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let online: Vec<_> = (0..3).filter(|&voter| group.children[voter].is_some() && excluded != Some(voter as u64 + 1)).collect();
            for &voter in &online {
                let node = voter as u64 + 1;
                let Some(at) = group.image(voter).machine.last_applied else { continue; };
                if at.leader_id.term > prior.leader_id.term && at.leader_id.node_id == node
                    && online.iter().all(|&peer| group.image(peer).machine.last_applied == Some(at))
                    && matches!(process_control(&group.controls[voter], ProcessControl::Status).await,
                        Ok(ProcessControlReply::Status {leader: Some(found), ..}) if found == node)
                { return voter; }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("new current-term applied boundary")
}

async fn wait_d2e_views(group: &Cluster, online: &[usize]) {
    tokio::time::timeout(Duration::from_secs(14), async {
        loop {
            let mut ready = true;
            for &voter in online {
                let ProcessControlReply::D2Topology(Some(view)) =
                    process_control(&group.controls[voter], ProcessControl::D2Topology(None))
                        .await
                        .unwrap()
                else {
                    panic!("missing current admitted view")
                };
                assert!(
                    view.active.len() <= 2 && view.passive.len() <= 1 && view.pending.len() <= 2
                );
                assert!(view.observations.len() <= 2 && view.imports.len() <= 4);
                ready &= !view.active.is_empty()
                    && !view.observations.is_empty()
                    && view.imports.iter().any(|entry| entry.4.is_some());
            }
            if ready {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("periodic topology and imports become usable");
}

fn assert_d2e_authoritative(before: &PersistedAuthorityMachine, after: &PersistedAuthorityMachine) {
    assert_eq!(before.membership, after.membership);
    assert_eq!(before.authorities, after.authorities);
    assert_eq!(before.fences, after.fences);
}

async fn hold_d2e_publication(group: &Cluster, voter: usize, target: u64, mode: u8) {
    let control = &group.controls[voter];
    assert!(matches!(
        process_control(
            control,
            ProcessControl::D2StartHeldPublication { target, mode }
        )
        .await
        .unwrap(),
        ProcessControlReply::Done
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        while !matches!(
            process_control(control, ProcessControl::D2PublicationEntered)
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("authenticated completion reached its publication gate");
}

async fn exercise_d2e_connected(group: &Cluster) {
    let before = group.image(0).machine;
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let key = fixture::key(&registration, 1, 1);
    let intent = fixture::effect(&registration, &key, 1);
    let action = Action::Submit {
        key: key.clone(),
        intent: intent.clone(),
    };
    let token = "d2e-connected-withheld";
    assert_unknown(
        group
            .try_action(0, action.clone(), Some(token.to_owned()))
            .await
            .unwrap_err(),
    );
    let (recorded_token, call, position, recorded_action): (String, u64, LogId<u64>, Action) =
        serde_json::from_slice(
            &std::fs::read(
                group
                    .store(0)
                    .with_extension(format!("lifecycle-delivery-{token}")),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!((recorded_token.as_str(), recorded_action), (token, action));
    let query = || ProcessControl::ReconcileLifecycle(Box::new((key.clone(), intent.clone())));
    let ProcessControlReply::LifecycleReconciled(true, ResultKind::Historical(receipt)) =
        process_control(&group.controls[0], query()).await.unwrap()
    else {
        panic!("authoritative receipt for the withheld response")
    };
    assert_eq!(receipt.reference().1, position);
    for voter in 0..3 {
        group.wait_applied(voter, position).await;
        let image = group.image(voter).machine;
        assert_d2e_authoritative(&before, &image);
        assert_eq!(before.peer_admissions, image.peer_admissions);
    }
    wait_d2e_views(group, &[0, 1, 2]).await;

    // Hold a decoded and associated pull across the term change.
    let command = async |voter: usize, request| {
        process_control(&group.controls[voter], request)
            .await
            .unwrap()
    };
    hold_d2e_publication(group, 1, 3, 4).await;
    for voter in [0, 2] {
        assert!(matches!(
            command(voter, ProcessControl::D2TopologyPaused(true)).await,
            ProcessControlReply::Done
        ));
    }
    hold_d2e_publication(group, 0, 2, 2).await;
    hold_d2e_publication(group, 2, 2, 0).await;

    for (voter, blocked) in [u64::MAX, 1, 1].into_iter().enumerate() {
        assert!(matches!(
            command(voter, ProcessControl::D2IsolateRaftSource(blocked)).await,
            ProcessControlReply::Done
        ));
    }
    assert!(matches!(
        command(0, query()).await,
        ProcessControlReply::LifecycleReconciled(false, ResultKind::Unavailable)
    ));
    assert!(matches!(
        command(0, ProcessControl::D2Pull(2)).await,
        ProcessControlReply::D2Flag(true)
    ));
    for voter in [1, 2] {
        assert!(matches!(
            command(voter, ProcessControl::EnableElection).await,
            ProcessControlReply::Done
        ));
    }
    let leader = d2e_replacement(group, position, Some(1)).await;
    for voter in 0..3 {
        assert_eq!(
            group.image(voter).machine.peer_admissions,
            before.peer_admissions
        );
        assert!(
            matches!(
                command(voter, ProcessControl::D2ReleasePublication).await,
                ProcessControlReply::D2Flag(false)
            ),
            "still-applicable completion on voter {}",
            voter + 1
        );
    }
    let ProcessControlReply::D2Topology(Some(probe_view)) =
        command(2, ProcessControl::D2Topology(None)).await
    else {
        panic!("probe observer remains admitted");
    };
    assert!(probe_view.observations.contains(&(
        2,
        crate::peer_lifecycle::observation::Reason::Direct,
        None,
        false,
        true
    )));
    for voter in [0, 2] {
        assert!(matches!(
            command(voter, ProcessControl::D2TopologyPaused(false)).await,
            ProcessControlReply::Done
        ));
    }
    let next = fixture::key(&registration, 1, 2);
    let (later, result) = group
        .action(
            leader,
            Action::Submit {
                intent: fixture::effect(&registration, &next, 1),
                key: next,
            },
        )
        .await;
    assert!(matches!(result, ResultKind::Committed(_)));
    assert!(later.leader_id.term > position.leader_id.term);
    assert!(
        matches!(command(leader, query()).await, ProcessControlReply::LifecycleReconciled(true,ResultKind::Historical(found)) if found == receipt)
    );
    let isolated = group.image(0).machine;
    assert_eq!(isolated.last_applied, Some(position));
    assert_d2e_authoritative(&before, &isolated);
    assert_eq!(isolated.peer_admissions, before.peer_admissions);
    for voter in 0..3 {
        assert!(matches!(
            command(voter, ProcessControl::D2IsolateRaftSource(0)).await,
            ProcessControlReply::Done
        ));
    }
    for voter in 0..3 {
        group.wait_applied(voter, later).await;
        let image = group.image(voter).machine;
        assert_d2e_authoritative(&before, &image);
        assert_eq!(before.peer_admissions, image.peer_admissions);
        assert_eq!(image.resources["resource-1"], 2);
    }
    eprintln!(
        "d2e_connected withheld_call={call} old={position} new={later} refusal=true pull_survived_term=true topology_survived_term=true direct_probe_survived_term=true caught_up=true"
    );
}

async fn exercise_d2e_contention(group: &Cluster) {
    use crate::peer_lifecycle::observation::Reason;
    wait_d2e_views(group, &[0, 1, 2]).await;
    let command = async |voter: usize, request| {
        process_control(&group.controls[voter], request)
            .await
            .unwrap()
    };
    assert!(matches!(
        command(0, ProcessControl::D2TopologyPaused(true)).await,
        ProcessControlReply::Done
    ));
    assert!(matches!(
        command(0, ProcessControl::D2Topology(Some(2))).await,
        ProcessControlReply::D2Topology(Some(_))
    ));
    assert!(matches!(
        command(1, ProcessControl::D2HoldControl(true)).await,
        ProcessControlReply::Done
    ));
    let before = group.image(0).machine;
    let registration = &before.lifecycle.as_ref().unwrap().registration;
    let key = fixture::key(registration, 1, 1);
    let intent = fixture::effect(registration, &key, 1);
    let reply = command(
        0,
        ProcessControl::D2ProbeMeasured {
            profile: 8,
            round: 1,
            late_ms: 0,
            pressure_target: Some(2),
            pressure_action: Some(Box::new(Action::Submit {
                key: key.clone(),
                intent: intent.clone(),
            })),
        },
    )
    .await;
    assert!(matches!(
        command(1, ProcessControl::D2HoldControl(false)).await,
        ProcessControlReply::Done
    ));
    let ProcessControlReply::D2Topology(Some(view)) = reply else {
        panic!("measured pressure view")
    };
    assert!(
        view.observations
            .contains(&(2, Reason::LocalCapacity, None, false, true))
    );
    let after = group.image(0).machine;
    assert_d2e_authoritative(&before, &after);
    assert_eq!(before.peer_admissions, after.peer_admissions);
    assert_eq!(after.resources["resource-1"], 1);
    assert!(matches!(
        command(0, ProcessControl::D2TopologyPaused(false)).await,
        ProcessControlReply::Done
    ));
    wait_d2e_views(group, &[0, 1, 2]).await;
    assert!(matches!(
        command(0, ProcessControl::ReconcileLifecycle(Box::new((key, intent)))).await,
        ProcessControlReply::LifecycleReconciled(true, ResultKind::Historical(receipt))
            if Some(receipt.reference().1) == after.last_applied
    ));
    eprintln!(
        "d2e_contention capacity_inhibited=true authoritative_barrier=true ordered_write=true"
    );
}

async fn exercise_d2e_quarantine(group: &mut Cluster) {
    wait_d2e_views(group, &[0, 1, 2]).await;
    let scope_before = group.image(0).machine;
    for wrong_group in [true, false] {
        assert!(matches!(
            process_control(
                &group.controls[2],
                ProcessControl::D2PullWrongScope(1, wrong_group),
            )
            .await
            .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
    }
    assert_eq!(scope_before, group.image(0).machine);
    assert_eq!(group.status(0).await, status(1, 0, 0));
    eprintln!(
        "d2e_scope_recovery invalid_group_and_profile_refused=true authoritative_barrier=true"
    );
    // The existing one-shot fixture injects an expired validity sample
    // after mutual TLS and before control dispatch. Raft uses its own path.
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2TopologyPaused(true))
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2CredentialError)
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Pull(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    assert_eq!(group.status(0).await, status(1, 0, 0));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Pull(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2TopologyPaused(false))
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    eprintln!(
        "d2e_credential controlled_clock=true refused=true other_quorum_available=true fresh_pull=true"
    );
    let command = async |voter: usize, request| {
        process_control(&group.controls[voter], request)
            .await
            .unwrap()
    };
    for voter in 0..3 {
        assert!(matches!(
            command(voter, ProcessControl::D2TopologyPaused(true)).await,
            ProcessControlReply::Done
        ));
    }
    assert!(matches!(
        command(1, ProcessControl::D2HoldProbeFrom(1)).await,
        ProcessControlReply::Done
    ));
    for _ in 0..2 {
        assert!(matches!(
            command(0, ProcessControl::D2RunProbe).await,
            ProcessControlReply::Done
        ));
    }
    assert!(matches!(
        command(1, ProcessControl::D2HoldProbeFrom(0)).await,
        ProcessControlReply::Done
    ));
    assert!(matches!(
        command(1, ProcessControl::D2Pull(1)).await,
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2ImportSlot(Some((floor, digest, Some((old, receipt_age))))) =
        command(1, ProcessControl::D2ImportSlot(1, 2)).await
    else {
        panic!("receiver/subject holds the actual helper-dependent origin record");
    };
    assert_eq!(
        (old.origin.node, old.subject.node, old.sequence),
        (1, 2, floor)
    );
    let helper = old.via.expect("actual attributed helper").helper;
    assert_eq!((helper.node, helper.generation), (3, 1));
    assert!(receipt_age < 5_000_000);
    hold_d2e_publication(group, 1, 1, 3).await;
    // Keep the witness stream deterministic. The replacement rejoins the
    // normal periodic scheduler after the receiver verifies the seam.
    assert!(matches!(
        command(2, ProcessControl::D2TopologyPaused(false)).await,
        ProcessControlReply::Done
    ));
    let before = group.image(0).machine;
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let key = fixture::key(&registration, 1, 1);
    let intent = fixture::effect(&registration, &key, 1);
    let (position, result) = group
        .action(
            0,
            Action::Submit {
                key: key.clone(),
                intent: intent.clone(),
            },
        )
        .await;
    let ResultKind::Committed(receipt) = result else {
        panic!("retained receipt")
    };
    group.wait_applied(2, position).await;
    assert!(matches!(
        process_control(
            &group.controls[2],
            ProcessControl::D2ArmAmbiguousPersistence
        )
        .await
        .unwrap(),
        ProcessControlReply::Done
    ));
    let next = fixture::key(&registration, 1, 2);
    let (advanced, result) = group
        .action(
            0,
            Action::Submit {
                intent: fixture::effect(&registration, &next, 1),
                key: next,
            },
        )
        .await;
    assert!(matches!(result, ResultKind::Committed(_)));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(
            process_control(&group.controls[2], ProcessControl::D2Quarantined)
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("post-rename fault quarantines follower");
    let query = || ProcessControl::ReconcileLifecycle(Box::new((key.clone(), intent.clone())));
    assert!(matches!(
        process_control(&group.controls[2], query()).await.unwrap(),
        ProcessControlReply::LifecycleReconciled(false, ResultKind::Unavailable)
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Pull(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Topology(None))
            .await
            .unwrap(),
        ProcessControlReply::D2Topology(None)
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Quarantined)
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    assert!(
        matches!(process_control(&group.controls[0],query()).await.unwrap(),
        ProcessControlReply::LifecycleReconciled(true,ResultKind::Historical(found)) if found == receipt)
    );
    group.stop(2).await;
    group.provisions[2] = Some(group.root.join("peer-3-renewed.test-credential"));
    group.restart(2).await;
    group.wait_applied(2, advanced).await;
    let recovered = group.image(2).machine;
    assert_d2e_authoritative(&before, &recovered);
    assert_eq!(recovered.peer_admissions, before.peer_admissions);
    assert_eq!(
        recovered.lifecycle_pairs,
        group.image(0).machine.lifecycle_pairs
    );
    assert_eq!(recovered.resources["resource-1"], 2);
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Quarantined)
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Active)
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Bind(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2Approval(Some((_, Some(d2::ApplyResult::Admitted(renewed))))) =
        process_control(
            &group.controls[0],
            ProcessControl::D2Approve {
                target: Some(3),
                revision: 1,
                suppress: false,
            },
        )
        .await
        .unwrap()
    else {
        panic!("same-root credential replacement must support explicit re-admission")
    };
    for voter in 0..3 {
        group.wait_applied(voter, renewed).await;
    }
    let command = async |voter: usize, request| {
        process_control(&group.controls[voter], request)
            .await
            .unwrap()
    };
    assert!(
        matches!(command(1, ProcessControl::D2ImportSlot(1, 2)).await,
            ProcessControlReply::D2ImportSlot(Some((at, hash, None))) if (at, hash) == (floor, digest)
        )
    );
    assert!(matches!(
        command(1, ProcessControl::D2ReleasePublication).await,
        ProcessControlReply::D2Flag(true)
    ));
    assert!(matches!(
        command(0, ProcessControl::D2StaleHelperFixture(Box::new(old))).await,
        ProcessControlReply::Done
    ));
    assert!(matches!(
        command(1, ProcessControl::D2Pull(1)).await,
        ProcessControlReply::D2Flag(false)
    ));
    assert!(floor > 1);
    assert!(matches!(
        command(0, ProcessControl::D2PullFixture(floor - 1, false)).await,
        ProcessControlReply::Done
    ));
    for _ in 0..2 {
        assert!(matches!(
            command(0, ProcessControl::D2RunProbe).await,
            ProcessControlReply::Done
        ));
    }
    assert!(matches!(
        command(1, ProcessControl::D2Pull(1)).await,
        ProcessControlReply::D2Flag(true)
    ));
    assert!(
        matches!(command(1, ProcessControl::D2ImportSlot(1, 2)).await,
            ProcessControlReply::D2ImportSlot(Some((at, hash, None))) if (at, hash) == (floor, digest)
        )
    );
    assert!(matches!(
        command(1, ProcessControl::D2Pull(1)).await,
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2ImportSlot(Some((higher, higher_digest, Some((fresh, _))))) =
        command(1, ProcessControl::D2ImportSlot(1, 2)).await
    else {
        panic!("higher valid origin record restores the missing payload");
    };
    assert!(higher > floor);
    assert_ne!(higher_digest, digest);
    assert_eq!((fresh.origin, fresh.subject), (old.origin, old.subject));
    assert_eq!(
        (fresh.direct, fresh.via),
        (crate::peer_lifecycle::observation::Reason::Direct, None)
    );
    eprintln!(
        "d2e_helper_supersession applied={renewed} origin={:?} subject={:?} old_helper={helper:?} old_sequence={floor} old_digest={digest:02x?} receipt_age_us={receipt_age} new_sequence={higher}",
        old.origin, old.subject
    );
    for voter in [0, 1] {
        assert!(matches!(
            command(voter, ProcessControl::D2TopologyPaused(false)).await,
            ProcessControlReply::Done
        ));
    }
    wait_d2e_views(group, &[0, 1, 2]).await;
    assert!(
        matches!(process_control(&group.controls[0],query()).await.unwrap(),
        ProcessControlReply::LifecycleReconciled(true,ResultKind::Historical(found)) if found == receipt)
    );
    eprintln!("d2e_renewal same_root=true new_admission={renewed}");
    eprintln!(
        "d2e_quarantine retained={position} recovered={advanced} refused=true exact_receipt=true empty_lifetime=true"
    );
}

async fn exercise_d2e_expiry(group: &Cluster) {
    wait_d2e_views(group, &[0, 1, 2]).await;
    let command = async |voter: usize, request| {
        process_control(&group.controls[voter], request)
            .await
            .unwrap()
    };
    assert!(matches!(
        command(0, ProcessControl::D2TopologyPaused(true)).await,
        ProcessControlReply::Done
    ));
    assert!(matches!(
        command(0, ProcessControl::D2Pull(2)).await,
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2Topology(Some(view)) =
        command(0, ProcessControl::D2Topology(None)).await
    else {
        panic!("initial soft view")
    };
    let (origin, subject, sequence, _, _) = view
        .imports
        .into_iter()
        .find(|entry| entry.0 == 2 && entry.4.is_some())
        .expect("live imported payload");
    let before = group.image(0).machine;
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let key = fixture::key(&registration, 1, 1);
    let intent = fixture::effect(&registration, &key, 1);
    for voter in [1, 2] {
        assert!(matches!(
            command(voter, ProcessControl::D2HoldAppendResponse(true)).await,
            ProcessControlReply::Done
        ));
    }
    let endpoint = group.controls[0].clone();
    let action = Action::Submit {
        key: key.clone(),
        intent: intent.clone(),
    };
    let pending = tokio::spawn(async move {
        process_control(
            &endpoint,
            ProcessControl::D2ObserveExpiryDuringLifecycle {
                action: Box::new(action),
                floor: (origin, subject, sequence),
            },
        )
        .await
    });
    let old = before.last_applied.unwrap();
    let append = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let image = group.image(0);
            if let Some((_, entry)) = image.logs.range(old.index + 1..).next() {
                break entry.log_id;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("proposal durably appended");
    let marker = group.store(0).with_extension("d2e-expired");
    tokio::time::timeout(Duration::from_secs(6), async {
        while !marker.is_file() {
            assert_eq!(group.image(0).machine, before);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("same sequence floor survives payload expiry while proposal is pending");
    for voter in [1, 2] {
        assert!(matches!(
            command(voter, ProcessControl::D2HoldAppendResponse(false)).await,
            ProcessControlReply::Done
        ));
    }
    group.wait_applied(0, append).await;
    let reconciled = command(
        0,
        ProcessControl::ReconcileLifecycle(Box::new((key, intent))),
    )
    .await;
    let ProcessControlReply::LifecycleReconciled(true, ResultKind::Historical(receipt)) =
        reconciled
    else {
        panic!("authoritative exact receipt after expiry: {reconciled:?}")
    };
    assert_eq!(receipt.reference(), (1, append));
    assert_eq!(receipt.effect_value(), Some(1));
    let after = group.image(0).machine;
    assert_d2e_authoritative(&before, &after);
    assert_eq!(before.peer_admissions, after.peer_admissions);
    if let Ok(ProcessControlReply::Lifecycle(Ok((Some(at), ResultKind::Committed(direct))))) =
        pending.await.unwrap()
    {
        assert_eq!((at, direct), (append, receipt));
    }
    eprintln!(
        "d2e_expiry floor={sequence} origin={origin} subject={subject} pending={append} exact_receipt=true"
    );
}

async fn exercise_d2e_admission_recovery(group: &mut Cluster) {
    let before = group.image(0).machine;
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let key = fixture::key(&registration, 1, 1);
    let intent = fixture::effect(&registration, &key, 1);
    let (position, result) = group
        .action(
            0,
            Action::Submit {
                key: key.clone(),
                intent: intent.clone(),
            },
        )
        .await;
    let ResultKind::Committed(receipt) = result else {
        panic!("pre-crash receipt")
    };
    for voter in 0..3 {
        group.wait_applied(voter, position).await;
    }
    wait_d2e_views(group, &[0, 1, 2]).await;

    hold_d2e_publication(group, 0, 2, 3).await;
    group.stop(1).await;
    group.restart(1).await;
    let control = group.controls[1].clone();
    assert!(matches!(
        process_control(&control, ProcessControl::D2Topology(None))
            .await
            .unwrap(),
        ProcessControlReply::D2Topology(None)
    ));
    assert!(matches!(
        process_control(&control, ProcessControl::D2Pull(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    assert!(matches!(
        process_control(&control, ProcessControl::D2Bind(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let binding = prepare_d2_remote(&group.controls[0], 2, 0).await;
    let phase = AdmissionCrashPhase::BeforeAppend;
    let arm = "d2e-admission-recovery";
    assert!(
        matches!(process_control(&group.controls[2],ProcessControl::D2ArmFollower {
        id:arm.into(), phase, command:binding.clone(),
    }).await.unwrap(),ProcessControlReply::CrashHookArmed {arm_id} if arm_id == arm)
    );
    let ProcessControlReply::D2Applied(Some(d2::ApplyResult::Admitted(admitted))) =
        process_control(&group.controls[0], ProcessControl::D2SubmitPrepared(0))
            .await
            .unwrap()
    else {
        panic!("surviving quorum must apply exact admission")
    };
    assert_eq!(
        group.children[2].take().unwrap().exit().await.code(),
        Some(94)
    );
    let (arm_id, boundary, log, ordered): (String, AdmissionCrashPhase, LogId<u64>, d2::Command) =
        serde_json::from_slice(&std::fs::read(group.store(2).with_extension("d2-crash")).unwrap())
            .unwrap();
    assert_eq!(
        (arm_id.as_str(), boundary, log, ordered),
        (arm, phase, admitted, binding.clone())
    );
    assert!(!group.image(2).logs.contains_key(&admitted.index));
    group.wait_applied(1, admitted).await;
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2ReleasePublication)
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    eprintln!("d2e_supersession applied={admitted} held_old_origin_pull_rejected=true");

    assert!(
        matches!(process_control(&group.controls[0],ProcessControl::D2Reconcile(binding)).await.unwrap(),
        ProcessControlReply::D2Reconciled(d2::ReadResult::ExactCurrent(at)) if at == admitted)
    );

    assert!(matches!(
        process_control(
            &group.controls[0],
            ProcessControl::D2SnapshotPurge(admitted.index)
        )
        .await
        .unwrap(),
        ProcessControlReply::Done
    ));
    let next = fixture::key(&registration, 1, 2);
    let (suffix, result) = group
        .action(
            0,
            Action::Submit {
                intent: fixture::effect(&registration, &next, 1),
                key: next,
            },
        )
        .await;
    assert!(matches!(result, ResultKind::Committed(_)));
    assert!(suffix.index > admitted.index);
    group.restart(2).await;
    {
        let command = async |voter: usize, request| {
            process_control(&group.controls[voter], request)
                .await
                .unwrap()
        };
        for voter in [1, 2] {
            assert!(matches!(
                command(voter, ProcessControl::D2HoldControl(true)).await,
                ProcessControlReply::Done
            ));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while !matches!(
                command(2, ProcessControl::D2SnapshotEntered).await,
                ProcessControlReply::D2Flag(true)
            ) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authenticated snapshot reached its receiver gate");
        let prior = group.image(2).machine.last_applied;
        assert!(prior.is_some_and(|at| at.index < admitted.index));
        assert!(matches!(
            command(0, ProcessControl::D2StartHeldHello(3)).await,
            ProcessControlReply::Done
        ));
        assert!(matches!(
            command(0, ProcessControl::D2StartHeldPull(2)).await,
            ProcessControlReply::Done
        ));
        tokio::time::timeout(Duration::from_millis(70), async {
            for voter in [1, 2] {
                while !matches!(
                    command(voter, ProcessControl::D2ControlGateEntered).await,
                    ProcessControlReply::D2Flag(true)
                ) {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await
        .expect("Hello and ObservationPull reached distinct authenticated receiver gates");
        assert!(matches!(
            command(2, ProcessControl::D2SnapshotGate(false)).await,
            ProcessControlReply::Done
        ));
        group.wait_applied(2, suffix).await;
        assert!(matches!(
            command(0, ProcessControl::D2RecoveryMarkers).await,
            ProcessControlReply::Done
        ));
        assert!(matches!(group.status(0).await, ResultKind::Status(_)));
        for voter in [1, 2] {
            assert!(matches!(
                command(voter, ProcessControl::D2HoldControl(false)).await,
                ProcessControlReply::Done
            ));
        }
        assert!(matches!(
            command(0, ProcessControl::D2JoinHeldPull).await,
            ProcessControlReply::D2Flag(true)
        ));
        assert!(matches!(
            command(0, ProcessControl::D2JoinHeldHello).await,
            ProcessControlReply::Done
        ));
        eprintln!(
            "d2e_snapshot_contention sender=1 receiver=3 prior={prior:?} snapshot={admitted} suffix={suffix}"
        );
    }
    let recovered = group.image(2);
    let installed = recovered
        .snapshot
        .expect("authenticated snapshot installed");
    assert_eq!(installed.meta.last_log_id, Some(admitted));
    eprintln!(
        "d2e_installed_snapshot receiver=3 id={}",
        installed.meta.snapshot_id
    );
    assert_eq!(recovered.machine.last_applied, Some(suffix));
    assert_eq!(
        recovered.machine.peer_admissions,
        group.image(0).machine.peer_admissions
    );
    assert_d2e_authoritative(&before, &recovered.machine);
    assert_eq!(recovered.machine.resources["resource-1"], 2);
    assert!(
        matches!(process_control(&group.controls[0],ProcessControl::ReconcileLifecycle(Box::new((key,intent)))).await.unwrap(),
        ProcessControlReply::LifecycleReconciled(true,ResultKind::Historical(found)) if found == receipt)
    );
    assert!(matches!(
        process_control(&group.controls[2], ProcessControl::D2Bind(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2Approval(Some((_, Some(d2::ApplyResult::Admitted(rejoined))))) =
        process_control(
            &group.controls[0],
            ProcessControl::D2Approve {
                target: Some(3),
                revision: 1,
                suppress: false,
            },
        )
        .await
        .unwrap()
    else {
        panic!("validated follower re-admission")
    };
    for voter in 0..3 {
        group.wait_applied(voter, rejoined).await;
    }
    wait_d2e_views(group, &[0, 1, 2]).await;
    eprintln!(
        "d2e_admission_recovery crash=94 admitted={admitted} suffix={suffix} rejoined={rejoined} exact_receipt=true"
    );
}

async fn exercise_d2e_composed(group: &mut Cluster) {
    let before = group.image(0).machine;
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let mut sequence = 0;
    let mut samples = Vec::new();
    let mut recorder = Recorder::new();
    let mut clock = 0;
    let input = |slot| Input::Effect {
        generation: 1,
        slot,
        delta: 1,
    };
    let reconcile_event = |clock: &mut u64, slot, output, barrier| {
        let mut read = event(clock, Input::Reconcile(Box::new(input(slot))), output, None);
        read.barrier = barrier;
        read
    };
    let observed =
        |receipt: &crate::raft_authority::lifecycle::Receipt, historical, slot| Output::Receipt {
            historical,
            generation: 1,
            slot,
            lifetime: receipt.reference().0,
            position: at(receipt.reference().1),
            value: receipt.effect_value(),
            epoch: None,
        };
    for (phase, delay, source, late) in [
        (1, 0, 0, 0),
        (2, 0, 1, 0),
        (3, 125, u64::MAX, 0),
        (4, 0, 0, 120),
        (5, 0, 0, 0),
    ] {
        assert!(matches!(
            process_control(
                &group.controls[1],
                ProcessControl::D2ProbeDelay(source, delay)
            )
            .await
            .unwrap(),
            ProcessControlReply::Done
        ));
        for (voter, control) in group.controls.iter().enumerate() {
            assert!(matches!(
                process_control(
                    control,
                    ProcessControl::D2PeriodicPhase(
                        phase,
                        // Let the helper serve independently authorized requests
                        // without its periodic probe monopolizing the same lane.
                        if phase == 3 && voter == 2 {
                            120
                        } else if voter == 0 {
                            late
                        } else {
                            0
                        },
                    )
                )
                .await
                .unwrap(),
                ProcessControlReply::Done
            ));
        }
        let started = tokio::time::Instant::now();
        for second in 1..=8 {
            tokio::time::sleep_until(started + Duration::from_secs(second)).await;
            if second % 2 != 0 {
                continue;
            }
            if second != 8 {
                assert_eq!(group.status(0).await, status(1, 0, 0));
                recorder.observe(event(
                    &mut clock,
                    Input::Status,
                    Output::Status(1, 0, 0),
                    None,
                ));
                let ProcessControlReply::D2Topology(Some(view)) =
                    process_control(&group.controls[0], ProcessControl::D2Topology(None))
                        .await
                        .unwrap()
                else {
                    panic!("phase view")
                };
                samples.push((phase, view.observations));
                continue;
            }
            sequence += 1;
            let key = fixture::key(&registration, 1, sequence);
            let intent = fixture::effect(&registration, &key, 1);
            let started_write = tokio::time::Instant::now();
            let (position, result) = group
                .action(
                    0,
                    Action::Submit {
                        key: key.clone(),
                        intent: intent.clone(),
                    },
                )
                .await;
            let ResultKind::Committed(receipt) = result else {
                panic!("phase {phase} commit")
            };
            recorder.observe(event(
                &mut clock,
                input(sequence),
                observed(&receipt, false, sequence),
                Some(position),
            ));
            let write_us = started_write.elapsed().as_micros();
            let started_read = tokio::time::Instant::now();
            assert!(
                matches!(process_control(&group.controls[0],ProcessControl::ReconcileLifecycle(Box::new((key.clone(),intent.clone())))).await.unwrap(),
                ProcessControlReply::LifecycleReconciled(true,ResultKind::Historical(found)) if *found == *receipt)
            );
            let barrier_us = started_read.elapsed().as_micros();
            recorder.observe(reconcile_event(
                &mut clock,
                sequence,
                observed(&receipt, true, sequence),
                true,
            ));
            recorder.seal_segment();
            let ProcessControlReply::D2Topology(Some(view)) =
                process_control(&group.controls[0], ProcessControl::D2Topology(None))
                    .await
                    .unwrap()
            else {
                panic!("phase view")
            };
            eprintln!(
                "d2e_sample phase={phase} second={second} applied={position} write_us={write_us} barrier_us={barrier_us} view={view:?}"
            );
            samples.push((phase, view.observations));
            if phase == 5 && second == 8 {
                group.wait_applied(2, position).await;
                group.stop(1).await;
                group.stop(2).await;
                assert!(matches!(
                    process_control(
                        &group.controls[0],
                        ProcessControl::ReconcileLifecycle(Box::new((key.clone(), intent.clone())))
                    )
                    .await
                    .unwrap(),
                    ProcessControlReply::LifecycleReconciled(false, ResultKind::Unavailable)
                ));
                recorder.observe(reconcile_event(
                    &mut clock,
                    sequence,
                    Output::Unavailable,
                    false,
                ));
                eprintln!("d2e_minority applied={position} authoritative_receipt_refused=true");
                group.restart(2).await;
                group.stop(0).await;
                group.restart(1).await;
                for voter in [1, 2] {
                    assert!(matches!(
                        process_control(&group.controls[voter], ProcessControl::EnableElection)
                            .await
                            .unwrap(),
                        ProcessControlReply::Done
                    ));
                }
                let replacement = d2e_replacement(group, position, Some(1)).await;
                let key2 = fixture::key(&registration, 1, sequence + 1);
                let (later, result) = group
                    .action(
                        replacement,
                        Action::Submit {
                            intent: fixture::effect(&registration, &key2, 1),
                            key: key2,
                        },
                    )
                    .await;
                let ResultKind::Committed(replacement_receipt) = result else {
                    panic!("replacement progress")
                };
                recorder.observe(event(
                    &mut clock,
                    input(sequence + 1),
                    observed(&replacement_receipt, false, sequence + 1),
                    Some(later),
                ));
                assert!(later.leader_id.term > position.leader_id.term);
                assert!(
                    matches!(process_control(&group.controls[replacement],ProcessControl::ReconcileLifecycle(Box::new((key,intent)))).await.unwrap(),
                    ProcessControlReply::LifecycleReconciled(true,ResultKind::Historical(found)) if *found == *receipt)
                );
                recorder.observe(reconcile_event(
                    &mut clock,
                    sequence,
                    observed(&receipt, true, sequence),
                    true,
                ));
                recorder.seal_segment();
                let progress = group.image(replacement).machine;
                assert_d2e_authoritative(&before, &progress);
                assert_eq!(before.peer_admissions, progress.peer_admissions);
                assert_eq!(progress.resources["resource-1"], (sequence + 1) as i64);
                eprintln!(
                    "d2e_replacement previous={position} progress={later} exact_receipt=true"
                );
            }
        }
    }
    let retained = (1..=sequence + 1).map(|slot| (1, slot)).collect::<Vec<_>>();
    let witness = recorder.finish(
        (sequence + 1) as i64,
        0,
        0,
        0,
        [1, 0, 0, sequence + 1, 0],
        &retained,
    );
    eprintln!(
        "d2e_linked verdict={} segments={} branches={}",
        witness["verdict"], witness["segments"], witness["branches"]
    );
    use crate::peer_lifecycle::observation::Reason;
    assert!(samples.iter().any(|(phase, observations)| *phase == 2
        && observations.iter().any(|entry| entry.0 == 2
            && entry.1 == Reason::Timeout
            && entry.2 == Some((3, Reason::Direct)))));
    assert!(samples.iter().any(|(phase, observations)| *phase == 3
        && observations.iter().any(|entry| entry.0 == 2 && entry.3)));
    assert!(samples.iter().any(|(phase, observations)| {
        *phase == 4
            && observations
                .iter()
                .any(|entry| entry.1 == Reason::LocalSchedule)
    }));
    assert!(samples.iter().any(|(phase, observations)| {
        *phase == 5
            && observations
                .iter()
                .any(|entry| entry.0 == 2 && entry.1 == Reason::Direct && !entry.3)
    }));
}

async fn exercise_d2d_receiver_restart(group: &mut Cluster) {
    let receiver = 1;
    let control = group.controls[receiver].clone();
    assert!(matches!(
        process_control(&control, ProcessControl::D2Pull(3))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2Topology(Some(before)) =
        process_control(&control, ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing pre-restart receiver view");
    };
    assert!(
        before
            .imports
            .iter()
            .any(|entry| entry.0 == 3 && entry.4.is_some())
    );
    group.stop(receiver).await;
    assert_eq!(group.status(0).await, status(1, 0, 0));
    group.restart(receiver).await;
    let control = &group.controls[receiver];
    assert!(matches!(
        process_control(control, ProcessControl::D2TopologyPaused(true))
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    assert!(matches!(
        process_control(control, ProcessControl::D2Topology(None))
            .await
            .unwrap(),
        ProcessControlReply::D2Topology(None)
    ));
    let ProcessControlReply::D2Generation(Some(expected)) =
        process_control(&group.controls[0], ProcessControl::D2Generation(2))
            .await
            .unwrap()
    else {
        panic!("missing current generation");
    };
    assert!(matches!(
        process_control(control, ProcessControl::D2Bind(expected))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2Approval(Some((_, Some(d2::ApplyResult::Admitted(at))))) =
        process_control(
            &group.controls[0],
            ProcessControl::D2Approve {
                target: Some(2),
                revision: 1,
                suppress: false,
            },
        )
        .await
        .unwrap()
    else {
        panic!("missing replacement admission");
    };
    for voter in 0..3 {
        group.wait_applied(voter, at).await;
    }
    let ProcessControlReply::D2Topology(Some(empty)) =
        process_control(control, ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("admitted restart must expose a view");
    };
    assert!(empty.imports.is_empty());
    for _ in 0..2 {
        assert!(matches!(
            process_control(&group.controls[2], ProcessControl::D2RunProbe)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    assert!(matches!(
        process_control(control, ProcessControl::D2Pull(3))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let ProcessControlReply::D2Topology(Some(rebuilt)) =
        process_control(control, ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing rebuilt receiver view");
    };
    assert!(
        rebuilt
            .imports
            .iter()
            .any(|entry| entry.0 == 3 && entry.1 == 2 && entry.4.is_some())
    );
    assert_eq!(group.status(0).await, status(1, 0, 0));
    eprintln!("d2d restart applied={at} empty=true repopulated=true");
}

// One opt-in measured pass. Fresh receipt identities allow the same
// four writes in both phases without resetting or reusing history.
async fn measure_d2c_maintenance(group: &Cluster) {
    use crate::peer_lifecycle::observation::Reason;
    let registration = group.image(0).machine.lifecycle.unwrap().registration;
    let baseline = group.status(0).await;
    assert_eq!(baseline, status(1, 0, 0));
    let d2d = std::env::var_os("TRINCARO_TEST_D2D_COMPARE").is_some();
    for (phase, enabled) in [false, true].into_iter().enumerate() {
        for control in &group.controls {
            if d2d {
                for request in [
                    ProcessControl::D2PullEnabled(enabled),
                    ProcessControl::D2TopologyPaused(false),
                    ProcessControl::D2PeriodicPhase(phase as u64 + 1, 0),
                ] {
                    assert!(matches!(
                        process_control(control, request).await.unwrap(),
                        ProcessControlReply::Done
                    ));
                }
                continue;
            }
            assert!(matches!(
                process_control(control, ProcessControl::D2TopologyPaused(!enabled))
                    .await
                    .unwrap(),
                ProcessControlReply::Done
            ));
        }
        let started = tokio::time::Instant::now();
        for index in 0..4 {
            tokio::time::sleep_until(started + Duration::from_secs(index as u64 + 1)).await;
            let key = fixture::key(&registration, 1, (phase * 4 + index + 1) as u64);
            let write_start = tokio::time::Instant::now();
            let (position, applied) = group
                .action(
                    0,
                    Action::Submit {
                        intent: fixture::effect(&registration, &key, 1),
                        key,
                    },
                )
                .await;
            assert!(matches!(applied, ResultKind::Committed(_)));
            let write = write_start.elapsed();
            let barrier_start = tokio::time::Instant::now();
            assert_eq!(group.status(0).await, baseline);
            let barrier = barrier_start.elapsed();
            let mut observed = 0;
            let mut unknown = 0;
            for control in &group.controls {
                let ProcessControlReply::D2Topology(Some(view)) =
                    process_control(control, ProcessControl::D2Topology(None))
                        .await
                        .unwrap()
                else {
                    panic!("maintenance observer lost admission");
                };
                assert!(view.active.len() <= 2 && view.passive.len() <= 1);
                for (_, direct, helper, suspect, live) in view.observations {
                    assert!(
                        !suspect,
                        "healthy matched campaign unexpectedly suspected a peer"
                    );
                    observed += u64::from(live);
                    unknown += u64::from(
                        live && (matches!(
                            direct,
                            Reason::LocalCapacity | Reason::LocalSchedule | Reason::Unknown
                        ) || helper.is_some_and(|(_, reason)| {
                            matches!(
                                reason,
                                Reason::LocalCapacity | Reason::LocalSchedule | Reason::Unknown
                            )
                        })),
                    );
                }
            }
            eprintln!(
                "d2c_compare enabled={enabled} index={index} applied={position} write_us={} barrier_us={} live_samples={observed} local_unknown={unknown}",
                write.as_micros(),
                barrier.as_micros()
            );
            if enabled && index == 3 {
                assert!(
                    observed > 0,
                    "active scheduler must publish fresh observations"
                );
            }
        }
        eprintln!(
            "d2c_compare_end enabled={enabled} elapsed_us={}",
            started.elapsed().as_micros()
        );
    }
}

// The actual child shutdown closes its registered route, then a different
// process acquires the store and receives a new ordered admission.
async fn exercise_d2c_restart(group: &mut Cluster) {
    use crate::peer_lifecycle::observation::Reason;
    for control in &group.controls {
        assert!(matches!(
            process_control(control, ProcessControl::D2TopologyPaused(true))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    group.stop(1).await;
    assert_eq!(group.status(0).await, status(1, 0, 0));
    // Four rounds visit both registered targets twice. The helper is still
    // reachable and independently dials the same closed route.
    for _ in 0..4 {
        assert!(matches!(
            process_control(&group.controls[0], ProcessControl::D2RunProbe)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    let ProcessControlReply::D2Topology(Some(view)) =
        process_control(&group.controls[0], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing local view during peer outage");
    };
    assert!(view.observations.contains(&(
        2,
        Reason::ConnectionRefused,
        Some((3, Reason::ConnectionRefused)),
        true,
        true
    )));
    assert!(!view.active.contains(&2));
    group.restart(1).await;
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2Topology(None))
            .await
            .unwrap(),
        ProcessControlReply::D2Topology(None)
    ));
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2TopologyPaused(true))
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Generation(2))
            .await
            .unwrap(),
        ProcessControlReply::D2Generation(Some(1))
    ));
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2Bind(1))
            .await
            .unwrap(),
        ProcessControlReply::D2Flag(true)
    ));
    let approval = process_control(
        &group.controls[0],
        ProcessControl::D2Approve {
            target: Some(2),
            revision: 1,
            suppress: false,
        },
    )
    .await
    .unwrap();
    let ProcessControlReply::D2Approval(Some((_, Some(d2::ApplyResult::Admitted(at))))) = approval
    else {
        panic!("fresh admission after restart: {approval:?}");
    };
    for voter in 0..3 {
        group.wait_applied(voter, at).await;
    }
    let ProcessControlReply::D2Topology(Some(view)) =
        process_control(&group.controls[1], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("new admission must activate restart");
    };
    assert!(view.active.is_empty() && view.passive.is_empty() && view.observations.is_empty());
    assert!(matches!(
        process_control(&group.controls[1], ProcessControl::D2RunTopology)
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    let ProcessControlReply::D2Topology(Some(view)) =
        process_control(&group.controls[1], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing rejoined process view");
    };
    assert_eq!(view.active, vec![1]);
    let ProcessControlReply::D2Topology(Some(observer)) =
        process_control(&group.controls[0], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing observing process view");
    };
    assert!(
        observer
            .observations
            .iter()
            .all(|&(peer, _, _, _, _)| peer != 2)
    );
}

async fn measure_d2c_adverse(group: &Cluster) {
    use crate::peer_lifecycle::observation::Reason;
    async fn command(group: &Cluster, peer: usize, request: ProcessControl) {
        assert!(matches!(
            process_control(&group.controls[peer], request)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    for peer in 0..3 {
        command(group, peer, ProcessControl::D2TopologyPaused(true)).await;
    }
    let before = group.image(0).machine;
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let start = tokio::time::Instant::now();
    for (round, (profile, late_ms, pressure, peer, reason, helper)) in [
        (4, 0, None, 2, Reason::Direct, None),
        (5, 120, None, 3, Reason::LocalSchedule, None),
        (5, 0, Some(2), 2, Reason::LocalCapacity, None),
        (6, 0, None, 3, Reason::Direct, None),
        (3, 0, None, 2, Reason::Timeout, Some((3, Reason::Direct))),
        (6, 0, None, 3, Reason::Direct, None),
        (6, 0, None, 2, Reason::Direct, None),
        (4, 0, None, 3, Reason::Direct, None),
        (4, 0, None, 2, Reason::Timeout, Some((3, Reason::Timeout))),
        (4, 0, None, 3, Reason::Direct, None),
        (4, 0, None, 2, Reason::Timeout, Some((3, Reason::Timeout))),
        (6, 0, None, 3, Reason::Direct, None),
        (6, 0, None, 2, Reason::Direct, None),
    ]
    .into_iter()
    .enumerate()
    {
        tokio::time::sleep_until(start + Duration::from_secs(round as u64 + 1)).await;
        if round == 0 {
            // Previous periodic turn has drained before resetting the local rotation.
            assert!(matches!(
                process_control(&group.controls[0], ProcessControl::D2Topology(Some(2)))
                    .await
                    .unwrap(),
                ProcessControlReply::D2Topology(Some(_))
            ));
            command(group, 1, ProcessControl::D2ProbeDelay(1, 20)).await;
        } else if round == 2 {
            command(group, 1, ProcessControl::D2HoldControl(true)).await;
        } else if round == 4 {
            command(group, 1, ProcessControl::D2ProbeDelay(1, 0)).await;
        } else if round == 5 {
            command(group, 1, ProcessControl::D2ProbeDelay(0, 0)).await;
        } else if round == 8 {
            command(group, 1, ProcessControl::D2ProbeDelay(u64::MAX, 125)).await;
        } else if round == 11 {
            command(group, 1, ProcessControl::D2ProbeDelay(0, 0)).await;
        }
        let response = process_control(
            &group.controls[0],
            ProcessControl::D2ProbeMeasured {
                profile,
                round,
                late_ms,
                pressure_target: pressure,
                pressure_action: None,
            },
        )
        .await;
        if pressure.is_some() {
            command(group, 1, ProcessControl::D2HoldControl(false)).await;
        }
        let at = tokio::time::Instant::now();
        assert_eq!(group.status(0).await, status(1, 0, 0));
        eprintln!(
            "d2c_adverse_barrier profile={profile} round={round} elapsed_us={}",
            at.elapsed().as_micros()
        );
        let ProcessControlReply::D2Topology(Some(view)) = response.unwrap() else {
            panic!("missing measured observation");
        };
        assert!(
            view.observations
                .contains(&(peer, reason, helper, round == 10, true)),
            "round {round}: {view:?}"
        );
        assert!(view.active.len() <= 2 && view.passive.len() <= 1 && view.pending.len() <= 2);
    }
    tokio::time::sleep_until(start + Duration::from_secs(14)).await;
    command(group, 2, ProcessControl::D2BadChallenge).await;
    let ProcessControlReply::D2Topology(Some(unassociated)) = process_control(
        &group.controls[0],
        ProcessControl::D2ProbeMeasured {
            profile: 4,
            round: 13,
            late_ms: 0,
            pressure_target: None,
            pressure_action: None,
        },
    )
    .await
    .unwrap() else {
        panic!("missing challenge refusal evidence");
    };
    assert!(
        unassociated
            .observations
            .contains(&(3, Reason::Unknown, None, false, true))
    );
    // Peer 3 has not originated a scheduled round since the fixture paused.
    // Send a real authenticated advisory notice and identify its receiver.
    command(group, 2, ProcessControl::D2Notice).await;
    let mut notices = 0;
    for control in &group.controls[..2] {
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(control, ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("missing shutdown observer");
        };
        notices +=
            usize::from(
                view.observations
                    .contains(&(3, Reason::Shutdown, None, false, true)),
            );
    }
    assert_eq!(
        notices, 1,
        "one exact admitted receiver observed the advisory notice"
    );
    let last_sample_boundary = tokio::time::Instant::now();
    let key = fixture::key(&registration, 1, 1);
    let at = tokio::time::Instant::now();
    let (position, result) = group
        .action(
            0,
            Action::Submit {
                intent: fixture::effect(&registration, &key, 1),
                key,
            },
        )
        .await;
    assert!(matches!(result, ResultKind::Committed(_)));
    eprintln!(
        "d2c_adverse_write applied={position} elapsed_us={}",
        at.elapsed().as_micros()
    );
    let after = group.image(0).machine;
    assert_eq!(before.peer_admissions, after.peer_admissions);
    assert_eq!(before.membership, after.membership);
    assert_eq!(before.authorities, after.authorities);
    tokio::time::sleep_until(last_sample_boundary + Duration::from_millis(5100)).await;
    let ProcessControlReply::D2Topology(Some(expired)) =
        process_control(&group.controls[0], ProcessControl::D2Topology(None))
            .await
            .unwrap()
    else {
        panic!("missing observer after observation expiry");
    };
    assert!(!expired.observations.is_empty());
    assert!(
        expired
            .observations
            .iter()
            .all(|&(_, _, _, suspect, live)| !suspect && !live)
    );
    assert_eq!(group.status(0).await, status(1, 0, 0));
    eprintln!(
        "d2c_adverse_expired age_us={}",
        last_sample_boundary.elapsed().as_micros()
    );
}

async fn exercise_d2c_topology_wire(group: &Cluster) {
    use crate::peer_lifecycle::topology::Message;
    for control in &group.controls {
        assert!(matches!(
            process_control(control, ProcessControl::D2TopologyPaused(true))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let before = group.image(0).machine;
    assert!(matches!(
        process_control(&group.controls[0], ProcessControl::D2Topology(Some(1)))
            .await
            .unwrap(),
        ProcessControlReply::D2Topology(Some(_))
    ));
    for (sender, seq, message, delivered, active, passive) in [
        (1, 1, Message::Join, true, vec![2], vec![]),
        (1, 1, Message::Join, true, vec![2], vec![]),
        (1, 1, Message::Disconnect, false, vec![2], vec![]),
        (2, 1, Message::Join, true, vec![3], vec![2]),
        (1, 1, Message::Disconnect, false, vec![3], vec![2]),
        (2, 2, Message::Disconnect, true, vec![], vec![3]),
        (1, 4, Message::Join, true, vec![], vec![3]),
        (1, 3, Message::Join, false, vec![], vec![3]),
        (1, 5, Message::Join, true, vec![2], vec![3]),
    ] {
        let reply = process_control(
            &group.controls[sender],
            ProcessControl::D2TopologyWire(1, seq, message),
        )
        .await
        .unwrap();
        assert!(matches!(reply, ProcessControlReply::D2Flag(value) if value == delivered));
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(&group.controls[0], ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("missing one-slot topology");
        };
        assert_eq!(
            (view.active, view.passive, view.pending),
            (active, passive, vec![])
        );
    }
    assert_eq!(before, group.image(0).machine);
}

async fn exercise_d2c_publication_races(group: &mut Cluster) {
    for control in &group.controls {
        assert!(matches!(
            process_control(control, ProcessControl::D2TopologyPaused(true))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    // Keep an independent incarnation ledger across the three overlapping
    // receive/apply windows. The old row is never eligible for publication
    // after a later applied row for the same stable identity.
    let mut witness = D2cPublicationHistory::default();
    let before = group.image(0).machine;
    let mut previous = before.last_applied.unwrap();
    let mut generation = 1;
    let modes: &[u8] = if std::env::var_os("TRINCARO_TEST_D2D_SUPERSESSION").is_some() {
        &[3, 4]
    } else {
        &[2, 0, 1]
    };
    for (offset, &mode) in modes.iter().enumerate() {
        let control = group.controls[0].clone();
        if mode >= 3 {
            let origin = if mode == 4 { 2 } else { 1 };
            for _ in 0..2 {
                assert!(matches!(
                    process_control(&group.controls[origin], ProcessControl::D2RunProbe)
                        .await
                        .unwrap(),
                    ProcessControlReply::Done
                ));
            }
        }
        assert!(matches!(
            process_control(
                &control,
                ProcessControl::D2StartHeldPublication {
                    target: if mode == 4 { 3 } else { 2 },
                    mode,
                }
            )
            .await
            .unwrap(),
            ProcessControlReply::Done
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(
                    process_control(&control, ProcessControl::D2PublicationEntered)
                        .await
                        .unwrap(),
                    ProcessControlReply::D2Flag(true)
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timely associated response reached publication gate");

        witness.receive(generation, previous);
        if mode == 2 {
            assert!(matches!(
                process_control(&control, ProcessControl::D2HoldSample)
                    .await
                    .unwrap(),
                ProcessControlReply::Done
            ));
            assert!(matches!(
                process_control(&group.controls[1], ProcessControl::D2SendSample)
                    .await
                    .unwrap(),
                ProcessControlReply::Done
            ));
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if matches!(
                        process_control(&control, ProcessControl::D2SampleEntered)
                            .await
                            .unwrap(),
                        ProcessControlReply::D2Flag(true)
                    ) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("separate authenticated SHUFFLE sample decoded at observer");
        }
        group.stop(1).await;
        if mode >= 3 {
            assert!(matches!(
                process_control(&control, ProcessControl::D2Pull(2))
                    .await
                    .unwrap(),
                ProcessControlReply::D2Flag(false)
            ));
        }
        group.restart(1).await;
        assert!(matches!(
            process_control(&group.controls[1], ProcessControl::D2TopologyPaused(true))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
        let expected = offset as u64 + 1;
        assert!(
            matches!(process_control(&control, ProcessControl::D2Generation(2)).await.unwrap(), ProcessControlReply::D2Generation(Some(found)) if found == expected)
        );
        assert!(matches!(
            process_control(&group.controls[1], ProcessControl::D2Bind(expected))
                .await
                .unwrap(),
            ProcessControlReply::D2Flag(true)
        ));
        let reply = process_control(
            &control,
            ProcessControl::D2Approve {
                target: Some(2),
                revision: 1,
                suppress: false,
            },
        )
        .await
        .unwrap();
        let ProcessControlReply::D2Approval(Some((_, Some(d2::ApplyResult::Admitted(at))))) = reply
        else {
            panic!("replacement approval: {reply:?}");
        };
        assert!(at.index > previous.index);
        for voter in 0..3 {
            group.wait_applied(voter, at).await;
        }
        generation += 1;
        witness.apply(generation, at);
        let ProcessControlReply::D2Topology(Some(before_release)) =
            process_control(&control, ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("current view");
        };
        assert!(
            before_release
                .active
                .iter()
                .chain(&before_release.passive)
                .chain(&before_release.pending)
                .all(|peer| *peer != 2)
        );
        assert!(before_release.observations.iter().all(|entry| entry.0 != 2));
        if mode >= 3 {
            assert!(
                before_release
                    .imports
                    .iter()
                    .all(|entry| entry.0 != 2 && entry.1 != 2)
            );
        }
        let ProcessControlReply::D2Flag(rejected) =
            process_control(&control, ProcessControl::D2ReleasePublication)
                .await
                .unwrap()
        else {
            panic!("publication disposition");
        };
        if mode == 2 {
            assert!(matches!(
                process_control(&control, ProcessControl::D2ReleaseSample)
                    .await
                    .unwrap(),
                ProcessControlReply::Done
            ));
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if matches!(
                        process_control(&control, ProcessControl::D2SampleRejected)
                            .await
                            .unwrap(),
                        ProcessControlReply::D2Flag(true)
                    ) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("decoded sample rejected by the post-replacement state");
        }
        witness.complete(!rejected);
        let ProcessControlReply::D2Topology(Some(after_release)) =
            process_control(&control, ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("current view after release");
        };
        assert_eq!(before_release.imports, after_release.imports);
        assert_eq!(
            (
                after_release.active,
                after_release.passive,
                after_release.pending,
                after_release.observations
            ),
            (
                before_release.active,
                before_release.passive,
                before_release.pending,
                before_release.observations
            )
        );

        assert!(matches!(
            process_control(&group.controls[1], ProcessControl::D2RunTopology)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
        let ProcessControlReply::D2Topology(Some(repaired)) =
            process_control(&control, ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("repaired view");
        };
        assert!(repaired.active.contains(&2));
        witness.repair(generation, at);
        eprintln!(
            "d2c_publication mode={mode} old_basis={previous} replacement={at} stale_rejected=true repaired={:?}",
            repaired.active
        );
        previous = at;
    }
    witness.repair(generation, previous);
    if std::env::var_os("TRINCARO_TEST_D2D_SUPERSESSION").is_none() {
        exercise_d2c_gap_repair(group).await;
    }
    assert_eq!(group.image(0).machine.last_applied, Some(previous));
    let after = group.image(0).machine;
    assert_eq!(before.membership, after.membership);
    assert_eq!(before.authorities, after.authorities);
    assert_eq!(before.fences, after.fences);
    assert_eq!(before.requests, after.requests);
    assert_eq!(before.receipts, after.receipts);
    assert_eq!(before.resources, after.resources);
    assert_eq!(group.status(0).await, status(1, 0, 0));
}

async fn exercise_d2c_periodic(group: &Cluster) {
    use crate::peer_lifecycle::observation::Reason;
    let before = group.image(0).machine;
    let registration = before.lifecycle.as_ref().unwrap().registration.clone();
    let command = async |voter: usize, request| {
        assert!(matches!(
            process_control(&group.controls[voter], request)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    };
    for (phase, delay, source, late) in [
        (1, 0, 0, 0),
        (2, 0, 1, 0),
        (3, 125, u64::MAX, 0),
        (4, 0, 0, 120),
        (5, 0, 0, 0),
        (6, 0, 0, 0),
        (7, 0, 0, 0),
    ] {
        command(1, ProcessControl::D2ProbeDelay(source, delay)).await;
        for voter in 0..3 {
            command(
                voter,
                ProcessControl::D2PeriodicPhase(phase, if voter == 0 { late } else { 0 }),
            )
            .await;
        }
        let start = tokio::time::Instant::now();
        if phase == 6 {
            for _ in 0..16 {
                command(1, ProcessControl::D2HoldControl(true)).await;
                command(0, ProcessControl::D2StartHeldHello(2)).await;
                tokio::time::timeout(Duration::from_millis(100), async {
                    while !matches!(
                        process_control(&group.controls[1], ProcessControl::D2ControlGateEntered)
                            .await
                            .unwrap(),
                        ProcessControlReply::D2Flag(true)
                    ) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("periodic pressure Hello admitted");
                command(0, ProcessControl::D2JoinHeldHello).await;
                command(1, ProcessControl::D2HoldControl(false)).await;
            }
        }
        for step in [2, 5] {
            tokio::time::sleep_until(start + Duration::from_secs(step)).await;
            let at = tokio::time::Instant::now();
            assert_eq!(group.status(0).await, status(1, 0, 0));
            eprintln!(
                "d2c_periodic_barrier phase={phase} second={step} elapsed_us={}",
                at.elapsed().as_micros()
            );
        }
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(&group.controls[0], ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("periodic view");
        };
        let expected = match phase {
            1 | 5 | 7 => (Reason::Direct, None, false),
            6 => (Reason::LocalCapacity, None, false),
            2 => (Reason::Timeout, Some((3, Reason::Direct)), false),
            3 => (Reason::Timeout, Some((3, Reason::Timeout)), true),
            _ => (Reason::LocalSchedule, None, true),
        };
        // A later inconclusive helper result can replace the diagnostic
        // while leaving the still-valid suspicion in place. The late
        // phase can outlast the qualifying sample entirely.
        assert!(
            view.observations
                .iter()
                .any(|&(peer, reason, helper, suspect, live)| peer == 2
                    && (reason == expected.0 || (phase == 6 && reason == Reason::Direct))
                    && (helper == expected.1 || (phase == 3 && helper.is_none()))
                    && (phase == 4 || suspect == expected.2)
                    && live),
            "phase {phase}: {view:?}"
        );
        if phase == 1 || phase == 3 || phase == 5 {
            let key = fixture::key(&registration, 1, phase);
            let at = tokio::time::Instant::now();
            let (position, result) = group
                .action(
                    0,
                    Action::Submit {
                        intent: fixture::effect(&registration, &key, 1),
                        key,
                    },
                )
                .await;
            assert!(matches!(result, ResultKind::Committed(_)));
            eprintln!(
                "d2c_periodic_write phase={phase} position={position} elapsed_us={}",
                at.elapsed().as_micros()
            );
        }
    }
    let after = group.image(0).machine;
    assert_eq!(before.peer_admissions, after.peer_admissions);
    assert_eq!(before.membership, after.membership);
    assert_eq!(before.authorities, after.authorities);
}

async fn exercise_d2c_gap_repair(group: &Cluster) {
    let source = &group.controls[0];
    for control in &group.controls {
        assert!(matches!(
            process_control(control, ProcessControl::D2TopologyPaused(true))
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
    }
    tokio::time::sleep(Duration::from_millis(380)).await;
    assert!(matches!(
        process_control(source, ProcessControl::D2SkipTopologySequence(2))
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    let inspect = async |voter: usize| {
        let ProcessControlReply::D2Topology(Some(view)) =
            process_control(&group.controls[voter], ProcessControl::D2Topology(None))
                .await
                .unwrap()
        else {
            panic!("gap view");
        };
        view
    };
    let mut invalidated = false;
    // Already queued R1H work can precede this target's next turn.
    for _ in 0..4 {
        assert!(matches!(
            process_control(source, ProcessControl::D2RunTopology)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
        if !inspect(0).await.active.contains(&2) && !inspect(1).await.active.contains(&1) {
            invalidated = true;
            break;
        }
    }
    assert!(invalidated, "gap must invalidate both endpoints");
    assert!(matches!(
        process_control(source, ProcessControl::D2RunTopology)
            .await
            .unwrap(),
        ProcessControlReply::Done
    ));
    let after_hello = inspect(0).await;
    assert!(after_hello.passive.contains(&2) && !after_hello.active.contains(&2));
    for _ in 0..4 {
        assert!(matches!(
            process_control(source, ProcessControl::D2RunTopology)
                .await
                .unwrap(),
            ProcessControlReply::Done
        ));
        if inspect(0).await.active.contains(&2) {
            break;
        }
    }
    assert!(inspect(0).await.active.contains(&2) && inspect(1).await.active.contains(&1));
    assert!(matches!(
        process_control(
            source,
            ProcessControl::D2TopologyWire(
                2,
                1,
                crate::peer_lifecycle::topology::Message::Disconnect
            )
        )
        .await
        .unwrap(),
        ProcessControlReply::D2Flag(false)
    ));
    assert!(inspect(1).await.active.contains(&1));
}

#[derive(Default)]
struct D2cPublicationHistory {
    current: Option<(u64, LogId<u64>)>,
    pending: Option<(u64, LogId<u64>)>,
}

impl D2cPublicationHistory {
    fn receive(&mut self, generation: u64, basis: LogId<u64>) {
        let context = (generation, basis);
        assert!(self.current.is_none_or(|current| current == context));
        self.current = Some(context);
        assert!(self.pending.replace(context).is_none());
    }

    fn apply(&mut self, generation: u64, position: LogId<u64>) {
        let (old_generation, old_position) = self.current.unwrap();
        assert_eq!(generation, old_generation + 1);
        assert!(position.index > old_position.index);
        self.current = Some((generation, position));
    }

    fn complete(&mut self, published: bool) {
        let original = self.pending.take().expect("authenticated invocation");
        assert_eq!(
            published,
            self.current == Some(original),
            "stale history publication"
        );
    }

    fn repair(&self, generation: u64, basis: LogId<u64>) {
        assert!(self.pending.is_none());
        assert_eq!(
            self.current,
            Some((generation, basis)),
            "incompatible repair seam"
        );
    }
}

#[test]
#[should_panic(expected = "stale history publication")]
fn d2c_history_rejects_an_obsolete_publication() {
    let at = |index| LogId::new(openraft::LeaderId::new(1, 1), index);
    let mut witness = D2cPublicationHistory::default();
    witness.receive(1, at(4));
    witness.apply(2, at(5));
    witness.complete(true);
}

#[test]
#[should_panic(expected = "incompatible repair seam")]
fn d2c_history_rejects_an_incompatible_repair_seam() {
    let at = |index| LogId::new(openraft::LeaderId::new(1, 1), index);
    let mut witness = D2cPublicationHistory::default();
    witness.receive(1, at(4));
    witness.apply(2, at(5));
    witness.complete(false);
    witness.repair(1, at(4));
}

async fn exercise_d2c_helper(group: &Cluster) {
    use crate::peer_lifecycle::observation::Reason;
    let send = async |voter: usize, request| {
        process_control(&group.controls[voter], request)
            .await
            .unwrap()
    };
    let command = async |voter: usize, request| {
        assert!(matches!(
            send(voter, request).await,
            ProcessControlReply::Done
        ));
    };
    for voter in 0..3 {
        command(voter, ProcessControl::D2TopologyPaused(true)).await;
    }
    tokio::time::sleep(Duration::from_millis(380)).await;
    assert!(matches!(
        send(0, ProcessControl::D2Topology(Some(2))).await,
        ProcessControlReply::D2Topology(Some(_))
    ));
    command(0, ProcessControl::D2RouteError).await;
    command(2, ProcessControl::D2BadChallenge).await;
    command(0, ProcessControl::D2RunProbe).await;
    let ProcessControlReply::D2Topology(Some(view)) =
        send(0, ProcessControl::D2Topology(None)).await
    else {
        panic!("route witness");
    };
    assert!(
        view.observations
            .contains(&(2, Reason::Route, None, false, true))
    );

    // Hold peer 3's real outbound Hello to peer 2. Peer 1's direct
    // connect fails via the injected OS error, then asks peer 3.
    command(1, ProcessControl::D2HoldControl(true)).await;
    command(0, ProcessControl::D2RunProbe).await;
    command(0, ProcessControl::D2RouteError).await;
    command(2, ProcessControl::D2StartHeldHello(2)).await;
    tokio::time::timeout(Duration::from_millis(100), async {
        while !matches!(
            send(1, ProcessControl::D2ControlGateEntered).await,
            ProcessControlReply::D2Flag(true)
        ) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("helper's real outbound Hello reached peer 2");
    command(0, ProcessControl::D2RunProbe).await;
    command(1, ProcessControl::D2HoldControl(false)).await;
    command(2, ProcessControl::D2JoinHeldHello).await;
    let ProcessControlReply::D2Topology(Some(view)) =
        send(0, ProcessControl::D2Topology(None)).await
    else {
        panic!("helper capacity witness");
    };
    assert!(view.observations.contains(&(
        2,
        Reason::Route,
        Some((3, Reason::LocalCapacity)),
        false,
        true
    )));
    command(0, ProcessControl::D2RunProbe).await;
    command(0, ProcessControl::D2RouteError).await;
    command(2, ProcessControl::D2CredentialError).await;
    command(0, ProcessControl::D2RunProbe).await;
    let ProcessControlReply::D2Topology(Some(view)) =
        send(0, ProcessControl::D2Topology(None)).await
    else {
        panic!("helper validity witness");
    };
    assert!(
        view.observations
            .contains(&(2, Reason::Route, Some((3, Reason::Tls)), false, true))
    );
    command(0, ProcessControl::D2RunProbe).await;
    command(1, ProcessControl::D2HoldProbeFrom(1)).await;
    command(2, ProcessControl::D2HelperDelay(300)).await;
    let start = tokio::time::Instant::now();
    command(0, ProcessControl::D2RunProbe).await;
    let ProcessControlReply::D2Topology(Some(view)) =
        send(0, ProcessControl::D2Topology(None)).await
    else {
        panic!("late helper witness");
    };
    assert!(start.elapsed() >= Duration::from_millis(250));
    assert!(
        view.observations
            .contains(&(2, Reason::Timeout, None, false, true))
    );
    command(1, ProcessControl::D2HoldProbeFrom(0)).await;
    command(2, ProcessControl::D2HelperDelay(0)).await;
    // Leave the responder alive until its explicitly delayed send is due.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ProcessControlReply::D2Topology(Some(view)) =
        send(0, ProcessControl::D2Topology(None)).await
    else {
        panic!("view after delayed helper send");
    };
    assert!(
        view.observations
            .contains(&(2, Reason::Timeout, None, false, true))
    );
    assert_eq!(group.status(0).await, status(1, 0, 0));
}
