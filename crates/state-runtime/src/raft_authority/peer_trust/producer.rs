use super::*;
use std::sync::atomic::AtomicBool;

#[derive(Clone, Default)]
struct Probe {
    actors: Arc<Mutex<BTreeMap<u64, AuthorityRaft>>>,
    observed: Arc<Mutex<Vec<Observed>>>,
    blocked: Arc<AtomicBool>,
    hold_three: Arc<AtomicBool>,
    reading: Arc<AtomicBool>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Vote,
    Replication,
    ReadHeartbeat,
    Heartbeat,
    Snapshot,
}

#[derive(Debug)]
struct Observed {
    sender: u64,
    target: u64,
    kind: Kind,
    history: Option<u64>,
}

struct Factory {
    probe: Probe,
    local: u64,
    trust: Arc<PeerTrustV1>,
}

struct Client {
    factory: Factory,
    target: u64,
    read_client: bool,
}

impl RaftNetworkFactory<AuthorityRaftTypes> for Factory {
    type Network = Client;

    async fn new_client(&mut self, target: u64, node: &BasicNode) -> Client {
        self.trust.target(target, &node.addr).unwrap();
        Client {
            factory: Factory {
                probe: self.probe.clone(),
                local: self.local,
                trust: self.trust.clone(),
            },
            target,
            read_client: self.probe.reading.load(Ordering::SeqCst),
        }
    }
}

impl Client {
    fn actor(
        &self,
        request: WireRequest,
        kind: Kind,
        history: Option<u64>,
    ) -> Result<AuthorityRaft, Unreachable> {
        let local = self.factory.local;
        let probe = &self.factory.probe;
        let request = Request {
            version: VERSION,
            digest: self.factory.trust.digest(),
            destination: self.target,
            rpc: request,
        };
        request
            .verify(&self.factory.trust, self.target, local)
            .unwrap();
        let kind = if kind == Kind::Heartbeat && self.read_client {
            Kind::ReadHeartbeat
        } else {
            kind
        };
        probe.observed.lock().unwrap().push(Observed {
            sender: local,
            target: self.target,
            kind,
            history,
        });
        if !probe.blocked.load(Ordering::SeqCst)
            && !(self.target == 3 && probe.hold_three.load(Ordering::SeqCst))
            && let Some(actor) = probe.actors.lock().unwrap().get(&self.target)
        {
            return Ok(actor.clone());
        }
        Err(Unreachable::new(&std::io::Error::other(
            "isolated route unavailable",
        )))
    }
}

impl RaftNetwork<AuthorityRaftTypes> for Client {
    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        self.actor(WireRequest::Vote(rpc.clone()), Kind::Vote, None)?
            .vote(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<AuthorityRaftTypes>,
        _: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        let kind = if rpc.entries.is_empty() {
            Kind::Heartbeat
        } else {
            Kind::Replication
        };
        let history = rpc.entries.first().map(|e| e.log_id.leader_id.node_id);
        self.actor(WireRequest::Append(rpc.clone()), kind, history)?
            .append_entries(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<AuthorityRaftTypes>,
        _: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<u64>,
        RPCError<u64, BasicNode, RaftError<u64, openraft::error::InstallSnapshotError>>,
    > {
        let history = rpc.meta.last_log_id.map(|id| id.leader_id.node_id);
        self.actor(WireRequest::Snapshot(rpc.clone()), Kind::Snapshot, history)?
            .install_snapshot(rpc)
            .await
            .map_err(|e| RPCError::Unreachable(Unreachable::new(&e)))
    }
}

async fn actor(
    probe: &Probe,
    trust: &Arc<PeerTrustV1>,
    id: u64,
    store: AuthorityStore,
) -> AuthorityRaft {
    let (log, machine) = crate::raft_authority::legacy::Adaptor::new(store);
    let config = Config {
        enable_elect: false,
        enable_heartbeat: false,
        snapshot_policy: openraft::SnapshotPolicy::Never,
        max_in_snapshot_log_to_keep: 0,
        ..Default::default()
    }
    .validate()
    .unwrap();
    let actor = Raft::new(
        id,
        Arc::new(config),
        Factory {
            probe: probe.clone(),
            local: id,
            trust: trust.clone(),
        },
        log,
        machine,
    )
    .await
    .unwrap();
    probe.actors.lock().unwrap().insert(id, actor.clone());
    actor
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_producers_and_interrupted_initial_membership() {
    let dir = super::tests::scratch("peer-producers");
    let mut registration = super::tests::registration();
    registration.initializer = 1;
    let trust = Arc::new(PeerTrustV1::new(registration).unwrap());
    let members: BTreeMap<_, _> = trust
        .0
        .voters
        .iter()
        .map(|v| (v.node, BasicNode::new(&v.endpoint)))
        .collect();
    let probe = Probe::default();
    probe.blocked.store(true, Ordering::SeqCst);
    probe.hold_three.store(true, Ordering::SeqCst);
    let store = |id| AuthorityStore::open(dir.join(format!("voter-{id}"))).unwrap();
    let first_store = store(1);
    let first = actor(&probe, &trust, 1, first_store.clone()).await;
    let second = actor(&probe, &trust, 2, store(2)).await;
    let third_store = store(3);
    let third = actor(&probe, &trust, 3, third_store.clone()).await;
    assert!(!first.is_initialized().await.unwrap());
    let initializer = trust.0.initializer;
    assert_eq!(initializer, 1);
    assert_ne!(initializer, 2);
    first.initialize(members.clone()).await.unwrap();
    {
        let image = first_store.state.lock().unwrap();
        let initial = image.logs.get(&0).expect("durable initial entry");
        assert_eq!(initial.log_id, LogId::default());
        let EntryPayload::Membership(registry) = &initial.payload else {
            panic!("membership")
        };
        assert_eq!(
            registry
                .nodes()
                .map(|(id, node)| (*id, node.clone()))
                .collect::<BTreeMap<_, _>>(),
            members
        );
        assert!(image.machine.last_applied.is_none());
    }
    assert!(!second.is_initialized().await.unwrap());
    assert!(!third.is_initialized().await.unwrap());
    probe.actors.lock().unwrap().remove(&1);
    first.shutdown().await.unwrap();
    drop(first);
    drop(first_store);

    let reopened_store = store(1);
    let reopened = actor(&probe, &trust, 1, reopened_store.clone()).await;
    assert!(reopened.initialize(members).await.is_err());
    probe.blocked.store(false, Ordering::SeqCst);
    reopened.trigger().elect().await.unwrap();
    wait_for_leader(&reopened, 1).await.unwrap();
    let result = submit_grant(
        &reopened,
        AuthorityCommand {
            resource_group: D1B_RESOURCE_GROUP.into(),
            configuration: D1B_CONFIGURATION.into(),
            resource: "resource-1".into(),
            holder: "producer-witness".into(),
            expected_epoch: 0,
            guard_contract_version: D1B_GUARD_CONTRACT_VERSION.into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        result,
        AuthorityApplyResult::Granted { epoch: 1, .. }
    ));

    reopened.trigger().heartbeat().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !probe
            .observed
            .lock()
            .unwrap()
            .iter()
            .any(|row| row.kind == Kind::Heartbeat && row.target == 2)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // The test config disables periodic heartbeats. Drain ordered replication
    // before watching the explicitly invoked read confirmation.
    probe.reading.store(true, Ordering::SeqCst);
    reopened.ensure_linearizable().await.unwrap();
    probe.reading.store(false, Ordering::SeqCst);
    reopened.trigger().snapshot().await.unwrap();
    let snapshot = tokio::time::timeout(Duration::from_secs(5), async {
        let mut metrics = reopened.metrics();
        loop {
            if let Some(snapshot) = metrics.borrow_and_update().snapshot {
                break snapshot;
            }
            metrics.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    reopened.trigger().purge_log(snapshot.index).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while reopened_store
            .purged_log_id()
            .is_none_or(|log| log.index < snapshot.index)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    probe.hold_three.store(false, Ordering::SeqCst);
    reopened.trigger().heartbeat().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut metrics = third.metrics();
        loop {
            if metrics.borrow_and_update().snapshot == Some(snapshot) {
                break;
            }
            metrics.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(
        third_store.authority("resource-1").unwrap().holder,
        "producer-witness"
    );
    {
        let rows = probe.observed.lock().unwrap();
        for kind in [
            Kind::Vote,
            Kind::Replication,
            Kind::Heartbeat,
            Kind::ReadHeartbeat,
            Kind::Snapshot,
        ] {
            assert!(
                rows.iter()
                    .any(|row| row.sender == 1 && row.target != 1 && row.kind == kind),
                "{kind:?}: {rows:?}"
            );
        }
        assert!(
            rows.iter()
                .any(|row| row.kind == Kind::Replication && row.history == Some(0))
        );
        assert!(
            rows.iter()
                .any(|row| row.kind == Kind::Snapshot && row.target == 3)
        );
    }
    probe.actors.lock().unwrap().clear();
    for raft in [reopened, second, third] {
        raft.shutdown().await.unwrap();
    }
    drop(reopened_store);
    drop(third_store);
    std::fs::remove_dir_all(dir).unwrap();
}
