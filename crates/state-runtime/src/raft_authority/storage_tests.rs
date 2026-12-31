use super::*;

// One local, pristine actor only. No cluster formation or peer RPC.
#[cfg(feature = "authority-redb")]
#[tokio::test]
async fn local_constructor_dispatch() {
    if std::env::var_os("TRINCARO_PRIVATE_NODE_TEST").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .env("TRINCARO_PRIVATE_NODE_TEST", "1")
            .current_dir(dir.path())
            .args([
                "--exact",
                "raft_authority::storage_tests::local_constructor_dispatch",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("checked local constructors"));
        return;
    }
    assert_eq!(std::fs::read_dir(".").unwrap().count(), 0);
    let boot = crate::authority_decision::tests::qualify_fixture(
        &std::env::current_dir().unwrap().join("ap.redb"),
        "holder-b",
    );
    let reg = lifecycle::runtime_tests::registration(&boot);
    let (fixture, listeners) =
        peer_trust::tests::SecureFixture::reserve(reg.peer_identity(boot.record().fingerprint()))
            .await;
    let provision = |choice: Option<&str>| SecureProvision {
        backend: choice.map(str::to_owned),
        ..fixture.provision(1)
    };
    let create = Some("experimental-redb-create");
    let reopen = Some("experimental-redb-reopen");
    let rev = std::num::NonZeroU64::MIN;
    provision_d2_registry(0x80000002, &boot, &reg, &fixture.provision(1).descriptor).unwrap();
    drop(listeners);
    let root = std::env::current_dir().unwrap();
    let path = root.join("cp-1");
    assert!(
        AuthorityNode::start_secure(
            fixture.identity(1),
            path.clone(),
            Some(&boot),
            Some(&reg),
            provision(create)
        )
        .await
        .is_err()
    );
    assert!(
        AuthorityNode::start_d2(
            fixture.identity(1),
            path.clone(),
            None,
            None,
            provision(create),
            rev
        )
        .await
        .is_err()
    );
    assert!(
        AuthorityNode::start_d2(
            fixture.identity(1),
            path.clone(),
            None,
            None,
            provision(reopen),
            rev
        )
        .await
        .is_err()
    );
    assert!(!path.exists());
    for (choice, new) in [(create, true), (reopen, false)] {
        let (node, _) = AuthorityNode::start_d2(
            fixture.identity(1),
            path.clone(),
            new.then_some(&boot),
            new.then_some(&reg),
            provision(choice),
            rev,
        )
        .await
        .unwrap();
        let NodeStore::Redb(adapter) = &node.store else {
            panic!("fallback")
        };
        assert_eq!(adapter.incarnation().unwrap(), (0x80000002u128 << 64) | 1);
        assert!(node.store.owned());
        node.shutdown().await;
    }
    let (node, _) = AuthorityNode::start_d2(
        fixture.identity(1),
        root.join("reference.json"),
        Some(&boot),
        Some(&reg),
        provision(None),
        rev,
    )
    .await
    .unwrap();
    assert!(matches!(&node.store, NodeStore::Json(_)));
    node.shutdown().await;
    println!("checked local constructors");
}

#[test]
fn explicit_selection_only() {
    for s in [None, Some("json")] {
        assert_eq!(Selection::parse(s).unwrap(), Selection::Json);
    }
    for s in ["", "redb", "auto", "experimental-redb", "JSON"] {
        assert!(Selection::parse(Some(s)).is_err());
    }
    for (name, create) in [
        ("experimental-redb-create", true),
        ("experimental-redb-reopen", false),
    ] {
        let v = Selection::parse(Some(name));
        #[cfg(feature = "authority-redb")]
        assert_eq!(v.unwrap(), Selection::Redb { create });
        #[cfg(not(feature = "authority-redb"))]
        assert!(v.is_err(), "{create}");
    }
}

// The qualified registry is rooted in cwd. Never change cwd of the test runner.
#[cfg(feature = "authority-redb")]
#[test]
fn offline_d2_round_trip() {
    use crate::store::{Binding, MAX_LOG_BUDGET, Store};
    use serde_json::json;
    use std::fs;
    let exe = std::env::current_exe().unwrap();
    if std::env::var_os("TRINCARO_PRIVATE_STORE_TEST").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(exe)
            .env("TRINCARO_PRIVATE_STORE_TEST", "1")
            .current_dir(dir.path())
            .args([
                "--exact",
                "raft_authority::storage_tests::offline_d2_round_trip",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("validated synthetic D2 store"));
        return;
    }
    assert_eq!(fs::read_dir(".").unwrap().count(), 0);
    let boot = crate::authority_decision::tests::qualify_fixture(
        &std::env::current_dir().unwrap().join("ap.redb"),
        "holder-b",
    );
    let reg = lifecycle::runtime_tests::registration(&boot);
    let desc=serde_json::to_vec(&json!({
        "version":1,"group":"000102030405060708090a0b0c0d0e0f","domain":"peer.test","root":vec![165u8;32],"initializer":2,
        "voters":[{"node":1,"peer":"alpha","endpoint":"127.0.0.1:101"},{"node":2,"peer":"beta","endpoint":"127.0.0.1:102"},{"node":3,"peer":"gamma","endpoint":"127.0.0.1:103"}],
        "compatibility":reg.peer_identity(boot.record().fingerprint())
    })).unwrap();
    let trust = peer_trust::PeerTrustV1::from_json(&desc).unwrap();
    let genesis = PersistedAuthorityMachine {
        decision_configuration: Some(boot.record().clone()),
        lifecycle: Some(lifecycle::Metadata::new(reg.clone())),
        peer_trust: Some(trust.clone()),
        peer_admissions: Some(d2::Table::empty()),
        ..Default::default()
    };
    let binding = Binding {
        voter: 1,
        peer: "alpha".into(),
        genesis: json!(genesis),
        capacity: 0,
        batch: lifecycle::MAX_BATCH,
    }
    .with_log_budget(MAX_LOG_BUDGET)
    .unwrap();
    assert_eq!(binding.capacity, 12471);
    let id = RaftNodeIdentity {
        raft_node_id: 1,
        stable_node_identity: "alpha".into(),
        node_incarnation: "fresh-boot".into(),
    };
    let home = Path::new("cp-1");
    assert!(boundary::recover(&id, home, &trust, None, None).is_err());
    assert!(!home.exists());
    let prefix = 0x80000001;
    assert!(provision_d2_registry(0, &boot, &reg, &desc).is_err());
    provision_d2_registry(prefix, &boot, &reg, &desc).unwrap();
    assert!(provision_d2_registry(prefix, &boot, &reg, &desc).is_err());
    let owner = boundary::open_redb(&id, home, &genesis, true).unwrap();
    assert!(owner.owned());
    assert!(boundary::recover(&id, home, &trust, None, None).is_err());
    drop(owner);
    let registry = "sid-assignments/assignments-v1";
    let ledger = fs::read(registry).unwrap();
    let mut store = Store::reopen(home, binding.clone()).unwrap();
    let entries = [
        Entry::<AuthorityRaftTypes> {
            log_id: LogId::default(),
            payload: EntryPayload::Membership(openraft::Membership::new(
                vec![[1, 2, 3].into_iter().collect()],
                trust.membership(),
            )),
        },
        Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(2, 2), 1),
            payload: EntryPayload::Blank,
        },
    ];
    store.save_vote(Vote::new_committed(2, 2)).unwrap();
    store.append(&entries).unwrap();
    store.commit(entries[1].log_id).unwrap();
    for entry in &entries {
        store.apply(entry).unwrap();
    }
    let snap = store.publish().unwrap();
    assert_eq!(snap.meta["snapshot_id"].as_str().unwrap().len(), 113);
    assert!(store.purge(entries[0].log_id).unwrap());
    assert!(store.truncate(entries[1].log_id).is_err());
    let expected = store.validate().unwrap();
    assert_eq!(expected["committed"], json!(entries[1].log_id));
    assert_eq!(expected["machine"]["last_applied"], expected["committed"]);
    drop(store);
    assert!(AuthorityStore::open(home).is_err());
    let mut wrong = id.clone();
    wrong.raft_node_id = 2;
    assert!(boundary::recover(&wrong, home, &trust, None, None).is_err());
    let (NodeStore::Redb(a), basis) = boundary::recover(&id, home, &trust, None, None).unwrap()
    else {
        panic!("fallback")
    };
    assert_eq!(basis, genesis);
    assert_eq!(a.incarnation().unwrap(), (u128::from(prefix) << 64) | 1);
    assert_eq!(a.inspect().unwrap(), expected);
    drop(a);
    let inspect = |args: &[&str]| {
        crate::inspect_authority_store(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    };
    let pin = inspect(&["inventory", "cp-1"]).unwrap();
    fs::write("pin", serde_json::to_vec(&pin).unwrap()).unwrap();
    fs::write("binding", serde_json::to_vec(&binding).unwrap()).unwrap();
    assert!(inspect(&["check", "cp-1", "binding"]).is_err());
    let report = inspect(&["validate-isolated", "cp-1", "pin", "binding"]).unwrap();
    assert_eq!(report["snapshot"], snap.meta["snapshot_id"]);
    assert_eq!(report["retained"], 1);
    assert_eq!(report["free_slots"], 12470);
    assert_eq!(fs::read(registry).unwrap(), ledger);
    fs::rename(registry, "held").unwrap();
    assert!(boundary::recover(&id, home, &trust, None, None).is_err());
    assert!(!Path::new(registry).exists());
    println!("validated synthetic D2 store");
}
