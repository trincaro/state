//! Operational metadata only. See ADR-0016 for consistency and custody.
use super::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn hash(v: &Value) -> String {
    format!("{:x}", Sha256::digest(v.to_string().as_bytes()))
}

fn project(inc: u128, header: Value, v: Value) -> Result<Value, AuthorityRuntimeError> {
    let mut normalized = v["machine"].clone();
    let applied = normalized
        .get_mut("last_applied")
        .ok_or_else(|| invalid("missing applied"))?
        .take();
    let mut entries = Vec::new();
    for row in v["logs"]
        .as_object()
        .ok_or_else(|| invalid("missing log"))?
        .values()
    {
        let id: LogId<u64> = serde_json::from_value(row["log_id"].clone())
            .map_err(AuthorityRuntimeError::CorruptStore)?;
        entries.push((
            id.index,
            json!({"id":id,"blank":row["payload"]=="Blank","sha256":hash(row)}),
        ));
    }
    entries.sort_by_key(|x| x.0);
    let logs: Vec<_> = entries.into_iter().map(|(_, x)| x).collect();
    Ok(
        json!({"version":1,"schema":"redb-f1/2","identity":v["node_identity"],"incarnation":format!("{inc:032x}"),
 "format":v["format_version"],"capacity":header["capacity"],"batch":header["batch"],"genesis":header["profile"],"image":hash(&v),"machine":hash(&v["machine"]),"normalized":hash(&normalized),
 "resources":hash(&v["machine"]["resources"]),"vote":v["vote"],"committed":v["committed"],
 "applied":applied,"purged":v["purged"],"serial":v["snapshot_index"],
 "snapshot":v["snapshot"]["meta"]["snapshot_id"],"boundary":v["snapshot"]["meta"]["last_log_id"],
 "snapshot_hash":hash(&v["snapshot"]),"logs":logs}),
    )
}

fn validated(store: &NodeStore) -> Result<Value, AuthorityRuntimeError> {
    let NodeStore::Redb(adapter) = store else {
        return Err(invalid("expected redb"));
    };
    let (inc, genesis, image) = adapter.validated_cut().map_err(|_| {
        AuthorityRuntimeError::Storage(std::io::Error::other("validated observation unavailable"))
    })?;
    project(inc, genesis, image)
}

impl RedbHost {
    /// Local diagnostic watch sample, independent of durable state; never a barrier.
    pub fn operational_status(&self) -> Value {
        let raft = &self.node.raft;
        let watch = raft.metrics();
        let m = watch.borrow();
        let c = raft.config();
        let threshold = match c.snapshot_policy {
            openraft::SnapshotPolicy::LogsSinceLast(n) => Some(n),
            _ => None,
        };
        json!({"endpoint":self.node.endpoint,"voter":self.node.identity.raft_node_id,"running":m.running_state.is_ok(),
  "leader":m.current_leader,"leading":m.state==openraft::ServerState::Leader,"term":m.current_term,
  "vote":m.vote,"applied":m.last_applied,"tail":m.last_log_index,"members":m.membership_config.voter_ids().collect::<Vec<_>>(),
  "group":c.cluster_name,"heartbeat":c.heartbeat_interval,"election_min":c.election_timeout_min,
  "election_max":c.election_timeout_max,"elect":c.enable_elect,"beats":c.enable_heartbeat,
  "snapshot_threshold":threshold,"retain":c.max_in_snapshot_log_to_keep})
    }
    /// Synchronous full validation under existing exclusive serialization. Not authority.
    pub fn observe_storage(&self) -> Result<Value, AuthorityRuntimeError> {
        validated(&self.node.store)
    }
}

impl Voter {
    /// Explicit fenced recovery check only. No listener, bootstrap or allocation.
    /// Like normal reopen, redb may write physical metadata. Not a byte inventory.
    pub fn validate_recovery(&self) -> Result<Value, AuthorityRuntimeError> {
        let cwd = std::env::current_dir().map_err(AuthorityRuntimeError::Storage)?;
        if self.home.parent() != Some(cwd.as_path()) || self.home == cwd.join("sid-assignments") {
            return Err(invalid("expected sibling"));
        }
        let trust = peer_trust::PeerTrustV1::from_json(&self.descriptor)
            .map_err(|_| invalid("invalid descriptor"))?;
        let (store, _) = boundary::recover(&self.identity, &self.home, &trust, None, None)?;
        validated(&store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalized_excludes_only_applied() {
        let base = json!({"machine":{"last_applied":null,"resources":{"private":1},"nested":{"n":2}},"logs":{}});
        let cut = |v| project(5, json!({}), v).unwrap();
        let first = cut(base.clone());
        assert!(!first.to_string().contains("private"));
        let mut next = base;
        next["machine"]["last_applied"] = json!({"index":8});
        let second = cut(next.clone());
        assert_eq!(first["normalized"], second["normalized"]);
        assert_ne!(first["machine"], second["machine"]);
        next["machine"]["nested"]["n"] = json!(3);
        assert_ne!(second["normalized"], cut(next)["normalized"]);
    }
    #[test]
    fn exact_order_and_payload() {
        let id = |i, t| json!({"leader_id":{"term":t,"node_id":2},"index":i});
        let mut v = json!({"machine":{"last_applied":id(10,4)},"logs":{"9":{"log_id":id(9,3),"payload":"Blank"},"10":{"log_id":id(10,4),"payload":"Blank"}}});
        let a = project(7, json!({}), v.clone()).unwrap();
        assert_eq!(a["logs"][0]["id"], id(9, 3));
        assert_eq!(a["logs"][1]["id"], a["applied"]);
        v["logs"]["9"]["payload"] = json!("changed");
        let b = project(7, json!({}), v).unwrap();
        assert_ne!(a["logs"], b["logs"]);
        assert_eq!(b["logs"][0]["blank"], false);
    }
}
