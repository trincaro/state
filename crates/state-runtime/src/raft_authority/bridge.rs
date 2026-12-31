use super::*;
use serde_json::{Value, json};
type Res<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type E = Entry<AuthorityRaftTypes>;
pub fn transition(machine: Value, e: &E) -> Res<(Value, Value)> {
    let mut state = PersistedRaftStore {
        machine: serde_json::from_value(machine)?,
        ..Default::default()
    };
    if !lifecycle::valid_entry(&state.machine, e) {
        return Err("invalid context".into());
    }
    let result = evaluate(&mut state, std::slice::from_ref(e))?;
    AuthorityStore::validate_machine(&state.machine)?;
    Ok((json!(state.machine), json!(result[0])))
}

pub fn validate_snapshot(old: Value, new: Value, image: Value) -> Res<()> {
    let before: PersistedAuthorityMachine = serde_json::from_value(old)?;
    let after: PersistedAuthorityMachine = serde_json::from_value(new)?;
    let snap: PersistedSnapshot = serde_json::from_value(image.clone())?;
    if json!(snap) != image
        || snap.machine.last_applied != snap.meta.last_log_id
        || snap.machine.membership != snap.meta.last_membership
        || !snap
            .machine
            .peer_trust
            .as_ref()
            .is_some_and(|t| t.accepts_membership(snap.meta.last_membership.membership()))
        || !AuthorityStore::preserves_decision_state(&before, &after)
    {
        return Err("snapshot incompatible".into());
    }
    AuthorityStore::validate_image_format(snap.format_version, &snap.machine)?;
    AuthorityStore::validate_machine(&snap.machine)?;
    Ok(())
}
pub fn context(m: &Value, voter: u64, peer: &str) -> Res<String> {
    let state: PersistedAuthorityMachine = serde_json::from_value(m.clone())?;
    let trust = state.peer_trust.as_ref().ok_or("secure profile required")?;
    if !trust.matches_node(voter, peer) || state.last_applied.is_some() || json!(state) != *m {
        return Err("invalid registration".into());
    }
    AuthorityStore::validate_image_format(d2::IMAGE_VERSION, &state)?;
    AuthorityStore::validate_machine(&state)?;
    Ok(lifecycle::cluster_name(&state))
}
pub fn admissible(m: &Value, e: &E) -> Res<()> {
    if !lifecycle::valid_entry(&serde_json::from_value(m.clone())?, e) {
        return Err("entry context".into());
    }
    Ok(())
}
pub fn consistent(old: &Value, new: &Value) -> Res<()> {
    if !AuthorityStore::preserves_decision_state(
        &serde_json::from_value(old.clone())?,
        &serde_json::from_value(new.clone())?,
    ) {
        return Err("regressive machine".into());
    }
    Ok(())
}
pub fn bytes(data: &BoundedSnapshot) -> &[u8] {
    data.bytes()
}
pub fn buffer(data: Vec<u8>) -> std::io::Result<BoundedSnapshot> {
    BoundedSnapshot::from_bytes(data)
}
pub fn recovered(input: Value) -> Res<()> {
    let state: PersistedRaftStore = serde_json::from_value(input.clone())?;
    if json!(state) != input {
        return Err("noncanonical recovered state".into());
    }
    AuthorityStore::validate_recovered_state(&state)?;
    Ok(())
}
