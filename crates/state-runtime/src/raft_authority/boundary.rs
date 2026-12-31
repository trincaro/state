use super::*;
#[cfg(feature = "authority-redb")]
use crate::store::{
    Binding,
    adapter::{Adapter, MachineView},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Selection {
    Json,
    #[cfg(feature = "authority-redb")]
    Redb {
        create: bool,
    },
}
impl Selection {
    pub(super) fn parse(s: Option<&str>) -> Result<Self, AuthorityRuntimeError> {
        match s {
            None | Some("json") => Ok(Self::Json),
            #[cfg(feature = "authority-redb")]
            Some("experimental-redb-create") => Ok(Self::Redb { create: true }),
            #[cfg(feature = "authority-redb")]
            Some("experimental-redb-reopen") => Ok(Self::Redb { create: false }),
            _ => Err(AuthorityRuntimeError::IdentityConflict(
                "unsupported CP backend".into(),
            )),
        }
    }
}
#[derive(Clone)]
pub(super) enum NodeStore {
    Json(AuthorityStore),
    #[cfg(feature = "authority-redb")]
    Redb(Adapter),
}
pub(super) enum View<'a> {
    Json(std::sync::MutexGuard<'a, PersistedRaftStore>),
    #[cfg(feature = "authority-redb")]
    Redb(Box<MachineView<'a>>),
}
impl std::ops::Deref for View<'_> {
    type Target = PersistedAuthorityMachine;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Json(x) => &x.machine,
            #[cfg(feature = "authority-redb")]
            Self::Redb(x) => &x.machine,
        }
    }
}
impl NodeStore {
    pub(super) fn view(&self) -> Option<View<'_>> {
        match self {
            Self::Json(j) => {
                let state = j.state.lock().expect("authority store mutex poisoned");
                j.require_available().ok()?;
                Some(View::Json(state))
            }
            #[cfg(feature = "authority-redb")]
            Self::Redb(a) => a.machine_view().ok().map(Box::new).map(View::Redb),
        }
    }
    pub(super) fn owned(&self) -> bool {
        match self {
            Self::Json(j) => j.d2_ownership.is_some(),
            #[cfg(feature = "authority-redb")]
            Self::Redb(a) => a.available(),
        }
    }
    pub(super) fn owners(&self) -> usize {
        match self {
            Self::Json(j) => Arc::strong_count(&j.state),
            #[cfg(feature = "authority-redb")]
            Self::Redb(a) => a.owners(),
        }
    }
    pub(super) fn is_quarantined(&self) -> bool {
        match self {
            Self::Json(j) => j.is_quarantined(),
            #[cfg(feature = "authority-redb")]
            Self::Redb(a) => !a.available(),
        }
    }
    pub(super) fn require_available(&self) -> std::io::Result<()> {
        if self.is_quarantined() {
            Err(AuthorityStore::quarantined_error())
        } else {
            Ok(())
        }
    }
    pub(super) fn decision_configuration(&self) -> Option<DecisionConfigurationRecord> {
        match self {
            Self::Json(j) => j.decision_configuration(),
            #[cfg(feature = "authority-redb")]
            Self::Redb(_) => self.view()?.decision_configuration.clone(),
        }
    }
    // Non-lifecycle transfer APIs reject D2 before these JSON-only methods.
    pub(super) fn authorize_decision<'a>(
        &self,
        policy: &'a ConsumerAuthorizationPolicy,
        caller: &'a TrustedCallerContext,
        scope: &ConsumerScope,
        resource: &ResourceId,
        access: DecisionAccess<'_>,
    ) -> Option<crate::consumer_protocol::AuthorizedDecision<'a>> {
        match self {
            Self::Json(j) => j.authorize_decision(policy, caller, scope, resource, access),
            #[cfg(feature = "authority-redb")]
            Self::Redb(_) => None,
        }
    }
    pub(super) fn reconcile_transfer_unchecked(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        binding: &AuthorityTransferBindingV1,
        canonical: &[u8],
    ) -> TransferReconciliation {
        match self {
            Self::Json(j) => j.reconcile_transfer_unchecked(policy, caller, binding, canonical),
            #[cfg(feature = "authority-redb")]
            Self::Redb(_) => TransferReconciliation::Unavailable,
        }
    }
}
#[cfg(feature = "authority-redb")]
pub(super) fn recover(
    identity: &RaftNodeIdentity,
    path: &Path,
    trust: &peer_trust::PeerTrustV1,
    boot: Option<&ValidatedDecisionBootstrap>,
    registration: Option<&lifecycle::Registration>,
) -> Result<(NodeStore, PersistedAuthorityMachine), AuthorityRuntimeError> {
    let mut basis = None;
    let store = crate::store::Store::recover_context(path, |raw| {
        let durable: PersistedAuthorityMachine = serde_json::from_value(raw)?;
        let record = durable.decision_configuration.ok_or("missing decision")?;
        let reg = durable.lifecycle.ok_or("missing lifecycle")?.registration;
        if durable.peer_trust.as_ref() != Some(trust)
            || boot.is_some_and(|b| b.record() != &record)
            || registration.is_some_and(|r| r != &reg)
        {
            return Err("recovery context mismatch".into());
        }
        let initial = PersistedAuthorityMachine {
            decision_configuration: Some(record),
            lifecycle: Some(lifecycle::Metadata::new(reg)),
            peer_trust: Some(trust.clone()),
            peer_admissions: Some(d2::Table::empty()),
            ..Default::default()
        };
        let b = Binding {
            voter: identity.raft_node_id,
            peer: identity.stable_node_identity.clone(),
            genesis: serde_json::json!(initial),
            capacity: 0,
            batch: lifecycle::MAX_BATCH,
        }
        .with_log_budget(crate::store::MAX_LOG_BUDGET)?;
        basis = Some(initial);
        Ok(b)
    })
    .map_err(|e| AuthorityRuntimeError::Storage(std::io::Error::other(e.to_string())))?;
    Ok((
        NodeStore::Redb(Adapter::from_validated(store)),
        basis.expect("validated basis"),
    ))
}

#[cfg(feature = "authority-redb")]
pub(super) fn open_redb(
    identity: &RaftNodeIdentity,
    path: &Path,
    mode: &PersistedAuthorityMachine,
    create: bool,
) -> Result<NodeStore, AuthorityRuntimeError> {
    let b = Binding {
        voter: identity.raft_node_id,
        peer: identity.stable_node_identity.clone(),
        genesis: serde_json::json!(mode),
        capacity: 0,
        batch: lifecycle::MAX_BATCH,
    }
    .with_log_budget(crate::store::MAX_LOG_BUDGET)
    .map_err(|e| AuthorityRuntimeError::IdentityConflict(e.to_string()))?;
    let a = Adapter::open(path, b, create)
        .map_err(|e| AuthorityRuntimeError::Storage(std::io::Error::other(e.to_string())))?;
    Ok(NodeStore::Redb(a))
}

// Existing white-box JSON regressions inspect AuthorityStore directly.
#[cfg(test)]
impl std::ops::Deref for NodeStore {
    type Target = AuthorityStore;
    fn deref(&self) -> &AuthorityStore {
        match self {
            Self::Json(j) => j,
            #[cfg(feature = "authority-redb")]
            Self::Redb(_) => panic!("JSON-only test path"),
        }
    }
}
