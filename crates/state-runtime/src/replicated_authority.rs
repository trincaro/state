//! D1a integration contract for a future replicated authority State machine.
//!
//! This module is types and compatibility evidence only. It contains no Raft
//! node, transport, storage adapter, leader election, external mutation, or
//! implementation of B1/B2/B3 semantic evaluation. D1b must implement the
//! documented deterministic apply relation behind this boundary.

use crate::durable_effect::{DurableEffectReceipt, DurableRequestIdentity};
use crate::guarded_effect::{AuthorityHolderId, FenceToken};
use trincaro_state_kernel::{EffectOperation, ResourceId, VersionedIdentity};

/// One committed Raft configuration domain. It is not an overlay-membership
/// identifier, a NodeIdentity, or a consumer namespace.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResourceGroupId(pub String);

impl ResourceGroupId {
    pub fn new(value: String) -> Option<Self> {
        (!value.is_empty()).then_some(Self(value))
    }
}

/// A nonzero authority epoch assigned only by the committed state machine.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AuthorityEpoch(u64);

impl AuthorityEpoch {
    pub fn new(value: u64) -> Option<Self> {
        (value != 0).then_some(Self(value))
    }

    pub fn value(self) -> u64 {
        self.0
    }
}

/// The static or later committed Raft membership configuration referenced by a
/// grant. It must never be inferred from a HyParView or failure-detector view.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CommittedConfigurationId(pub String);

impl CommittedConfigurationId {
    pub fn new(value: String) -> Option<Self> {
        (!value.is_empty()).then_some(Self(value))
    }
}

/// The identity of one command once it is known to belong to a resource-group
/// log. It is not an acknowledgement and does not itself establish application
/// or snapshot durability.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CommittedCommandId {
    pub term: u64,
    pub index: u64,
}

/// State-owned grant content to be assigned/validated in committed command
/// order. `expected_epoch` is deterministic state-machine input, not a local
/// leader counter or wall-clock observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityGrantCommand {
    pub group: ResourceGroupId,
    pub resource: ResourceId,
    pub holder: AuthorityHolderId,
    pub expected_epoch: u64,
    pub configuration: CommittedConfigurationId,
    pub guard_contract: VersionedIdentity,
}

/// Stable canonical operation material required to validate a retained request
/// at deterministic apply/recovery time. This is not a bearer capability and
/// cannot manufacture a `PreparedEffectAttempt`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplicatedOperationBinding {
    pub effect_spec: VersionedIdentity,
    pub resource: ResourceId,
    pub operation: EffectOperation,
    pub canonical_binding: Vec<u8>,
}

/// Guard material carried by the ordered command. Lease and consumer-defined
/// contracts remain deliberately absent: D1b must fail them closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicatedGuard {
    NoAuthority,
    CurrentAuthority {
        holder: AuthorityHolderId,
        epoch: AuthorityEpoch,
    },
    MonotonicFence(FenceToken),
}

/// One future state-machine command. The guarded command must be validated and
/// applied atomically by the replicated State machine; this enum has no local
/// `apply` method precisely to avoid a second or unguarded evaluator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicatedStateCommand {
    GrantAuthority(AuthorityGrantCommand),
    InstallFence {
        group: ResourceGroupId,
        resource: ResourceId,
        fence: FenceToken,
        configuration: CommittedConfigurationId,
    },
    GuardedCommit {
        group: ResourceGroupId,
        binding: ReplicatedOperationBinding,
        request: DurableRequestIdentity,
        guard: ReplicatedGuard,
        supported_at_commit_context: VersionedIdentity,
        protected_value: Vec<u8>,
        configuration: CommittedConfigurationId,
    },
}

/// Result of deterministic state-machine application. It distinguishes an
/// applied receipt from semantic/guard rejection; it does not describe a
/// client response, which is a later transport concern.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeterministicApplyResult {
    AuthorityGranted { epoch: AuthorityEpoch },
    FenceInstalled { highest: FenceToken },
    CommittedReceipt(Box<DurableEffectReceipt>),
    HistoricalReceipt(Box<DurableEffectReceipt>),
    RejectedBinding,
    RejectedAtCommit,
    RejectedAuthority,
    RejectedFence,
    UnsupportedContract,
}

/// Metadata needed to state which deterministic state is recoverable. A D1b
/// adapter must bind this to OpenRaft's committed/applied log and snapshot
/// contracts; a local redb sequence number is not a substitute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AppliedLogMetadata {
    pub committed: CommittedCommandId,
    pub applied: CommittedCommandId,
    pub snapshot_last_included: Option<CommittedCommandId>,
}

/// A receipt identifier scoped to its replicated authority domain. It does not
/// grant current authority and is only a recovery/reconciliation reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableReceiptIdentity {
    pub group: ResourceGroupId,
    pub command: CommittedCommandId,
    pub request: DurableRequestIdentity,
}

/// The only future mutation boundary for State-internal replicated resources.
/// The trait deliberately exposes no unguarded resource write and requires the
/// caller to supply a command that was already ordered as committed.
pub trait ReplicatedStateMachine {
    fn apply_committed(
        &mut self,
        command: &ReplicatedStateCommand,
        metadata: CommittedCommandId,
    ) -> DeterministicApplyResult;

    fn recover_committed_prefix(
        &mut self,
        metadata: AppliedLogMetadata,
    ) -> Result<(), ReplicatedRecoveryError>;
}

/// D1b recovery must fail closed rather than fabricate an empty authority,
/// ledger, receipt, fence, or protected-resource state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicatedRecoveryError {
    UnsupportedFormat,
    IncompatibleConfiguration,
    CorruptCommittedPrefix,
    AppliedIndexBeyondCommitted,
}

#[cfg(test)]
mod openraft_compatibility_probe {
    openraft::declare_raft_types!(
        ContractTypes:
            // The D1a domain types intentionally remain transport-neutral and
            // do not impose a serde codec. D1b supplies its canonical
            // serializable command/result projection at the Raft boundary.
            D = String,
            R = String,
            NodeId = u64,
            Node = openraft::BasicNode,
            Entry = openraft::Entry<ContractTypes>,
            SnapshotData = std::io::Cursor<Vec<u8>>,
            AsyncRuntime = openraft::TokioRuntime,
    );

    #[test]
    fn openraft_0925_type_and_snapshot_contract_compiles() {
        fn requires_raft_type_config<C: openraft::RaftTypeConfig>() {}
        requires_raft_type_config::<ContractTypes>();

        let _: Option<openraft::Raft<ContractTypes>> = None;
        let _: Option<openraft::LogId<u64>> = None;
        let _: Option<openraft::SnapshotMeta<u64, openraft::BasicNode>> = None;
    }
}
