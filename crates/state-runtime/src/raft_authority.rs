//! D1b three-node reference authority group.
//!
//! The internal reference state machine owns authority, fencing, guarded
//! effects, their retained history and the optional D1e1 configuration.

use crate::authority_decision::{
    AdvisoryRecommendationV1, AuthorityTransferBindingV1, DecisionConfigurationRecord,
    DecisionError, DecisionState, EvaluationContext, ValidatedDecisionBootstrap, admit,
};
use crate::consumer_protocol::{
    ConsumerAuthorizationPolicy, ConsumerIdentity, ConsumerScope, DecisionAccess, DecisionGrantV1,
    TrustedCallerContext,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Display};
use std::io::{Cursor, SeekFrom};
use std::ops::RangeBounds;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use openraft::error::{RPCError, RaftError, Unreachable};
use openraft::network::RPCOption;
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, ClientWriteResponse, InstallSnapshotRequest,
    InstallSnapshotResponse, VoteRequest, VoteResponse,
};
use openraft::{
    BasicNode, Config, Entry, EntryPayload, LogId, LogState, Raft, RaftLogReader, RaftNetwork,
    RaftNetworkFactory, RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StorageIOError,
    StoredMembership, Vote,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use trincaro_state_kernel::ResourceId;

mod boundary;
#[cfg(feature = "authority-redb")]
pub(crate) mod bridge;
pub mod host;
#[cfg(test)]
mod storage_tests;
#[cfg(feature = "authority-redb")]
/// Internal provisioning boundary only: never called by startup or recovery.
/// Caller holds exclusive custody of a new, externally reserved prefix.
#[allow(dead_code)]
pub(crate) fn provision_d2_registry(
    prefix: u64,
    boot: &ValidatedDecisionBootstrap,
    registration: &lifecycle::Registration,
    descriptor: &[u8],
) -> Result<(), AuthorityRuntimeError> {
    let trust = peer_trust::PeerTrustV1::from_json(descriptor)
        .map_err(|_| AuthorityRuntimeError::IdentityConflict("invalid peer descriptor".into()))?;
    let genesis = PersistedAuthorityMachine {
        decision_configuration: Some(boot.record().clone()),
        lifecycle: Some(lifecycle::Metadata::new(registration.clone())),
        peer_trust: Some(trust),
        peer_admissions: Some(d2::Table::empty()),
        ..Default::default()
    };
    AuthorityStore::validate_image_format(d2::IMAGE_VERSION, &genesis)?;
    AuthorityStore::validate_machine(&genesis)?;
    crate::store::provision::bootstrap(
        prefix,
        &lifecycle::cluster_name(&genesis),
        &serde_json::json!(genesis),
    )
    .map_err(|e| AuthorityRuntimeError::Storage(std::io::Error::other(e.to_string())))
}
use boundary::{NodeStore, Selection};
#[cfg(feature = "authority-redb")]
mod legacy;
#[cfg(not(feature = "authority-redb"))]
use openraft::storage as legacy;
#[allow(deprecated)]
use openraft::storage::RaftStorage;
pub(crate) mod lifecycle;

use crate::peer_lifecycle::{ordered as d2, runtime as d2_process};
mod d2_maintenance;
pub(crate) mod peer_trust;
#[cfg(test)]
mod read_barrier_trace;

openraft::declare_raft_types!(
    pub AuthorityRaftTypes:
        D = ReplicatedCommand,
        R = ReplicatedApplyResult,
        NodeId = u64,
        Node = BasicNode,
        Entry = Entry<AuthorityRaftTypes>,
        SnapshotData = BoundedSnapshot,
        AsyncRuntime = openraft::TokioRuntime,
);

pub type AuthorityRaft = Raft<AuthorityRaftTypes>;
const LEGACY_CLUSTER: &str = "trincaro-d1b-reference";

fn cluster_identity(decision: Option<[u8; 32]>) -> String {
    let Some(fingerprint) = decision else {
        return LEGACY_CLUSTER.into();
    };
    use std::fmt::Write as _;
    let mut name = String::from("trincaro-d1e1-");
    for byte in fingerprint {
        write!(&mut name, "{byte:02x}").expect("string writes cannot fail");
    }
    name
}

/// The sole explicitly committed configuration context supported by the D1b
/// reference topology. Dynamic group/configuration changes are outside D1b;
/// commands for another context deterministically reject.
pub const D1B_RESOURCE_GROUP: &str = "group-v1";
pub const D1B_CONFIGURATION: &str = "config-v1";
pub const D1B_GUARD_CONTRACT_VERSION: &str = "r3d-v0";
pub const D1B_STORAGE_FORMAT_VERSION: u32 = 2;
const D1E1_STORAGE_FORMAT_VERSION: u32 = 3;
/// D1c deliberately retains a small, fixed ledger.  It has no reclamation
/// rule: a full ledger rejects new identities, while retained history remains
/// readable and exactly retryable.
pub const D1C_REQUEST_CAPACITY: usize = 8;
/// The loopback-only D1d1 reference accepts one bounded serialized snapshot.
/// OpenRaft fragments it using `snapshot_max_chunk_size`; this is the total
/// staged receiver limit, not a production sizing claim.
pub const D1D1_MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;
pub const D1D1_MAX_SNAPSHOT_CHUNK_BYTES: u64 = 128 * 1024;
const D1D1_MAX_WIRE_BYTES: usize = 1024 * 1024;
const D1D1_PEER_HANDLER_TIMEOUT: Duration = Duration::from_secs(10);
const REFERENCE_EVALUATION_BUDGET: Duration = Duration::from_secs(1);

/// A bounded in-memory snapshot receiver. OpenRaft owns transfer identity,
/// offsets and replacement semantics; this type enforces the State reference
/// runtime's total staging bound and never aliases an installed image.
#[derive(Debug, Default)]
pub struct BoundedSnapshot {
    cursor: Cursor<Vec<u8>>,
}

impl BoundedSnapshot {
    fn from_bytes(bytes: Vec<u8>) -> Result<Self, std::io::Error> {
        if bytes.len() > D1D1_MAX_SNAPSHOT_BYTES {
            return Err(std::io::Error::other("snapshot exceeds D1d1 staging limit"));
        }
        Ok(Self {
            cursor: Cursor::new(bytes),
        })
    }

    fn bytes(&self) -> &[u8] {
        self.cursor.get_ref()
    }
}

impl AsyncRead for BoundedSnapshot {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().cursor).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoundedSnapshot {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let current = self.cursor.position() as usize;
        if current
            .checked_add(buf.len())
            .is_none_or(|end| end > D1D1_MAX_SNAPSHOT_BYTES)
        {
            return Poll::Ready(Err(std::io::Error::other(
                "snapshot exceeds D1d1 staging limit",
            )));
        }
        Pin::new(&mut self.get_mut().cursor).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().cursor).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().cursor).poll_shutdown(cx)
    }
}

impl AsyncSeek for BoundedSnapshot {
    fn start_seek(self: Pin<&mut Self>, position: SeekFrom) -> std::io::Result<()> {
        Pin::new(&mut self.get_mut().cursor).start_seek(position)
    }

    fn poll_complete(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<u64>> {
        Pin::new(&mut self.get_mut().cursor).poll_complete(cx)
    }
}

/// Stable local identity mapping for the static D1b reference group.  An
/// incarnation is process-local diagnostic data and is never used as Raft ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RaftNodeIdentity {
    pub stable_node_identity: String,
    pub node_incarnation: String,
    pub raft_node_id: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorityCommand {
    pub resource_group: String,
    pub configuration: String,
    pub resource: String,
    pub holder: String,
    pub expected_epoch: u64,
    pub guard_contract_version: String,
}

/// Deterministic commands at the OpenRaft boundary. Preparation and C1
/// authentication run on ingress. Ordered application validates the bound
/// semantics using the recoverable authority image.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReplicatedCommand {
    GrantAuthority(AuthorityCommand),
    InstallFence(FenceCommand),
    GuardedEffect(GuardedEffectCommand),
    AuthorityTransfer(Box<AuthorityTransferCommand>),
    LifecycleV1(Box<lifecycle::Command>),
    PeerAdmissionV1(d2::Command),
}

/// OpenRaft's internal wire/image representation. Submission constructs this
/// only after C1 authorization. Deserialization is part of the existing
/// trusted reference peer and local-store boundary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthorityTransferCommand {
    version: u32,
    binding: AuthorityTransferBindingV1,
    canonical: Vec<u8>,
}

impl<'de> Deserialize<'de> for AuthorityTransferCommand {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            version: u32,
            binding: AuthorityTransferBindingV1,
            canonical: Vec<u8>,
        }

        let wire = Wire::deserialize(deserializer)?;
        // Unsupported encodings must never be persisted as a valid Raft
        // entry by a peer. Apply repeats the check for in-process values.
        if wire.version != 1 || !wire.binding.matches_canonical_bytes(&wire.canonical) {
            return Err(serde::de::Error::custom(
                "invalid authority transfer encoding",
            ));
        }
        Ok(Self {
            version: wire.version,
            binding: wire.binding,
            canonical: wire.canonical,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityTransferReceipt {
    binding: AuthorityTransferBindingV1,
    previous_holder: Option<String>,
    epoch: u64,
    fence: Option<u64>,
    commit_sequence: u64,
    applied_log_index: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AuthorityTransferResult {
    Committed(Box<AuthorityTransferReceipt>),
    HistoricalReceipt(Box<AuthorityTransferReceipt>),
    /// Ordered processing only. Without disclosure permission this reports
    /// neither acceptance nor the presence of a retained request.
    OrderedWithoutDisclosure,
    Denied,
    Rejected(DecisionError),
    BindingConflict,
    Capacity,
    Exhausted,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum TransferReconciliation {
    HistoricalReceipt(Box<AuthorityTransferReceipt>),
    NotFoundInConsistentSnapshot,
    BindingConflict,
    Denied,
    Unavailable,
}

fn matches_transfer_caller(
    binding: &AuthorityTransferBindingV1,
    caller: &TrustedCallerContext,
) -> bool {
    binding.proposer == caller.caller().0 && binding.request_scope == binding.proposer_namespace
}

fn transfer_scope(binding: &AuthorityTransferBindingV1) -> ConsumerScope {
    ConsumerScope {
        domain: binding.proposer_domain.clone(),
        namespace: binding.proposer_namespace.clone(),
    }
}

fn matches_transfer_grant(binding: &AuthorityTransferBindingV1, grant: &DecisionGrantV1) -> bool {
    binding.proposer == grant.principal
        && binding.proposer_grant == grant.grant_id
        && binding.proposer_grant_version == grant.version
        && binding.proposer_domain == grant.domain
        && binding.proposer_namespace == grant.namespace
        && binding.request_scope == grant.namespace
        && binding.resource_group == grant.resource_group
        && binding.resource == grant.resource
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FenceCommand {
    pub resource_group: String,
    pub configuration: String,
    pub resource: String,
    pub fence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReplicatedGuard {
    NoAuthority,
    CurrentAuthority {
        holder: String,
        epoch: u64,
    },
    MonotonicFence {
        token: u64,
    },
    /// These retain R4I-B's fail-closed behavior. They are represented so an
    /// untrusted/internal caller cannot turn an unknown variant into a permit.
    LeaseUnsupported,
    ConsumerDefinedUnsupported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GuardedEffectCommand {
    pub resource_group: String,
    pub configuration: String,
    pub guard_contract_version: String,
    pub request_scope: String,
    pub request_id: String,
    /// Canonical operation binding. It includes operation parameters, effect
    /// specification/candidate context, resource and guard context.
    pub binding: Vec<u8>,
    pub effect_spec: String,
    pub candidate: String,
    pub resource: String,
    pub operation: String,
    pub delta: i64,
    pub guard: ReplicatedGuard,
    /// D1c supports only an explicit deterministic predicate over replicated
    /// state. An omitted value means no extra predicate; arbitrary Evidence or
    /// external predicates remain unsupported.
    pub expected_value: Option<i64>,
    pub at_commit_contract_version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicatedReceipt {
    pub request_scope: String,
    pub request_id: String,
    pub binding: Vec<u8>,
    pub effect_spec: String,
    pub candidate: String,
    pub resource: String,
    pub operation: String,
    pub delta: i64,
    pub guard: ReplicatedGuard,
    pub authority_epoch: Option<u64>,
    pub fence: Option<u64>,
    pub commit_sequence: u64,
    pub applied_log_index: u64,
    pub storage_version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum StoredReceipt {
    Transfer {
        authority_transfer_v1: Box<AuthorityTransferReceipt>,
    },
    GuardedEffect(Box<ReplicatedReceipt>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct RetainedRequest {
    binding: Vec<u8>,
    receipt_key: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum GuardedEffectApplyResult {
    Committed(ReplicatedReceipt),
    HistoricalReceipt(ReplicatedReceipt),
    RejectedBindingConflict,
    RejectedAuthority,
    RejectedFence,
    RejectedAtCommit,
    RejectedCapacity,
    UnsupportedGuardContract,
    RejectedContext,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EffectReconciliation {
    HistoricalCommittedReceipt(Box<ReplicatedReceipt>),
    RequestBindingConflict,
    NotFoundInConsistentSnapshot,
    ReconciliationUnavailable,
    CorruptOrInconsistentDurableState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EffectReconciliationReference {
    pub request_scope: String,
    pub request_id: String,
    pub binding: Vec<u8>,
    pub resource: String,
    pub operation: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReplicatedApplyResult {
    Authority(AuthorityApplyResult),
    FenceInstalled {
        resource: String,
        highest: u64,
        log_index: u64,
    },
    FenceRejectedStale {
        resource: String,
        highest: u64,
        log_index: u64,
    },
    GuardedEffect(GuardedEffectApplyResult),
    AuthorityTransfer(AuthorityTransferResult),
    LifecycleV1(lifecycle::ResultKind),
    PeerAdmissionV1(d2::ApplyResult),
    Membership,
    Blank,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AuthorityApplyResult {
    Granted {
        resource_group: String,
        configuration: String,
        resource: String,
        holder: String,
        epoch: u64,
        log_index: u64,
    },
    RejectedExpectedEpoch {
        resource: String,
        expected_epoch: u64,
        current_epoch: u64,
        log_index: u64,
    },
    RejectedEpochExhausted {
        resource: String,
        log_index: u64,
    },
    RejectedContext {
        resource_group: String,
        configuration: String,
        guard_contract_version: String,
        log_index: u64,
    },
    Membership,
    Blank,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorityRecord {
    pub epoch: u64,
    pub holder: String,
    pub configuration: String,
    pub guard_contract_version: String,
    pub applied_log_index: u64,
}

fn request_key(scope: &str, request_id: &str) -> String {
    format!("{scope}\u{1f}{request_id}")
}

fn receipt_key(sequence: u64) -> String {
    format!("receipt-{sequence}")
}

/// The D1c deterministic guarded transition. It reads and mutates only the
/// state-machine image passed by OpenRaft's committed apply callback. In
/// particular it has no clock, network, random, external-store, or
/// leader-local input.
fn apply_guarded_effect(
    machine: &mut PersistedAuthorityMachine,
    command: &GuardedEffectCommand,
    log_index: u64,
) -> GuardedEffectApplyResult {
    if command.resource_group != D1B_RESOURCE_GROUP
        || command.configuration != D1B_CONFIGURATION
        || command.guard_contract_version != D1B_GUARD_CONTRACT_VERSION
        || command.at_commit_contract_version != "d1c-at-commit-v0"
        || command.request_scope.is_empty()
        || command.request_id.is_empty()
        || command.binding.is_empty()
        || command.effect_spec.is_empty()
        || command.candidate.is_empty()
        || command.resource.is_empty()
        || command.operation != "increment-i64-v1"
        || command.delta == 0
    {
        return GuardedEffectApplyResult::RejectedContext;
    }

    let key = request_key(&command.request_scope, &command.request_id);
    if let Some(retained) = machine.requests.get(&key) {
        if retained.binding != command.binding {
            return GuardedEffectApplyResult::RejectedBindingConflict;
        }
        return match machine.receipts.get(&retained.receipt_key) {
            Some(StoredReceipt::GuardedEffect(receipt)) => {
                GuardedEffectApplyResult::HistoricalReceipt((**receipt).clone())
            }
            Some(StoredReceipt::Transfer { .. }) => {
                GuardedEffectApplyResult::RejectedBindingConflict
            }
            None => GuardedEffectApplyResult::RejectedContext,
        };
    }

    if machine.requests.len() >= D1C_REQUEST_CAPACITY {
        return GuardedEffectApplyResult::RejectedCapacity;
    }

    let (authority_epoch, fence) = match &command.guard {
        ReplicatedGuard::NoAuthority => (None, None),
        ReplicatedGuard::CurrentAuthority { holder, epoch } => {
            let current = machine.authorities.get(&command.resource);
            if current.is_none_or(|current| current.holder != *holder || current.epoch != *epoch) {
                return GuardedEffectApplyResult::RejectedAuthority;
            }
            (Some(*epoch), None)
        }
        ReplicatedGuard::MonotonicFence { token } => {
            if *token == 0
                || machine
                    .fences
                    .get(&command.resource)
                    .is_some_and(|highest| token < highest)
            {
                return GuardedEffectApplyResult::RejectedFence;
            }
            (None, Some(*token))
        }
        ReplicatedGuard::LeaseUnsupported | ReplicatedGuard::ConsumerDefinedUnsupported => {
            return GuardedEffectApplyResult::UnsupportedGuardContract;
        }
    };

    let current = machine
        .resources
        .get(&command.resource)
        .copied()
        .unwrap_or(0);
    if command
        .expected_value
        .is_some_and(|expected| expected != current)
    {
        return GuardedEffectApplyResult::RejectedAtCommit;
    }
    let (Some(next), Some(sequence)) = (
        current.checked_add(command.delta),
        machine.commit_sequence.checked_add(1),
    ) else {
        return GuardedEffectApplyResult::RejectedAtCommit;
    };
    let receipt = ReplicatedReceipt {
        request_scope: command.request_scope.clone(),
        request_id: command.request_id.clone(),
        binding: command.binding.clone(),
        effect_spec: command.effect_spec.clone(),
        candidate: command.candidate.clone(),
        resource: command.resource.clone(),
        operation: command.operation.clone(),
        delta: command.delta,
        guard: command.guard.clone(),
        authority_epoch,
        fence,
        commit_sequence: sequence,
        applied_log_index: log_index,
        storage_version: "d1c-replicated-effect-v1".into(),
    };
    let receipt_key = receipt_key(sequence);
    // This block is one in-memory state-machine transition, persisted by the
    // caller's single AuthorityStore::update image write.
    machine.resources.insert(command.resource.clone(), next);
    machine.commit_sequence = sequence;
    machine.requests.insert(
        key,
        RetainedRequest {
            binding: command.binding.clone(),
            receipt_key: receipt_key.clone(),
        },
    );
    machine.receipts.insert(
        receipt_key,
        StoredReceipt::GuardedEffect(Box::new(receipt.clone())),
    );
    GuardedEffectApplyResult::Committed(receipt)
}

fn apply_authority_transfer(
    machine: &mut PersistedAuthorityMachine,
    command: &AuthorityTransferCommand,
    log_index: u64,
) -> AuthorityTransferResult {
    use AuthorityTransferResult as Result;
    let binding = &command.binding;
    if command.version != 1 || !binding.matches_canonical_bytes(&command.canonical) {
        return Result::Rejected(DecisionError::Malformed);
    }
    let Some(configuration) = &machine.decision_configuration else {
        return Result::Denied;
    };
    let config = configuration.configuration();
    let grant = &config.proposer;
    if !grant.submit || !matches_transfer_grant(binding, grant) {
        return Result::Denied;
    }
    let may_disclose = grant.disclose;
    let result = apply_scoped_transfer(machine, command, log_index);
    if !may_disclose && result != Result::Unavailable {
        Result::OrderedWithoutDisclosure
    } else {
        result
    }
}

fn apply_scoped_transfer(
    machine: &mut PersistedAuthorityMachine,
    command: &AuthorityTransferCommand,
    log_index: u64,
) -> AuthorityTransferResult {
    use AuthorityTransferResult as Result;
    let binding = &command.binding;
    let config = machine
        .decision_configuration
        .as_ref()
        .expect("scoped transfer requires configuration")
        .configuration();
    let key = request_key(&binding.request_scope, &binding.request_id);
    if let Some(retained) = machine.requests.get(&key) {
        if !config.proposer.disclose {
            return Result::Denied;
        }
        return match machine.receipts.get(&retained.receipt_key) {
            Some(StoredReceipt::Transfer {
                authority_transfer_v1: receipt,
            }) if receipt.binding.proposer != binding.proposer => Result::Denied,
            Some(StoredReceipt::Transfer {
                authority_transfer_v1: receipt,
            }) if retained.binding == command.canonical && receipt.binding == *binding => {
                Result::HistoricalReceipt(receipt.clone())
            }
            Some(_) => Result::BindingConflict,
            None => Result::Unavailable,
        };
    }
    let current = machine.authorities.get(&binding.resource);
    let context = DecisionState {
        epoch: current.map_or(0, |authority| authority.epoch),
        fence: machine.fences.get(&binding.resource).copied(),
    };
    if let Err(error) = admit(config, binding, &context) {
        return Result::Rejected(error);
    }
    if machine.requests.len() >= D1C_REQUEST_CAPACITY {
        return Result::Capacity;
    }
    let (Some(epoch), Some(sequence)) = (
        context.epoch.checked_add(1),
        machine.commit_sequence.checked_add(1),
    ) else {
        return Result::Exhausted;
    };
    let receipt = Box::new(AuthorityTransferReceipt {
        binding: binding.clone(),
        previous_holder: current.map(|authority| authority.holder.clone()),
        epoch,
        fence: context.fence,
        commit_sequence: sequence,
        applied_log_index: log_index,
    });
    machine.authorities.insert(
        binding.resource.clone(),
        AuthorityRecord {
            epoch,
            holder: binding.intended_holder.clone(),
            configuration: binding.configuration.clone(),
            guard_contract_version: D1B_GUARD_CONTRACT_VERSION.into(),
            applied_log_index: log_index,
        },
    );
    machine.commit_sequence = sequence;
    let receipt_key = receipt_key(sequence);
    machine.requests.insert(
        key,
        RetainedRequest {
            binding: command.canonical.clone(),
            receipt_key: receipt_key.clone(),
        },
    );
    machine.receipts.insert(
        receipt_key,
        StoredReceipt::Transfer {
            authority_transfer_v1: receipt.clone(),
        },
    );
    Result::Committed(receipt)
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct PersistedAuthorityMachine {
    last_applied: Option<LogId<u64>>,
    membership: StoredMembership<u64, BasicNode>,
    authorities: BTreeMap<String, AuthorityRecord>,
    #[serde(default)]
    resources: BTreeMap<String, i64>,
    #[serde(default)]
    fences: BTreeMap<String, u64>,
    #[serde(default)]
    requests: BTreeMap<String, RetainedRequest>,
    #[serde(default)]
    receipts: BTreeMap<String, StoredReceipt>,
    #[serde(default)]
    commit_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision_configuration: Option<DecisionConfigurationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lifecycle: Option<lifecycle::Metadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_trust: Option<peer_trust::PeerTrustV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_admissions: Option<d2::Table>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    lifecycle_pairs: Vec<lifecycle::Pair>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedSnapshot {
    format_version: u32,
    meta: SnapshotMeta<u64, BasicNode>,
    machine: PersistedAuthorityMachine,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PersistedNodeIdentity {
    cluster_name: String,
    stable_node_identity: String,
    raft_node_id: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedRaftStore {
    format_version: u32,
    #[serde(default)]
    node_identity: Option<PersistedNodeIdentity>,
    vote: Option<Vote<u64>>,
    committed: Option<LogId<u64>>,
    purged: Option<LogId<u64>>,
    logs: BTreeMap<u64, Entry<AuthorityRaftTypes>>,
    machine: PersistedAuthorityMachine,
    snapshot: Option<PersistedSnapshot>,
    snapshot_index: u64,
}

impl Default for PersistedRaftStore {
    fn default() -> Self {
        Self {
            format_version: D1B_STORAGE_FORMAT_VERSION,
            node_identity: None,
            vote: None,
            committed: None,
            purged: None,
            logs: BTreeMap::new(),
            machine: PersistedAuthorityMachine::default(),
            snapshot: None,
            snapshot_index: 0,
        }
    }
}

/// File-backed reference storage. Every mutable Raft or state-machine action
/// writes a complete JSON image to a temporary path, fsyncs it, and renames it.
/// It is intentionally simple and bounded to the D1b test topology.
#[derive(Clone)]
pub struct AuthorityStore {
    path: Arc<PathBuf>,
    d2_ownership: Option<Arc<std::fs::File>>,
    state: Arc<Mutex<PersistedRaftStore>>,
    /// A persistence error after replacement may leave the filesystem image
    /// newer than this process' still-unpublished image.  Such a store must
    /// not accept another write until it has been reopened and validated.
    quarantined: Arc<std::sync::atomic::AtomicBool>,
    /// Test-only deterministic persistence failpoints.  This is inert unless
    /// a unit/process harness explicitly arms one scoped fault.
    faults: Arc<Mutex<Option<PersistenceFault>>>,
    /// The process-crash harness has one stronger requirement than ordinary
    /// I/O failpoints: its crash must occur after the *specified* durable
    /// authority-log append, not after an unrelated follower write racing the
    /// control-plane acknowledgement. This field is compiled only into test
    /// binaries and is otherwise absent from the runtime.
    #[cfg(test)]
    crash_after_durable_grant: Arc<Mutex<Option<DurableGrantCrashHook>>>,
    #[cfg(test)]
    transfer_crash: Arc<Mutex<Option<TransferCrashHook>>>,
    #[cfg(test)]
    admission_crash: Arc<Mutex<Option<AdmissionCrashHook>>>,
    #[cfg(test)]
    retirement_crash: Arc<Mutex<Option<RetirementCrashHook>>>,
    /// Test/reference diagnostic only: incremented after a complete remote
    /// snapshot reaches the durable state-machine installation callback.
    snapshot_installations: Arc<AtomicU64>,
}

/// A single, scoped fault at one JSON replacement-image boundary.  These are
/// deterministic I/O-result simulations, not claims about power loss.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PersistenceFault {
    CreateTemporary,
    PartialWrite,
    FullWrite,
    FileSync,
    Rename,
    AfterRename,
    DirectorySync,
    CrashAfterDurableReplacement,
    CrashAfterStateMachinePersist,
}

/// A correlated process-crash hook for the log-persistence recovery test.
/// Matching the complete deterministic command keeps background replication
/// from consuming the hook before the parent has received its arm reply.
#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
struct DurableGrantCrashHook {
    arm_id: String,
    command: AuthorityCommand,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum TransferCrashPhase {
    DurableLog,
    BeforeMachineReplacement,
    DurableMachine,
}

#[cfg(test)]
#[derive(Debug)]
struct TransferCrashHook {
    id: String,
    binding: AuthorityTransferBindingV1,
    phase: TransferCrashPhase,
    witness: PathBuf,
}

#[cfg(test)]
struct RetirementCrashHook {
    id: String,
    command: lifecycle::Command,
    phase: TransferCrashPhase,
    witness: PathBuf,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum AdmissionCrashPhase {
    BeforeAppend,
    DurableAppend,
    BeforeMachine,
    DurableMachine,
}

#[cfg(test)]
struct AdmissionCrashHook {
    id: String,
    command: d2::Command,
    phase: AdmissionCrashPhase,
}

#[cfg(test)]
fn write_fault_witness(path: &Path, message: &str) {
    use std::io::Write;
    let mut witness = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .expect("create transfer fault witness");
    writeln!(witness, "{message}").unwrap();
    witness.sync_all().unwrap();
}

// An advisory lock on a stable sibling inode survives atomic image replacement.
// Keep the handle in every cloned store until the actor and handlers stop.
fn lock_d2_store(path: &Path) -> Result<std::fs::File, AuthorityRuntimeError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(AuthorityRuntimeError::Storage)?;
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(AuthorityRuntimeError::IdentityConflict(
            "D2 store cannot be a symlink".into(),
        ));
    }
    #[cfg(unix)]
    if let Ok(metadata) = std::fs::metadata(path) {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(AuthorityRuntimeError::IdentityConflict(
                "D2 store cannot be hard-linked".into(),
            ));
        }
    }
    let lock = path.with_added_extension("d2-lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock)
        .map_err(AuthorityRuntimeError::Storage)?;
    file.try_lock().map_err(|error| {
        AuthorityRuntimeError::IdentityConflict(format!("D2 voter store lock unavailable: {error}"))
    })?;
    Ok(file)
}

impl AuthorityStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthorityRuntimeError> {
        Self::open_mode(path, None, false)
    }

    fn open_mode(
        path: impl AsRef<Path>,
        trust: Option<&peer_trust::PeerTrustV1>,
        d2_enabled: bool,
    ) -> Result<Self, AuthorityRuntimeError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(AuthorityRuntimeError::Storage)?;
        }
        let mut upgraded = false;
        let state = if path.exists() {
            let bytes = std::fs::read(&path).map_err(AuthorityRuntimeError::Storage)?;
            let mut state: PersistedRaftStore =
                serde_json::from_slice(&bytes).map_err(AuthorityRuntimeError::CorruptStore)?;
            if state.machine.peer_trust.as_ref() != trust
                || (state.format_version == d2::IMAGE_VERSION) != d2_enabled
                || matches!(
                    state.format_version,
                    peer_trust::IMAGE_VERSION | d2::IMAGE_VERSION
                ) != trust.is_some()
            {
                return Err(AuthorityRuntimeError::IdentityConflict(
                    "persisted peer trust does not match the selected mode".into(),
                ));
            }
            // D1b images are an additive, deterministic predecessor: serde
            // defaults create the D1c empty resource/fence/ledger fields.
            if state.format_version == 1
                && state.machine.decision_configuration.is_none()
                && state.snapshot.as_ref().is_none_or(|snapshot| {
                    snapshot.format_version == 1
                        && snapshot.machine.decision_configuration.is_none()
                })
            {
                state.format_version = D1B_STORAGE_FORMAT_VERSION;
                if let Some(snapshot) = &mut state.snapshot {
                    snapshot.format_version = D1B_STORAGE_FORMAT_VERSION;
                }
                upgraded = true;
            }
            Self::validate_recovered_state(&state)?;
            state
        } else {
            PersistedRaftStore::default()
        };
        let store = Self {
            path: Arc::new(path),
            d2_ownership: None,
            state: Arc::new(Mutex::new(state)),
            quarantined: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            faults: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            crash_after_durable_grant: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            transfer_crash: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            retirement_crash: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            admission_crash: Arc::new(Mutex::new(None)),
            snapshot_installations: Arc::new(AtomicU64::new(0)),
        };
        if upgraded {
            let guard = store.state.lock().expect("authority store mutex poisoned");
            store
                .persist(&guard)
                .map_err(AuthorityRuntimeError::Storage)?;
        }
        Ok(store)
    }

    fn validate_recovered_state(state: &PersistedRaftStore) -> Result<(), AuthorityRuntimeError> {
        Self::validate_image_format(state.format_version, &state.machine)?;
        let expected_group = lifecycle::cluster_name(&state.machine);
        if state.node_identity.as_ref().is_some_and(|identity| {
            identity.cluster_name != expected_group
                || state.machine.peer_trust.as_ref().is_some_and(|trust| {
                    !trust.matches_node(identity.raft_node_id, &identity.stable_node_identity)
                })
        }) || (state.machine.decision_configuration.is_some() && state.node_identity.is_none())
        {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "configured decision image does not match the durable node group".into(),
            ));
        }
        let applied = state.machine.last_applied;
        if let Some(applied) = applied {
            let Some(committed) = state.committed else {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "applied state exists without a committed log identity".into(),
                ));
            };
            if applied.index > committed.index {
                return Err(AuthorityRuntimeError::InconsistentStore(format!(
                    "applied log index {} exceeds committed index {}",
                    applied.index, committed.index
                )));
            }
        }
        if let Some(snapshot) = &state.snapshot {
            Self::validate_image_format(snapshot.format_version, &snapshot.machine)?;
            if snapshot.machine.peer_trust.as_ref().is_some_and(|trust| {
                snapshot.meta.last_log_id.is_none()
                    || !trust.accepts_membership(snapshot.meta.last_membership.membership())
            }) {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "secure snapshot lacks established membership".into(),
                ));
            }
            if snapshot.format_version != state.format_version
                || snapshot.machine.decision_configuration != state.machine.decision_configuration
                || snapshot.machine.peer_trust != state.machine.peer_trust
            {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "snapshot configuration differs from authority store".into(),
                ));
            }
            if snapshot.meta.last_log_id != snapshot.machine.last_applied
                || snapshot.meta.last_membership != snapshot.machine.membership
            {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "snapshot metadata does not describe its state-machine image".into(),
                ));
            }
            if let Some(snapshot_log) = snapshot.meta.last_log_id {
                let Some(committed) = state.committed else {
                    return Err(AuthorityRuntimeError::InconsistentStore(
                        "snapshot exists without a committed log identity".into(),
                    ));
                };
                if snapshot_log.index > committed.index {
                    return Err(AuthorityRuntimeError::InconsistentStore(
                        "snapshot is beyond the committed prefix".into(),
                    ));
                }
            }
            Self::validate_machine(&snapshot.machine)?;
            if !Self::preserves_decision_state(&snapshot.machine, &state.machine) {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "current authority image regressed configured snapshot state or retained history".into(),
                ));
            }
        }
        Self::validate_machine(&state.machine)?;
        if !state
            .logs
            .values()
            .all(|entry| lifecycle::valid_entry(&state.machine, entry))
        {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "incompatible retained Raft entry".into(),
            ));
        }
        Ok(())
    }

    fn validate_image_format(
        version: u32,
        machine: &PersistedAuthorityMachine,
    ) -> Result<(), AuthorityRuntimeError> {
        if (version == d2::IMAGE_VERSION) != machine.peer_admissions.is_some() {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "D2 table does not match the authoritative image version".into(),
            ));
        }
        if matches!(version, peer_trust::IMAGE_VERSION | d2::IMAGE_VERSION) {
            if let (Some(trust), Some(record), Some(state)) = (
                &machine.peer_trust,
                &machine.decision_configuration,
                &machine.lifecycle,
            ) && lifecycle::registration_matches(state, record)
                && lifecycle::peer_identity(machine) == Some(trust.compatibility())
            {
                return Ok(());
            }
        } else if machine.peer_trust.is_none() {
            match (version, &machine.decision_configuration, &machine.lifecycle) {
                (D1B_STORAGE_FORMAT_VERSION, None, None) if machine.lifecycle_pairs.is_empty() => {
                    return Ok(());
                }
                (D1E1_STORAGE_FORMAT_VERSION, Some(record), None)
                    if machine.lifecycle_pairs.is_empty() && record.validate().is_ok() =>
                {
                    return Ok(());
                }
                (lifecycle::IMAGE_VERSION, Some(record), Some(state))
                    if lifecycle::registration_matches(state, record) =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        Err(AuthorityRuntimeError::InconsistentStore(
            "invalid authority image format or decision configuration".into(),
        ))
    }

    fn validate_machine(machine: &PersistedAuthorityMachine) -> Result<(), AuthorityRuntimeError> {
        if machine.peer_admissions.as_ref().is_some_and(|table| {
            machine
                .peer_trust
                .as_ref()
                .is_none_or(|trust| !table.valid(trust, machine.last_applied))
        }) {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "invalid D2 admission table".into(),
            ));
        }
        if machine.lifecycle.is_some() {
            return lifecycle::validate_machine(machine)
                .then_some(())
                .ok_or_else(|| {
                    AuthorityRuntimeError::InconsistentStore(
                        "invalid lifecycle machine image".into(),
                    )
                });
        }
        if machine.requests.len() > D1C_REQUEST_CAPACITY {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "retained request capacity exceeded".into(),
            ));
        }
        if machine.commit_sequence != machine.requests.len() as u64 {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "durable commit sequence and retained ledger disagree".into(),
            ));
        }
        let mut referenced_receipts = BTreeSet::new();
        let mut transfers = BTreeMap::new();
        for ((scope, request), retained) in machine.requests.iter().filter_map(|(key, retained)| {
            key.split_once('\u{1f}')
                .map(|(scope, request)| ((scope, request), retained))
        }) {
            if scope.is_empty() || request.is_empty() || retained.binding.is_empty() {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "malformed retained request".into(),
                ));
            }
            let Some(receipt) = machine.receipts.get(&retained.receipt_key) else {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "request has no receipt".into(),
                ));
            };
            let valid = match receipt {
                StoredReceipt::GuardedEffect(receipt) => {
                    receipt.request_scope == scope
                        && receipt.request_id == request
                        && receipt.binding == retained.binding
                        && !receipt.resource.is_empty()
                        && receipt.operation == "increment-i64-v1"
                        && receipt.commit_sequence > 0
                        && receipt.commit_sequence <= machine.commit_sequence
                        && retained.receipt_key == receipt_key(receipt.commit_sequence)
                }
                StoredReceipt::Transfer {
                    authority_transfer_v1: receipt,
                } => {
                    Self::valid_transfer_history(machine, scope, request, retained, receipt)
                        && transfers.insert(receipt.epoch, receipt).is_none()
                }
            };
            if !valid || !referenced_receipts.insert(&retained.receipt_key) {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "request and receipt disagree".into(),
                ));
            }
        }
        // A malformed key is an inconsistent durable state even if it has no
        // usable split; do not silently hide it from reconciliation.
        if machine.requests.keys().any(|key| !key.contains('\u{1f}')) {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "malformed retained request key".into(),
            ));
        }
        if referenced_receipts.len() != machine.receipts.len() {
            return Err(AuthorityRuntimeError::InconsistentStore(
                "durable receipt has no retained request".into(),
            ));
        }
        let history: Vec<_> = transfers.into_values().collect();
        for pair in history.windows(2) {
            let prior = pair[0];
            let next = pair[1];
            if prior.applied_log_index >= next.applied_log_index
                || prior.commit_sequence >= next.commit_sequence
                || prior.fence > next.fence
                || (prior.epoch.checked_add(1) == Some(next.epoch)
                    && next.previous_holder.as_ref() != Some(&prior.binding.intended_holder))
            {
                return Err(AuthorityRuntimeError::InconsistentStore(
                    "inconsistent order of retained transfer history".into(),
                ));
            }
        }
        Ok(())
    }

    fn preserves_decision_state(
        previous: &PersistedAuthorityMachine,
        available: &PersistedAuthorityMachine,
    ) -> bool {
        if previous.peer_trust != available.peer_trust
            || match (&previous.peer_admissions, &available.peer_admissions) {
                (Some(old), Some(new)) => !old.preserves(new, previous.last_applied),
                (None, None) => false,
                _ => true,
            }
        {
            return false;
        }
        if previous.lifecycle.is_some() || available.lifecycle.is_some() {
            return lifecycle::preserves(previous, available);
        }
        let Some(record) = &previous.decision_configuration else {
            return true;
        };
        let resource = &record.configuration().resource;
        let authority_preserved = previous.authorities.get(resource).is_none_or(|prior| {
            available.authorities.get(resource).is_some_and(|current| {
                current == prior
                    || (current.epoch > prior.epoch
                        && current.applied_log_index > prior.applied_log_index)
            })
        });
        authority_preserved
            && previous.fences.get(resource) <= available.fences.get(resource)
            && previous.requests.iter().all(|(key, request)| {
                available.requests.get(key) == Some(request)
                    && previous.receipts.get(&request.receipt_key)
                        == available.receipts.get(&request.receipt_key)
            })
    }

    fn valid_transfer_history(
        machine: &PersistedAuthorityMachine,
        scope: &str,
        request: &str,
        retained: &RetainedRequest,
        receipt: &AuthorityTransferReceipt,
    ) -> bool {
        let binding = &receipt.binding;
        let Some(record) = &machine.decision_configuration else {
            return false;
        };
        let Some(current) = machine.authorities.get(&binding.resource) else {
            return false;
        };
        binding.request_scope == scope
            && binding.request_id == request
            && binding.matches_canonical_bytes(&retained.binding)
            && admit(
                record.configuration(),
                binding,
                &DecisionState {
                    epoch: binding.expected_epoch,
                    fence: binding.expected_fence,
                },
            )
            .is_ok()
            && binding.expected_epoch.checked_add(1) == Some(receipt.epoch)
            && receipt.previous_holder.is_some() == (binding.expected_epoch > 0)
            && receipt.fence == binding.expected_fence
            && receipt.fence <= machine.fences.get(&binding.resource).copied()
            && receipt.commit_sequence > 0
            && receipt.commit_sequence <= machine.commit_sequence
            && retained.receipt_key == receipt_key(receipt.commit_sequence)
            && receipt.applied_log_index > 0
            && machine
                .last_applied
                .is_some_and(|log| receipt.applied_log_index <= log.index)
            && current.epoch >= receipt.epoch
            && if current.epoch == receipt.epoch {
                current.holder == binding.intended_holder
                    && current.configuration == binding.configuration
                    && current.guard_contract_version == D1B_GUARD_CONTRACT_VERSION
                    && current.applied_log_index == receipt.applied_log_index
            } else {
                current.applied_log_index > receipt.applied_log_index
            }
    }

    fn injected_fault(&self, fault: PersistenceFault) -> bool {
        let mut armed = self
            .faults
            .lock()
            .expect("persistence fault mutex poisoned");
        if *armed == Some(fault) {
            *armed = None;
            true
        } else {
            false
        }
    }

    fn quarantined_error() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "authority store quarantined after ambiguous persistence outcome",
        )
    }

    /// An ambiguous replacement result leaves this process' volatile image
    /// potentially behind the image visible on durable storage.  Neither
    /// writes nor authoritative reads may use that image: callers must stop
    /// the node and reconstruct its Raft protocol state from a validated
    /// reopened store.
    fn require_available(&self) -> Result<(), std::io::Error> {
        if self.quarantined.load(Ordering::Acquire) {
            Err(Self::quarantined_error())
        } else {
            Ok(())
        }
    }

    fn persist(&self, state: &PersistedRaftStore) -> Result<(), std::io::Error> {
        self.require_available()?;
        #[cfg(test)]
        let persistence_started = read_barrier_trace::enabled().then(std::time::Instant::now);
        let bytes = if state.machine.lifecycle.is_some() {
            lifecycle::encode_json(state)
        } else {
            serde_json::to_vec(state)
        }
        .map_err(|error| std::io::Error::other(error.to_string()))?;
        #[cfg(test)]
        let bytes_ready = persistence_started.map(|started| started.elapsed());
        let temporary = self.path.with_extension("tmp");
        if self.injected_fault(PersistenceFault::CreateTemporary) {
            return Err(std::io::Error::other(
                "injected temporary-image creation failure",
            ));
        }
        let mut file = std::fs::File::create(&temporary)?;
        use std::io::Write;
        if self.injected_fault(PersistenceFault::PartialWrite) {
            let partial = bytes.len().max(1) / 2;
            file.write_all(&bytes[..partial])?;
            return Err(std::io::Error::other(
                "injected partial temporary-image write failure",
            ));
        }
        if self.injected_fault(PersistenceFault::FullWrite) {
            return Err(std::io::Error::other(
                "injected temporary-image write failure",
            ));
        }
        file.write_all(&bytes)?;
        if self.injected_fault(PersistenceFault::FileSync) {
            return Err(std::io::Error::other(
                "injected temporary-image sync failure",
            ));
        }
        file.sync_all()?;
        if self.injected_fault(PersistenceFault::Rename) {
            return Err(std::io::Error::other("injected replacement rename failure"));
        }
        if let Err(error) = std::fs::rename(temporary, self.path.as_ref()) {
            // A failed rename is not portable proof that replacement did not
            // become visible.  Stop rather than applying a later write over
            // a potentially newer durable image.
            self.quarantined.store(true, Ordering::Release);
            return Err(error);
        }
        if self.injected_fault(PersistenceFault::AfterRename) {
            self.quarantined.store(true, Ordering::Release);
            return Err(std::io::Error::other(
                "injected ambiguous failure after replacement rename",
            ));
        }
        if self.injected_fault(PersistenceFault::DirectorySync) {
            self.quarantined.store(true, Ordering::Release);
            return Err(std::io::Error::other(
                "injected parent-directory sync failure after replacement rename",
            ));
        }
        if let Err(error) = self.sync_parent_directory() {
            self.quarantined.store(true, Ordering::Release);
            return Err(error);
        }
        #[cfg(test)]
        if let Some(started) = persistence_started
            && started.elapsed() >= Duration::from_millis(5)
        {
            read_barrier_trace::event(
                "store_persist",
                format_args!(
                    "node={:?} log={:?} applied={:?} bytes={} ready_us={:?} elapsed_us={}",
                    state
                        .node_identity
                        .as_ref()
                        .map(|identity| identity.raft_node_id),
                    state.logs.last_key_value().map(|(_, entry)| entry.log_id),
                    state.machine.last_applied,
                    bytes.len(),
                    bytes_ready.map(|duration| duration.as_micros()),
                    started.elapsed().as_micros()
                ),
            );
        }
        if self.injected_fault(PersistenceFault::CrashAfterDurableReplacement) {
            // This path is armed only by the unit-test process harness.  It
            // models abrupt process termination after the replacement image
            // has completed the declared Unix durability protocol and before
            // the caller can publish or respond.
            std::process::exit(86);
        }
        Ok(())
    }

    fn sync_parent_directory(&self) -> Result<(), std::io::Error> {
        // On the supported Unix reference deployment, syncing the containing
        // directory makes the rename durable across a power-loss boundary as
        // far as the filesystem honors `sync_all`. Other targets retain the
        // weaker documented graceful-restart contract until they receive an
        // equivalent directory-entry durability implementation.
        #[cfg(unix)]
        {
            let parent = self.path.parent().ok_or_else(|| {
                std::io::Error::other("authority store path has no parent directory")
            })?;
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    fn update<T>(&self, f: impl FnOnce(&mut PersistedRaftStore) -> T) -> Result<T, std::io::Error> {
        self.try_update(|state| Ok(f(state)))
    }

    #[cfg(test)]
    fn crash_on_transfer(&self, phase: TransferCrashPhase, entries: &[Entry<AuthorityRaftTypes>]) {
        let hook = self.transfer_crash.lock().unwrap();
        let Some(hook) = hook.as_ref().filter(|hook| hook.phase == phase) else {
            return;
        };
        let Some(entry) = entries.iter().find(|entry| {
            matches!(&entry.payload,
                EntryPayload::Normal(ReplicatedCommand::AuthorityTransfer(command))
                    if command.version == 1 && command.binding == hook.binding
                        && command.binding.matches_canonical_bytes(&command.canonical)
            )
        }) else {
            return;
        };
        write_fault_witness(
            &hook.witness,
            &format!("{} {:?} {}", hook.id, phase, entry.log_id.index),
        );
        std::process::exit(match phase {
            TransferCrashPhase::DurableLog => 88,
            TransferCrashPhase::BeforeMachineReplacement => 89,
            TransferCrashPhase::DurableMachine => 90,
        });
    }

    #[cfg(test)]
    fn crash_on_retirement(
        &self,
        phase: TransferCrashPhase,
        entries: &[Entry<AuthorityRaftTypes>],
    ) {
        let hook = self.retirement_crash.lock().unwrap();
        let Some(hook) = hook.as_ref().filter(|hook| hook.phase == phase) else {
            return;
        };
        let Some(entry) = entries.iter().find(|entry| matches!(&entry.payload,
            EntryPayload::Normal(ReplicatedCommand::LifecycleV1(command)) if **command == hook.command)) else { return; };
        write_fault_witness(
            &hook.witness,
            &serde_json::to_string(&(&hook.id, phase, entry.log_id, &hook.command)).unwrap(),
        );
        peer_trust::report_interrupted_rpc_campaign();
        std::process::exit(match phase {
            TransferCrashPhase::DurableLog => 91,
            TransferCrashPhase::BeforeMachineReplacement => 92,
            TransferCrashPhase::DurableMachine => 93,
        });
    }

    #[cfg(test)]
    fn crash_on_admission(
        &self,
        phase: AdmissionCrashPhase,
        entries: &[Entry<AuthorityRaftTypes>],
    ) {
        let hook = self.admission_crash.lock().unwrap();
        let Some(hook) = hook.as_ref().filter(|hook| hook.phase == phase) else {
            return;
        };
        let Some(entry) = entries.iter().find(|entry| matches!(&entry.payload,
            EntryPayload::Normal(ReplicatedCommand::PeerAdmissionV1(command)) if *command == hook.command)) else { return };
        write_fault_witness(
            &self.path.with_extension("d2-crash"),
            &serde_json::to_string(&(&hook.id, phase, entry.log_id, &hook.command)).unwrap(),
        );
        std::process::exit(match phase {
            AdmissionCrashPhase::BeforeAppend => 94,
            AdmissionCrashPhase::DurableAppend => 95,
            AdmissionCrashPhase::BeforeMachine => 96,
            AdmissionCrashPhase::DurableMachine => 97,
        });
    }

    fn try_update<T>(
        &self,
        f: impl FnOnce(&mut PersistedRaftStore) -> Result<T, std::io::Error>,
    ) -> Result<T, std::io::Error> {
        self.replace_image(None, f)
    }

    fn replace_image<T>(
        &self,
        _transfer_entries: Option<&[Entry<AuthorityRaftTypes>]>,
        f: impl FnOnce(&mut PersistedRaftStore) -> Result<T, std::io::Error>,
    ) -> Result<T, std::io::Error> {
        let mut guard = self.state.lock().expect("authority store mutex poisoned");
        // Do not publish a Raft/storage mutation in process memory until the
        // complete replacement image is recoverably persisted. Otherwise a
        // later unrelated write could turn a failed guarded apply into a
        // durable mutation without returning a confirmed receipt for it.
        let mut next = guard.clone();
        let result = f(&mut next)?;
        #[cfg(test)]
        if let Some(entries) = _transfer_entries {
            self.crash_on_transfer(TransferCrashPhase::BeforeMachineReplacement, entries);
            self.crash_on_retirement(TransferCrashPhase::BeforeMachineReplacement, entries);
            self.crash_on_admission(AdmissionCrashPhase::BeforeMachine, entries);
        }
        let persist_started = tracing::enabled!(target: "trincaro::peer", tracing::Level::DEBUG)
            .then(std::time::Instant::now);
        #[cfg(test)]
        let test_started = read_barrier_trace::enabled().then(std::time::Instant::now);
        self.persist(&next)?;
        let phase = if _transfer_entries.is_some() {
            "apply"
        } else {
            "metadata"
        };
        if let Some(started) = persist_started {
            tracing::debug!(target: "trincaro::peer", phase, persist_us = started.elapsed().as_micros(), "durable image replacement");
        }
        #[cfg(test)]
        if let Some(started) = test_started {
            read_barrier_trace::event(
                "raft_persist",
                format_args!("phase={phase} elapsed_us={}", started.elapsed().as_micros()),
            );
        }
        #[cfg(test)]
        if let Some(entries) = _transfer_entries {
            self.crash_on_transfer(TransferCrashPhase::DurableMachine, entries);
            self.crash_on_retirement(TransferCrashPhase::DurableMachine, entries);
            self.crash_on_admission(AdmissionCrashPhase::DurableMachine, entries);
        }
        *guard = next;
        Ok(result)
    }

    #[cfg(test)]
    fn inject_persistence_fault(&self, fault: PersistenceFault) {
        assert!(
            self.crash_after_durable_grant
                .lock()
                .expect("durable-grant crash hook mutex poisoned")
                .is_none(),
            "a correlated durable-grant crash hook is already armed"
        );
        let mut armed = self
            .faults
            .lock()
            .expect("persistence fault mutex poisoned");
        assert!(
            armed.replace(fault).is_none(),
            "one scoped fault is already armed"
        );
    }

    /// Arm a process-crash hook only after the control handler has accepted a
    /// complete, immutable authority command. The hook is consumed after the
    /// replacement image for that exact log entry is durable and before the
    /// append is published in memory or acknowledged to Raft.
    #[cfg(test)]
    fn arm_crash_after_durable_grant(
        &self,
        arm_id: String,
        command: AuthorityCommand,
    ) -> Result<(), String> {
        if arm_id.is_empty() {
            return Err("crash-hook arm identity must not be empty".into());
        }
        if command.resource_group.is_empty()
            || command.configuration.is_empty()
            || command.resource.is_empty()
            || command.holder.is_empty()
            || command.guard_contract_version.is_empty()
        {
            return Err("crash-hook authority command must be complete".into());
        }
        if self
            .faults
            .lock()
            .expect("persistence fault mutex poisoned")
            .is_some()
        {
            return Err("another persistence fault is already armed".into());
        }
        let mut armed = self
            .crash_after_durable_grant
            .lock()
            .expect("durable-grant crash hook mutex poisoned");
        if armed.is_some() {
            return Err("another durable-grant crash hook is already armed".into());
        }
        *armed = Some(DurableGrantCrashHook { arm_id, command });
        Ok(())
    }

    #[cfg(test)]
    fn take_crash_after_durable_grant(
        &self,
        entries: &[Entry<AuthorityRaftTypes>],
    ) -> Option<String> {
        let mut armed = self
            .crash_after_durable_grant
            .lock()
            .expect("durable-grant crash hook mutex poisoned");
        let hook = armed.as_ref()?;
        let matched = entries.iter().any(|entry| {
            matches!(
                &entry.payload,
                EntryPayload::Normal(ReplicatedCommand::GrantAuthority(command))
                    if command == &hook.command
            )
        });
        matched.then(|| armed.take().expect("matched durable-grant hook").arm_id)
    }

    fn is_quarantined(&self) -> bool {
        self.quarantined.load(Ordering::Acquire)
    }

    /// Binds one durable store to one stable Raft identity.  An incarnation is
    /// intentionally excluded: it identifies a process run, not durable node
    /// identity or Raft membership.
    fn initialize_node(
        &self,
        identity: &RaftNodeIdentity,
        cluster_name: &str,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
    ) -> Result<(), AuthorityRuntimeError> {
        self.initialize_versioned_node(identity, cluster_name, bootstrap, None, None)
    }

    fn initialize_versioned_node(
        &self,
        identity: &RaftNodeIdentity,
        cluster_name: &str,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        trust: Option<&peer_trust::PeerTrustV1>,
    ) -> Result<(), AuthorityRuntimeError> {
        self.initialize_profiled_node(
            identity,
            cluster_name,
            bootstrap,
            registration,
            trust,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn initialize_profiled_node(
        &self,
        identity: &RaftNodeIdentity,
        cluster_name: &str,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        trust: Option<&peer_trust::PeerTrustV1>,
        d2_enabled: bool,
    ) -> Result<(), AuthorityRuntimeError> {
        if identity.stable_node_identity.is_empty() || identity.node_incarnation.is_empty() {
            return Err(AuthorityRuntimeError::IdentityConflict(
                "stable node identity and run incarnation must be nonempty".into(),
            ));
        }
        let expected = PersistedNodeIdentity {
            cluster_name: cluster_name.to_owned(),
            stable_node_identity: identity.stable_node_identity.clone(),
            raft_node_id: identity.raft_node_id,
        };
        let mut state = self.state.lock().expect("authority store mutex poisoned");
        self.require_available()
            .map_err(AuthorityRuntimeError::Storage)?;
        match &state.node_identity {
            Some(actual) if actual != &expected => {
                return Err(AuthorityRuntimeError::IdentityConflict(format!(
                    "persistent node identity {actual:?} does not match requested identity {expected:?}",
                )));
            }
            Some(_) => {
                if bootstrap.is_some_and(|bundle| {
                    state.machine.decision_configuration.as_ref() != Some(bundle.record())
                }) || registration.is_some_and(|expected| {
                    state
                        .machine
                        .lifecycle
                        .as_ref()
                        .map(|state| &state.registration)
                        != Some(expected)
                }) {
                    return Err(AuthorityRuntimeError::IdentityConflict(
                        "supplied decision configuration differs from immutable store".into(),
                    ));
                }
                return Ok(());
            }
            None => {}
        }
        let mut next = state.clone();
        next.node_identity = Some(expected);
        if let Some(bootstrap) = bootstrap {
            if self.path.exists() || state.machine.last_applied.is_some() || !state.logs.is_empty()
            {
                return Err(AuthorityRuntimeError::IdentityConflict(
                    "decision configuration requires a fresh authority store".into(),
                ));
            }
            next.format_version = D1E1_STORAGE_FORMAT_VERSION;
            next.machine.decision_configuration = Some(bootstrap.record().clone());
        }
        if let Some(registration) = registration {
            next.format_version = lifecycle::IMAGE_VERSION;
            next.machine.lifecycle = Some(lifecycle::Metadata::new(registration.clone()));
            if let Some(trust) = trust {
                next.format_version = peer_trust::IMAGE_VERSION;
                next.machine.peer_trust = Some(trust.clone());
                if d2_enabled {
                    next.format_version = d2::IMAGE_VERSION;
                    next.machine.peer_admissions = Some(d2::Table::empty());
                }
            }
            Self::validate_image_format(next.format_version, &next.machine)?;
            Self::validate_machine(&next.machine)?;
        }
        self.persist(&next)
            .map_err(AuthorityRuntimeError::Storage)?;
        *state = next;
        Ok(())
    }

    pub(crate) fn decision_configuration(&self) -> Option<DecisionConfigurationRecord> {
        let state = self.state.lock().expect("authority store mutex poisoned");
        if self.is_quarantined() {
            return None;
        }
        state.machine.decision_configuration.clone()
    }

    /// Gets the static grant from the authoritative image. Callers still need
    /// the applicable Raft ordering or read barrier.
    pub(crate) fn authorize_decision<'a>(
        &self,
        policy: &'a ConsumerAuthorizationPolicy,
        caller: &'a TrustedCallerContext,
        scope: &ConsumerScope,
        resource: &ResourceId,
        access: DecisionAccess<'_>,
    ) -> Option<crate::consumer_protocol::AuthorizedDecision<'a>> {
        let state = self.state.lock().expect("authority store mutex poisoned");
        self.require_available().ok()?;
        let configuration = state
            .machine
            .decision_configuration
            .as_ref()?
            .configuration();
        policy.authorize_decision(caller, &configuration.proposer, scope, resource, access)
    }

    #[cfg(test)]
    fn decision_fingerprint(&self) -> Option<[u8; 32]> {
        self.state
            .lock()
            .expect("authority store mutex poisoned")
            .machine
            .decision_configuration
            .as_ref()
            .map(DecisionConfigurationRecord::fingerprint)
    }

    pub fn authority(&self, resource: &str) -> Option<AuthorityRecord> {
        self.state
            .lock()
            .expect("authority store mutex poisoned")
            .machine
            .authorities
            .get(resource)
            .cloned()
    }

    pub fn applied_log_id(&self) -> Option<LogId<u64>> {
        self.state
            .lock()
            .expect("authority store mutex poisoned")
            .machine
            .last_applied
    }

    pub fn snapshot_present(&self) -> bool {
        self.state
            .lock()
            .expect("authority store mutex poisoned")
            .snapshot
            .is_some()
    }

    /// Diagnostic evidence for D1d1 tests: this is not consensus state and
    /// never participates in authority, reconciliation or recovery decisions.
    pub fn snapshot_installation_count(&self) -> u64 {
        self.snapshot_installations.load(Ordering::Acquire)
    }

    pub fn purged_log_id(&self) -> Option<LogId<u64>> {
        self.state
            .lock()
            .expect("authority store mutex poisoned")
            .purged
    }

    pub fn protected_value(&self, resource: &str) -> Option<i64> {
        self.state
            .lock()
            .expect("authority store mutex poisoned")
            .machine
            .resources
            .get(resource)
            .copied()
    }

    pub fn highest_fence(&self, resource: &str) -> Option<u64> {
        self.state
            .lock()
            .expect("authority store mutex poisoned")
            .machine
            .fences
            .get(resource)
            .copied()
    }

    fn reconcile_effect_unchecked(
        &self,
        reference: &EffectReconciliationReference,
    ) -> EffectReconciliation {
        let guard = self.state.lock().expect("authority store mutex poisoned");
        if self.is_quarantined() {
            return EffectReconciliation::ReconciliationUnavailable;
        }
        if guard.machine.lifecycle.is_some() {
            return EffectReconciliation::ReconciliationUnavailable;
        }
        let key = request_key(&reference.request_scope, &reference.request_id);
        let Some(request) = guard.machine.requests.get(&key) else {
            return EffectReconciliation::NotFoundInConsistentSnapshot;
        };
        if request.binding != reference.binding {
            return EffectReconciliation::RequestBindingConflict;
        }
        let receipt = match guard.machine.receipts.get(&request.receipt_key) {
            Some(StoredReceipt::GuardedEffect(receipt)) => receipt,
            Some(StoredReceipt::Transfer { .. }) => {
                return EffectReconciliation::RequestBindingConflict;
            }
            None => return EffectReconciliation::CorruptOrInconsistentDurableState,
        };
        if receipt.request_scope != reference.request_scope
            || receipt.request_id != reference.request_id
            || receipt.binding != reference.binding
            || receipt.resource != reference.resource
            || receipt.operation != reference.operation
        {
            return EffectReconciliation::CorruptOrInconsistentDurableState;
        }
        EffectReconciliation::HistoricalCommittedReceipt(receipt.clone())
    }

    fn reconcile_transfer_unchecked(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        binding: &AuthorityTransferBindingV1,
        canonical: &[u8],
    ) -> TransferReconciliation {
        use TransferReconciliation as Result;
        let state = self.state.lock().expect("authority store mutex poisoned");
        if self.is_quarantined() {
            return Result::Unavailable;
        }
        let Some(config) = &state.machine.decision_configuration else {
            return Result::Denied;
        };
        let grant = &config.configuration().proposer;
        let scope = transfer_scope(binding);
        let resource = ResourceId(binding.resource.clone());
        if !matches_transfer_caller(binding, caller)
            || !matches_transfer_grant(binding, grant)
            || policy
                .authorize_decision(
                    caller,
                    grant,
                    &scope,
                    &resource,
                    DecisionAccess::DiscloseScope,
                )
                .is_none()
        {
            return Result::Denied;
        }
        let key = request_key(&binding.request_scope, &binding.request_id);
        let Some(retained) = state.machine.requests.get(&key) else {
            return Result::NotFoundInConsistentSnapshot;
        };
        match state.machine.receipts.get(&retained.receipt_key) {
            Some(StoredReceipt::Transfer {
                authority_transfer_v1: receipt,
            }) => {
                let owner = ConsumerIdentity(receipt.binding.proposer.clone());
                if policy
                    .authorize_decision(
                        caller,
                        grant,
                        &scope,
                        &resource,
                        DecisionAccess::Disclose {
                            retained_proposer: &owner,
                        },
                    )
                    .is_none()
                {
                    return Result::Denied;
                }
                if retained.binding == canonical && receipt.binding == *binding {
                    Result::HistoricalReceipt(receipt.clone())
                } else {
                    Result::BindingConflict
                }
            }
            Some(StoredReceipt::GuardedEffect(_)) => Result::BindingConflict,
            None => Result::Unavailable,
        }
    }
}

fn storage_error_read<E: std::error::Error + 'static>(error: &E) -> StorageError<u64> {
    StorageIOError::read(error).into()
}

fn storage_error_write<E: std::error::Error + 'static>(error: &E) -> StorageError<u64> {
    StorageIOError::write(error).into()
}

#[allow(deprecated)]
impl RaftLogReader<AuthorityRaftTypes> for AuthorityStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + openraft::OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<AuthorityRaftTypes>>, StorageError<u64>> {
        self.require_available()
            .map_err(|error| storage_error_read(&error))?;
        Ok(self
            .state
            .lock()
            .expect("authority store mutex poisoned")
            .logs
            .iter()
            .filter(|(index, _)| range.contains(*index))
            .map(|(_, entry)| entry.clone())
            .collect())
    }
}

#[allow(deprecated)]
impl RaftSnapshotBuilder<AuthorityRaftTypes> for AuthorityStore {
    async fn build_snapshot(&mut self) -> Result<Snapshot<AuthorityRaftTypes>, StorageError<u64>> {
        let snapshot = self
            .try_update(|state| {
                if let Some(trust) = &state.machine.peer_trust
                    && !trust.accepts_membership(state.machine.membership.membership())
                {
                    return Err(std::io::Error::other(
                        "secure snapshot requires full applied membership",
                    ));
                }
                state.snapshot_index = state
                    .snapshot_index
                    .checked_add(1)
                    .ok_or_else(|| std::io::Error::other("snapshot index exhausted"))?;
                let index = state.snapshot_index;
                let meta = SnapshotMeta {
                    last_log_id: state.machine.last_applied,
                    last_membership: state.machine.membership.clone(),
                    snapshot_id: format!("authority-{}", index),
                };
                let snapshot = PersistedSnapshot {
                    format_version: state.format_version,
                    meta: meta.clone(),
                    machine: state.machine.clone(),
                };
                state.snapshot = Some(snapshot.clone());
                Ok(snapshot)
            })
            .map_err(|error| storage_error_write(&error))?;
        let data = serde_json::to_vec(&snapshot).map_err(|error| storage_error_write(&error))?;
        let payload =
            BoundedSnapshot::from_bytes(data).map_err(|error| storage_error_write(&error))?;
        Ok(Snapshot {
            meta: snapshot.meta,
            snapshot: Box::new(payload),
        })
    }
}

// Single transition authority for both persistence paths.
fn evaluate(
    state: &mut PersistedRaftStore,
    entries: &[Entry<AuthorityRaftTypes>],
) -> std::io::Result<Vec<ReplicatedApplyResult>> {
    let results = entries
        .iter()
        .map(|entry| {
            state.machine.last_applied = Some(entry.log_id);
            if !lifecycle::valid_entry(&state.machine, entry) {
                return ReplicatedApplyResult::GuardedEffect(
                    GuardedEffectApplyResult::RejectedContext,
                );
            }
            match &entry.payload {
                EntryPayload::Blank => ReplicatedApplyResult::Blank,
                EntryPayload::Membership(membership) => {
                    state.machine.membership =
                        StoredMembership::new(Some(entry.log_id), membership.clone());
                    ReplicatedApplyResult::Membership
                }
                EntryPayload::Normal(ReplicatedCommand::GrantAuthority(command)) => {
                    let current = state
                        .machine
                        .authorities
                        .get(&command.resource)
                        .cloned()
                        .unwrap_or_default();
                    if command.resource_group != D1B_RESOURCE_GROUP
                        || command.configuration != D1B_CONFIGURATION
                        || command.guard_contract_version != D1B_GUARD_CONTRACT_VERSION
                    {
                        ReplicatedApplyResult::Authority(AuthorityApplyResult::RejectedContext {
                            resource_group: command.resource_group.clone(),
                            configuration: command.configuration.clone(),
                            guard_contract_version: command.guard_contract_version.clone(),
                            log_index: entry.log_id.index,
                        })
                    } else if current.epoch != command.expected_epoch {
                        ReplicatedApplyResult::Authority(
                            AuthorityApplyResult::RejectedExpectedEpoch {
                                resource: command.resource.clone(),
                                expected_epoch: command.expected_epoch,
                                current_epoch: current.epoch,
                                log_index: entry.log_id.index,
                            },
                        )
                    } else if let Some(epoch) = current.epoch.checked_add(1) {
                        let record = AuthorityRecord {
                            epoch,
                            holder: command.holder.clone(),
                            configuration: command.configuration.clone(),
                            guard_contract_version: command.guard_contract_version.clone(),
                            applied_log_index: entry.log_id.index,
                        };
                        state
                            .machine
                            .authorities
                            .insert(command.resource.clone(), record.clone());
                        ReplicatedApplyResult::Authority(AuthorityApplyResult::Granted {
                            resource_group: command.resource_group.clone(),
                            configuration: command.configuration.clone(),
                            resource: command.resource.clone(),
                            holder: record.holder,
                            epoch: record.epoch,
                            log_index: entry.log_id.index,
                        })
                    } else {
                        ReplicatedApplyResult::Authority(
                            AuthorityApplyResult::RejectedEpochExhausted {
                                resource: command.resource.clone(),
                                log_index: entry.log_id.index,
                            },
                        )
                    }
                }
                EntryPayload::Normal(ReplicatedCommand::InstallFence(command)) => {
                    if command.resource_group != D1B_RESOURCE_GROUP
                        || command.configuration != D1B_CONFIGURATION
                        || command.fence == 0
                    {
                        ReplicatedApplyResult::GuardedEffect(
                            GuardedEffectApplyResult::RejectedContext,
                        )
                    } else {
                        let highest = state
                            .machine
                            .fences
                            .get(&command.resource)
                            .copied()
                            .unwrap_or(0);
                        if command.fence < highest {
                            ReplicatedApplyResult::FenceRejectedStale {
                                resource: command.resource.clone(),
                                highest,
                                log_index: entry.log_id.index,
                            }
                        } else {
                            let installed = highest.max(command.fence);
                            state
                                .machine
                                .fences
                                .insert(command.resource.clone(), installed);
                            ReplicatedApplyResult::FenceInstalled {
                                resource: command.resource.clone(),
                                highest: installed,
                                log_index: entry.log_id.index,
                            }
                        }
                    }
                }
                EntryPayload::Normal(ReplicatedCommand::PeerAdmissionV1(command)) => {
                    let result = match (&state.machine.peer_admissions, &state.machine.peer_trust) {
                        (Some(table), Some(trust)) => {
                            let mut candidate = table.clone();
                            let result = candidate.apply(trust, command, entry.log_id);
                            if matches!(result, d2::ApplyResult::Admitted(_)) {
                                let previous = state.machine.peer_admissions.replace(candidate);
                                if !lifecycle::snapshot_has_room(&state.machine) {
                                    state.machine.peer_admissions = previous;
                                    return ReplicatedApplyResult::PeerAdmissionV1(
                                        d2::ApplyResult::Capacity,
                                    );
                                }
                            }
                            result
                        }
                        _ => d2::ApplyResult::Invalid,
                    };
                    ReplicatedApplyResult::PeerAdmissionV1(result)
                }
                EntryPayload::Normal(ReplicatedCommand::LifecycleV1(command)) => {
                    ReplicatedApplyResult::LifecycleV1(lifecycle::apply(
                        &mut state.machine,
                        command,
                        entry.log_id,
                    ))
                }
                EntryPayload::Normal(ReplicatedCommand::GuardedEffect(command)) => {
                    ReplicatedApplyResult::GuardedEffect(apply_guarded_effect(
                        &mut state.machine,
                        command,
                        entry.log_id.index,
                    ))
                }
                EntryPayload::Normal(ReplicatedCommand::AuthorityTransfer(command)) => {
                    ReplicatedApplyResult::AuthorityTransfer(apply_authority_transfer(
                        &mut state.machine,
                        command,
                        entry.log_id.index,
                    ))
                }
            }
        })
        .collect();
    if state.machine.lifecycle.is_some() && !lifecycle::snapshot_has_room(&state.machine) {
        return Err(std::io::Error::other(
            "lifecycle machine exceeds snapshot headroom",
        ));
    }
    Ok(results)
}

impl AuthorityStore {
    fn append_json<I>(&mut self, entries: I) -> std::io::Result<()>
    where
        I: IntoIterator<Item = Entry<AuthorityRaftTypes>> + openraft::OptionalSend,
    {
        let entries: Vec<_> = entries.into_iter().collect();
        let mut guard = self.state.lock().expect("authority store mutex poisoned");
        // This retains the ordinary copy-on-write ordering while permitting
        // the test-only process harness to stop precisely after the complete
        // replacement image for its correlated AppendEntries command is
        // durable. No volatile log publication occurs before that boundary.
        let mut next = guard.clone();
        if !entries
            .iter()
            .all(|entry| lifecycle::valid_entry(&guard.machine, entry))
        {
            return Err(std::io::Error::other("incompatible authority log entry"));
        }
        #[cfg(test)]
        self.crash_on_admission(AdmissionCrashPhase::BeforeAppend, &entries);
        for entry in &entries {
            next.logs.insert(entry.log_id.index, entry.clone());
        }
        let persist_started = tracing::enabled!(target: "trincaro::peer", tracing::Level::DEBUG)
            .then(std::time::Instant::now);
        #[cfg(test)]
        let test_started = read_barrier_trace::enabled().then(std::time::Instant::now);
        self.persist(&next)?;
        if let Some(started) = persist_started {
            tracing::debug!(target: "trincaro::peer", phase = "log", persist_us = started.elapsed().as_micros(), entries = entries.len(), "durable image replacement");
        }
        #[cfg(test)]
        if let Some(started) = test_started {
            read_barrier_trace::event(
                "raft_persist",
                format_args!(
                    "phase=log entries={} elapsed_us={}",
                    entries.len(),
                    started.elapsed().as_micros()
                ),
            );
        }
        #[cfg(test)]
        {
            self.crash_on_transfer(TransferCrashPhase::DurableLog, &entries);
            self.crash_on_retirement(TransferCrashPhase::DurableLog, &entries);
            self.crash_on_admission(AdmissionCrashPhase::DurableAppend, &entries);
        }
        #[cfg(test)]
        if let Some(arm_id) = self.take_crash_after_durable_grant(&entries) {
            eprintln!(
                "process-crash hook {arm_id} reached durable authority-log replacement boundary"
            );
            std::process::exit(86);
        }
        *guard = next;
        Ok(())
    }
}
#[allow(deprecated)]
impl RaftStorage<AuthorityRaftTypes> for AuthorityStore {
    type LogReader = Self;
    type SnapshotBuilder = Self;

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), StorageError<u64>> {
        self.update(|state| state.vote = Some(*vote))
            .map_err(|error| storage_error_write(&error))
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, StorageError<u64>> {
        self.require_available()
            .map_err(|error| storage_error_read(&error))?;
        Ok(self
            .state
            .lock()
            .expect("authority store mutex poisoned")
            .vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<u64>>,
    ) -> Result<(), StorageError<u64>> {
        self.update(|state| state.committed = committed)
            .map_err(|error| storage_error_write(&error))
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, StorageError<u64>> {
        self.require_available()
            .map_err(|error| storage_error_read(&error))?;
        Ok(self
            .state
            .lock()
            .expect("authority store mutex poisoned")
            .committed)
    }

    async fn get_log_state(&mut self) -> Result<LogState<AuthorityRaftTypes>, StorageError<u64>> {
        self.require_available()
            .map_err(|error| storage_error_read(&error))?;
        let guard = self.state.lock().expect("authority store mutex poisoned");
        Ok(LogState {
            last_purged_log_id: guard.purged,
            last_log_id: guard
                .logs
                .values()
                .last()
                .map(|entry| entry.log_id)
                .or(guard.purged),
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn append_to_log<I>(&mut self, entries: I) -> Result<(), StorageError<u64>>
    where
        I: IntoIterator<Item = Entry<AuthorityRaftTypes>> + openraft::OptionalSend,
    {
        self.append_json(entries)
            .map_err(|error| storage_error_write(&error))
    }

    async fn delete_conflict_logs_since(
        &mut self,
        log_id: LogId<u64>,
    ) -> Result<(), StorageError<u64>> {
        self.update(|state| {
            state.logs.retain(|index, _| *index < log_id.index);
        })
        .map_err(|error| storage_error_write(&error))
    }

    async fn purge_logs_upto(&mut self, log_id: LogId<u64>) -> Result<(), StorageError<u64>> {
        let recovery_index = {
            let guard = self.state.lock().expect("authority store mutex poisoned");
            guard
                .snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.meta.last_log_id)
                // The JSON adapter persistently stores the complete applied
                // machine on every apply. OpenRaft may therefore ignore an
                // equal remote snapshot yet safely purge that follower's
                // covered logs: this durable image is the recovery basis.
                .or(guard.machine.last_applied)
        };
        if recovery_index.is_none_or(|recovery| recovery.index < log_id.index) {
            // OpenRaft emits its log-purge command alongside, not after, the
            // asynchronous state-machine installation command. Persisting
            // this purge here would create a crash window with neither the
            // old log nor a complete image. Keep the prefix durable until
            // `install_snapshot` atomically publishes its image and removes
            // the covered logs in that same replacement write.
            return Ok(());
        }
        self.update(|state| {
            state.logs.retain(|index, _| *index > log_id.index);
            state.purged = Some(log_id);
        })
        .map_err(|error| storage_error_write(&error))
    }

    async fn last_applied_state(
        &mut self,
    ) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), StorageError<u64>> {
        self.require_available()
            .map_err(|error| storage_error_read(&error))?;
        let guard = self.state.lock().expect("authority store mutex poisoned");
        Ok((guard.machine.last_applied, guard.machine.membership.clone()))
    }

    async fn apply_to_state_machine(
        &mut self,
        entries: &[Entry<AuthorityRaftTypes>],
    ) -> Result<Vec<ReplicatedApplyResult>, StorageError<u64>> {
        let results = self
            .replace_image(Some(entries), |state| evaluate(state, entries))
            .map_err(|error| storage_error_write(&error))?;
        if self.injected_fault(PersistenceFault::CrashAfterStateMachinePersist) {
            // Unit-test process harness only: the complete image has been
            // persisted and published locally, but the Raft callback cannot
            // return or acknowledge a client response.
            std::process::exit(87);
        }
        Ok(results)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<BoundedSnapshot>, StorageError<u64>> {
        self.require_available()
            .map_err(|error| storage_error_write(&error))?;
        Ok(Box::new(BoundedSnapshot::default()))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<u64, BasicNode>,
        snapshot: Box<BoundedSnapshot>,
    ) -> Result<(), StorageError<u64>> {
        let persisted: PersistedSnapshot =
            serde_json::from_slice(snapshot.bytes()).map_err(|error| storage_error_read(&error))?;
        if (persisted.machine.lifecycle.is_some() && persisted.meta.snapshot_id.len() > 128)
            || persisted.meta.last_log_id != meta.last_log_id
            || persisted.meta.last_membership != meta.last_membership
            || persisted.meta.snapshot_id != meta.snapshot_id
            || persisted.machine.last_applied != meta.last_log_id
            || persisted.machine.membership != meta.last_membership
        {
            return Err(storage_error_read(&std::io::Error::other(
                "snapshot metadata mismatch",
            )));
        }
        Self::validate_image_format(persisted.format_version, &persisted.machine)
            .map_err(|error| storage_error_read(&std::io::Error::other(error.to_string())))?;
        if let Some(trust) = &persisted.machine.peer_trust
            && !trust.accepts_membership(persisted.meta.last_membership.membership())
        {
            return Err(storage_error_read(&std::io::Error::other(
                "secure snapshot requires full membership",
            )));
        }
        Self::validate_machine(&persisted.machine)
            .map_err(|error| storage_error_read(&std::io::Error::other(error.to_string())))?;
        self.try_update(|state| {
            if state.format_version != persisted.format_version
                || state.machine.decision_configuration != persisted.machine.decision_configuration
                || state.machine.peer_trust != persisted.machine.peer_trust
            {
                return Err(std::io::Error::other(
                    "snapshot decision configuration mismatch",
                ));
            }
            if state.machine.last_applied.is_some_and(|current| {
                persisted.machine.last_applied.is_none_or(|incoming| {
                    incoming.index < current.index
                        || (incoming.index == current.index && incoming != current)
                })
            }) {
                return Err(std::io::Error::other(
                    "refusing regressive snapshot installation",
                ));
            }
            if !Self::preserves_decision_state(&state.machine, &persisted.machine) {
                return Err(std::io::Error::other(
                    "snapshot lost retained request history or regressed configured authority state",
                ));
            }
            if let Some(incoming) = persisted.machine.last_applied
                && state
                    .committed
                    .is_none_or(|committed| incoming.index > committed.index)
            {
                state.committed = Some(incoming);
            }
            if let Some(incoming) = persisted.meta.last_log_id {
                state.logs.retain(|index, _| *index > incoming.index);
                if state
                    .purged
                    .is_none_or(|purged| incoming.index > purged.index)
                {
                    state.purged = Some(incoming);
                }
            }
            state.machine = persisted.machine.clone();
            state.snapshot = Some(persisted);
            Ok(())
        })
        .map_err(|error| storage_error_write(&error))?;
        self.snapshot_installations.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    // OpenRaft fixes this trait result's error type. Boxing it would not match
    // the backend trait, so keep this narrowly scoped lint exception.
    #[allow(clippy::result_large_err)]
    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<AuthorityRaftTypes>>, StorageError<u64>> {
        self.require_available()
            .map_err(|error| storage_error_read(&error))?;
        let snapshot = self
            .state
            .lock()
            .expect("authority store mutex poisoned")
            .snapshot
            .clone();
        snapshot
            .map(|snapshot| {
                let data =
                    serde_json::to_vec(&snapshot).map_err(|error| storage_error_read(&error))?;
                let payload = BoundedSnapshot::from_bytes(data)
                    .map_err(|error| storage_error_read(&error))?;
                Ok(Snapshot {
                    meta: snapshot.meta,
                    snapshot: Box::new(payload),
                })
            })
            .transpose()
    }
}

#[derive(Clone)]
struct TcpNetwork {
    target: String,
    decision_identity: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfiguredPeerRequest {
    decision_identity: [u8; 32],
    request: WireRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum WireRequest {
    Append(AppendEntriesRequest<AuthorityRaftTypes>),
    Snapshot(InstallSnapshotRequest<AuthorityRaftTypes>),
    Vote(VoteRequest<u64>),
}
#[derive(Debug, Serialize, Deserialize)]
enum WireResponse {
    Append(AppendEntriesResponse<u64>),
    Snapshot(InstallSnapshotResponse<u64>),
    Vote(VoteResponse<u64>),
}

impl TcpNetwork {
    async fn send(&self, request: WireRequest) -> Result<WireResponse, std::io::Error> {
        self.send_measured(request, &mut peer_trust::tls::RpcTiming::default())
            .await
    }

    async fn send_measured(
        &self,
        request: WireRequest,
        timing: &mut peer_trust::tls::RpcTiming,
    ) -> Result<WireResponse, std::io::Error> {
        #[cfg(test)]
        let mut trace = read_barrier_trace::PeerTrace::new(&request, &self.target);
        #[cfg(test)]
        let mut replication = read_barrier_trace::Replication::new(&request, &self.target);
        let response = async {
            timing.phase = "connect";
            let start = std::time::Instant::now();
            let mut stream =
                tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&self.target))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "raft peer connect timeout",
                        )
                    })??;
            #[cfg(test)]
            trace.connected(&stream);
            #[cfg(test)]
            replication.mark(
                "append_connected",
                format_args!("from={:?}", stream.local_addr()),
            );
            timing.connect = start.elapsed();
            timing.phase = "request";
            let start = std::time::Instant::now();
            let bytes = match self.decision_identity {
                Some(decision_identity) => lifecycle::encode_json(&ConfiguredPeerRequest {
                    decision_identity,
                    request,
                }),
                None => serde_json::to_vec(&request),
            }
            .map_err(|error| std::io::Error::other(error.to_string()))?;
            if bytes.len() > D1D1_MAX_WIRE_BYTES {
                return Err(std::io::Error::other("raft peer request too large"));
            }
            timing.send.codec = start.elapsed();
            timing.send.bytes = bytes.len();
            let start = std::time::Instant::now();
            stream.write_u32(bytes.len() as u32).await?;
            stream.write_all(&bytes).await?;
            stream.flush().await?;
            #[cfg(test)]
            trace.mark("request_sent");
            #[cfg(test)]
            replication.mark("append_sent", format_args!("bytes={}", bytes.len()));
            timing.send.io = start.elapsed();
            timing.phase = "response";
            let start = std::time::Instant::now();
            let length = stream.read_u32().await? as usize;
            if length > D1D1_MAX_WIRE_BYTES {
                return Err(std::io::Error::other("raft peer response too large"));
            }
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).await?;
            timing.receive.io = start.elapsed();
            let start = std::time::Instant::now();
            let result = serde_json::from_slice(&bytes)
                .map_err(|error| std::io::Error::other(error.to_string()));
            timing.receive.codec = start.elapsed();
            result
        }
        .await;
        #[cfg(test)]
        trace.received(&response);
        #[cfg(test)]
        replication.finish(&response);
        response
    }
}

fn large_binding_batch_hint(
    rpc: &AppendEntriesRequest<AuthorityRaftTypes>,
) -> Option<openraft::error::PayloadTooLarge> {
    const LARGE_BINDING_BATCH: usize = 4;
    (rpc.entries.len() > LARGE_BINDING_BATCH
        && rpc.entries.iter().any(|entry| {
            matches!(&entry.payload,
        EntryPayload::Normal(ReplicatedCommand::LifecycleV1(command)) if command.large_binding())
        }))
    .then(|| openraft::error::PayloadTooLarge::new_entries_hint(LARGE_BINDING_BATCH as u64))
}

impl RaftNetwork<AuthorityRaftTypes> for TcpNetwork {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<AuthorityRaftTypes>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        // A lifecycle batch can fit the peer frame and still have expensive
        // JSON validation. Keep large catch-up ranges below the general cap
        // while amortizing the follower's durable whole-image replacement.
        // OpenRaft retries the unchanged range with its own entries hint.
        if let Some(hint) = large_binding_batch_hint(&rpc) {
            return Err(hint.into());
        }
        #[cfg(test)]
        read_barrier_trace::budget(_option.hard_ttl());
        match self
            .send(WireRequest::Append(rpc))
            .await
            .map_err(|error| RPCError::Unreachable(Unreachable::new(&error)))?
        {
            WireResponse::Append(response) => Ok(response),
            _ => unreachable!("wire response kind"),
        }
    }
    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<AuthorityRaftTypes>,
        _option: RPCOption,
    ) -> Result<
        openraft::raft::InstallSnapshotResponse<u64>,
        RPCError<u64, BasicNode, RaftError<u64, openraft::error::InstallSnapshotError>>,
    > {
        if rpc.data.len() > D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize {
            return Err(RPCError::Unreachable(Unreachable::new(
                &std::io::Error::other("snapshot chunk exceeds D1d1 transport limit"),
            )));
        }
        match self
            .send(WireRequest::Snapshot(rpc))
            .await
            .map_err(|error| RPCError::Unreachable(Unreachable::new(&error)))?
        {
            WireResponse::Snapshot(response) => Ok(response),
            _ => unreachable!("wire response kind"),
        }
    }
    async fn vote(
        &mut self,
        rpc: VoteRequest<u64>,
        _option: RPCOption,
    ) -> Result<VoteResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        match self
            .send(WireRequest::Vote(rpc))
            .await
            .map_err(|error| RPCError::Unreachable(Unreachable::new(&error)))?
        {
            WireResponse::Vote(response) => Ok(response),
            _ => unreachable!("wire response kind"),
        }
    }
}

/// Out-of-band provisioning for the internal secure reference constructor.
#[allow(dead_code)]
pub(crate) struct SecureProvision {
    pub(crate) backend: Option<String>,
    pub(crate) descriptor: Vec<u8>,
    pub(crate) root: rustls::pki_types::CertificateDer<'static>,
    pub(crate) chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    pub(crate) key: rustls::pki_types::PrivateKeyDer<'static>,
    pub(crate) consumer_roots: Vec<[u8; 32]>,
}

#[derive(Clone)]
struct D2Runtime {
    process: Arc<d2_process::Process>,
    endpoint: Arc<peer_trust::tls::Endpoint>,
    store: NodeStore,
    command_permit: Arc<tokio::sync::Semaphore>,
    maintenance: Arc<Mutex<d2_process::Maintenance>>,
    #[cfg(test)]
    maintenance_paused: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    probe_hold_source: Arc<AtomicU64>,
    #[cfg(test)]
    probe_delay_ms: Arc<AtomicU64>,
    #[cfg(test)]
    publication_gate: PeerHeartbeatGate,
    #[cfg(test)]
    sample_gate: PeerHeartbeatGate,
    #[cfg(test)]
    stale_samples: Arc<AtomicU64>,
    #[cfg(test)]
    helper_response_delay_ms: Arc<AtomicU64>,
    #[cfg(test)]
    periodic_late_ms: Arc<AtomicU64>,
    #[cfg(test)]
    pull_fixture: Arc<Mutex<Option<(u64, bool)>>>,
    #[cfg(test)]
    stale_helper_fixture: Arc<Mutex<Option<d2_process::TestObservationRecord>>>,
    #[cfg(test)]
    pull_enabled: Arc<std::sync::atomic::AtomicBool>,
}

impl D2Runtime {
    fn view<T>(&self, read: impl FnOnce(&d2::Table, Option<LogId<u64>>) -> T) -> Option<T> {
        let state = self.store.view()?;
        Some(read(state.peer_admissions.as_ref()?, state.last_applied))
    }

    fn respond(&self, source: u64, hello: d2_process::Hello) -> Option<d2_process::Hello> {
        self.view(|table, basis| self.process.respond(hello, source, table, basis))
            .flatten()
    }
}

pub struct AuthorityNode {
    pub identity: RaftNodeIdentity,
    pub endpoint: String,
    d2: Option<D2Runtime>,
    // Raw client_write can deserialize a transfer command. Keep the handle
    // inside this module so an external Rust caller cannot skip C1.
    raft: AuthorityRaft,
    store: NodeStore,
    mutation_permits: tokio::sync::Semaphore,
    lifecycle_permits: tokio::sync::Semaphore,
    server_shutdown: Option<oneshot::Sender<()>>,
    server: JoinHandle<()>,
    maintenance_task: Option<d2_maintenance::Task>,
    #[cfg(test)]
    peer_heartbeat_gate: PeerHeartbeatGate,
    #[cfg(test)]
    lifecycle_response_gate: PeerHeartbeatGate,
    #[cfg(test)]
    peer_rejections: peer_trust::RejectionWitness,
    #[cfg(test)]
    secure_append_response_gate: PeerHeartbeatGate,
    #[cfg(test)]
    secure_isolated_source: Arc<AtomicU64>,
    #[cfg(test)]
    secure_control_before_dispatch: PeerHeartbeatGate,
    #[cfg(test)]
    secure_snapshot_before_dispatch: PeerHeartbeatGate,
    #[cfg(test)]
    secure_control_bad_challenge: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    secure_control_dispatches: Arc<AtomicU64>,
}

#[cfg(test)]
#[derive(Clone, Default)]
struct PeerHeartbeatGate(Arc<Mutex<Option<Arc<HeldHeartbeat>>>>);

#[cfg(test)]
struct HeldHeartbeat {
    entered: AtomicU64,
    release: tokio::sync::Semaphore,
}

#[cfg(test)]
impl HeldHeartbeat {
    async fn wait(&self) {
        self.entered.fetch_add(1, Ordering::Release);
        let _ = self.release.acquire().await;
    }
}

#[cfg(test)]
impl PeerHeartbeatGate {
    async fn wait(&self) {
        let gate = self.0.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.wait().await;
        }
    }

    fn is_held(&self) -> bool {
        self.0.lock().unwrap().is_some()
    }

    fn hold(&self) -> Arc<HeldHeartbeat> {
        let held = Arc::new(HeldHeartbeat {
            entered: AtomicU64::new(0),
            release: tokio::sync::Semaphore::new(0),
        });
        assert!(self.0.lock().unwrap().replace(held.clone()).is_none());
        held
    }

    fn release(&self) {
        self.0.lock().unwrap().take().unwrap().release.close();
    }
}

impl AuthorityNode {
    /// Private C1 submission boundary. A binding is a proposed value, so its
    /// claimed principal, scope and grant must match authenticated context.
    /// A Raft write error leaves the result unknown.
    #[allow(dead_code)] // Private reference operation with no public consumer endpoint.
    pub(crate) async fn submit_transfer(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        binding: AuthorityTransferBindingV1,
    ) -> Result<AuthorityTransferResult, AuthorityRuntimeError> {
        use AuthorityTransferResult as Result;
        if self.store.is_quarantined() {
            return Ok(Result::Unavailable);
        }
        if is_lifecycle_group(&self.raft) {
            return Ok(Result::Denied);
        }
        let Some(record) = self.store.decision_configuration() else {
            return Ok(if self.store.is_quarantined() {
                Result::Unavailable
            } else {
                Result::Denied
            });
        };
        let grant = &record.configuration().proposer;
        if !matches_transfer_caller(&binding, caller) || !matches_transfer_grant(&binding, grant) {
            return Ok(Result::Denied);
        }
        if self
            .store
            .authorize_decision(
                policy,
                caller,
                &transfer_scope(&binding),
                &ResourceId(binding.resource.clone()),
                DecisionAccess::Submit,
            )
            .is_none()
        {
            return Ok(
                match self.reconcile_transfer(policy, caller, &binding).await {
                    TransferReconciliation::HistoricalReceipt(receipt) => {
                        Result::HistoricalReceipt(receipt)
                    }
                    TransferReconciliation::BindingConflict => Result::BindingConflict,
                    TransferReconciliation::Unavailable => Result::Unavailable,
                    _ => Result::Denied,
                },
            );
        }
        let canonical = match binding.canonical_bytes() {
            Ok(canonical) => canonical,
            Err(error) => return Ok(Result::Rejected(error)),
        };
        let response = self
            .raft
            .client_write(ReplicatedCommand::AuthorityTransfer(Box::new(
                AuthorityTransferCommand {
                    version: 1,
                    binding,
                    canonical,
                },
            )))
            .await
            .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
        match response.data {
            ReplicatedApplyResult::AuthorityTransfer(result) => Ok(result),
            _ => Err(AuthorityRuntimeError::OpenRaft(
                "transfer command returned wrong apply result".into(),
            )),
        }
    }

    pub(crate) async fn reconcile_transfer(
        &self,
        policy: &ConsumerAuthorizationPolicy,
        caller: &TrustedCallerContext,
        binding: &AuthorityTransferBindingV1,
    ) -> TransferReconciliation {
        use TransferReconciliation as Result;
        if self.store.is_quarantined() {
            return Result::Unavailable;
        }
        if is_lifecycle_group(&self.raft) {
            return Result::Denied;
        }
        let Some(record) = self.store.decision_configuration() else {
            return if self.store.is_quarantined() {
                Result::Unavailable
            } else {
                Result::Denied
            };
        };
        if !matches_transfer_caller(binding, caller)
            || !matches_transfer_grant(binding, &record.configuration().proposer)
            || self
                .store
                .authorize_decision(
                    policy,
                    caller,
                    &transfer_scope(binding),
                    &ResourceId(binding.resource.clone()),
                    DecisionAccess::DiscloseScope,
                )
                .is_none()
        {
            return Result::Denied;
        }
        let Ok(canonical) = binding.canonical_bytes() else {
            return Result::Denied;
        };
        if self.raft.ensure_linearizable().await.is_err() {
            return Result::Unavailable;
        }
        self.store
            .reconcile_transfer_unchecked(policy, caller, binding, &canonical)
    }

    pub async fn start(
        identity: RaftNodeIdentity,
        endpoint: String,
        storage: PathBuf,
    ) -> Result<Self, AuthorityRuntimeError> {
        Self::start_inner(identity, endpoint, storage, None, true).await
    }

    #[allow(dead_code)] // Private entry for the bounded decision composition.
    pub(crate) async fn start_configured(
        identity: RaftNodeIdentity,
        endpoint: String,
        storage: PathBuf,
        bootstrap: &ValidatedDecisionBootstrap,
    ) -> Result<Self, AuthorityRuntimeError> {
        Self::start_inner(identity, endpoint, storage, Some(bootstrap), true).await
    }

    async fn start_inner(
        identity: RaftNodeIdentity,
        endpoint: String,
        storage: PathBuf,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        enable_elect: bool,
    ) -> Result<Self, AuthorityRuntimeError> {
        Self::start_versioned(identity, endpoint, storage, bootstrap, None, enable_elect).await
    }

    async fn start_versioned(
        identity: RaftNodeIdentity,
        endpoint: String,
        storage: PathBuf,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        enable_elect: bool,
    ) -> Result<Self, AuthorityRuntimeError> {
        Self::start_mode(
            identity,
            endpoint,
            storage,
            bootstrap,
            registration,
            enable_elect,
            None,
            None,
            Selection::Json,
            #[cfg(test)]
            None,
            #[cfg(test)]
            PeerHeartbeatGate::default(),
        )
        .await
    }

    /// The caller provisions the immutable public descriptor and local DER
    /// credentials out of band. Bootstrap material is needed only for a new store.
    #[allow(dead_code)] // Internal reference composition, with no public consumer API.
    pub(crate) async fn start_secure(
        identity: RaftNodeIdentity,
        storage: PathBuf,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        provision: SecureProvision,
    ) -> Result<Self, AuthorityRuntimeError> {
        Self::start_secure_profile(
            identity,
            storage,
            bootstrap,
            registration,
            provision,
            None,
            #[cfg(test)]
            None,
            #[cfg(test)]
            PeerHeartbeatGate::default(),
        )
        .await
        .map(|(node, _)| node)
    }

    /// Requires trusted local provisioning and, for a replacement store,
    /// operational isolation of any prior voter with this identity.
    #[allow(dead_code)]
    pub(crate) async fn start_d2(
        identity: RaftNodeIdentity,
        storage: PathBuf,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        provision: SecureProvision,
        policy_revision: std::num::NonZeroU64,
    ) -> Result<(Self, d2_process::Operator), AuthorityRuntimeError> {
        Self::start_secure_profile(
            identity,
            storage,
            bootstrap,
            registration,
            provision,
            Some(policy_revision),
            #[cfg(test)]
            None,
            #[cfg(test)]
            PeerHeartbeatGate::default(),
        )
        .await
        .map(|(node, operator)| {
            (
                node,
                operator.expect("D2 operator created during activation"),
            )
        })
    }

    #[allow(clippy::too_many_arguments)] // Listener and gate are test fixtures.
    async fn start_secure_profile(
        identity: RaftNodeIdentity,
        storage: PathBuf,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        provision: SecureProvision,
        d2_policy: Option<std::num::NonZeroU64>,
        #[cfg(test)] reserved: Option<TcpListener>,
        #[cfg(test)] snapshot_gate: PeerHeartbeatGate,
    ) -> Result<(Self, Option<d2_process::Operator>), AuthorityRuntimeError> {
        let selection = Selection::parse(provision.backend.as_deref())?;
        let trust = peer_trust::PeerTrustV1::from_json(&provision.descriptor).map_err(|error| {
            AuthorityRuntimeError::IdentityConflict(format!("invalid peer descriptor: {error:?}"))
        })?;
        if !trust.matches_node(identity.raft_node_id, &identity.stable_node_identity)
            || identity.node_incarnation.is_empty()
        {
            return Err(AuthorityRuntimeError::IdentityConflict(
                "local identity is outside the secure registry".into(),
            ));
        }
        let route = trust.membership()[&identity.raft_node_id].addr.clone();
        let mut tls = peer_trust::tls::Endpoint::new(
            Arc::new(trust.clone()),
            identity.raft_node_id,
            provision.root,
            peer_trust::tls::Credentials {
                chain: provision.chain,
                key: provision.key,
            },
            &provision.consumer_roots,
        )
        .map_err(|error| {
            AuthorityRuntimeError::IdentityConflict(format!(
                "invalid local peer credential: {error:?}"
            ))
        })?;
        let process = if let Some(policy) = d2_policy {
            tls.enable_d2();
            Some(
                d2_process::Process::new(&trust, identity.raft_node_id, policy)
                    .map_err(AuthorityRuntimeError::Storage)?,
            )
        } else {
            None
        };
        let (process, operator) = match process {
            Some((process, operator)) => (Some(process), Some(operator)),
            None => (None, None),
        };
        Self::start_mode(
            identity,
            route,
            storage,
            bootstrap,
            registration,
            true,
            Some((trust, Arc::new(tls))),
            process,
            selection,
            #[cfg(test)]
            reserved,
            #[cfg(test)]
            snapshot_gate,
        )
        .await
        .map(|node| (node, operator))
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_mode(
        identity: RaftNodeIdentity,
        endpoint: String,
        storage: PathBuf,
        bootstrap: Option<&ValidatedDecisionBootstrap>,
        registration: Option<&lifecycle::Registration>,
        enable_elect: bool,
        secure: Option<(peer_trust::PeerTrustV1, Arc<peer_trust::tls::Endpoint>)>,
        process: Option<d2_process::Process>,
        selection: Selection,
        #[cfg(test)] reserved: Option<TcpListener>,
        #[cfg(test)] secure_snapshot_before_dispatch: PeerHeartbeatGate,
    ) -> Result<Self, AuthorityRuntimeError> {
        #[cfg(test)]
        read_barrier_trace::install();
        let d2_enabled = process.is_some();
        let trust = secure.as_ref().map(|(trust, _)| trust);
        if trust.is_some() && !storage.exists() && (bootstrap.is_none() || registration.is_none()) {
            return Err(AuthorityRuntimeError::IdentityConflict(
                "new secure group requires qualified lifecycle bootstrap".into(),
            ));
        }
        let mut json = match selection {
            Selection::Json => {
                let owner = if d2_enabled {
                    Some(Arc::new(lock_d2_store(&storage)?))
                } else {
                    None
                };
                let mut j = AuthorityStore::open_mode(storage.clone(), trust, d2_enabled)?;
                j.d2_ownership = owner;
                Some(j)
            }
            #[cfg(feature = "authority-redb")]
            Selection::Redb { .. } => {
                if !d2_enabled
                    || trust.is_none()
                    || (matches!(selection, Selection::Redb { create: true })
                        && (bootstrap.is_none() || registration.is_none()))
                {
                    return Err(AuthorityRuntimeError::IdentityConflict(
                        "redb requires complete D2 provisioning".into(),
                    ));
                }
                None
            }
        };
        #[cfg(not(feature = "authority-redb"))]
        let recovered: Option<(NodeStore, PersistedAuthorityMachine)> = None;
        #[cfg(feature = "authority-redb")]
        let recovered = if matches!(selection, Selection::Redb { create: false }) {
            Some(boundary::recover(
                &identity,
                &storage,
                trust.unwrap(),
                bootstrap,
                registration,
            )?)
        } else {
            None
        };
        let mut mode = if let Some((_, basis)) = &recovered {
            basis.clone()
        } else {
            json.as_ref()
                .map(|j| {
                    j.state
                        .lock()
                        .expect("authority store mutex poisoned")
                        .machine
                        .clone()
                })
                .unwrap_or_default()
        };
        if let Some(bootstrap) = bootstrap {
            mode.decision_configuration = Some(bootstrap.record().clone());
        }
        if let Some(registration) = registration {
            mode.lifecycle = Some(lifecycle::Metadata::new(registration.clone()));
        }
        if let Some(trust) = trust {
            mode.peer_trust = Some(trust.clone());
            let version = if d2_enabled {
                mode.peer_admissions.get_or_insert_with(d2::Table::empty);
                d2::IMAGE_VERSION
            } else {
                peer_trust::IMAGE_VERSION
            };
            AuthorityStore::validate_image_format(version, &mode)?;
        }
        let decision_identity = lifecycle::peer_identity(&mode);
        let cluster_name = lifecycle::cluster_name(&mode);
        let lifecycle_enabled = mode.lifecycle.is_some();
        // Bind before constructing a Raft actor so a failed listener bind
        // cannot leave an invisible participant using this store.
        #[cfg(not(test))]
        let reserved: Option<TcpListener> = None;
        let listener = match reserved {
            Some(listener) => {
                if listener
                    .local_addr()
                    .map_err(AuthorityRuntimeError::Storage)?
                    .to_string()
                    != endpoint
                {
                    return Err(AuthorityRuntimeError::IdentityConflict(
                        "reserved listener route mismatch".into(),
                    ));
                }
                listener
            }
            None => TcpListener::bind(&endpoint)
                .await
                .map_err(AuthorityRuntimeError::Storage)?,
        };
        let endpoint = listener
            .local_addr()
            .map_err(AuthorityRuntimeError::Storage)?
            .to_string();
        let mut config = Config {
            cluster_name: cluster_name.clone(),
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            enable_elect,
            snapshot_max_chunk_size: D1D1_MAX_SNAPSHOT_CHUNK_BYTES,
            ..Default::default()
        };
        if lifecycle_enabled {
            config.max_payload_entries = lifecycle::MAX_BATCH as u64;
        }
        let config = config
            .validate()
            .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
        let store = match selection {
            Selection::Json => {
                let store = json.take().unwrap();
                if !lifecycle_enabled {
                    store.initialize_node(&identity, &cluster_name, bootstrap)?;
                } else {
                    store.initialize_profiled_node(
                        &identity,
                        &cluster_name,
                        bootstrap,
                        registration,
                        trust,
                        d2_enabled,
                    )?;
                }
                NodeStore::Json(store)
            }
            #[cfg(feature = "authority-redb")]
            Selection::Redb { create: true } => {
                boundary::open_redb(&identity, &storage, &mode, true)?
            }
            #[cfg(feature = "authority-redb")]
            Selection::Redb { create: false } => recovered.unwrap().0,
        };
        let d2 = process.map(|process| D2Runtime {
            process: Arc::new(process),
            endpoint: secure.as_ref().expect("validated D2 trust").1.clone(),
            store: store.clone(),
            command_permit: Arc::new(tokio::sync::Semaphore::new(1)),
            #[cfg(test)]
            maintenance_paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            probe_hold_source: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            probe_delay_ms: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            publication_gate: PeerHeartbeatGate::default(),
            #[cfg(test)]
            sample_gate: PeerHeartbeatGate::default(),
            #[cfg(test)]
            stale_samples: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            helper_response_delay_ms: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            periodic_late_ms: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            pull_fixture: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            stale_helper_fixture: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            pull_enabled: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            maintenance: Arc::new(Mutex::new(d2_process::Maintenance::new(
                identity.raft_node_id,
                1,
            ))),
        });
        let net = peer_trust::NetworkFactory {
            #[cfg(test)]
            local: identity.raft_node_id,
            secure: secure.as_ref().map(|(_, endpoint)| endpoint.clone()),
            compatibility: decision_identity,
        };
        let cfg = Arc::new(config);
        let raft = match &store {
            NodeStore::Json(j) => {
                let (ls, sm) = legacy::Adaptor::<AuthorityRaftTypes, _>::new(j.clone());
                Raft::new(identity.raft_node_id, cfg, net, ls, sm).await
            }
            #[cfg(feature = "authority-redb")]
            NodeStore::Redb(a) => {
                Raft::new(identity.raft_node_id, cfg, net, a.clone(), a.clone()).await
            }
        }
        .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
        let server_raft = raft.clone();
        let server_mode = Arc::new(
            mode.lifecycle
                .as_ref()
                .map(|state| state.registration.clone()),
        );
        #[cfg(test)]
        let peer_heartbeat_gate = PeerHeartbeatGate::default();
        #[cfg(test)]
        let server_heartbeat_gate = peer_heartbeat_gate.clone();
        let (server_shutdown, mut shutdown_requested) = oneshot::channel();
        #[cfg(test)]
        let peer_rejections = peer_trust::RejectionWitness::default();
        #[cfg(test)]
        let secure_append_response_gate = PeerHeartbeatGate::default();
        #[cfg(test)]
        let secure_isolated_source = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let secure_control_before_dispatch = PeerHeartbeatGate::default();
        #[cfg(test)]
        let secure_control_bad_challenge = Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(test)]
        let secure_control_dispatches = Arc::new(AtomicU64::new(0));
        let server = if let Some((_, endpoint)) = secure {
            tokio::spawn(peer_trust::listen(
                listener,
                shutdown_requested,
                endpoint,
                server_raft,
                mode,
                d2.clone(),
                #[cfg(test)]
                peer_trust::ListenerWitnesses {
                    rejections: peer_rejections.clone(),
                    append_response_gate: secure_append_response_gate.clone(),
                    isolated_source: secure_isolated_source.clone(),
                    control_before_dispatch: secure_control_before_dispatch.clone(),
                    snapshot_before_dispatch: secure_snapshot_before_dispatch.clone(),
                    control_bad_challenge: secure_control_bad_challenge.clone(),
                    control_dispatches: secure_control_dispatches.clone(),
                },
            ))
        } else {
            tokio::spawn(async move {
                let mut handlers = JoinSet::new();
                let mut accepting = true;
                loop {
                    if !accepting && handlers.is_empty() {
                        return;
                    }
                    tokio::select! {
                        _ = &mut shutdown_requested, if accepting => {
                            // Stop accepting new peers, but allow an in-flight
                            // Raft RPC to finish before its store is released.
                            accepting = false;
                        }
                        accepted = listener.accept(), if accepting => {
                            let Ok((mut stream, _peer)) = accepted else { break; };
                            let raft = server_raft.clone();
                            let mode = server_mode.clone();
                            #[cfg(test)]
                            let accepted_at = read_barrier_trace::enabled().then(std::time::Instant::now);
                            #[cfg(test)]
                            let heartbeat_gate = server_heartbeat_gate.clone();
                            handlers.spawn(async move {
                                #[cfg(test)]
                                let handler_at = accepted_at.map(|accepted| (accepted, std::time::Instant::now()));
                                // The same bounded I/O window used by the client
                                // side prevents shutdown from waiting forever on
                                // a malformed or abandoned peer request.
                                let _ = tokio::time::timeout(D1D1_PEER_HANDLER_TIMEOUT, async {
                                    let length = match stream.read_u32().await {
                                        Ok(length) if length as usize <= D1D1_MAX_WIRE_BYTES => length as usize,
                                        _ => return,
                                    };
                                    let mut bytes = vec![0; length];
                                    if stream.read_exact(&mut bytes).await.is_err() {
                                        return;
                                    }
                                    let request = match decision_identity {
                                        Some(expected) => {
                                            serde_json::from_slice::<ConfiguredPeerRequest>(&bytes)
                                                .ok()
                                                .filter(|frame| frame.decision_identity == expected)
                                                .map(|frame| frame.request)
                                        }
                                        None => serde_json::from_slice::<WireRequest>(&bytes).ok(),
                                    };
                                    #[cfg(test)]
                                    let trace_heartbeat = matches!(&request, Some(WireRequest::Append(request)) if request.entries.is_empty());
                                    #[cfg(test)]
                                    if trace_heartbeat && let Some((accepted_at, handler_at)) = handler_at {
                                        read_barrier_trace::event("peer_request", format_args!("peer={_peer} received_at={:?} accepted_to_handler_us={} handler_to_decode_us={}", stream.local_addr(), handler_at.duration_since(accepted_at).as_micros(), handler_at.elapsed().as_micros()));
                                    }
                                    #[cfg(test)]
                                    let trace_append = read_barrier_trace::enabled() && lifecycle_enabled
                                        && matches!(&request, Some(WireRequest::Append(request)) if !request.entries.is_empty());
                                    #[cfg(test)]
                                    if trace_append {
                                        read_barrier_trace::event("append_decoded", format_args!("from={_peer} bytes={length} connection_us={:?}", accepted_at.map(|time| time.elapsed().as_micros())));
                                    }
                                    let response = match request {
                                        Some(WireRequest::Append(request)) if
                                            (!lifecycle_enabled || request.entries.len() <= lifecycle::MAX_BATCH)
                                            && request.entries.iter().all(|entry| lifecycle::valid_group_entry(mode.as_ref().as_ref(), entry)) => {
                                            #[cfg(test)]
                                            if request.entries.is_empty() {
                                                heartbeat_gate.wait().await;
                                            }
                                            #[cfg(test)]
                                            if trace_append {
                                                read_barrier_trace::event("append_validated", format_args!("from={_peer} first={:?} last={:?}", request.entries.first().map(|e| e.log_id), request.entries.last().map(|e| e.log_id)));
                                            }
                                            let outcome = raft.append_entries(request).await;
                                            #[cfg(test)]
                                            if trace_append {
                                                read_barrier_trace::event("append_returned", format_args!("from={_peer} result={outcome:?}"));
                                            }
                                            #[cfg(test)]
                                            if trace_heartbeat {
                                                read_barrier_trace::event("peer_append_return", format_args!("peer={_peer} result={outcome:?}"));
                                            }
                                            outcome.ok().map(WireResponse::Append)
                                        }
                                        Some(WireRequest::Snapshot(request)) if !lifecycle_enabled ||
                                            (request.data.len() <= D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize && request.meta.snapshot_id.len() <= 128
                                                && lifecycle::valid_membership(request.meta.last_membership.membership())) => match raft.install_snapshot(request).await {
                                            Ok(response) => Some(WireResponse::Snapshot(response)),
                                            Err(_error) => {
                                                #[cfg(test)]
                                                eprintln!("InstallSnapshot rejected: {_error}");
                                                None
                                            }
                                        },
                                        Some(WireRequest::Vote(request)) => raft.vote(request).await.ok().map(WireResponse::Vote),
                                        _ => None,
                                    };
                                    if let Some(response) = response
                                        && let Ok(bytes) = serde_json::to_vec(&response)
                                        && bytes.len() <= D1D1_MAX_WIRE_BYTES
                                    {
                                        let _ = stream.write_u32(bytes.len() as u32).await;
                                        let _ = stream.write_all(&bytes).await;
                                        let _flushed = stream.flush().await;
                                        #[cfg(test)]
                                        if trace_heartbeat || trace_append {
                                            read_barrier_trace::event("peer_response_end", format_args!("peer={_peer} flush={_flushed:?}"));
                                        }
                                    }
                                }).await;
                            });
                        }
                        Some(_) = handlers.join_next(), if !handlers.is_empty() => {}
                    }
                }
            })
        };
        let maintenance_task = d2
            .as_ref()
            .map(|runtime| d2_maintenance::Task::start(runtime.clone()));
        Ok(Self {
            identity,
            endpoint,
            d2,
            maintenance_task,
            raft,
            store,
            mutation_permits: tokio::sync::Semaphore::new(8),
            lifecycle_permits: tokio::sync::Semaphore::new(2),
            server_shutdown: Some(server_shutdown),
            server,
            #[cfg(test)]
            peer_heartbeat_gate,
            #[cfg(test)]
            lifecycle_response_gate: PeerHeartbeatGate::default(),
            #[cfg(test)]
            peer_rejections,
            #[cfg(test)]
            secure_append_response_gate,
            #[cfg(test)]
            secure_isolated_source,
            #[cfg(test)]
            secure_control_before_dispatch,
            #[cfg(test)]
            secure_snapshot_before_dispatch,
            #[cfg(test)]
            secure_control_bad_challenge,
            #[cfg(test)]
            secure_control_dispatches,
        })
    }
    #[allow(dead_code)]
    fn d2_bind_offer(&self, operator: &d2_process::Operator, expected: u64) -> bool {
        let Some(runtime) = &self.d2 else {
            return false;
        };
        // A remote candidate may be a follower. The trusted administrator
        // conveys the expected generation from an authoritative leader read.
        // On this node require the corresponding validated applied row.
        runtime
            .view(|table, _| {
                table.generation(self.identity.raft_node_id, &runtime.process) == Some(expected)
                    && runtime.endpoint.check_local_validity().is_ok()
                    && runtime.process.bind(operator, expected)
            })
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    async fn d2_generation(&self, operator: &d2_process::Operator, target: u64) -> Option<u64> {
        let runtime = self.d2.as_ref()?;
        if !runtime.process.authorizes(operator) || runtime.endpoint.check_local_validity().is_err()
        {
            return None;
        }
        let boundary = self.raft.ensure_linearizable().await.ok()?;
        runtime
            .view(|table, applied| {
                if boundary.is_some_and(|bound| {
                    applied.is_none_or(|at| {
                        at.index < bound.index || (at.index == bound.index && at != bound)
                    })
                }) {
                    return None;
                }
                table.generation(target, &runtime.process)
            })
            .flatten()
    }

    #[allow(dead_code)]
    async fn d2_remote_hello(&self, target: u64) -> Option<d2_process::DirectHello> {
        let runtime = self.d2.as_ref()?;
        let (trust, request) = {
            let state = self.store.view()?;
            let trust = state.peer_trust.clone()?;
            let request = runtime
                .process
                .request(target, state.peer_admissions.as_ref()?, state.last_applied)
                .ok()?;
            (trust, request)
        };
        let route = trust.membership().remove(&target)?.addr;
        let reply = runtime
            .endpoint
            .d2_hello(target, &route, &request)
            .await
            .ok()?;
        runtime
            .view(|table, _| runtime.process.remote_offer(&request, reply, table))
            .flatten()
    }

    #[allow(dead_code)]
    fn d2_active(&self) -> bool {
        let Some(runtime) = &self.d2 else {
            return false;
        };
        runtime.endpoint.check_local_validity().is_ok()
            && runtime
                .view(|table, applied| runtime.process.active(table, applied))
                .unwrap_or(false)
    }

    #[allow(dead_code)]
    async fn d2_local_bootstrap_offer(&self, operator: &d2_process::Operator) -> bool {
        let Some(expected) = self
            .d2_generation(operator, self.identity.raft_node_id)
            .await
        else {
            return false;
        };
        self.d2_bind_offer(operator, expected)
    }

    #[allow(dead_code)]
    async fn d2_approve(
        &self,
        operator: &d2_process::Operator,
        remote: Option<d2_process::DirectHello>,
    ) -> Option<(
        d2_process::ApprovedCommand,
        Option<d2::ApplyResult>,
        Option<d2::CommittedApproval>,
    )> {
        let runtime = self.d2.as_ref()?;
        let _slot = runtime.command_permit.try_acquire().ok()?;
        if self.store.is_quarantined() || !self.store.owned() {
            return None;
        }
        let command = runtime.process.approve(operator, remote)?;
        let result = self.d2_submit(&command).await;
        let witness = result
            .and_then(|outcome| d2::CommittedApproval::from_ordered_application(&command, outcome));
        Some((command, result, witness))
    }

    #[allow(dead_code)]
    async fn d2_retry(
        &self,
        operator: &d2_process::Operator,
        original: &d2_process::ApprovedCommand,
    ) -> Option<d2::ApplyResult> {
        let runtime = self.d2.as_ref()?;
        if !runtime.process.authorizes_retry(operator, original) {
            return None;
        }
        let _slot = runtime.command_permit.try_acquire().ok()?;
        self.d2_submit(original).await
    }

    #[allow(dead_code)]
    async fn d2_retry_committed(
        &self,
        operator: &d2_process::Operator,
        original: &d2::Command,
    ) -> Option<d2::ApplyResult> {
        let runtime = self.d2.as_ref()?;
        let _slot = runtime.command_permit.try_acquire().ok()?;
        // A selector has no submission authority. The applied read is
        // the linearization point and reports the original applied identity.
        match self.d2_reconcile(operator, original, None).await {
            d2::ReadResult::ExactCurrent(at) => Some(d2::ApplyResult::ExactRetry(at)),
            _ => None,
        }
    }

    async fn d2_submit(&self, approval: &d2_process::ApprovedCommand) -> Option<d2::ApplyResult> {
        let runtime = self.d2.as_ref()?;
        runtime.endpoint.check_local_validity().ok()?;
        self.store.require_available().ok()?;
        self.raft.ensure_linearizable().await.ok()?;
        runtime.endpoint.check_local_validity().ok()?;
        self.store.require_available().ok()?;
        match self
            .raft
            .client_write(ReplicatedCommand::PeerAdmissionV1(
                approval.command().clone(),
            ))
            .await
            .ok()?
            .data
        {
            ReplicatedApplyResult::PeerAdmissionV1(result) => Some(result),
            _ => None,
        }
    }

    #[allow(dead_code)]
    async fn d2_reconcile(
        &self,
        operator: &d2_process::Operator,
        command: &d2::Command,
        history: Option<&d2::CommittedApproval>,
    ) -> d2::ReadResult {
        let Some(runtime) = &self.d2 else {
            return d2::ReadResult::Unavailable;
        };
        if !runtime.process.authorizes(operator)
            || runtime.endpoint.check_local_validity().is_err()
            || self.store.is_quarantined()
        {
            return d2::ReadResult::Unavailable;
        }
        let Ok(boundary) = self.raft.ensure_linearizable().await else {
            return d2::ReadResult::Unavailable;
        };
        if runtime.endpoint.check_local_validity().is_err() {
            return d2::ReadResult::Unavailable;
        }
        runtime
            .view(|table, applied| {
                table.read(applied, boundary, command, history, &runtime.process)
            })
            .unwrap_or(d2::ReadResult::Unavailable)
    }

    /// Local-only initial formation. OpenRaft atomically checks pristine state
    /// before writing the term-zero full-membership entry.
    #[allow(dead_code)]
    pub(crate) async fn initialize_secure(&self) -> Result<(), AuthorityRuntimeError> {
        let members = {
            let state = self.store.view().ok_or_else(|| {
                AuthorityRuntimeError::Storage(AuthorityStore::quarantined_error())
            })?;
            let trust = state
                .peer_trust
                .as_ref()
                .filter(|trust| trust.initializer() == self.identity.raft_node_id)
                .ok_or_else(|| {
                    AuthorityRuntimeError::IdentityConflict(
                        "local node is not the secure initializer".into(),
                    )
                })?;
            trust.membership()
        };
        self.raft
            .initialize(members)
            .await
            .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))
    }

    pub async fn shutdown(self) {
        let AuthorityNode {
            raft,
            store,
            d2,
            server_shutdown,
            server,
            maintenance_task,
            ..
        } = self;
        if let Some(task) = maintenance_task {
            task.stop().await;
            if let Some(runtime) = &d2 {
                runtime.notify_shutdown().await;
            }
        }
        if let Some(shutdown) = server_shutdown {
            let _ = shutdown.send(());
        }
        // Stop the Raft actor before joining accepted RPC handlers. An inbound
        // handler may be awaiting that actor; reversing this order can make a
        // graceful listener drain wait on work that cannot complete.
        let _ = raft.shutdown().await;
        let _ = server.await;
        drop(raft);
        drop(d2);
        // Both the OpenRaft adaptor and accepted TCP handlers own clones of
        // this store.  Do not report shutdown complete while one can still
        // persist a machine image into the node directory.
        tokio::time::timeout(Duration::from_secs(2), async {
            while store.owners() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("authority node shutdown leaked a storage-owning task");
    }
}

#[allow(dead_code)] // Private reference seam without an external endpoint.
pub(crate) struct TransferEvaluation<'a> {
    pub eligible: &'a [String],
    pub evidence_id: &'a str,
    pub policy: &'a str,
    pub feature_schema: &'static str,
    pub budget: Duration,
    pub context: EvaluationContext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)] // Private reference seam without an external endpoint.
pub(crate) enum EvaluationFailure {
    Timeout,
    Unavailable,
}

/// Prepare a new proposal outside Raft. Advisory inputs come from the
/// qualified configuration. The returned proposal is still subject to C1
/// submission authorization and ordered admission.
#[allow(dead_code)] // Private reference seam without an external endpoint.
pub(crate) fn prepare_transfer(
    record: &DecisionConfigurationRecord,
    caller: &TrustedCallerContext,
    request_id: String,
    expected: DecisionState,
    evaluate: impl FnOnce(TransferEvaluation<'_>) -> Result<AdvisoryRecommendationV1, EvaluationFailure>,
) -> Result<AuthorityTransferBindingV1, DecisionError> {
    let config = record.configuration();
    let eligible = config.eligible_candidates()?;
    let started = std::time::Instant::now();
    let recommendation = evaluate(TransferEvaluation {
        eligible,
        evidence_id: config.qualification.evidence_id(),
        policy: &config.policy,
        feature_schema: "reference-holder-eligibility-v1",
        budget: REFERENCE_EVALUATION_BUDGET,
        context: EvaluationContext {
            configuration_fingerprint: record.fingerprint(),
            epoch: expected.epoch,
            fence: expected.fence,
        },
    })
    .map_err(|_| DecisionError::NoRecommendation)?;
    if started.elapsed() > REFERENCE_EVALUATION_BUDGET {
        return Err(DecisionError::NoRecommendation);
    }
    let AdvisoryRecommendationV1::Ranked { ranked, .. } = &recommendation else {
        return Err(DecisionError::NoRecommendation);
    };
    let intended_holder = ranked
        .first()
        .ok_or(DecisionError::NoRecommendation)?
        .clone();
    let grant = &config.proposer;
    let binding = AuthorityTransferBindingV1 {
        request_scope: grant.namespace.clone(),
        request_id,
        configuration_fingerprint: record.fingerprint(),
        proposer: caller.caller().0.clone(),
        proposer_grant: grant.grant_id.clone(),
        proposer_grant_version: grant.version,
        proposer_domain: grant.domain.clone(),
        proposer_namespace: grant.namespace.clone(),
        resource_group: config.resource_group.clone(),
        configuration: config.configuration.clone(),
        resource: config.resource.clone(),
        intended_holder,
        expected_epoch: expected.epoch,
        expected_fence: expected.fence,
        qualification: config.qualification.clone(),
        observer: config.observer.clone(),
        policy: config.policy.clone(),
        derivation: config.derivation.clone(),
        eligible_candidates: eligible.to_vec(),
        recommendation,
    };
    admit(config, &binding, &expected)?;
    Ok(binding)
}

#[allow(dead_code)] // Selected explicitly by the internal reference driver.
pub(crate) fn reference_recommendation(
    input: TransferEvaluation<'_>,
    evaluation: String,
) -> AdvisoryRecommendationV1 {
    if input.feature_schema != "reference-holder-eligibility-v1"
        || input.policy != "reference-authority-policy-v1"
        || input.budget.is_zero()
    {
        return AdvisoryRecommendationV1::Abstain;
    }
    AdvisoryRecommendationV1::Ranked {
        strategy: "reference-eligible-holder-v1".into(),
        version: 1,
        evaluation,
        evidence_used: input.evidence_id.into(),
        evaluated_at: input.context,
        ranked: input.eligible.to_vec(),
    }
}

/// Bootstrap the one explicitly configured D1b group. The first node commits a
/// singleton configuration, then adds the two static peers as learners before
/// committing the uniform three-voter configuration. This is cluster formation,
/// not a dynamic membership feature exposed to consumers.
pub async fn bootstrap_static_group(nodes: &[AuthorityNode]) -> Result<(), AuthorityRuntimeError> {
    let first = nodes
        .first()
        .ok_or_else(|| AuthorityRuntimeError::OpenRaft("empty static group".into()))?;
    if first.d2.is_some()
        || first
            .raft
            .config()
            .cluster_name
            .starts_with("trincaro-d1g1-")
    {
        return Err(AuthorityRuntimeError::IdentityConflict(
            "secure formation requires the designated local initializer".into(),
        ));
    }
    let endpoints: Vec<_> = nodes
        .iter()
        .map(|node| (node.identity.raft_node_id, node.endpoint.clone()))
        .collect();
    if first
        .raft
        .config()
        .cluster_name
        .starts_with("trincaro-d1f1-")
        && endpoints
            .iter()
            .any(|(_, endpoint)| endpoint.parse::<std::net::SocketAddr>().is_err())
    {
        return Err(AuthorityRuntimeError::IdentityConflict(
            "lifecycle formation requires socket addresses".into(),
        ));
    }
    let configured = first.store.decision_configuration();
    if nodes.iter().any(|node| {
        node.store.is_quarantined()
            || node.store.decision_configuration() != configured
            || node.raft.config().cluster_name != first.raft.config().cluster_name
    }) || (configured.is_some() && (nodes.len() != 3 || voters(&endpoints).len() != 3))
    {
        return Err(AuthorityRuntimeError::IdentityConflict(
            "configured formation requires three distinct voters with identical decision configuration".into(),
        ));
    }
    initialize_static_voters(&first.raft, first.identity.raft_node_id, &endpoints).await
}

/// Bootstrap helper for the fixed D1b test topology. It is intentionally not
/// consumer-facing: D1b supports one statically configured group and does not
/// expose runtime membership reconfiguration.
pub async fn bootstrap_static_group_from_leader(
    raft: &AuthorityRaft,
    first_id: u64,
    endpoints: &[(u64, String)],
) -> Result<(), AuthorityRuntimeError> {
    if raft.config().cluster_name != LEGACY_CLUSTER {
        return Err(AuthorityRuntimeError::IdentityConflict(
            "configured formation requires the checked three-voter bootstrap".into(),
        ));
    }
    initialize_static_voters(raft, first_id, endpoints).await
}

async fn initialize_static_voters(
    raft: &AuthorityRaft,
    first_id: u64,
    endpoints: &[(u64, String)],
) -> Result<(), AuthorityRuntimeError> {
    if !endpoints.iter().any(|(id, _)| *id == first_id) {
        return Err(AuthorityRuntimeError::OpenRaft(
            "static bootstrap leader is absent from endpoints".into(),
        ));
    }
    let members = static_members(endpoints);
    raft.initialize(BTreeMap::from([(first_id, members[&first_id].clone())]))
        .await
        .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
    wait_for_leader(raft, first_id).await?;
    for (node_id, _) in endpoints.iter().filter(|(node_id, _)| *node_id != first_id) {
        raft.add_learner(*node_id, members[node_id].clone(), true)
            .await
            .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
    }
    raft.change_membership(voters(endpoints), false)
        .await
        .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
    Ok(())
}

pub async fn wait_for_leader(
    raft: &AuthorityRaft,
    expected: u64,
) -> Result<(), AuthorityRuntimeError> {
    let mut metrics = raft.metrics();
    tokio::time::timeout(Duration::from_secs(5), async move {
        loop {
            if metrics.borrow().current_leader == Some(expected) {
                return;
            }
            metrics
                .changed()
                .await
                .expect("raft metrics sender must remain alive");
        }
    })
    .await
    .map_err(|_| AuthorityRuntimeError::OpenRaft("leader election timeout".into()))?;
    Ok(())
}

/// Wait for any leader among `eligible`.  This is a test/harness observation
/// only; client writes still rely on OpenRaft's own current-leader handling.
pub async fn wait_for_any_leader(
    rafts: &[&AuthorityRaft],
    eligible: &BTreeSet<u64>,
) -> Result<u64, AuthorityRuntimeError> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            for raft in rafts {
                if let Some(leader) = raft.metrics().borrow().current_leader
                    && eligible.contains(&leader)
                {
                    return leader;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| AuthorityRuntimeError::OpenRaft("leader election timeout".into()))
}

#[derive(Debug)]
pub enum AuthorityRuntimeError {
    Storage(std::io::Error),
    CorruptStore(serde_json::Error),
    InconsistentStore(String),
    IdentityConflict(String),
    OpenRaft(String),
}
impl Display for AuthorityRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AuthorityRuntimeError {}

fn is_lifecycle_group(raft: &AuthorityRaft) -> bool {
    ["trincaro-d1f1-", "trincaro-d1g1-", "trincaro-d2v1-"]
        .iter()
        .any(|prefix| raft.config().cluster_name.starts_with(prefix))
}

pub async fn submit_grant(
    raft: &AuthorityRaft,
    command: AuthorityCommand,
) -> Result<AuthorityApplyResult, AuthorityRuntimeError> {
    if is_lifecycle_group(raft) {
        return Err(AuthorityRuntimeError::IdentityConflict(
            "lifecycle administration requires the node boundary".into(),
        ));
    }
    let response: ClientWriteResponse<AuthorityRaftTypes> = raft
        .client_write(ReplicatedCommand::GrantAuthority(command))
        .await
        .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
    match response.data {
        ReplicatedApplyResult::Authority(result) => Ok(result),
        _ => Err(AuthorityRuntimeError::OpenRaft(
            "authority command returned wrong apply result".into(),
        )),
    }
}

/// A confirmed result means OpenRaft has committed and applied the ordered
/// command and the store apply callback has durably persisted its complete
/// machine image. A connection/leader error remains ambiguous to the caller;
/// callers retain request and binding then use `reconcile_effect`.
pub async fn submit_guarded_effect(
    raft: &AuthorityRaft,
    command: GuardedEffectCommand,
) -> Result<GuardedEffectApplyResult, AuthorityRuntimeError> {
    if is_lifecycle_group(raft) {
        return Ok(GuardedEffectApplyResult::RejectedContext);
    }
    let response: ClientWriteResponse<AuthorityRaftTypes> = raft
        .client_write(ReplicatedCommand::GuardedEffect(command))
        .await
        .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
    match response.data {
        ReplicatedApplyResult::GuardedEffect(result) => Ok(result),
        _ => Err(AuthorityRuntimeError::OpenRaft(
            "guarded effect command returned wrong apply result".into(),
        )),
    }
}

pub async fn install_fence(
    raft: &AuthorityRaft,
    command: FenceCommand,
) -> Result<ReplicatedApplyResult, AuthorityRuntimeError> {
    if is_lifecycle_group(raft) {
        return Err(AuthorityRuntimeError::IdentityConflict(
            "lifecycle administration requires the node boundary".into(),
        ));
    }
    let response: ClientWriteResponse<AuthorityRaftTypes> = raft
        .client_write(ReplicatedCommand::InstallFence(command))
        .await
        .map_err(|error| AuthorityRuntimeError::OpenRaft(error.to_string()))?;
    match response.data {
        result @ ReplicatedApplyResult::FenceInstalled { .. }
        | result @ ReplicatedApplyResult::FenceRejectedStale { .. }
        | result
        @ ReplicatedApplyResult::GuardedEffect(GuardedEffectApplyResult::RejectedContext) => {
            Ok(result)
        }
        _ => Err(AuthorityRuntimeError::OpenRaft(
            "fence command returned wrong apply result".into(),
        )),
    }
}

/// Reads retained history only after OpenRaft confirms this node is leader and
/// its machine has applied the leader's linearizable read barrier. A follower
/// therefore never converts its stale absence into a definitive not-found.
pub async fn reconcile_effect(
    raft: &AuthorityRaft,
    store: &AuthorityStore,
    reference: &EffectReconciliationReference,
) -> EffectReconciliation {
    reconcile_effect_after_barrier(raft, store, reference)
        .await
        .unwrap_or(EffectReconciliation::ReconciliationUnavailable)
}

type ReadBarrierError = RaftError<u64, openraft::error::CheckIsLeaderError<u64, BasicNode>>;

async fn authority_read_barrier(
    raft: &AuthorityRaft,
) -> Result<Option<LogId<u64>>, Box<ReadBarrierError>> {
    #[cfg(test)]
    return read_barrier_trace::barrier(raft).await;
    #[cfg(not(test))]
    return raft.ensure_linearizable().await.map_err(Box::new);
}

async fn reconcile_effect_after_barrier(
    raft: &AuthorityRaft,
    store: &AuthorityStore,
    reference: &EffectReconciliationReference,
) -> Result<EffectReconciliation, Box<ReadBarrierError>> {
    authority_read_barrier(raft).await?;
    Ok(store.reconcile_effect_unchecked(reference))
}

pub fn static_members(endpoints: &[(u64, String)]) -> BTreeMap<u64, BasicNode> {
    endpoints
        .iter()
        .map(|(id, endpoint)| (*id, BasicNode::new(endpoint)))
        .collect()
}

pub fn voters(endpoints: &[(u64, String)]) -> BTreeSet<u64> {
    endpoints.iter().map(|(id, _)| *id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority_decision::tests::qualify_fixture;
    mod transfer;
    use crate::history_conformance::{
        Checker as HistoryChecker, Effect as HistoryEffect, Guard as HistoryGuard,
        Invocation as HistoryInvocation, Operation as HistoryOperation, Outcome as HistoryOutcome,
        StateObservation as HistoryStateObservation, Verdict as HistoryVerdict,
    };
    use crate::test_child::{TestChild, publish_ready};
    use std::process::Command;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    static PROCESS_HARNESS_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    const LOOPBACK_EPHEMERAL: &str = "127.0.0.1:0";

    fn process_harness_lock() -> &'static tokio::sync::Mutex<()> {
        PROCESS_HARNESS_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn directory() -> PathBuf {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("trincaro-d1b-{}-{sequence}", std::process::id()))
    }

    fn identity(id: u64) -> RaftNodeIdentity {
        RaftNodeIdentity {
            stable_node_identity: format!("node-{id}"),
            node_incarnation: format!("test-{id}"),
            raft_node_id: id,
        }
    }

    fn grant(holder: &str, expected_epoch: u64) -> AuthorityCommand {
        AuthorityCommand {
            resource_group: D1B_RESOURCE_GROUP.into(),
            configuration: D1B_CONFIGURATION.into(),
            resource: "resource-1".into(),
            holder: holder.into(),
            expected_epoch,
            guard_contract_version: D1B_GUARD_CONTRACT_VERSION.into(),
        }
    }

    fn fence(token: u64) -> FenceCommand {
        FenceCommand {
            resource_group: D1B_RESOURCE_GROUP.into(),
            configuration: D1B_CONFIGURATION.into(),
            resource: "resource-1".into(),
            fence: token,
        }
    }

    fn effect(request: &str, binding: &[u8], guard: ReplicatedGuard) -> GuardedEffectCommand {
        GuardedEffectCommand {
            resource_group: D1B_RESOURCE_GROUP.into(),
            configuration: D1B_CONFIGURATION.into(),
            guard_contract_version: D1B_GUARD_CONTRACT_VERSION.into(),
            request_scope: "consumer-a".into(),
            request_id: request.into(),
            binding: binding.to_vec(),
            effect_spec: "increment-spec@1".into(),
            candidate: "candidate-1".into(),
            resource: "resource-1".into(),
            operation: "increment-i64-v1".into(),
            delta: 1,
            guard,
            expected_value: None,
            at_commit_contract_version: "d1c-at-commit-v0".into(),
        }
    }

    fn reference(request: &str, binding: &[u8]) -> EffectReconciliationReference {
        EffectReconciliationReference {
            request_scope: "consumer-a".into(),
            request_id: request.into(),
            binding: binding.to_vec(),
            resource: "resource-1".into(),
            operation: "increment-i64-v1".into(),
        }
    }

    fn history_guard(guard: &ReplicatedGuard) -> HistoryGuard {
        match guard {
            ReplicatedGuard::NoAuthority => HistoryGuard::None,
            ReplicatedGuard::CurrentAuthority { holder, epoch } => HistoryGuard::Authority {
                holder: holder.clone(),
                epoch: *epoch,
            },
            ReplicatedGuard::MonotonicFence { token } => HistoryGuard::Fence { token: *token },
            ReplicatedGuard::LeaseUnsupported | ReplicatedGuard::ConsumerDefinedUnsupported => {
                HistoryGuard::Unsupported
            }
        }
    }

    fn history_effect(command: &GuardedEffectCommand) -> HistoryOperation {
        HistoryOperation::Effect(HistoryEffect {
            scope: command.request_scope.clone(),
            request_id: command.request_id.clone(),
            binding: command.binding.clone(),
            delta: command.delta,
            guard: history_guard(&command.guard),
            expected_value: command.expected_value,
        })
    }

    fn history_record(
        id: &str,
        invoke: u64,
        complete: Option<u64>,
        operation: HistoryOperation,
        observed: HistoryOutcome,
    ) -> HistoryInvocation {
        HistoryInvocation {
            id: id.into(),
            invoke,
            complete,
            operation,
            observed,
        }
    }

    fn assert_history_passes(history: &[HistoryInvocation], expected: HistoryStateObservation) {
        match HistoryChecker::default().check(history, Some(&expected)) {
            HistoryVerdict::Pass { ref linearization } => {
                read_barrier_trace::event(
                    "history_pass",
                    format_args!("operations={} order={linearization:?}", history.len()),
                );
            }
            other => panic!("independent D1d3 history checker rejected trace: {other:?}"),
        }
    }

    fn history_effect_outcome(result: &GuardedEffectApplyResult) -> HistoryOutcome {
        match result {
            GuardedEffectApplyResult::Committed(_) => HistoryOutcome::EffectCommitted,
            GuardedEffectApplyResult::HistoricalReceipt(_) => HistoryOutcome::EffectHistorical,
            GuardedEffectApplyResult::RejectedBindingConflict => {
                HistoryOutcome::EffectRejectedBindingConflict
            }
            GuardedEffectApplyResult::RejectedAuthority => HistoryOutcome::EffectRejectedAuthority,
            GuardedEffectApplyResult::RejectedFence => HistoryOutcome::EffectRejectedFence,
            GuardedEffectApplyResult::RejectedAtCommit => HistoryOutcome::EffectRejectedAtCommit,
            GuardedEffectApplyResult::RejectedCapacity => HistoryOutcome::EffectRejectedCapacity,
            GuardedEffectApplyResult::UnsupportedGuardContract => HistoryOutcome::EffectUnsupported,
            GuardedEffectApplyResult::RejectedContext => {
                panic!("D1d3 scenario used an invalid command context")
            }
        }
    }

    fn history_grant_outcome(result: &AuthorityApplyResult) -> HistoryOutcome {
        match result {
            AuthorityApplyResult::Granted { epoch, holder, .. } => HistoryOutcome::GrantCommitted {
                epoch: *epoch,
                holder: holder.clone(),
            },
            AuthorityApplyResult::RejectedExpectedEpoch { current_epoch, .. } => {
                HistoryOutcome::GrantRejectedExpectedEpoch {
                    current_epoch: *current_epoch,
                }
            }
            _ => panic!("D1d3 scenario used an invalid authority context"),
        }
    }

    fn history_fence_outcome(result: &ReplicatedApplyResult) -> HistoryOutcome {
        match result {
            ReplicatedApplyResult::FenceInstalled { highest, .. } => {
                HistoryOutcome::FenceInstalled { highest: *highest }
            }
            ReplicatedApplyResult::FenceRejectedStale { highest, .. } => {
                HistoryOutcome::FenceRejectedStale { highest: *highest }
            }
            _ => panic!("D1d3 scenario used an invalid fence context"),
        }
    }

    async fn wait_for_authority(node: &AuthorityNode, epoch: u64, holder: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if node
                    .store
                    .authority("resource-1")
                    .is_some_and(|record| record.epoch == epoch && record.holder == holder)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("replica applies authority state");
    }

    async fn wait_for_value(node: &AuthorityNode, value: i64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if node.store.protected_value("resource-1") == Some(value) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "replica applies protected value {value}; observed {:?}",
                node.store.protected_value("resource-1")
            )
        });
    }

    async fn start_cluster(directory: &Path) -> (Vec<AuthorityNode>, [String; 3]) {
        start_cluster_with_elections(directory, true).await
    }

    async fn start_cluster_with_elections(
        directory: &Path,
        automatic_failover: bool,
    ) -> (Vec<AuthorityNode>, [String; 3]) {
        let mut nodes = Vec::new();
        for id in 1..=3 {
            let path = directory.join(format!("node-{id}.json"));
            nodes.push(
                AuthorityNode::start_inner(
                    identity(id),
                    LOOPBACK_EPHEMERAL.into(),
                    path.clone(),
                    None,
                    false,
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("start voter {id} on {LOOPBACK_EPHEMERAL}, store {path:?}: {error}")
                }),
            );
        }
        let endpoints = std::array::from_fn(|index| nodes[index].endpoint.clone());
        bootstrap_static_group(&nodes)
            .await
            .expect("static bootstrap");
        if automatic_failover {
            for node in &nodes {
                node.raft.runtime_config().elect(true);
            }
        }
        (nodes, endpoints)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn decision_configuration_survives_quorum_failover_remote_snapshot_and_restart() {
        let directory = directory();
        std::fs::create_dir_all(&directory).unwrap();
        let mut nodes = Vec::new();
        let mut evidence_paths = Vec::new();
        for id in 1..=3 {
            let evidence_path = directory.join(format!("evidence-{id}.redb"));
            let bundle = qualify_fixture(&evidence_path, "holder-b");
            let node = AuthorityNode::start_configured(
                identity(id),
                "127.0.0.1:0".into(),
                directory.join(format!("node-{id}.json")),
                &bundle,
            )
            .await
            .unwrap();
            if id != 1 {
                node.raft.runtime_config().elect(false);
            }
            assert_eq!(
                node.store.decision_fingerprint(),
                Some(bundle.record().fingerprint())
            );
            nodes.push(node);
            evidence_paths.push(evidence_path);
        }
        let expected = nodes[0].store.decision_fingerprint().unwrap();
        assert!(
            nodes
                .iter()
                .all(|node| node.store.decision_fingerprint() == Some(expected))
        );
        assert!(
            bootstrap_static_group_from_leader(
                &nodes[0].raft,
                1,
                &[(1, nodes[0].endpoint.clone())]
            )
            .await
            .is_err()
        );
        bootstrap_static_group(&nodes).await.unwrap();
        let lead = 1;
        let first = &nodes[0];
        submit_grant(&first.raft, grant("incumbent", 0))
            .await
            .unwrap();
        install_fence(&first.raft, fence(7)).await.unwrap();
        let command = effect(
            "configured-r1",
            b"configured-binding",
            ReplicatedGuard::NoAuthority,
        );
        assert!(matches!(
            submit_guarded_effect(&first.raft, command.clone())
                .await
                .unwrap(),
            GuardedEffectApplyResult::Committed(_)
        ));
        for node in &nodes {
            wait_for_value(node, 1).await;
        }
        let old_leader = nodes.remove(0);
        let old_path = directory.join(format!("node-{lead}.json"));
        let old_endpoint = old_leader.endpoint.clone();
        let lagged_at = old_leader.store.applied_log_id().unwrap();
        old_leader.shutdown().await;
        for path in evidence_paths {
            std::fs::remove_file(path).unwrap();
        }
        let invalid = old_path.with_extension("invalid.json");
        let mut image: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&old_path).unwrap()).unwrap();
        image["machine"]
            .as_object_mut()
            .unwrap()
            .remove("decision_configuration");
        std::fs::write(&invalid, serde_json::to_vec(&image).unwrap()).unwrap();
        assert!(
            AuthorityNode::start(identity(lead), old_endpoint.clone(), invalid)
                .await
                .is_err()
        );

        let leader = &nodes[0];
        leader.raft.runtime_config().elect(true);
        wait_for_leader(&leader.raft, 2)
            .await
            .expect("healthy majority elects voter 2");
        assert!(matches!(
            submit_grant(&leader.raft, grant("after-failover", 1))
                .await
                .unwrap(),
            AuthorityApplyResult::Granted { epoch: 2, .. }
        ));
        let historical = reference("configured-r1", b"configured-binding");
        let recovered_receipt = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let result = reconcile_effect(&leader.raft, &leader.store, &historical).await;
                if result != EffectReconciliation::ReconciliationUnavailable {
                    break result;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("healthy quorum confirms configured history after election");
        assert!(matches!(
            recovered_receipt,
            EffectReconciliation::HistoricalCommittedReceipt(_)
        ));

        leader.raft.trigger().snapshot().await.unwrap();
        let snapshot_log = tokio::time::timeout(Duration::from_secs(5), async {
            let mut metrics = leader.raft.metrics();
            loop {
                if let Some(log) = metrics
                    .borrow()
                    .snapshot
                    .filter(|log| log.index > lagged_at.index)
                {
                    return log;
                }
                metrics.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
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
        let incompatible = qualify_fixture(&directory.join("alternate.redb"), "holder-a");
        assert_ne!(incompatible.record().fingerprint(), expected);
        assert!(
            AuthorityNode::start_configured(
                identity(lead),
                old_endpoint.clone(),
                old_path.clone(),
                &incompatible
            )
            .await
            .is_err()
        );
        // A separately bound receiver lets the real InstallSnapshot path
        // run without racing the automatic stream to the member's address.
        // Checkpoint D separately exercises automatic catch-up and suffix replay.
        let recovered =
            AuthorityNode::start(identity(lead), "127.0.0.1:0".into(), old_path.clone())
                .await
                .unwrap();
        recovered.raft.runtime_config().elect(false);
        send_snapshot_over_real_tcp(leader, &recovered.endpoint).await;
        wait_for_authority(&recovered, 2, "after-failover").await;
        assert!(recovered.store.snapshot_installation_count() > 0);
        assert_eq!(recovered.store.decision_fingerprint(), Some(expected));
        assert_eq!(recovered.store.highest_fence("resource-1"), Some(7));
        assert!(matches!(
            recovered
                .store
                .reconcile_effect_unchecked(&reference("configured-r1", b"configured-binding")),
            EffectReconciliation::HistoricalCommittedReceipt(_)
        ));
        recovered.shutdown().await;
        assert_eq!(
            AuthorityStore::open(&old_path)
                .unwrap()
                .decision_fingerprint(),
            Some(expected)
        );
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn decision_formation_rejects_mismatched_voter_and_legacy_upgrade() {
        let directory = directory();
        std::fs::create_dir_all(&directory).unwrap();
        let first = qualify_fixture(&directory.join("first.redb"), "holder-a");
        let second = qualify_fixture(&directory.join("second.redb"), "holder-b");
        let mut nodes = Vec::new();
        for id in 1..=3 {
            let bundle = if id == 3 { &second } else { &first };
            nodes.push(
                AuthorityNode::start_configured(
                    identity(id),
                    "127.0.0.1:0".into(),
                    directory.join(format!("{id}.json")),
                    bundle,
                )
                .await
                .unwrap(),
            );
        }
        assert!(bootstrap_static_group(&nodes).await.is_err());
        let mut wrong_peer = TcpNetwork {
            target: nodes[2].endpoint.clone(),
            decision_identity: Some(first.record().fingerprint()),
        };
        assert!(
            wrong_peer
                .vote(
                    VoteRequest {
                        vote: Vote::new(1, 1),
                        last_log_id: None,
                    },
                    RPCOption::new(D1D1_PEER_HANDLER_TIMEOUT)
                )
                .await
                .is_err()
        );
        let adapter = (*nodes[2].store).clone();
        assert_eq!(
            openraft::storage::RaftLogStorage::read_vote(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0
            )
            .await
            .unwrap(),
            None
        );
        drop(adapter);
        assert!(
            nodes
                .iter()
                .all(|node| node.store.applied_log_id().is_none())
        );
        for node in nodes {
            node.shutdown().await;
        }
        let legacy = directory.join("legacy.json");
        AuthorityStore::open(&legacy)
            .unwrap()
            .initialize_node(&identity(1), LEGACY_CLUSTER, None)
            .unwrap();
        assert!(
            AuthorityNode::start_configured(
                identity(1),
                "127.0.0.1:0".into(),
                legacy.clone(),
                &first
            )
            .await
            .is_err()
        );
        assert_eq!(
            AuthorityStore::open(&legacy)
                .unwrap()
                .decision_fingerprint(),
            None
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn decision_configuration_snapshot_mismatch_and_ambiguous_restart_fail_closed() {
        use crate::consumer_protocol::{
            ConsumerAuthorizationPolicy, ConsumerIdentity, ConsumerScope, DecisionAccess,
            TrustedCallerContext,
        };
        use trincaro_state_kernel::ResourceId;

        let directory = directory();
        std::fs::create_dir_all(&directory).unwrap();
        let expected = qualify_fixture(&directory.join("evidence.redb"), "holder-b");
        let path = directory.join("authority.json");
        let store = AuthorityStore::open(&path).unwrap();
        let name = cluster_identity(Some(expected.record().fingerprint()));
        store
            .initialize_node(&identity(1), &name, Some(&expected))
            .unwrap();
        let mut policy = ConsumerAuthorizationPolicy::default();
        assert!(
            policy.configure_decision_grant(expected.record().configuration().proposer.clone())
        );
        let caller = TrustedCallerContext::from_verified_transport(ConsumerIdentity(
            "reference-proposer".into(),
        ))
        .unwrap();
        let scope = ConsumerScope {
            domain: "reference".into(),
            namespace: "internal-control".into(),
        };
        let resource = ResourceId("resource-1".into());
        assert!(
            store
                .authorize_decision(&policy, &caller, &scope, &resource, DecisionAccess::Submit)
                .is_some()
        );
        let mut adapter = store.clone();
        let mut snapshot = RaftSnapshotBuilder::build_snapshot(&mut adapter)
            .await
            .unwrap();
        let mut decoded: PersistedSnapshot =
            serde_json::from_slice(snapshot.snapshot.bytes()).unwrap();
        assert_eq!(
            decoded.machine.decision_configuration.as_ref(),
            Some(expected.record())
        );
        let legacy = AuthorityStore::open(directory.join("legacy.json")).unwrap();
        assert!(
            openraft::storage::RaftStateMachine::install_snapshot(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(legacy.clone()).1,
                &snapshot.meta,
                snapshot.snapshot
            )
            .await
            .is_err()
        );
        let other = qualify_fixture(&directory.join("other.redb"), "holder-a");
        decoded.machine.decision_configuration = Some(other.record().clone());
        snapshot.snapshot =
            Box::new(BoundedSnapshot::from_bytes(serde_json::to_vec(&decoded).unwrap()).unwrap());
        assert!(
            openraft::storage::RaftStateMachine::install_snapshot(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).1,
                &snapshot.meta,
                snapshot.snapshot
            )
            .await
            .is_err()
        );
        assert_eq!(
            store.decision_configuration().as_ref(),
            Some(expected.record())
        );
        store.inject_persistence_fault(PersistenceFault::AfterRename);
        assert!(
            RaftSnapshotBuilder::build_snapshot(&mut adapter)
                .await
                .is_err()
        );
        assert!(store.is_quarantined());
        assert_eq!(store.decision_configuration(), None);
        assert!(
            store
                .authorize_decision(&policy, &caller, &scope, &resource, DecisionAccess::Submit)
                .is_none()
        );
        assert!(
            store
                .initialize_node(&identity(1), &name, Some(&expected))
                .is_err()
        );
        drop(adapter);
        drop(store);
        let recovered = AuthorityStore::open(&path).unwrap();
        assert_eq!(
            recovered.decision_configuration().as_ref(),
            Some(expected.record())
        );
        recovered
            .initialize_node(&identity(1), &name, Some(&expected))
            .expect("matching bootstrap expectation permits restart");
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for field in ["version", "fingerprint", "configuration"] {
            let mut corrupted = raw.clone();
            corrupted["machine"]["decision_configuration"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            let path = directory.join(format!("missing-{field}.json"));
            std::fs::write(&path, serde_json::to_vec(&corrupted).unwrap()).unwrap();
            assert!(AuthorityStore::open(&path).is_err());
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Exercises the exact OpenRaft `InstallSnapshotRequest` transport path
    /// against a real peer listener. The production replication worker uses
    /// the same `TcpNetwork::install_snapshot` method; this focused helper
    /// makes the transfer boundary observable without copying store state.
    async fn send_snapshot_over_real_tcp(leader: &AuthorityNode, target: &str) {
        let (vote, meta, bytes) = remote_snapshot_parts(leader).await;
        let mut network = TcpNetwork {
            target: target.to_owned(),
            decision_identity: leader.store.decision_fingerprint(),
        };
        for (offset, chunk) in bytes
            .chunks(D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize)
            .enumerate()
        {
            let offset = (offset * D1D1_MAX_SNAPSHOT_CHUNK_BYTES as usize) as u64;
            let done = offset as usize + chunk.len() == bytes.len();
            let response = network
                .install_snapshot(
                    InstallSnapshotRequest {
                        vote,
                        meta: meta.clone(),
                        offset,
                        data: chunk.to_vec(),
                        done,
                    },
                    RPCOption::new(D1D1_PEER_HANDLER_TIMEOUT),
                )
                .await
                .expect("remote snapshot chunk accepted");
            assert!(
                response.vote >= vote,
                "peer must not accept an obsolete vote"
            );
        }
    }

    async fn remote_snapshot_parts(
        leader: &AuthorityNode,
    ) -> (Vote<u64>, SnapshotMeta<u64, BasicNode>, Vec<u8>) {
        let snapshot = leader
            .raft
            .get_snapshot()
            .await
            .expect("get leader snapshot")
            .expect("leader retained snapshot");
        let vote = leader.raft.metrics().borrow().vote;
        let meta = snapshot.meta;
        let bytes = snapshot.snapshot.bytes().to_vec();
        assert!(bytes.len() <= D1D1_MAX_SNAPSHOT_BYTES);
        (vote, meta, bytes)
    }

    /// Independent, bounded D1a grant oracle.  It deliberately does not call
    /// `apply_to_state_machine`; it only captures expected-epoch transition
    /// semantics for an already observed committed command order.
    fn oracle_apply(epoch: u64, holder: &str, command: &AuthorityCommand) -> (u64, String, bool) {
        if command.expected_epoch == epoch {
            (epoch + 1, command.holder.clone(), true)
        } else {
            (epoch, holder.to_owned(), false)
        }
    }

    #[derive(Default)]
    struct EffectOracle {
        value: i64,
        holder: String,
        epoch: u64,
        highest_fence: u64,
        retained: BTreeMap<String, Vec<u8>>,
    }

    /// Independent bounded D1c oracle: it does not call the production apply
    /// transition and deliberately models only externally observable outcomes.
    fn oracle_effect(oracle: &mut EffectOracle, command: &GuardedEffectCommand) -> &'static str {
        let key = request_key(&command.request_scope, &command.request_id);
        if let Some(binding) = oracle.retained.get(&key) {
            return if binding == &command.binding {
                "historical"
            } else {
                "conflict"
            };
        }
        if oracle.retained.len() >= D1C_REQUEST_CAPACITY {
            return "capacity";
        }
        match &command.guard {
            ReplicatedGuard::CurrentAuthority { holder, epoch }
                if holder != &oracle.holder || *epoch != oracle.epoch =>
            {
                return "authority";
            }
            ReplicatedGuard::MonotonicFence { token } if *token < oracle.highest_fence => {
                return "fence";
            }
            ReplicatedGuard::LeaseUnsupported | ReplicatedGuard::ConsumerDefinedUnsupported => {
                return "unsupported";
            }
            _ => {}
        }
        if command
            .expected_value
            .is_some_and(|expected| expected != oracle.value)
        {
            return "at-commit";
        }
        oracle.value += command.delta;
        oracle.retained.insert(key, command.binding.clone());
        "committed"
    }

    // This control protocol is compiled only into the unit-test binary. It is
    // a local process harness, not a production cluster API; Raft replication
    // itself still uses the production TCP adapter above.
    #[derive(Debug, Serialize, Deserialize)]
    enum ProcessControl {
        Status,
        Bootstrap {
            endpoints: Vec<(u64, String)>,
        },
        BootstrapLoseResponse {
            endpoints: Vec<(u64, String)>,
        },
        BootstrapConfigured {
            endpoints: Vec<(u64, String)>,
            fingerprints: Vec<[u8; 32]>,
        },
        BootstrapLifecycle {
            endpoints: Vec<(u64, String)>,
            identities: Vec<String>,
        },
        BootstrapSecure,
        D2Generation(u64),
        D2Bind(u64),
        D2Active,
        D2Topology(Option<usize>),
        D2Pull(u64),
        D2PullWrongScope(u64, bool),
        D2PullFixture(u64, bool),
        D2ImportSlot(u64, u64),
        D2StaleHelperFixture(Box<d2_process::TestObservationRecord>),
        D2PullEnabled(bool),
        D2TopologyPaused(bool),
        D2IsolateRaftSource(u64),
        D2HoldAppendResponse(bool),
        D2ObserveExpiryDuringLifecycle {
            action: Box<lifecycle::Action>,
            floor: (u64, u64, u64),
        },
        D2ArmAmbiguousPersistence,
        D2Quarantined,
        D2HoldProbeFrom(u64),
        D2RunProbe,
        D2ProbeDelay(u64, u64),
        D2HelperDelay(u64),
        D2ProbeMeasured {
            profile: usize,
            round: usize,
            late_ms: u64,
            pressure_target: Option<u64>,
            pressure_action: Option<Box<lifecycle::Action>>,
        },
        D2HoldControl(bool),
        D2BadChallenge,
        D2Notice,
        D2TopologyWire(u64, u64, crate::peer_lifecycle::topology::Message),
        D2RunTopology,
        D2SendSample,
        D2HoldSample,
        D2SampleEntered,
        D2ReleaseSample,
        D2SampleRejected,
        D2StartHeldPublication {
            target: u64,
            mode: u8,
        },
        D2PublicationEntered,
        D2SkipTopologySequence(u64),
        D2PeriodicPhase(u64, u64),
        D2RouteError,
        D2CredentialError,
        D2ControlGateEntered,
        D2StartHeldHello(u64),
        D2StartHeldPull(u64),
        D2JoinHeldPull,
        D2JoinHeldHello,
        D2ReleasePublication,
        D2SnapshotPurge(u64),
        D2SnapshotGate(bool),
        D2SnapshotEntered,
        D2RecoveryMarkers,
        D2Approve {
            target: Option<u64>,
            revision: u64,
            suppress: bool,
        },
        D2Reconcile(d2::Command),
        D2ReconcileWithWitness(d2::Command, Option<u64>),
        D2Replay,
        D2ReplayCommitted(d2::Command),
        D2PrepareLocal,
        D2PrepareRemote {
            target: u64,
            slot: usize,
        },
        D2SubmitPrepared(usize),
        D2ArmFollower {
            id: String,
            phase: AdmissionCrashPhase,
            command: d2::Command,
        },
        D2Arm {
            id: String,
            phase: AdmissionCrashPhase,
        },

        Lifecycle {
            action: Box<lifecycle::Action>,
            suppress: Option<String>,
        },
        LifecycleStatus,
        ReconcileLifecycle(Box<(lifecycle::RequestKey, lifecycle::Intent)>),
        ArmRetirementCrash {
            arm_id: String,
            action: Box<lifecycle::Action>,
            phase: TransferCrashPhase,
        },
        ProbeRetirementVote(VoteRequest<u64>),
        EnableElection,
        Grant(AuthorityCommand),
        GuardedEffect(GuardedEffectCommand),
        GuardedEffectLoseResponse(GuardedEffectCommand),
        Transfer {
            binding: Box<AuthorityTransferBindingV1>,
            lose_response: bool,
        },
        ReconcileTransfer(Box<AuthorityTransferBindingV1>),
        ArmTransferCrash {
            arm_id: String,
            binding: Box<AuthorityTransferBindingV1>,
            phase: TransferCrashPhase,
        },
        ArmCrashAfterDurableReplacement {
            arm_id: String,
            command: AuthorityCommand,
        },
        ArmCrashAfterStateMachinePersist,
        Reconcile(EffectReconciliationReference),
        Shutdown,
    }

    impl ProcessControl {
        fn kind(&self) -> &'static str {
            match self {
                Self::Status => "Status",
                Self::Bootstrap { .. } => "Bootstrap",
                Self::BootstrapLoseResponse { .. } => "BootstrapLoseResponse",
                Self::BootstrapConfigured { .. } => "BootstrapConfigured",
                Self::BootstrapLifecycle { .. } => "BootstrapLifecycle",
                Self::BootstrapSecure => "BootstrapSecure",
                Self::D2Generation(_) => "D2Generation",
                Self::D2Bind(_) => "D2Bind",
                Self::D2Active => "D2Active",
                Self::D2Topology(_) => "D2Topology",
                Self::D2Pull(_) => "D2Pull",
                Self::D2PullWrongScope(..) => "D2PullWrongScope",
                Self::D2PullFixture(..) => "D2PullFixture",
                Self::D2ImportSlot(..) => "D2ImportSlot",
                Self::D2StaleHelperFixture(_) => "D2StaleHelperFixture",
                Self::D2PullEnabled(_) => "D2PullEnabled",
                Self::D2TopologyPaused(_) => "D2TopologyPaused",
                Self::D2IsolateRaftSource(_) => "D2IsolateRaftSource",
                Self::D2HoldAppendResponse(_) => "D2HoldAppendResponse",
                Self::D2ObserveExpiryDuringLifecycle { .. } => "D2ObserveExpiryDuringLifecycle",
                Self::D2ArmAmbiguousPersistence => "D2ArmAmbiguousPersistence",
                Self::D2Quarantined => "D2Quarantined",
                Self::D2HoldProbeFrom(_) => "D2HoldProbeFrom",
                Self::D2RunProbe => "D2RunProbe",
                Self::D2ProbeDelay(..) => "D2ProbeDelay",
                Self::D2HelperDelay(_) => "D2HelperDelay",
                Self::D2ProbeMeasured { .. } => "D2ProbeMeasured",
                Self::D2HoldControl(_) => "D2HoldControl",
                Self::D2BadChallenge => "D2BadChallenge",
                Self::D2Notice => "D2Notice",
                Self::D2TopologyWire(..) => "D2TopologyWire",
                Self::D2RunTopology => "D2RunTopology",
                Self::D2SendSample => "D2SendSample",
                Self::D2HoldSample => "D2HoldSample",
                Self::D2SampleEntered => "D2SampleEntered",
                Self::D2ReleaseSample => "D2ReleaseSample",
                Self::D2SampleRejected => "D2SampleRejected",
                Self::D2StartHeldPublication { .. } => "D2StartHeldPublication",
                Self::D2PublicationEntered => "D2PublicationEntered",
                Self::D2SkipTopologySequence(_) => "D2SkipTopologySequence",
                Self::D2PeriodicPhase(..) => "D2PeriodicPhase",
                Self::D2RouteError => "D2RouteError",
                Self::D2CredentialError => "D2CredentialError",
                Self::D2ControlGateEntered => "D2ControlGateEntered",
                Self::D2StartHeldHello(_) => "D2StartHeldHello",
                Self::D2StartHeldPull(_) => "D2StartHeldPull",
                Self::D2JoinHeldPull => "D2JoinHeldPull",
                Self::D2JoinHeldHello => "D2JoinHeldHello",
                Self::D2ReleasePublication => "D2ReleasePublication",
                Self::D2SnapshotPurge(_) => "D2SnapshotPurge",
                Self::D2SnapshotGate(_) => "D2SnapshotGate",
                Self::D2SnapshotEntered => "D2SnapshotEntered",
                Self::D2RecoveryMarkers => "D2RecoveryMarkers",
                Self::D2Approve { .. } => "D2Approve",
                Self::D2Reconcile(_) => "D2Reconcile",
                Self::D2ReconcileWithWitness(..) => "D2ReconcileWithWitness",
                Self::D2Replay => "D2Replay",
                Self::D2ReplayCommitted(_) => "D2ReplayCommitted",
                Self::D2PrepareLocal => "D2PrepareLocal",
                Self::D2PrepareRemote { .. } => "D2PrepareRemote",
                Self::D2SubmitPrepared(_) => "D2SubmitPrepared",
                Self::D2ArmFollower { .. } => "D2ArmFollower",
                Self::D2Arm { .. } => "D2Arm",
                Self::Lifecycle { .. } => "Lifecycle",
                Self::LifecycleStatus => "LifecycleStatus",
                Self::ReconcileLifecycle(_) => "ReconcileLifecycle",
                Self::ArmRetirementCrash { .. } => "ArmRetirementCrash",
                Self::ProbeRetirementVote(_) => "ProbeRetirementVote",
                Self::EnableElection => "EnableElection",
                Self::Grant(_) => "Grant",
                Self::GuardedEffect(_) => "GuardedEffect",
                Self::GuardedEffectLoseResponse(_) => "GuardedEffectLoseResponse",
                Self::Transfer { .. } => "Transfer",
                Self::ReconcileTransfer(_) => "ReconcileTransfer",
                Self::ArmTransferCrash { .. } => "ArmTransferCrash",
                Self::ArmCrashAfterDurableReplacement { .. } => "ArmCrashAfterDurableReplacement",
                Self::ArmCrashAfterStateMachinePersist => "ArmCrashAfterStateMachinePersist",
                Self::Reconcile(_) => "Reconcile",
                Self::Shutdown => "Shutdown",
            }
        }
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum ProcessControlReply {
        D2Generation(Option<u64>),
        D2Flag(bool),
        D2Topology(Option<d2_process::Snapshot>),
        D2ImportSlot(Option<d2_process::ImportSlot>),
        D2Approval(Option<(d2::Command, Option<d2::ApplyResult>)>),
        D2Reconciled(d2::ReadResult),
        D2Applied(Option<d2::ApplyResult>),
        Status {
            leader: Option<u64>,
            authority: Option<AuthorityRecord>,
            resource: Option<i64>,
        },
        Apply(Result<AuthorityApplyResult, String>),
        Effect(Result<GuardedEffectApplyResult, String>),
        Reconciled(EffectReconciliation),
        Transferred(Result<AuthorityTransferResult, String>),
        TransferReconciled(TransferReconciliation),
        Lifecycle(Result<(Option<LogId<u64>>, lifecycle::ResultKind), String>),
        RetirementVote(VoteResponse<u64>),
        LifecycleStatus(lifecycle::ResultKind),
        LifecycleReconciled(bool, lifecycle::ResultKind),
        CrashHookArmed {
            arm_id: String,
        },
        Rejected(String),
        Done,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct ProcessReady {
        pid: u32,
        node_id: u64,
        raft: String,
        control: String,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct ControlRequest {
        id: u64,
        command: ProcessControl,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct ControlResponse {
        id: u64,
        pid: u32,
        reply: ProcessControlReply,
    }

    async fn write_control(stream: &mut TcpStream, bytes: &[u8]) -> std::io::Result<()> {
        stream.write_u32(bytes.len() as u32).await?;
        stream.write_all(bytes).await?;
        stream.flush().await
    }

    async fn read_control(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let length = stream.read_u32().await? as usize;
        if length > 4 * 1024 * 1024 {
            return Err(std::io::Error::other("test control frame too large"));
        }
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await?;
        Ok(bytes)
    }

    async fn process_control(
        endpoint: &str,
        command: ProcessControl,
    ) -> std::io::Result<ProcessControlReply> {
        let id = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let kind = command.kind();
        let mut phase = "serialize request";
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            let bytes = serde_json::to_vec(&ControlRequest { id, command })?;
            phase = "connect";
            let mut stream = TcpStream::connect(endpoint).await?;
            phase = "write request";
            write_control(&mut stream, &bytes).await?;
            phase = "read response (command outcome unknown)";
            let bytes = read_control(&mut stream).await?;
            phase = "decode response";
            let response: ControlResponse = serde_json::from_slice(&bytes)?;
            phase = "correlate response";
            if response.id != id {
                return Err(std::io::Error::other(format!(
                    "child {} replied for #{}",
                    response.pid, response.id
                )));
            }
            Ok(response.reply)
        })
        .await;
        let error = match result {
            Ok(Ok(reply)) => return Ok(reply),
            Ok(Err(error)) => error,
            Err(error) => std::io::Error::new(std::io::ErrorKind::TimedOut, error),
        };
        Err(std::io::Error::new(
            error.kind(),
            format!("control {kind} #{id} at {endpoint}, {phase}: {error}"),
        ))
    }

    async fn bootstrap_process(child: &mut TestChild, endpoint: &str, request: ProcessControl) {
        let reply = process_control(endpoint, request).await;
        assert!(
            matches!(
                reply,
                Ok(ProcessControlReply::Apply(Ok(AuthorityApplyResult::Blank)))
            ),
            "bootstrap pid={}, control={endpoint}, exit={:?}, reply={reply:?}",
            child.id(),
            child.try_wait()
        );
    }

    async fn process_leader(endpoints: &[String]) -> u64 {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                for endpoint in endpoints {
                    if let Ok(ProcessControlReply::Status {
                        leader: Some(leader),
                        ..
                    }) = process_control(endpoint, ProcessControl::Status).await
                    {
                        return leader;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("process group elects leader")
    }

    async fn process_leader_excluding(endpoints: &[String], excluded: u64) -> u64 {
        let mut last_status = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                last_status.clear();
                for endpoint in endpoints {
                    let result = process_control(endpoint, ProcessControl::Status).await;
                    if let Ok(ProcessControlReply::Status {
                        leader: Some(leader),
                        ..
                    }) = result
                        && leader != excluded
                    {
                        return leader;
                    }
                    last_status.push(format!("{endpoint}: {result:?}"));
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("remaining process group elects a new leader, excluded={excluded}, last complete probes={last_status:?}"))
    }

    async fn spawn_process_node(
        id: u64,
        raft_endpoint: &str,
        storage: &Path,
    ) -> (TestChild, ProcessReady) {
        spawn_versioned_process_node(id, raft_endpoint, storage, None).await
    }

    async fn spawn_versioned_process_node(
        id: u64,
        raft_endpoint: &str,
        storage: &Path,
        bootstrap: Option<&Path>,
    ) -> (TestChild, ProcessReady) {
        spawn_provisioned_process_node(id, raft_endpoint, storage, bootstrap, None).await
    }

    async fn spawn_provisioned_process_node(
        id: u64,
        raft_endpoint: &str,
        storage: &Path,
        bootstrap: Option<&Path>,
        provision: Option<&Path>,
    ) -> (TestChild, ProcessReady) {
        spawn_profiled_process_node(
            id,
            raft_endpoint,
            storage,
            bootstrap,
            provision,
            false,
            None,
        )
        .await
    }

    async fn spawn_profiled_process_node(
        id: u64,
        raft_endpoint: &str,
        storage: &Path,
        bootstrap: Option<&Path>,
        provision: Option<&Path>,
        d2: bool,
        reserved: Option<TcpListener>,
    ) -> (TestChild, ProcessReady) {
        let mut command = Command::new(std::env::current_exe().expect("test binary path"));
        command
            .args([
                "--exact",
                "raft_authority::tests::process_node_child",
                "--nocapture",
            ])
            .env("TRINCARO_D1B_PROCESS_CHILD", "1")
            .env("TRINCARO_D1B_NODE_ID", id.to_string())
            .env("TRINCARO_D1B_RAFT_ENDPOINT", raft_endpoint)
            .env("TRINCARO_D1B_STORAGE", storage);
        if let Some(bootstrap) = bootstrap {
            command.env("TRINCARO_TEST_LIFECYCLE_EVIDENCE", bootstrap);
        }
        if let Some(path) = provision {
            command.env("TRINCARO_TEST_SECURE_PROCESS_PROVISION", path);
        }
        if d2 {
            command.env("TRINCARO_TEST_D2_PROCESS", "1");
        }
        std::fs::create_dir_all(storage.parent().unwrap()).expect("fixture directory");
        let marker = storage.with_extension(format!(
            "ready-{}",
            TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let handoff_directory = reserved.as_ref().map(|_| {
            tempfile::Builder::new()
                .prefix("trincaro-d2-")
                .tempdir_in("/tmp")
                .expect("short private listener handoff directory")
        });
        let handoff = handoff_directory.as_ref().map(|directory| {
            let path = directory.path().join("listener");
            let socket = tokio::net::UnixListener::bind(&path).unwrap();
            command.env("TRINCARO_TEST_LISTENER_HANDOFF", &path);
            socket
        });
        let mut child = TestChild::spawn(&mut command, marker);
        if let (Some(handoff), Some(reserved)) = (handoff, reserved) {
            use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
            use std::{io::IoSlice, os::fd::AsFd};
            let (channel, _) = tokio::time::timeout(Duration::from_secs(5), handoff.accept())
                .await
                .unwrap()
                .unwrap();
            let mut ancillary =
                [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut message = SendAncillaryBuffer::new(&mut ancillary);
            let descriptors = [reserved.as_fd()];
            assert!(message.push(SendAncillaryMessage::ScmRights(&descriptors)));
            assert_eq!(
                sendmsg(
                    &channel,
                    &[IoSlice::new(&[1])],
                    &mut message,
                    SendFlags::empty()
                )
                .unwrap(),
                1
            );
        }
        let ready: ProcessReady = child.ready().await;
        assert_eq!(
            (ready.pid, ready.node_id),
            (child.id(), id),
            "wrong child readiness"
        );
        if raft_endpoint != LOOPBACK_EPHEMERAL {
            assert_eq!(
                ready.raft, raft_endpoint,
                "restart uses the committed voter address"
            );
        }
        let status = process_control(&ready.control, ProcessControl::Status).await;
        assert!(
            matches!(status, Ok(ProcessControlReply::Status { .. })),
            "ready child {} control probe: {status:?}, exit={:?}",
            child.id(),
            child.try_wait()
        );
        (child, ready)
    }

    async fn start_process_cluster(
        directory: &Path,
        prefix: &str,
    ) -> (Vec<TestChild>, [String; 3], [String; 3]) {
        let mut children = Vec::new();
        let mut raft = std::array::from_fn(|_| String::new());
        let mut control = std::array::from_fn(|_| String::new());
        for index in 0..3 {
            let id = (index + 1) as u64;
            let (child, ready) = spawn_process_node(
                id,
                LOOPBACK_EPHEMERAL,
                &directory.join(format!("{prefix}-{id}.json")),
            )
            .await;
            children.push(child);
            raft[index] = ready.raft;
            control[index] = ready.control;
        }
        (children, raft, control)
    }

    async fn enable_process_elections(controls: &[String; 3]) {
        for endpoint in controls {
            let result = process_control(endpoint, ProcessControl::EnableElection).await;
            assert!(
                matches!(result, Ok(ProcessControlReply::Done)),
                "enable fixture election at {endpoint}: {result:?}"
            );
        }
    }

    fn process_members(raft: &[String; 3]) -> Vec<(u64, String)> {
        raft.iter()
            .enumerate()
            .map(|(index, address)| ((index + 1) as u64, address.clone()))
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_fixtures_own_discovered_listeners_and_reap_children() {
        let process_dir = directory();
        let memory_dir = directory();
        let ((mut children, raft, control), (nodes, memory)) = tokio::join!(
            start_process_cluster(&process_dir, "endpoint"),
            start_cluster(&memory_dir),
        );
        let addresses: BTreeSet<_> = raft.iter().chain(&control).chain(&memory).collect();
        assert_eq!(addresses.len(), 9);
        for address in addresses {
            assert_eq!(
                std::net::TcpListener::bind(address).unwrap_err().kind(),
                std::io::ErrorKind::AddrInUse,
                "running fixtures still own {address}"
            );
        }

        let error = process_control(
            &control[0],
            ProcessControl::BootstrapLoseResponse {
                endpoints: process_members(&raft),
            },
        )
        .await
        .expect_err("withheld bootstrap reply");
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::TimedOut
            ),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("read response (command outcome unknown)")
        );
        let leader = process_leader(&control).await;
        assert!(matches!(
            process_control(
                &control[leader as usize - 1],
                ProcessControl::Grant(grant("bootstrap-witness", 0))
            )
            .await,
            Ok(ProcessControlReply::Apply(Ok(
                AuthorityApplyResult::Granted { epoch: 1, .. }
            )))
        ));
        let path = process_dir.join(format!("endpoint-{leader}.json"));
        let image: PersistedRaftStore =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(
            image
                .machine
                .membership
                .membership()
                .voter_ids()
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        let witness = process_dir.join("endpoint-1.bootstrap-withheld");
        assert!(
            witness.is_file(),
            "child must reach explicit reply suppression"
        );

        // A dropped supervisor must reap the child even if it never got Shutdown.
        let aborted = children.pop().unwrap();
        let aborted_pid = aborted.id();
        drop(aborted);
        assert!(
            TcpStream::connect(&control[2]).await.is_err(),
            "child {aborted_pid} listener survived supervisor drop"
        );
        for (mut child, address) in children.into_iter().zip(&control) {
            assert!(matches!(
                process_control(address, ProcessControl::Shutdown).await,
                Ok(ProcessControlReply::Done)
            ));
            assert!(child.exit().await.success());
        }
        for node in nodes {
            node.shutdown().await;
        }
        for address in raft.iter().chain(&control).chain(&memory) {
            assert!(
                TcpStream::connect(address).await.is_err(),
                "listener still reachable at {address}"
            );
        }
        std::fs::remove_dir_all(process_dir).unwrap();
        std::fs::remove_dir_all(memory_dir).unwrap();
    }

    fn process_registration(node: &AuthorityNode) -> lifecycle::Registration {
        node.store
            .state
            .lock()
            .unwrap()
            .machine
            .lifecycle
            .as_ref()
            .expect("lifecycle fixture")
            .registration
            .clone()
    }

    mod d2_history;
    mod lifecycle_process;

    #[test]
    fn process_node_child() {
        if std::env::var_os("TRINCARO_D1B_PROCESS_CHILD").is_none() {
            return;
        }
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("child runtime")
            .block_on(async {
                let id: u64 = std::env::var("TRINCARO_D1B_NODE_ID")
                    .expect("node id")
                    .parse()
                    .expect("numeric node id");
                let raft_endpoint =
                    std::env::var("TRINCARO_D1B_RAFT_ENDPOINT").expect("raft endpoint");
                let storage =
                    PathBuf::from(std::env::var("TRINCARO_D1B_STORAGE").expect("storage path"));
                let pid = std::process::id();
                let bootstrap = std::env::var_os("TRINCARO_TEST_LIFECYCLE_EVIDENCE")
                    .map(|path| qualify_fixture(Path::new(&path), "holder-b"));
                let registration = bootstrap.as_ref().map(lifecycle::runtime_tests::registration);
                let secure = std::env::var_os("TRINCARO_TEST_SECURE_PROCESS_PROVISION");
                let retained_d2_approval = Mutex::new(None::<Arc<d2_process::ApprovedCommand>>);
                let mut prepared_d2 = [None, None];
                let snapshot_gate = PeerHeartbeatGate::default();
                let mut held_snapshot = (id == 3 && bootstrap.is_none()
                    && std::env::var_os("TRINCARO_TEST_D2E_ADMISSION_RECOVERY").is_some())
                    .then(|| snapshot_gate.hold());
                let retained_d2_application = Mutex::new(BTreeMap::<Option<u64>, Arc<d2::CommittedApproval>>::new());
                let (node, d2_operator) = if let Some(provision) = &secure {
                    let provision: peer_trust::tests::ProcessProvision =
                        serde_json::from_slice(&std::fs::read(provision).expect("test peer provision"))
                            .expect("valid test peer provision");
                    let identity = RaftNodeIdentity {
                        stable_node_identity: provision.stable_identity.clone(),
                        node_incarnation: format!("process-run-{id}-{pid}"),
                        raft_node_id: id,
                    };
                    if std::env::var_os("TRINCARO_TEST_D2_PROCESS").is_some() {
                        let reserved = std::env::var_os("TRINCARO_TEST_LISTENER_HANDOFF").map(|path| {
                            use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
                            use std::io::IoSliceMut;
                            let channel = std::os::unix::net::UnixStream::connect(path).unwrap();
                            channel.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                            let mut buffer = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                            let mut message = RecvAncillaryBuffer::new(&mut buffer);
                            let mut data = [0];
                            let result = recvmsg(&channel, &mut [IoSliceMut::new(&mut data)], &mut message, RecvFlags::CMSG_CLOEXEC).unwrap();
                            assert_eq!((result.bytes, data[0]), (1, 1));
                            let Some(RecvAncillaryMessage::ScmRights(mut rights)) = message.drain().next() else { panic!("missing listener ownership") };
                            let socket = std::net::TcpListener::from(rights.next().unwrap());
                            TcpListener::from_std(socket).unwrap()
                        });
                        AuthorityNode::start_secure_profile(identity, storage.clone(), bootstrap.as_ref(), registration.as_ref(), provision.into_provision(), Some(std::num::NonZeroU64::MIN), reserved, snapshot_gate).await
                    } else {
                        AuthorityNode::start_secure(identity, storage.clone(), bootstrap.as_ref(), registration.as_ref(), provision.into_provision()).await.map(|node| (node, None))
                    }
                } else {
                    AuthorityNode::start_versioned(
                    RaftNodeIdentity {
                        stable_node_identity: format!("process-node-{id}"),
                        node_incarnation: format!("process-run-{id}-{pid}"),
                        raft_node_id: id,
                    },
                    raft_endpoint.clone(), storage.clone(), bootstrap.as_ref(), registration.as_ref(),
                    raft_endpoint != LOOPBACK_EPHEMERAL,
                ).await.map(|node| (node, None))
                }.unwrap_or_else(|error| panic!("pid={pid} voter={id} raft bind/start at {raft_endpoint}: {error}"));
                if secure.is_some() {
                    node.raft.runtime_config().elect(false);
                }
                let collect_d2c = node.d2.is_some() && (std::env::var_os("TRINCARO_TEST_D2C_ADVERSE").is_some() || std::env::var_os("TRINCARO_TEST_D2C_PERIODIC").is_some() || std::env::var_os("TRINCARO_TEST_D2D_COMPARE").is_some());
                if collect_d2c { peer_trust::enable_permit_campaign(); }
                let listener = TcpListener::bind(LOOPBACK_EPHEMERAL)
                    .await
                    .unwrap_or_else(|error| panic!("pid={pid} voter={id} control bind at {LOOPBACK_EPHEMERAL}: {error}"));
                let control = listener.local_addr().expect("bound control address").to_string();
                publish_ready(&ProcessReady { pid, node_id: id, raft: node.endpoint.clone(), control: control.clone() });
                let mut held_publication = None;
                let mut held_sample = None;
                let mut held_hello = None;
                let mut held_pull = None;
                let mut held_control = None;
                loop {
                    let (mut stream, _) = listener.accept().await.expect("test control accepts");
                    let bytes = match tokio::time::timeout(Duration::from_secs(3), read_control(&mut stream)).await {
                        Ok(Ok(bytes)) => bytes,
                        failure => {
                            eprintln!("pid={pid} voter={id} control={control} read request: {failure:?}");
                            continue;
                        }
                    };
                    let ControlRequest { id: call, command: request } = match serde_json::from_slice(&bytes) {
                        Ok(request) => request,
                        Err(error) => {
                            eprintln!("pid={pid} voter={id} control={control} decode request: {error}");
                            continue;
                        }
                    };
                    let kind = request.kind();
                    let bootstrap = kind.starts_with("Bootstrap");
                    if bootstrap {
                        eprintln!("pid={pid} voter={id} control={control} {kind} #{call} handler entered");
                    }
                    let mut suppress_reply = matches!(&request, ProcessControl::GuardedEffectLoseResponse(_) | ProcessControl::BootstrapLoseResponse { .. });
                    let (reply, shutdown) = match request {
                        ProcessControl::Status => (
                            ProcessControlReply::Status {
                                leader: node.raft.metrics().borrow().current_leader,
                                authority: node.store.authority("resource-1"),
                                resource: node.store.protected_value("resource-1"),
                            },
                            false,
                        ),
                        ProcessControl::Bootstrap { endpoints } | ProcessControl::BootstrapLoseResponse { endpoints } => (
                            ProcessControlReply::Apply(
                                bootstrap_static_group_from_leader(&node.raft, id, &endpoints)
                                    .await
                                    .map(|_| AuthorityApplyResult::Blank)
                                    .map_err(|error| error.to_string()),
                            ),
                            false,
                        ),
                        ProcessControl::BootstrapConfigured {
                            endpoints,
                            fingerprints,
                        } => {
                            let expected = node.store.decision_fingerprint();
                            let result = if expected.is_some()
                                && endpoints.len() == 3
                                && voters(&endpoints).len() == 3
                                && fingerprints.len() == 3
                                && fingerprints
                                    .into_iter()
                                    .all(|fingerprint| Some(fingerprint) == expected)
                            {
                                initialize_static_voters(&node.raft, id, &endpoints)
                                    .await
                                    .map(|_| AuthorityApplyResult::Blank)
                                    .map_err(|error| error.to_string())
                            } else {
                                Err("expected three identical configured voters".into())
                            };
                            (ProcessControlReply::Apply(result), false)
                        }
                        ProcessControl::BootstrapLifecycle { endpoints, identities } => {
                            let expected = &node.raft.config().cluster_name;
                            let result = if expected.starts_with("trincaro-d1f1-") && endpoints.len() == 3
                                && voters(&endpoints).len() == 3 && identities.len() == 3
                                && identities.iter().all(|identity| identity == expected) {
                                initialize_static_voters(&node.raft, id, &endpoints).await.map(|_| AuthorityApplyResult::Blank).map_err(|error| error.to_string())
                            } else { Err("expected three identical lifecycle voters".into()) };
                            (ProcessControlReply::Apply(result), false)
                        }
                        ProcessControl::BootstrapSecure => {
                            let result = node.initialize_secure().await
                                .map(|_| AuthorityApplyResult::Blank).map_err(|error| error.to_string());
                            node.raft.runtime_config().elect(result.is_ok());
                            (ProcessControlReply::Apply(result), false)
                        }
                        ProcessControl::D2Generation(target) => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            (ProcessControlReply::D2Generation(node.d2_generation(operator, target).await), false)
                        }
                        ProcessControl::D2Bind(expected) => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            (ProcessControlReply::D2Flag(node.d2_bind_offer(operator, expected)), false)
                        }
                        ProcessControl::D2SnapshotGate(hold) => {
                            if hold {
                                held_snapshot = Some(node.secure_snapshot_before_dispatch.hold());
                            } else {
                                held_snapshot.take().expect("held snapshot");
                                node.secure_snapshot_before_dispatch.release();
                            }
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2SnapshotEntered => {
                            let entered = held_snapshot.as_ref().is_some_and(|gate| gate.entered.load(Ordering::Acquire) > 0);
                            (ProcessControlReply::D2Flag(entered), false)
                        }
                        ProcessControl::D2RecoveryMarkers => {
                            peer_trust::mark_permit_campaign(9, 1, "checked_snapshot_seam");
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2SnapshotPurge(index) => {
                            assert!(node.d2.is_some());
                            node.raft.trigger().snapshot().await.unwrap();
                            tokio::time::timeout(Duration::from_secs(2), async {
                                while node.raft.metrics().borrow().snapshot.is_none_or(|at| at.index < index) {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }).await.unwrap();
                            node.raft.trigger().purge_log(index).await.unwrap();
                            tokio::time::timeout(Duration::from_secs(2), async {
                                while node.store.purged_log_id().is_none_or(|at| at.index < index) {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }).await.unwrap();
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2ArmAmbiguousPersistence => {
                            node.store.inject_persistence_fault(PersistenceFault::AfterRename);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2Quarantined => {
                            (ProcessControlReply::D2Flag(node.store.is_quarantined()), false)
                        }
                        ProcessControl::D2HoldAppendResponse(hold) => {
                            if hold {
                                node.secure_append_response_gate.hold();
                            } else {
                                node.secure_append_response_gate.release();
                            }
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2IsolateRaftSource(source) => {
                            node.secure_isolated_source.store(source, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2TopologyPaused(paused) => {
                            node.d2.as_ref().expect("D2 test runtime").maintenance_paused.store(paused, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2Pull(target) => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            (ProcessControlReply::D2Flag(runtime.test_pull(target).await), false)
                        }
                        ProcessControl::D2PullWrongScope(target, wrong_group) => {
                            let runtime = node.d2.as_ref().unwrap();
                            (ProcessControlReply::D2Flag(runtime.test_pull_wrong_scope(target, wrong_group).await), false)
                        }
                        ProcessControl::D2PullFixture(sequence, alternate) => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            *runtime.pull_fixture.lock().unwrap() = Some((sequence, alternate));
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2ImportSlot(origin, subject) => {
                            let runtime = node.d2.as_ref().unwrap();
                            let slot = runtime.test_import_slot(origin, subject);
                            (ProcessControlReply::D2ImportSlot(slot), false)
                        }
                        ProcessControl::D2StaleHelperFixture(record) => {
                            *node.d2.as_ref().unwrap().stale_helper_fixture.lock().unwrap() = Some(*record);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2PullEnabled(enabled) => {
                            node.d2.as_ref().unwrap().pull_enabled.store(enabled, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2HoldProbeFrom(source) => {
                            node.d2.as_ref().expect("D2 test runtime").probe_hold_source.store(source, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2HelperDelay(delay) => {
                            node.d2.as_ref().unwrap().helper_response_delay_ms.store(delay, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2ProbeDelay(source, delay_ms) => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            runtime.probe_delay_ms.store(delay_ms, Ordering::Release);
                            runtime.probe_hold_source.store(source, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2BadChallenge => {
                            node.secure_control_bad_challenge.store(true, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2TopologyWire(target, sequence, message) => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            (ProcessControlReply::D2Flag(runtime.test_topology(target, sequence, message).await), false)
                        }
                        ProcessControl::D2Notice => {
                            node.d2.as_ref().expect("D2 test runtime").notify_shutdown().await;
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2HoldControl(held) => {
                            if held {
                                held_control = Some(node.secure_control_before_dispatch.hold());
                            } else {
                                held_control = None;
                                node.secure_control_before_dispatch.release();
                            }
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2ProbeMeasured { profile, round, late_ms, pressure_target, pressure_action } => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            let probe = async {
                                peer_trust::rpc_phase(profile as u64);
                                peer_trust::mark_permit_campaign(profile, round, "probe_start");
                                let started = tokio::time::Instant::now();
                                runtime.probe_round(started - Duration::from_millis(late_ms)).await;
                                peer_trust::mark_permit_campaign(profile, round, "probe_end");
                                let view = runtime.inspect_maintenance();
                                eprintln!("d2c_round pid={pid} node={id} profile={profile} round={round} late_ms={late_ms} elapsed_us={} view={view:?}",started.elapsed().as_micros());
                                peer_trust::rpc_phase(0);
                                view
                            };
                            let view = if let Some(target) = pressure_target {
                                let held = async {
                                    tokio::time::timeout(Duration::from_millis(100), async {
                                        while runtime.endpoint.d2_occupancy().unwrap().2 == 0 {
                                            tokio::task::yield_now().await;
                                        }
                                    }).await.expect("actual outbound control permit acquired");
                                    let (policy, caller) = lifecycle::runtime_tests::auth(&process_registration(&node));
                                    let barrier = async {
                                        peer_trust::mark_permit_campaign(profile, round, "barrier_start");
                                        let at = tokio::time::Instant::now();
                                        let status = node.lifecycle_status(&policy, &caller).await;
                                        peer_trust::mark_permit_campaign(profile, round, "barrier_end");
                                        eprintln!("d2c_pressure_barrier pid={pid} elapsed_us={} result={status:?}", at.elapsed().as_micros());
                                        assert!(matches!(status, lifecycle::ResultKind::Status(_)));
                                        if let Some(action) = pressure_action {
                                            peer_trust::mark_permit_campaign(profile, round, "write_start");
                                            let (position, result) = node.order_lifecycle_observed(&policy, &caller, *action).await.unwrap();
                                            peer_trust::mark_permit_campaign(profile, round, "write_end");
                                            assert!(matches!(result, lifecycle::ResultKind::Committed(_)));
                                            eprintln!("d2e_pressure_write pid={pid} position={position:?}");
                                        }
                                    };
                                    let (view, ()) = tokio::join!(probe, barrier);
                                    view
                                };
                                let (_, view) = tokio::join!(node.d2_remote_hello(target), held);
                                view
                            } else {
                                probe.await
                            };
                            (ProcessControlReply::D2Topology(view), false)
                        }
                        ProcessControl::D2RunProbe => {
                            node.d2.as_ref().expect("D2 test runtime").probe_round(tokio::time::Instant::now()).await;
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2StartHeldPublication { target, mode } => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime").clone();
                            assert!(held_publication.is_none());
                            let gate = runtime.publication_gate.hold();
                            let task = tokio::spawn(async move {
                                runtime.test_held_publication(target, mode).await
                            });
                            held_publication = Some((gate, task));
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2ControlGateEntered => {
                            (ProcessControlReply::D2Flag(held_control.as_ref().is_some_and(|gate| gate.entered.load(Ordering::Acquire) > 0)), false)
                        }
                        ProcessControl::D2StartHeldHello(target) => {
                            assert!(held_hello.is_none());
                            let runtime = node.d2.as_ref().unwrap().clone();
                            held_hello = Some(tokio::spawn(async move { runtime.test_hello(target).await }));
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2JoinHeldHello => {
                            held_hello.take().expect("held Hello").await.unwrap();
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2StartHeldPull(target) => {
                            assert!(held_pull.is_none());
                            let runtime = node.d2.as_ref().unwrap().clone();
                            held_pull = Some(tokio::spawn(async move { runtime.test_pull(target).await }));
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2JoinHeldPull => {
                            let result = held_pull.take().expect("held pull").await.unwrap();
                            (ProcessControlReply::D2Flag(result), false)
                        }
                        ProcessControl::D2CredentialError => {
                            node.d2.as_ref().unwrap().endpoint.control_connect_fault.store(2, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2RouteError => {
                            node.d2.as_ref().unwrap().endpoint.control_connect_fault.store(1, Ordering::Release);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2PeriodicPhase(phase, late_ms) => {
                            let runtime = node.d2.as_ref().unwrap();
                            runtime.periodic_late_ms.store(late_ms, Ordering::Release);
                            peer_trust::rpc_phase(phase);
                            peer_trust::mark_permit_campaign(phase as usize, 0, "phase");
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2SkipTopologySequence(target) => {
                            node.d2.as_ref().unwrap().test_skip_topology_sequence(target);
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2PublicationEntered => {
                            let entered = held_publication.as_ref().is_some_and(|(gate, _)| gate.entered.load(Ordering::Acquire) == 1);
                            (ProcessControlReply::D2Flag(entered), false)
                        }
                        ProcessControl::D2ReleasePublication => {
                            let (_, task) = held_publication.take().expect("held publication");
                            node.d2.as_ref().unwrap().publication_gate.release();
                            (ProcessControlReply::D2Flag(task.await.unwrap()), false)
                        }
                        ProcessControl::D2SendSample => {
                            let runtime = node.d2.as_ref().unwrap().clone();
                            tokio::spawn(async move { runtime.topology_turn(0).await; });
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2HoldSample => {
                            held_sample = Some(node.d2.as_ref().unwrap().sample_gate.hold());
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2SampleEntered => {
                            (ProcessControlReply::D2Flag(held_sample.as_ref().is_some_and(|gate| gate.entered.load(Ordering::Acquire) == 1)), false)
                        }
                        ProcessControl::D2ReleaseSample => {
                            held_sample.take().unwrap();
                            node.d2.as_ref().unwrap().sample_gate.release();
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2SampleRejected => {
                            (ProcessControlReply::D2Flag(node.d2.as_ref().unwrap().stale_samples.load(Ordering::Acquire) == 1), false)
                        }
                        ProcessControl::D2RunTopology => {
                            node.d2.as_ref().expect("D2 test runtime").topology_turn(0).await;
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::D2Topology(slots) => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            if let Some(slots) = slots {
                                runtime.configure_maintenance(slots);
                            }
                            (ProcessControlReply::D2Topology(runtime.inspect_maintenance()), false)
                        }
                        ProcessControl::D2Active => (ProcessControlReply::D2Flag(node.d2_active()), false),
                        ProcessControl::D2Approve { target, revision: _, suppress } => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            let remote = match target {
                                Some(target) => node.d2_remote_hello(target).await,
                                None => None,
                            };
                            let result = if target.is_some() && remote.is_none() { None }
                                else { node.d2_approve(operator, remote).await };
                            let result = result.map(|(approved, applied, witness)| {
                                let command = approved.command().clone();
                                *retained_d2_approval.lock().unwrap() = Some(Arc::new(approved));
                                if let Some(witness) = witness {
                                    retained_d2_application.lock().unwrap().entry(target).or_insert_with(|| Arc::new(witness));
                                }
                                if suppress && applied.is_some() {
                                    write_fault_witness(&storage.with_extension("d2-delivery"), &serde_json::to_string(&(call, &command, applied)).unwrap());
                                    suppress_reply = true;
                                }
                                (command, applied)
                            });
                            (ProcessControlReply::D2Approval(result), false)
                        }
                        ProcessControl::D2Reconcile(command) => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            (ProcessControlReply::D2Reconciled(node.d2_reconcile(operator, &command, None).await), false)
                        }
                        ProcessControl::D2ReconcileWithWitness(command, target) => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            let witness = retained_d2_application.lock().unwrap().get(&target).cloned();
                            (ProcessControlReply::D2Reconciled(node.d2_reconcile(operator, &command, witness.as_deref()).await), false)
                        }
                        ProcessControl::D2Arm { id, phase } => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            let mut armed = node.store.admission_crash.lock().unwrap();
                            let result = if armed.is_none() && let Some(local) = runtime.process.approve(operator, None) {
                                *armed = Some(AdmissionCrashHook { id: id.clone(), command: local.command().clone(), phase });
                                *retained_d2_approval.lock().unwrap() = Some(Arc::new(local));
                                ProcessControlReply::CrashHookArmed { arm_id: id }
                            } else {
                                ProcessControlReply::Rejected("invalid or already armed admission".into())
                            };
                            (result, false)
                        }
                        ProcessControl::D2PrepareLocal => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            let prepared = runtime.process.approve(operator, None).map(|local| {
                                let command = local.command().clone();
                                *retained_d2_approval.lock().unwrap() = Some(Arc::new(local));
                                (command, None)
                            });
                            (ProcessControlReply::D2Approval(prepared), false)
                        }
                        ProcessControl::D2PrepareRemote { target, slot } => {
                            let runtime = node.d2.as_ref().expect("D2 test runtime");
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            let prepared = if let Some(slot) = prepared_d2.get_mut(slot)
                                && slot.is_none()
                                && let Some(remote) = node.d2_remote_hello(target).await
                                && let Some(approval) = runtime.process.approve(operator, Some(remote))
                            {
                                let command = approval.command().clone();
                                *slot = Some(approval);
                                Some((command, None))
                            } else {
                                None
                            };
                            (ProcessControlReply::D2Approval(prepared), false)
                        }
                        ProcessControl::D2SubmitPrepared(slot) => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            let result = if let Some(Some(approval)) = prepared_d2.get(slot) {
                                node.d2_retry(operator, approval).await
                            } else {
                                None
                            };
                            (ProcessControlReply::D2Applied(result), false)
                        }
                        ProcessControl::D2ArmFollower { id, phase, command } => {
                            let mut armed = node.store.admission_crash.lock().unwrap();
                            let result = if node.d2.is_some() && armed.is_none() {
                                *armed = Some(AdmissionCrashHook { id: id.clone(), command, phase });
                                ProcessControlReply::CrashHookArmed { arm_id: id }
                            } else {
                                ProcessControlReply::Rejected("invalid or already armed follower admission".into())
                            };
                            (result, false)
                        }
                        ProcessControl::D2ReplayCommitted(command) => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            (ProcessControlReply::D2Applied(node.d2_retry_committed(operator, &command).await), false)
                        }
                        ProcessControl::D2Replay => {
                            let operator = d2_operator.as_ref().expect("D2 test operator");
                            let original = retained_d2_approval.lock().unwrap().clone();
                            let result = match original {
                                Some(original) => node.d2_retry(operator, &original).await,
                                None => None,
                            };
                            (ProcessControlReply::D2Applied(result), false)
                        }
                        ProcessControl::D2ObserveExpiryDuringLifecycle { action, floor } => {
                            let (policy, caller) = lifecycle::runtime_tests::auth(&process_registration(&node));
                            let prior = node.store.applied_log_id();
                            let runtime = node.d2.as_ref().unwrap();
                            let record_expiry = async {
                                tokio::time::timeout(Duration::from_secs(6), async {
                                    loop {
                                        assert_eq!(node.store.applied_log_id(), prior);
                                        let view = runtime.inspect_maintenance().expect("pending soft view");
                                        if view.imports.contains(&(floor.0, floor.1, floor.2, false, None)) {
                                            write_fault_witness(&storage.with_extension("d2e-expired"), "expired");
                                            break;
                                        }
                                        tokio::time::sleep(Duration::from_millis(25)).await;
                                    }
                                }).await.expect("pending proposal crosses observed payload expiry");
                            };
                            let (result, ()) = tokio::join!(
                                node.order_lifecycle_observed(&policy, &caller, *action),
                                record_expiry
                            );
                            (ProcessControlReply::Lifecycle(result.map_err(|error| error.to_string())), false)
                        }
                        ProcessControl::Lifecycle { action, suppress } => {
                            let registration = process_registration(&node);
                            let (policy, caller) = lifecycle::runtime_tests::auth(&registration);
                            let result = node.order_lifecycle_observed(&policy, &caller, (*action).clone()).await.map_err(|error| error.to_string());
                            if let Some(token) = suppress && let Ok((Some(position), _)) = &result {
                                assert!(crate::authority_decision::valid_id(&token));
                                write_fault_witness(&storage.with_extension(format!("lifecycle-delivery-{token}")),
                                    &serde_json::to_string(&(token, call, *position, &action)).unwrap());
                                suppress_reply = true;
                            }
                            (ProcessControlReply::Lifecycle(result), false)
                        }
                        ProcessControl::LifecycleStatus => {
                            let (policy, caller) = lifecycle::runtime_tests::auth(&process_registration(&node));
                            (ProcessControlReply::LifecycleStatus(node.lifecycle_status(&policy, &caller).await), false)
                        }
                        ProcessControl::ReconcileLifecycle(request) => {
                            let (policy, caller) = lifecycle::runtime_tests::auth(&process_registration(&node));
                            let (key, intent) = &*request;
                            let (barrier, result) = node.lifecycle_read_observed(&policy, &caller, Some((key, intent))).await;
                            (ProcessControlReply::LifecycleReconciled(barrier, result), false)
                        }
                        ProcessControl::ArmRetirementCrash { arm_id, action, phase } => {
                            let mut armed = node.store.retirement_crash.lock().unwrap();
                            let reply = if armed.is_none() && let Some(command) = lifecycle::Command::retirement(&process_registration(&node), *action) {
                                *armed = Some(RetirementCrashHook { id: arm_id.clone(), command, phase, witness: storage.with_extension("retirement-crash") });
                                ProcessControlReply::CrashHookArmed { arm_id }
                            } else { ProcessControlReply::Rejected("invalid or already armed retirement".into()) };
                            (reply, false)
                        }
                        // Negative control only: ask the actual receiver's Raft engine.
                        ProcessControl::ProbeRetirementVote(request) => (
                            ProcessControlReply::RetirementVote(node.raft.vote(request).await.unwrap()),
                            false,
                        ),
                        ProcessControl::EnableElection => (
                            { node.raft.runtime_config().elect(true); ProcessControlReply::Done },
                            false,
                        ),
                        ProcessControl::Grant(command) => (
                            ProcessControlReply::Apply(
                                submit_grant(&node.raft, command)
                                    .await
                                    .map_err(|error| error.to_string()),
                            ),
                            false,
                        ),
                        ProcessControl::GuardedEffect(command) => (
                            ProcessControlReply::Effect(
                                submit_guarded_effect(&node.raft, command)
                                    .await
                                    .map_err(|error| error.to_string()),
                            ),
                            false,
                        ),
                        ProcessControl::GuardedEffectLoseResponse(command) => {
                            // Test-only actual result-delivery fault boundary:
                            // wait until Raft returns the applied result, then
                            // close the control connection without serializing
                            // it. This cannot roll back the committed command.
                            let _ = submit_guarded_effect(&node.raft, command).await;
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::Transfer {
                            binding,
                            lose_response,
                        } => {
                            let result = if let Some(record) = node.store.decision_configuration() {
                                let grant = record.configuration().proposer.clone();
                                let mut policy = ConsumerAuthorizationPolicy::default();
                                assert!(policy.configure_decision_grant(grant));
                                // The local harness stands in for verified transport.
                                // Its identity is fixed, independent of request fields.
                                let caller = TrustedCallerContext::from_verified_transport(
                                    ConsumerIdentity("reference-proposer".into()),
                                )
                                .unwrap();
                                node.submit_transfer(&policy, &caller, *binding)
                                    .await
                                    .map_err(|error| error.to_string())
                            } else {
                                Ok(AuthorityTransferResult::Denied)
                            };
                            if lose_response
                                && let Ok(AuthorityTransferResult::Committed(receipt)) = &result
                            {
                                write_fault_witness(
                                    &storage.with_extension("delivery"),
                                    &format!(
                                        "{} {}",
                                        receipt.binding.request_id, receipt.applied_log_index
                                    ),
                                );
                                suppress_reply = true;
                            }
                            (ProcessControlReply::Transferred(result), false)
                        }
                        ProcessControl::ReconcileTransfer(binding) => {
                            let result = if let Some(record) = node.store.decision_configuration() {
                                let mut policy = ConsumerAuthorizationPolicy::default();
                                assert!(policy.configure_decision_grant(
                                    record.configuration().proposer.clone()
                                ));
                                let caller = TrustedCallerContext::from_verified_transport(
                                    ConsumerIdentity("reference-proposer".into()),
                                )
                                .unwrap();
                                node.reconcile_transfer(&policy, &caller, &binding).await
                            } else {
                                TransferReconciliation::Unavailable
                            };
                            (ProcessControlReply::TransferReconciled(result), false)
                        }
                        ProcessControl::ArmTransferCrash {
                            arm_id,
                            binding,
                            phase,
                        } => {
                            let mut armed = node.store.transfer_crash.lock().unwrap();
                            let reply = if armed.is_none() && binding.canonical_bytes().is_ok() {
                                *armed = Some(TransferCrashHook {
                                    id: arm_id.clone(),
                                    binding: *binding,
                                    phase,
                                    witness: storage.with_extension("crash-witness"),
                                });
                                ProcessControlReply::CrashHookArmed { arm_id }
                            } else {
                                ProcessControlReply::Rejected(
                                    "invalid or already armed transfer crash".into(),
                                )
                            };
                            (reply, false)
                        }
                        ProcessControl::ArmCrashAfterDurableReplacement { arm_id, command } => {
                            let reply = match node
                                .store
                                .arm_crash_after_durable_grant(arm_id.clone(), command)
                            {
                                Ok(()) => ProcessControlReply::CrashHookArmed { arm_id },
                                Err(error) => ProcessControlReply::Rejected(error),
                            };
                            (reply, false)
                        }
                        ProcessControl::ArmCrashAfterStateMachinePersist => {
                            node.store.inject_persistence_fault(
                                PersistenceFault::CrashAfterStateMachinePersist,
                            );
                            (ProcessControlReply::Done, false)
                        }
                        ProcessControl::Reconcile(reference) => (
                                ProcessControlReply::Reconciled({
                                    let result = reconcile_effect_after_barrier(&node.raft, &node.store, &reference).await;
                                    if let Err(error) = &result {
                                        eprintln!("pid={pid} voter={id} control={control} {kind} #{call} barrier error={error:?}, metrics={}, quarantined={}", *node.raft.metrics().borrow(), node.store.is_quarantined());
                                    }
                                    result.unwrap_or(EffectReconciliation::ReconciliationUnavailable)
                                }),
                            false,
                        ),
                        ProcessControl::Shutdown => (ProcessControlReply::Done, true),
                    };
                    if bootstrap {
                        eprintln!("pid={pid} voter={id} control={control} {kind} #{call} handler result={reply:?}, applied={:?}, suppress_reply={suppress_reply}", node.store.applied_log_id());
                        if kind == "BootstrapLoseResponse" && matches!(&reply, ProcessControlReply::Apply(Ok(AuthorityApplyResult::Blank))) {
                            write_fault_witness(&storage.with_extension("bootstrap-withheld"), &format!("{call} {pid}"));
                        }
                    }
                    if !suppress_reply {
                        match serde_json::to_vec(&ControlResponse { id: call, pid, reply }) {
                            Ok(bytes) => {
                                let sent = tokio::time::timeout(Duration::from_secs(3), write_control(&mut stream, &bytes)).await;
                                if bootstrap || !matches!(sent, Ok(Ok(()))) {
                                    eprintln!("pid={pid} voter={id} control={control} {kind} #{call} response write: {sent:?}");
                                }
                            }
                            Err(error) => eprintln!("pid={pid} voter={id} control={control} {kind} #{call} serialize response: {error}"),
                        }
                    }
                    if shutdown {
                        node.shutdown().await;
                        if secure.is_some() { peer_trust::report_rpc_campaign(); }
                        if collect_d2c { eprintln!("d2c_permit_node pid={pid} node={id}"); peer_trust::report_permit_campaign(); }
                        return;
                    }
                }
            });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn three_node_loopback_group_commits_deterministic_authority_grants() {
        let directory = directory();
        let (nodes, _) = start_cluster(&directory).await;

        let first = submit_grant(&nodes[0].raft, grant("holder-a", 0))
            .await
            .expect("first committed grant");
        assert!(matches!(
            first,
            AuthorityApplyResult::Granted { epoch: 1, .. }
        ));
        let second = submit_grant(&nodes[0].raft, grant("holder-b", 1))
            .await
            .expect("transfer committed");
        assert!(matches!(
            second,
            AuthorityApplyResult::Granted { epoch: 2, .. }
        ));
        let rejected = submit_grant(&nodes[0].raft, grant("holder-c", 1))
            .await
            .expect("stale command itself commits as deterministic rejection");
        assert!(matches!(
            rejected,
            AuthorityApplyResult::RejectedExpectedEpoch {
                current_epoch: 2,
                ..
            }
        ));
        let mut wrong_context = grant("holder-c", 2);
        wrong_context.configuration = "not-the-committed-config".into();
        assert!(matches!(
            submit_grant(&nodes[0].raft, wrong_context).await,
            Ok(AuthorityApplyResult::RejectedContext { .. })
        ));

        for node in &nodes {
            wait_for_authority(node, 2, "holder-b").await;
        }
        // Build the durable snapshot on follower 2. Once leader 1 is stopped,
        // this follower has no replication streams using its log and OpenRaft
        // can execute the snapshot-covered purge through its normal trigger.
        nodes[1]
            .raft
            .trigger()
            .snapshot()
            .await
            .expect("local snapshot generated");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[1].store.snapshot_present() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("snapshot persisted");
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn authority_survives_leader_failover_and_follower_restart() {
        let directory = directory();
        let (mut nodes, endpoints) = start_cluster(&directory).await;
        let storage_paths: Vec<_> = (1..=3)
            .map(|id| directory.join(format!("node-{id}.json")))
            .collect();
        assert!(matches!(
            submit_grant(&nodes[0].raft, grant("holder-a", 0)).await,
            Ok(AuthorityApplyResult::Granted { epoch: 1, .. })
        ));
        for node in &nodes {
            wait_for_authority(node, 1, "holder-a").await;
        }

        // Persist a valid local snapshot before this node is stopped. Its
        // subsequent restart proves basic snapshot/store compatibility; remote
        // streaming snapshot installation remains an explicit D1d gap.
        nodes[1]
            .raft
            .trigger()
            .snapshot()
            .await
            .expect("snapshot generated before restart");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[1].store.snapshot_present() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("snapshot persisted before restart");

        // Node 1 was the bootstrapped leader.  Removing it leaves the two-node
        // majority to elect and commit a transfer; the stopped node cannot
        // acknowledge a new quorum-committed authority change.
        let stopped_leader = nodes.remove(0);
        stopped_leader.shutdown().await;
        let eligible = BTreeSet::from([2, 3]);
        let leader = wait_for_any_leader(&[&nodes[0].raft, &nodes[1].raft], &eligible)
            .await
            .expect("majority elects replacement leader");
        let leader_node = nodes
            .iter()
            .find(|node| node.identity.raft_node_id == leader)
            .expect("leader node present");
        assert!(matches!(
            submit_grant(&leader_node.raft, grant("holder-b", 1)).await,
            Ok(AuthorityApplyResult::Granted { epoch: 2, .. })
        ));
        for node in &nodes {
            wait_for_authority(node, 2, "holder-b").await;
        }

        // A restarted process gets a fresh incarnation but must bind to the
        // same stable persisted identity and replay/catch up without epoch
        // regression.
        let restarted = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "node-1".into(),
                node_incarnation: "restart-1".into(),
                raft_node_id: 1,
            },
            endpoints[0].clone(),
            storage_paths[0].clone(),
        )
        .await
        .expect("restart retained node store");
        wait_for_authority(&restarted, 2, "holder-b").await;

        // The D1a oracle agrees with the visible committed sequence and proves
        // that replay did not add a second mutation.
        let (epoch, holder, granted) = oracle_apply(0, "", &grant("holder-a", 0));
        assert!(granted);
        let (epoch, holder, granted) = oracle_apply(epoch, &holder, &grant("holder-b", 1));
        assert!(granted && epoch == 2 && holder == "holder-b");
        assert_eq!(
            restarted
                .store
                .authority("resource-1")
                .expect("authority")
                .epoch,
            epoch
        );

        restarted.shutdown().await;
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn isolated_minority_cannot_confirm_a_new_authority_grant() {
        let directory = directory();
        let (mut nodes, _) = start_cluster(&directory).await;
        assert!(matches!(
            submit_grant(&nodes[0].raft, grant("holder-a", 0)).await,
            Ok(AuthorityApplyResult::Granted { epoch: 1, .. })
        ));
        for node in &nodes {
            wait_for_authority(node, 1, "holder-a").await;
        }

        // The bootstrapped leader remains alone after both other voters stop.
        // It may retain an old local role briefly, but no client write may be
        // confirmed absent the two-voter quorum.
        let follower_three = nodes.pop().expect("node 3");
        follower_three.shutdown().await;
        let follower_two = nodes.pop().expect("node 2");
        follower_two.shutdown().await;
        let isolated = nodes.pop().expect("node 1");
        let attempt = tokio::time::timeout(
            Duration::from_millis(600),
            submit_grant(&isolated.raft, grant("holder-b", 1)),
        )
        .await;
        assert!(
            !matches!(attempt, Ok(Ok(AuthorityApplyResult::Granted { .. }))),
            "an isolated voter must not acknowledge a quorum committed grant"
        );
        assert!(
            isolated
                .store
                .authority("resource-1")
                .is_some_and(|record| record.epoch == 1 && record.holder == "holder-a")
        );
        isolated.shutdown().await;
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_expected_epoch_grants_have_one_current_holder() {
        let directory = directory();
        let (nodes, _) = start_cluster(&directory).await;
        let left = nodes[0].raft.clone();
        let right = nodes[0].raft.clone();
        let (left, right) = tokio::join!(
            submit_grant(&left, grant("holder-left", 0)),
            submit_grant(&right, grant("holder-right", 0)),
        );
        let results = [left.expect("left proposal"), right.expect("right proposal")];
        let granted: Vec<_> = results
            .iter()
            .filter_map(|result| match result {
                AuthorityApplyResult::Granted { holder, epoch, .. } => {
                    Some((holder.as_str(), *epoch))
                }
                _ => None,
            })
            .collect();
        assert_eq!(granted.len(), 1, "one expected-epoch grant is current");
        assert_eq!(granted[0].1, 1);
        assert!(results.iter().any(|result| matches!(
            result,
            AuthorityApplyResult::RejectedExpectedEpoch {
                current_epoch: 1,
                ..
            }
        )));
        for node in &nodes {
            wait_for_authority(node, 1, granted[0].0).await;
        }
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn three_isolated_processes_commit_and_recover_authority() {
        let _process_harness_guard = process_harness_lock().lock().await;
        let directory = directory();
        let (mut children, raft_endpoints, mut control_endpoints) =
            start_process_cluster(&directory, "process-node").await;
        bootstrap_process(
            &mut children[0],
            &control_endpoints[0],
            ProcessControl::Bootstrap {
                endpoints: process_members(&raft_endpoints),
            },
        )
        .await;
        enable_process_elections(&control_endpoints).await;
        let leader = process_leader(&control_endpoints).await;
        let leader_index = (leader - 1) as usize;
        assert!(matches!(
            process_control(
                &control_endpoints[leader_index],
                ProcessControl::Grant(grant("process-holder-a", 0)),
            )
            .await,
            Ok(ProcessControlReply::Apply(Ok(
                AuthorityApplyResult::Granted { epoch: 1, .. }
            )))
        ));

        // The child commits through its real OpenRaft instance, then
        // deliberately drops the test-control response after apply. The
        // client sees a transport failure, not a semantic rejection.
        assert!(
            process_control(
                &control_endpoints[leader_index],
                ProcessControl::GuardedEffectLoseResponse(effect(
                    "process-r1",
                    b"process-r1-binding",
                    ReplicatedGuard::CurrentAuthority {
                        holder: "process-holder-a".into(),
                        epoch: 1,
                    },
                )),
            )
            .await
            .is_err()
        );

        // Establish a quorum-peer application before taking the leader down.
        // This proves this is a post-commit response loss, not a failed submit.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let mut applied = false;
                for (index, endpoint) in control_endpoints.iter().enumerate() {
                    if index == leader_index {
                        continue;
                    }
                    if matches!(
                        process_control(endpoint, ProcessControl::Status).await,
                        Ok(ProcessControlReply::Status {
                            resource: Some(1),
                            ..
                        })
                    ) {
                        applied = true;
                    }
                }
                if applied {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("quorum peer applies before leader response loss");

        // Terminating the post-commit leader leaves a live majority. A new
        // leader must recover historical receipt without applying r1 again.
        let stopped_index = leader_index;
        assert!(matches!(
            process_control(&control_endpoints[stopped_index], ProcessControl::Shutdown).await,
            Ok(ProcessControlReply::Done)
        ));
        assert!(children.remove(stopped_index).exit().await.success());
        let remaining_controls: Vec<_> = control_endpoints
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != stopped_index)
            .map(|(_, endpoint)| endpoint.clone())
            .collect();
        let new_leader =
            process_leader_excluding(&remaining_controls, (stopped_index + 1) as u64).await;
        let new_leader_index = (new_leader - 1) as usize;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    process_control(
                        &control_endpoints[new_leader_index],
                        ProcessControl::Reconcile(reference("process-r1", b"process-r1-binding")),
                    )
                    .await,
                    Ok(ProcessControlReply::Reconciled(
                        EffectReconciliation::HistoricalCommittedReceipt(ref receipt)
                    )) if receipt.commit_sequence == 1
                ) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("new leader reconciles lost response");
        let (restarted, ready) = spawn_process_node(
            (stopped_index + 1) as u64,
            &raft_endpoints[stopped_index],
            &directory.join(format!("process-node-{}.json", stopped_index + 1)),
        )
        .await;
        control_endpoints[stopped_index] = ready.control;
        children.push(restarted);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    process_control(&control_endpoints[stopped_index], ProcessControl::Status).await,
                    Ok(ProcessControlReply::Status {
                        authority: Some(AuthorityRecord { epoch: 1, ref holder, .. }),
                        resource: Some(1),
                        ..
                    }) if holder == "process-holder-a"
                ) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("restarted process catches up");

        for endpoint in &control_endpoints {
            let _ = process_control(endpoint, ProcessControl::Shutdown).await;
        }
        for mut child in children {
            let status = child.exit().await;
            assert!(status.success(), "isolated node process exits cleanly");
        }
        std::fs::remove_dir_all(directory).expect("remove process stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn process_crash_after_durable_state_machine_persist_recovers_without_duplicate_effect() {
        let _process_harness_guard = process_harness_lock().lock().await;
        let directory = directory();
        let (mut children, raft_endpoints, mut control_endpoints) =
            start_process_cluster(&directory, "crash-node").await;
        bootstrap_process(
            &mut children[0],
            &control_endpoints[0],
            ProcessControl::Bootstrap {
                endpoints: process_members(&raft_endpoints),
            },
        )
        .await;
        enable_process_elections(&control_endpoints).await;
        let leader = process_leader(&control_endpoints).await;
        let leader_index = (leader - 1) as usize;
        assert!(matches!(
            process_control(
                &control_endpoints[leader_index],
                ProcessControl::Grant(grant("crash-holder", 0)),
            )
            .await,
            Ok(ProcessControlReply::Apply(Ok(
                AuthorityApplyResult::Granted { epoch: 1, .. }
            )))
        ));

        let crashed_index = (0..3)
            .find(|index| *index != leader_index)
            .expect("a follower exists");
        assert!(matches!(
            process_control(
                &control_endpoints[crashed_index],
                ProcessControl::ArmCrashAfterStateMachinePersist,
            )
            .await,
            Ok(ProcessControlReply::Done)
        ));
        let command = effect(
            "crash-r1",
            b"crash-r1-binding",
            ReplicatedGuard::CurrentAuthority {
                holder: "crash-holder".into(),
                epoch: 1,
            },
        );
        let mut oracle = EffectOracle {
            holder: "crash-holder".into(),
            epoch: 1,
            ..Default::default()
        };
        assert_eq!(oracle_effect(&mut oracle, &command), "committed");
        // The client result may be delivered or lost; independent observation
        // of the surviving quorum below establishes the committed history.
        let _ = process_control(
            &control_endpoints[leader_index],
            ProcessControl::GuardedEffect(command.clone()),
        )
        .await;
        let mut crashed = children.remove(crashed_index);
        let status = crashed.exit().await;
        assert_eq!(status.code(), Some(87), "hit post-persist crash boundary");

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let mut applied = false;
                for (index, endpoint) in control_endpoints.iter().enumerate() {
                    if index != crashed_index
                        && matches!(
                            process_control(endpoint, ProcessControl::Status).await,
                            Ok(ProcessControlReply::Status {
                                resource: Some(1),
                                ..
                            })
                        )
                    {
                        applied = true;
                        break;
                    }
                }
                if applied {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("surviving quorum commits guarded effect");

        let (restarted, ready) = spawn_process_node(
            (crashed_index + 1) as u64,
            &raft_endpoints[crashed_index],
            &directory.join(format!("crash-node-{}.json", crashed_index + 1)),
        )
        .await;
        control_endpoints[crashed_index] = ready.control;
        children.push(restarted);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    process_control(&control_endpoints[crashed_index], ProcessControl::Status)
                        .await,
                    Ok(ProcessControlReply::Status {
                        resource: Some(1),
                        ..
                    })
                ) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("restarted voter recovers durable machine image");
        let current_leader = process_leader(&control_endpoints).await;
        let reconciled = process_control(
            &control_endpoints[(current_leader - 1) as usize],
            ProcessControl::Reconcile(reference("crash-r1", b"crash-r1-binding")),
        )
        .await;
        assert!(
            matches!(
                reconciled,
                Ok(ProcessControlReply::Reconciled(
                    EffectReconciliation::HistoricalCommittedReceipt(_)
                ))
            ),
            "post-crash receipt from voter {current_leader}: {reconciled:?}"
        );
        assert_eq!(oracle.value, 1);
        assert_eq!(oracle.retained.len(), 1);
        // The client deliberately did not receive a trustworthy outcome from
        // the crash boundary. The later linearizable reconciliation is the
        // independent witness that constrains the unknown invocation to the
        // committed branch of the sequential history.
        assert_history_passes(
            &[
                history_record(
                    "grant",
                    1,
                    Some(2),
                    HistoryOperation::Grant {
                        holder: "crash-holder".into(),
                        expected_epoch: 0,
                    },
                    HistoryOutcome::GrantCommitted {
                        epoch: 1,
                        holder: "crash-holder".into(),
                    },
                ),
                history_record(
                    "lost-effect",
                    3,
                    None,
                    history_effect(&command),
                    HistoryOutcome::Unknown,
                ),
                history_record(
                    "reconcile",
                    4,
                    Some(5),
                    HistoryOperation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "crash-r1".into(),
                        binding: b"crash-r1-binding".to_vec(),
                    },
                    HistoryOutcome::ReconcileFound,
                ),
            ],
            HistoryStateObservation {
                holder: "crash-holder".into(),
                epoch: 1,
                highest_fence: 0,
                resource: 1,
                retained_requests: 1,
            },
        );

        for endpoint in &control_endpoints {
            let _ = process_control(endpoint, ProcessControl::Shutdown).await;
        }
        for mut child in children {
            assert!(child.exit().await.success());
        }
        std::fs::remove_dir_all(directory).expect("remove process stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn process_crash_after_durable_log_persist_catches_up_without_reinitialization() {
        let _process_harness_guard = process_harness_lock().lock().await;
        let directory = directory();
        let (mut children, raft_endpoints, mut control_endpoints) =
            start_process_cluster(&directory, "log-crash-node").await;
        bootstrap_process(
            &mut children[0],
            &control_endpoints[0],
            ProcessControl::Bootstrap {
                endpoints: process_members(&raft_endpoints),
            },
        )
        .await;
        enable_process_elections(&control_endpoints).await;
        let leader = process_leader(&control_endpoints).await;
        let leader_index = (leader - 1) as usize;
        let crashed_index = (0..3)
            .find(|index| *index != leader_index)
            .expect("a follower exists");
        let crash_command = grant("log-crash-holder", 0);
        let crash_arm_id = format!(
            "durable-log-replacement-node-{}-{}",
            crashed_index + 1,
            TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let arm_reply = process_control(
            &control_endpoints[crashed_index],
            ProcessControl::ArmCrashAfterDurableReplacement {
                arm_id: crash_arm_id.clone(),
                command: crash_command.clone(),
            },
        )
        .await;
        assert!(
            matches!(
                arm_reply,
                Ok(ProcessControlReply::CrashHookArmed { ref arm_id }) if arm_id == &crash_arm_id
            ),
            "the child must acknowledge the correlated crash hook before the target append; \
             reply={arm_reply:?}, child_status={:?}",
            children[crashed_index]
                .try_wait()
                .expect("inspect crashed child while arming hook")
        );

        // The armed follower exits directly after persisting the AppendEntries
        // log image for this exact authority command, before it can
        // acknowledge replication. Unrelated background follower writes may
        // not consume the hook. The leader and other follower remain the only
        // valid committing quorum.
        let _ = process_control(
            &control_endpoints[leader_index],
            ProcessControl::Grant(crash_command),
        )
        .await;
        let mut crashed = children.remove(crashed_index);
        let status = crashed.exit().await;
        assert_eq!(
            status.code(),
            Some(86),
            "hit post-log-persist crash boundary"
        );

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                for (index, endpoint) in control_endpoints.iter().enumerate() {
                    if index == crashed_index {
                        continue;
                    }
                    if matches!(
                        process_control(endpoint, ProcessControl::Status).await,
                        Ok(ProcessControlReply::Status {
                            authority: Some(AuthorityRecord { ref holder, epoch: 1, .. }),
                            ..
                        }) if holder == "log-crash-holder"
                    ) {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("remaining quorum commits authority after follower crash");

        let (restarted, ready) = spawn_process_node(
            (crashed_index + 1) as u64,
            &raft_endpoints[crashed_index],
            &directory.join(format!("log-crash-node-{}.json", crashed_index + 1)),
        )
        .await;
        control_endpoints[crashed_index] = ready.control;
        children.push(restarted);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    process_control(&control_endpoints[crashed_index], ProcessControl::Status)
                        .await,
                    Ok(ProcessControlReply::Status {
                        authority: Some(AuthorityRecord { ref holder, epoch: 1, .. }),
                        ..
                    }) if holder == "log-crash-holder"
                ) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("restarted voter catches up from its persisted log image");

        for endpoint in &control_endpoints {
            let _ = process_control(endpoint, ProcessControl::Shutdown).await;
        }
        for mut child in children {
            assert!(child.exit().await.success());
        }
        std::fs::remove_dir_all(directory).expect("remove process stores");
    }

    #[test]
    fn durable_grant_crash_hook_waits_for_its_exact_log_command() {
        let directory = directory();
        let store = AuthorityStore::open(directory.join("node.json")).expect("open store");
        let target = grant("crash-target", 0);
        store
            .arm_crash_after_durable_grant("correlated-arm".into(), target.clone())
            .expect("arm correlated crash hook");

        let other = Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: EntryPayload::Normal(ReplicatedCommand::GrantAuthority(grant(
                "other-holder",
                0,
            ))),
        };
        assert_eq!(
            store.take_crash_after_durable_grant(&[other]),
            None,
            "background follower persistence must not consume the hook"
        );

        let target_entry = Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), 2),
            payload: EntryPayload::Normal(ReplicatedCommand::GrantAuthority(target)),
        };
        assert_eq!(
            store.take_crash_after_durable_grant(&[target_entry]),
            Some("correlated-arm".into()),
            "the hook is consumed only by its specified durable authority append"
        );
        std::fs::remove_dir_all(directory).expect("remove test store");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn replicated_guarded_effect_is_atomic_deduplicated_and_fails_closed() {
        let directory = directory();
        let (nodes, _) = start_cluster(&directory).await;
        assert!(matches!(
            submit_grant(&nodes[0].raft, grant("holder-a", 0)).await,
            Ok(AuthorityApplyResult::Granted { epoch: 1, .. })
        ));
        let mut oracle = EffectOracle {
            holder: "holder-a".into(),
            epoch: 1,
            ..Default::default()
        };
        let first_command = effect(
            "r1",
            b"r1-increment-holder-a",
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-a".into(),
                epoch: 1,
            },
        );
        assert_eq!(oracle_effect(&mut oracle, &first_command), "committed");

        let first = submit_guarded_effect(&nodes[0].raft, first_command.clone())
            .await
            .expect("committed guarded effect");
        let receipt = match first {
            GuardedEffectApplyResult::Committed(receipt) => receipt,
            other => panic!("expected committed receipt: {other:?}"),
        };
        assert_eq!(receipt.commit_sequence, 1);
        for node in &nodes {
            wait_for_value(node, 1).await;
        }

        let retry = submit_guarded_effect(&nodes[0].raft, first_command)
            .await
            .expect("exact retry ordered");
        assert!(matches!(
            retry,
            GuardedEffectApplyResult::HistoricalReceipt(ref historical)
                if historical == &receipt
        ));
        assert_eq!(oracle.value, 1);
        assert_eq!(nodes[0].store.protected_value("resource-1"), Some(1));

        // Historical recovery is intentionally independent of current
        // authority, whereas a new stale-holder request still rejects.
        assert!(matches!(
            submit_grant(&nodes[0].raft, grant("holder-b", 1)).await,
            Ok(AuthorityApplyResult::Granted { epoch: 2, .. })
        ));
        assert!(matches!(
            submit_guarded_effect(
                &nodes[0].raft,
                effect(
                    "r1",
                    b"r1-increment-holder-a",
                    ReplicatedGuard::CurrentAuthority {
                        holder: "holder-a".into(),
                        epoch: 1,
                    },
                ),
            )
            .await,
            Ok(GuardedEffectApplyResult::HistoricalReceipt(_))
        ));
        assert!(matches!(
            submit_guarded_effect(
                &nodes[0].raft,
                effect(
                    "r-stale",
                    b"new-stale-holder-a",
                    ReplicatedGuard::CurrentAuthority {
                        holder: "holder-a".into(),
                        epoch: 1,
                    },
                ),
            )
            .await,
            Ok(GuardedEffectApplyResult::RejectedAuthority)
        ));

        assert!(matches!(
            submit_guarded_effect(
                &nodes[0].raft,
                effect("r1", b"changed-binding", ReplicatedGuard::NoAuthority),
            )
            .await,
            Ok(GuardedEffectApplyResult::RejectedBindingConflict)
        ));
        assert!(matches!(
            install_fence(&nodes[0].raft, fence(8)).await,
            Ok(ReplicatedApplyResult::FenceInstalled { highest: 8, .. })
        ));
        assert!(matches!(
            submit_guarded_effect(
                &nodes[0].raft,
                effect("r2", b"r2-f7", ReplicatedGuard::MonotonicFence { token: 7 }),
            )
            .await,
            Ok(GuardedEffectApplyResult::RejectedFence)
        ));
        assert!(matches!(
            submit_guarded_effect(
                &nodes[0].raft,
                effect("r3", b"r3-lease", ReplicatedGuard::LeaseUnsupported),
            )
            .await,
            Ok(GuardedEffectApplyResult::UnsupportedGuardContract)
        ));
        let mut stale = effect(
            "r4",
            b"r4-stale-authority",
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-b".into(),
                epoch: 2,
            },
        );
        stale.expected_value = Some(9);
        assert!(matches!(
            submit_guarded_effect(&nodes[0].raft, stale).await,
            Ok(GuardedEffectApplyResult::RejectedAtCommit)
        ));
        assert_eq!(nodes[0].store.protected_value("resource-1"), Some(1));
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn response_loss_failover_and_reconciliation_preserve_one_effect() {
        let directory = directory();
        let (mut nodes, endpoints) = start_cluster(&directory).await;
        submit_grant(&nodes[0].raft, grant("holder-a", 0))
            .await
            .expect("grant");
        // Deliberately discard the confirmed result at the actual client
        // delivery boundary. The ordered command is still committed/applied.
        let _lost_response = submit_guarded_effect(
            &nodes[0].raft,
            effect(
                "r-lost",
                b"lost-binding",
                ReplicatedGuard::CurrentAuthority {
                    holder: "holder-a".into(),
                    epoch: 1,
                },
            ),
        )
        .await
        .expect("effect committed before response loss");
        for node in &nodes {
            wait_for_value(node, 1).await;
        }
        let old_leader = nodes.remove(0);
        old_leader.shutdown().await;
        let eligible = BTreeSet::from([2, 3]);
        let new_leader = wait_for_any_leader(&[&nodes[0].raft, &nodes[1].raft], &eligible)
            .await
            .expect("majority leader");
        let leader = nodes
            .iter()
            .find(|node| node.identity.raft_node_id == new_leader)
            .expect("leader present");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let reconciled = reconcile_effect(
                    &leader.raft,
                    &leader.store,
                    &reference("r-lost", b"lost-binding"),
                )
                .await;
                if matches!(
                    reconciled,
                    EffectReconciliation::HistoricalCommittedReceipt(ref receipt)
                        if receipt.commit_sequence == 1 && receipt.applied_log_index > 0
                ) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("new leader reconciles retained receipt");
        let retry = submit_guarded_effect(
            &leader.raft,
            effect(
                "r-lost",
                b"lost-binding",
                ReplicatedGuard::CurrentAuthority {
                    holder: "holder-a".into(),
                    epoch: 1,
                },
            ),
        )
        .await
        .expect("historical retry commits deterministic result");
        assert!(matches!(
            retry,
            GuardedEffectApplyResult::HistoricalReceipt(_)
        ));
        for node in &nodes {
            assert_eq!(node.store.protected_value("resource-1"), Some(1));
        }
        // Reopen the original leader using its existing store, then establish
        // catch-up over the real Raft TCP transport.
        let restarted = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "node-1".into(),
                node_incarnation: "restart-d1c".into(),
                raft_node_id: 1,
            },
            endpoints[0].clone(),
            directory.join("node-1.json"),
        )
        .await
        .expect("restart old leader");
        wait_for_value(&restarted, 1).await;
        restarted.shutdown().await;
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d1d3_concurrent_exact_retries_after_failover_have_a_legal_history() {
        let directory = directory();
        let (mut nodes, _) = start_cluster(&directory).await;
        let voters = BTreeSet::from([1, 2, 3]);
        let leader_id =
            wait_for_any_leader(&[&nodes[0].raft, &nodes[1].raft, &nodes[2].raft], &voters)
                .await
                .expect("initial leader");
        let leader_index = (leader_id - 1) as usize;
        let granted = submit_grant(&nodes[leader_index].raft, grant("history-holder", 0))
            .await
            .expect("grant commits");
        let command = effect(
            "history-lost",
            b"history-lost-binding",
            ReplicatedGuard::CurrentAuthority {
                holder: "history-holder".into(),
                epoch: 1,
            },
        );
        // Deliberately suppress the client observation after the ordered
        // command returns. The history records this as Unknown, not failure.
        let _ = submit_guarded_effect(&nodes[leader_index].raft, command.clone())
            .await
            .expect("effect applies before response suppression");
        for node in &nodes {
            wait_for_value(node, 1).await;
        }

        let old_leader = nodes.remove(leader_index);
        old_leader.shutdown().await;
        let remaining = BTreeSet::from_iter(nodes.iter().map(|node| node.identity.raft_node_id));
        let new_leader_id = wait_for_any_leader(&[&nodes[0].raft, &nodes[1].raft], &remaining)
            .await
            .expect("replacement leader");
        let new_leader = nodes
            .iter()
            .find(|node| node.identity.raft_node_id == new_leader_id)
            .expect("leader remains present");
        let left_raft = new_leader.raft.clone();
        let right_raft = new_leader.raft.clone();
        let (left, right) = tokio::join!(
            submit_guarded_effect(&left_raft, command.clone()),
            submit_guarded_effect(&right_raft, command.clone())
        );
        let left = left.expect("left retry result");
        let right = right.expect("right retry result");
        assert!(matches!(
            left,
            GuardedEffectApplyResult::HistoricalReceipt(_)
        ));
        assert!(matches!(
            right,
            GuardedEffectApplyResult::HistoricalReceipt(_)
        ));
        let retry_position = new_leader
            .store
            .applied_log_id()
            .expect("ordered retry applied");
        await_ledger_quorum(&nodes, new_leader, retry_position).await;
        let sampled_before = read_barrier_observation(&nodes);
        let observed = reconcile_effect_after_barrier(
            &new_leader.raft,
            &new_leader.store,
            &reference("history-lost", b"history-lost-binding"),
        )
        .await;
        assert!(
            matches!(
                observed,
                Ok(EffectReconciliation::HistoricalCommittedReceipt(_))
            ),
            "historical reconciliation request=history-lost replacement={new_leader_id} observed={observed:?} before={sampled_before:?} after={:?}",
            read_barrier_observation(&nodes),
        );

        assert_history_passes(
            &[
                history_record(
                    "grant",
                    1,
                    Some(2),
                    HistoryOperation::Grant {
                        holder: "history-holder".into(),
                        expected_epoch: 0,
                    },
                    history_grant_outcome(&granted),
                ),
                history_record(
                    "lost-response",
                    3,
                    None,
                    history_effect(&command),
                    HistoryOutcome::Unknown,
                ),
                history_record(
                    "retry-left",
                    4,
                    Some(7),
                    history_effect(&command),
                    history_effect_outcome(&left),
                ),
                history_record(
                    "retry-right",
                    5,
                    Some(6),
                    history_effect(&command),
                    history_effect_outcome(&right),
                ),
                history_record(
                    "reconcile",
                    8,
                    Some(9),
                    HistoryOperation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "history-lost".into(),
                        binding: b"history-lost-binding".to_vec(),
                    },
                    HistoryOutcome::ReconcileFound,
                ),
            ],
            HistoryStateObservation {
                holder: "history-holder".into(),
                epoch: 1,
                highest_fence: 0,
                resource: 1,
                retained_requests: 1,
            },
        );
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d1d3_authority_and_fence_races_admit_only_serializable_results() {
        let directory = directory();
        let (nodes, _) = start_cluster(&directory).await;
        let initial = submit_grant(&nodes[0].raft, grant("race-a", 0))
            .await
            .expect("initial authority");
        let old_holder = effect(
            "authority-race",
            b"authority-race-binding",
            ReplicatedGuard::CurrentAuthority {
                holder: "race-a".into(),
                epoch: 1,
            },
        );
        let authority_raft = nodes[0].raft.clone();
        let effect_raft = nodes[0].raft.clone();
        let (transfer, old_result) = tokio::join!(
            submit_grant(&authority_raft, grant("race-b", 1)),
            submit_guarded_effect(&effect_raft, old_holder.clone())
        );
        let transfer = transfer.expect("transfer result");
        let old_result = old_result.expect("old-holder result");
        assert!(matches!(
            old_result,
            GuardedEffectApplyResult::Committed(_) | GuardedEffectApplyResult::RejectedAuthority
        ));

        let old_fence = effect(
            "fence-old",
            b"fence-old-binding",
            ReplicatedGuard::MonotonicFence { token: 7 },
        );
        let current_fence = effect(
            "fence-current",
            b"fence-current-binding",
            ReplicatedGuard::MonotonicFence { token: 8 },
        );
        let fence_raft = nodes[0].raft.clone();
        let old_fence_raft = nodes[0].raft.clone();
        let current_fence_raft = nodes[0].raft.clone();
        let (installed, old_fence_result, current_fence_result) = tokio::join!(
            install_fence(&fence_raft, fence(8)),
            submit_guarded_effect(&old_fence_raft, old_fence.clone()),
            submit_guarded_effect(&current_fence_raft, current_fence.clone())
        );
        let installed = installed.expect("fence install result");
        let old_fence_result = old_fence_result.expect("old fence result");
        let current_fence_result = current_fence_result.expect("current fence result");
        assert!(matches!(
            old_fence_result,
            GuardedEffectApplyResult::Committed(_) | GuardedEffectApplyResult::RejectedFence
        ));
        assert!(matches!(
            current_fence_result,
            GuardedEffectApplyResult::Committed(_)
        ));

        let expected = {
            let guard = nodes[0].store.state.lock().expect("store state");
            HistoryStateObservation {
                holder: guard
                    .machine
                    .authorities
                    .get("resource-1")
                    .expect("authority")
                    .holder
                    .clone(),
                epoch: guard
                    .machine
                    .authorities
                    .get("resource-1")
                    .expect("authority")
                    .epoch,
                highest_fence: guard.machine.fences.get("resource-1").copied().unwrap_or(0),
                resource: guard
                    .machine
                    .resources
                    .get("resource-1")
                    .copied()
                    .unwrap_or(0),
                retained_requests: guard.machine.requests.len(),
            }
        };
        assert_history_passes(
            &[
                history_record(
                    "initial-authority",
                    1,
                    Some(2),
                    HistoryOperation::Grant {
                        holder: "race-a".into(),
                        expected_epoch: 0,
                    },
                    history_grant_outcome(&initial),
                ),
                history_record(
                    "transfer",
                    3,
                    Some(6),
                    HistoryOperation::Grant {
                        holder: "race-b".into(),
                        expected_epoch: 1,
                    },
                    history_grant_outcome(&transfer),
                ),
                history_record(
                    "old-holder-effect",
                    4,
                    Some(5),
                    history_effect(&old_holder),
                    history_effect_outcome(&old_result),
                ),
                history_record(
                    "install-fence",
                    7,
                    Some(10),
                    HistoryOperation::Fence { token: 8 },
                    history_fence_outcome(&installed),
                ),
                history_record(
                    "old-fence-effect",
                    8,
                    Some(9),
                    history_effect(&old_fence),
                    history_effect_outcome(&old_fence_result),
                ),
                history_record(
                    "current-fence-effect",
                    8,
                    Some(11),
                    history_effect(&current_fence),
                    history_effect_outcome(&current_fence_result),
                ),
            ],
            expected,
        );
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    fn read_barrier_observation(nodes: &[AuthorityNode]) -> Vec<String> {
        nodes.iter().map(|node| {
            let metrics = node.raft.metrics().borrow().clone();
            let state = node.store.state.lock().expect("read fixture store metrics");
            format!("endpoint={} raft={metrics} durable_commit={:?} durable_applied={:?} quarantined={}",
                node.endpoint, state.committed, state.machine.last_applied, node.store.is_quarantined())
        }).collect()
    }

    fn has_applied_ledger_quorum(
        nodes: &[AuthorityNode],
        leader: &AuthorityNode,
        target: LogId<u64>,
    ) -> bool {
        let id = leader.identity.raft_node_id;
        let metrics = leader.raft.metrics().borrow().clone();
        metrics.running_state.is_ok()
            && metrics.current_leader == Some(id)
            && metrics.state == openraft::ServerState::Leader
            && metrics
                .millis_since_quorum_ack
                .is_some_and(|age| age <= leader.raft.config().heartbeat_interval)
            && nodes
                .iter()
                .filter(|node| {
                    !node.store.is_quarantined()
                        && node.raft.metrics().borrow().current_leader == Some(id)
                        && node
                            .store
                            .applied_log_id()
                            .is_some_and(|applied| applied.index >= target.index)
                })
                .count()
                >= 2
    }

    async fn await_ledger_quorum(
        nodes: &[AuthorityNode],
        leader: &AuthorityNode,
        target: LogId<u64>,
    ) {
        // Readiness samples only arm the one-shot authoritative assertion.
        leader
            .raft
            .trigger()
            .heartbeat()
            .await
            .expect("request fixture heartbeat");
        tokio::time::timeout(Duration::from_secs(3), async {
            while !has_applied_ledger_quorum(nodes, leader, target) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "ledger quorum readiness target={target:?} samples={:?}",
                read_barrier_observation(nodes)
            )
        });
    }

    async fn await_recovered_ledger_quorum(nodes: &mut [AuthorityNode], target: LogId<u64>) {
        let leader = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                for (index, node) in nodes.iter().enumerate() {
                    let term = node.raft.metrics().borrow().current_term;
                    if let Some(applied) = node.store.applied_log_id()
                        && applied.index >= target.index
                        && applied.leader_id.term == term
                        && has_applied_ledger_quorum(nodes, node, applied)
                    {
                        return index;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "recovered ledger quorum readiness target={target:?} samples={:?}",
                read_barrier_observation(nodes)
            )
        });
        nodes.swap(0, leader);
    }

    async fn witnessed_ledger_reconciliation(
        nodes: &[AuthorityNode],
        reference: &EffectReconciliationReference,
    ) -> EffectReconciliation {
        let leader = &nodes[0];
        let before = read_barrier_observation(nodes);
        let started = tokio::time::Instant::now();
        let result = reconcile_effect_after_barrier(&leader.raft, &leader.store, reference).await;
        if !matches!(
            result,
            Ok(EffectReconciliation::HistoricalCommittedReceipt(_))
        ) {
            let classification = match &result {
                Err(error) => format!("barrier failed: {error:?}"),
                Ok(EffectReconciliation::ReconciliationUnavailable) => {
                    "store unavailable after successful barrier".into()
                }
                Ok(_) => "barrier succeeded, unexpected result classification".into(),
            };
            panic!(
                "guarded reconciliation request={} expected_leader={} elapsed={:?}: {classification}; before={before:?}; after={:?}",
                reference.request_id,
                leader.identity.raft_node_id,
                started.elapsed(),
                read_barrier_observation(nodes)
            );
        }
        result.expect("the authoritatively read receipt")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d1d3_full_ledger_preserves_historical_retry_during_new_request_race() {
        let directory = directory();
        let (mut nodes, endpoints) = start_cluster(&directory).await;
        let mut history = Vec::new();
        let mut retained = Vec::new();
        let mut first_receipt = None;
        for index in 0..D1C_REQUEST_CAPACITY {
            let command = effect(
                &format!("ledger-{index}"),
                format!("ledger-binding-{index}").as_bytes(),
                ReplicatedGuard::NoAuthority,
            );
            let outcome = submit_guarded_effect(&nodes[0].raft, command.clone())
                .await
                .expect("bounded retained command");
            assert!(matches!(outcome, GuardedEffectApplyResult::Committed(_)));
            if index == 0
                && let GuardedEffectApplyResult::Committed(receipt) = &outcome
            {
                first_receipt = Some(receipt.clone());
            }
            let invoke = (index as u64) * 2 + 1;
            history.push(history_record(
                &format!("ledger-{index}"),
                invoke,
                Some(invoke + 1),
                history_effect(&command),
                history_effect_outcome(&outcome),
            ));
            retained.push(command);
        }
        let overflow = effect("ledger-overflow", b"overflow", ReplicatedGuard::NoAuthority);
        let retry = retained[0].clone();
        let left_raft = nodes[0].raft.clone();
        let right_raft = nodes[0].raft.clone();
        let (overflow_result, retry_result) = tokio::join!(
            submit_guarded_effect(&left_raft, overflow.clone()),
            submit_guarded_effect(&right_raft, retry.clone())
        );
        let overflow_result = overflow_result.expect("overflow result");
        let retry_result = retry_result.expect("historical retry result");
        assert!(matches!(
            overflow_result,
            GuardedEffectApplyResult::RejectedCapacity
        ));
        assert!(matches!(
            &retry_result,
            GuardedEffectApplyResult::HistoricalReceipt(receipt) if Some(receipt) == first_receipt.as_ref()
        ));
        let receipt_ref = reference("ledger-0", b"ledger-binding-0");
        let target = nodes[0]
            .store
            .applied_log_id()
            .expect("full-ledger race applied");
        await_ledger_quorum(&nodes, &nodes[0], target).await;
        let receipt = witnessed_ledger_reconciliation(&nodes, &receipt_ref).await;
        assert!(matches!(
            receipt,
            EffectReconciliation::HistoricalCommittedReceipt(ref receipt) if Some(receipt.as_ref()) == first_receipt.as_ref()
        ));
        history.push(history_record(
            "overflow",
            17,
            Some(19),
            history_effect(&overflow),
            history_effect_outcome(&overflow_result),
        ));
        history.push(history_record(
            "historical-retry",
            18,
            Some(20),
            history_effect(&retry),
            history_effect_outcome(&retry_result),
        ));
        history.push(history_record(
            "reconcile-retained",
            21,
            Some(22),
            HistoryOperation::Reconcile {
                scope: "consumer-a".into(),
                request_id: "ledger-0".into(),
                binding: b"ledger-binding-0".to_vec(),
            },
            HistoryOutcome::ReconcileFound,
        ));
        assert_history_passes(
            &history,
            HistoryStateObservation {
                holder: String::new(),
                epoch: 0,
                highest_fence: 0,
                resource: D1C_REQUEST_CAPACITY as i64,
                retained_requests: D1C_REQUEST_CAPACITY,
            },
        );
        // Keep voters running and hold only empty AppendEntries on their
        // real peer connections. A full, already-applied ledger cannot turn a
        // missed heartbeat deadline into a definitive historical read.
        nodes[0].raft.runtime_config().heartbeat(false);
        let held: Vec<_> = nodes[1..]
            .iter()
            .map(|node| {
                node.raft.runtime_config().elect(false);
                node.peer_heartbeat_gate.hold()
            })
            .collect();
        let before = read_barrier_observation(&nodes);
        let started = tokio::time::Instant::now();
        let missed =
            reconcile_effect_after_barrier(&nodes[0].raft, &nodes[0].store, &receipt_ref).await;
        assert!(
            held.iter()
                .all(|gate| gate.entered.load(Ordering::Relaxed) > 0),
            "both follower heartbeat gates entered"
        );
        let error = missed.expect_err("held peer heartbeats prevent a linearizable read");
        assert!(
            matches!(error.as_ref(), RaftError::APIError(openraft::error::CheckIsLeaderError::QuorumNotEnough(quorum)) if quorum.got == BTreeSet::from([1]))
        );
        assert!(nodes.iter().all(|node| !node.store.is_quarantined()));
        eprintln!(
            "ledger-0 witnessed heartbeat deadline with both live peers held, elapsed={:?}, error={error:?}, before={before:?}, after={:?}",
            started.elapsed(),
            read_barrier_observation(&nodes)
        );
        for node in &nodes[1..] {
            node.peer_heartbeat_gate.release();
        }
        nodes[0].raft.runtime_config().heartbeat(true);
        await_ledger_quorum(&nodes, &nodes[0], target).await;
        assert_eq!(
            witnessed_ledger_reconciliation(&nodes, &receipt_ref).await,
            receipt
        );

        // After the legal history, deliberately remove quorum. The leader
        // still has the full durable ledger, but must fail its read barrier.
        nodes.pop().unwrap().shutdown().await;
        nodes.pop().unwrap().shutdown().await;
        assert!(TcpStream::connect(&endpoints[1]).await.is_err());
        assert!(TcpStream::connect(&endpoints[2]).await.is_err());
        let leader = &nodes[0];
        let before = read_barrier_observation(&nodes);
        let barrier =
            reconcile_effect_after_barrier(&leader.raft, &leader.store, &receipt_ref).await;
        let error = barrier.expect_err("an isolated leader cannot confirm its full ledger");
        assert!(
            matches!(error.as_ref(), RaftError::APIError(openraft::error::CheckIsLeaderError::QuorumNotEnough(quorum)) if quorum.got == BTreeSet::from([1])),
            "expected one quorum confirmation, got {error:?}; before={before:?}; after={:?}",
            read_barrier_observation(&nodes)
        );
        assert_eq!(
            reconcile_effect(&leader.raft, &leader.store, &receipt_ref).await,
            EffectReconciliation::ReconciliationUnavailable
        );
        eprintln!("ledger-0 witnessed quorum loss with both follower listeners stopped");

        // The reopened voter may take leadership as it restores quorum.
        // Wait for that voter to confirm a committed leadership transition,
        // rather than sampling the old leader's isolated, stale self-view.
        let recovered = AuthorityNode::start(
            identity(2),
            endpoints[1].clone(),
            directory.join("node-2.json"),
        )
        .await
        .expect("reopen valid persisted voter at committed endpoint");
        nodes.push(recovered);
        await_recovered_ledger_quorum(&mut nodes, target).await;
        assert!(matches!(
            witnessed_ledger_reconciliation(&nodes, &receipt_ref).await,
            EffectReconciliation::HistoricalCommittedReceipt(ref receipt) if Some(receipt.as_ref()) == first_receipt.as_ref()
        ));
        assert_eq!(nodes[0].store.protected_value("resource-1"), Some(8));
        assert!(
            matches!(
                submit_grant(&nodes[0].raft, grant("post-pressure-quorum", 0)).await,
                Ok(AuthorityApplyResult::Granted { epoch: 1, .. })
            ),
            "recovered quorum can commit a new authority operation without reclaiming a ledger slot"
        );
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d1d3_quarantined_follower_fails_closed_then_recovers_with_quorum() {
        let directory = directory();
        let (mut nodes, endpoints) = start_cluster(&directory).await;
        let voters = BTreeSet::from([1, 2, 3]);
        let leader_id =
            wait_for_any_leader(&[&nodes[0].raft, &nodes[1].raft, &nodes[2].raft], &voters)
                .await
                .expect("leader");
        let leader_index = (leader_id - 1) as usize;
        let quarantined_index = (0..3)
            .find(|index| *index != leader_index)
            .expect("follower to quarantine");
        let command = effect(
            "quarantine-r1",
            b"quarantine-binding",
            ReplicatedGuard::NoAuthority,
        );
        nodes[quarantined_index]
            .store
            .inject_persistence_fault(PersistenceFault::AfterRename);
        let committed = submit_guarded_effect(&nodes[leader_index].raft, command.clone())
            .await
            .expect("healthy quorum commits despite faulty follower");
        let GuardedEffectApplyResult::Committed(receipt) = &committed else {
            panic!("healthy quorum must return the original committed receipt");
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[quarantined_index].store.is_quarantined() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the injected post-rename fault fires on follower replication");
        assert!(matches!(
            reconcile_effect(
                &nodes[quarantined_index].raft,
                &nodes[quarantined_index].store,
                &reference("quarantine-r1", b"quarantine-binding"),
            )
            .await,
            EffectReconciliation::ReconciliationUnavailable
        ));
        let failed_write = tokio::time::timeout(
            Duration::from_secs(1),
            submit_guarded_effect(
                &nodes[quarantined_index].raft,
                effect(
                    "quarantine-r2",
                    b"quarantine-new",
                    ReplicatedGuard::NoAuthority,
                ),
            ),
        )
        .await;
        assert!(
            !matches!(failed_write, Ok(Ok(GuardedEffectApplyResult::Committed(_)))),
            "a quarantined node must not confirm a new mutation"
        );

        let target = nodes[leader_index].store.applied_log_id().unwrap();
        let recovered_id = nodes[quarantined_index].identity.raft_node_id;
        let observe = |phase: &str, nodes: &[AuthorityNode]| {
            for node in nodes {
                let metrics = node.raft.metrics().borrow().clone();
                let state = node.store.state.lock().unwrap();
                eprintln!(
                    "quarantine-election phase={phase} node={} role={:?} term={} vote={} leader={:?} voters={:?} auto_elect={} election_ms={}..{} heartbeat_ms={} quorum_ack_age_ms={:?} replication={:?} running={} quarantine={} durable_vote={:?} durable_log={:?} commit={:?} applied={:?}",
                    metrics.id,
                    metrics.state,
                    metrics.current_term,
                    metrics.vote,
                    metrics.current_leader,
                    metrics
                        .membership_config
                        .membership()
                        .voter_ids()
                        .collect::<Vec<_>>(),
                    node.raft.config().enable_elect,
                    node.raft.config().election_timeout_min,
                    node.raft.config().election_timeout_max,
                    node.raft.config().heartbeat_interval,
                    metrics.millis_since_quorum_ack,
                    metrics.replication,
                    metrics.running_state.is_ok(),
                    node.store.is_quarantined(),
                    state.vote,
                    state
                        .logs
                        .last_key_value()
                        .map(|(_, entry)| entry.log_id)
                        .or(state.purged),
                    state.committed,
                    state.machine.last_applied,
                );
            }
        };
        observe("before-reopen", &nodes);
        let quarantined = nodes.remove(quarantined_index);
        quarantined.shutdown().await;
        await_recovered_ledger_quorum(&mut nodes, target).await;
        let receipt_ref = reference("quarantine-r1", b"quarantine-binding");
        assert_eq!(
            witnessed_ledger_reconciliation(&nodes, &receipt_ref).await,
            EffectReconciliation::HistoricalCommittedReceipt(Box::new(receipt.clone()))
        );

        let restarted = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: format!("node-{recovered_id}"),
                node_incarnation: format!("quarantine-restart-{recovered_id}"),
                raft_node_id: recovered_id,
            },
            endpoints[quarantined_index].clone(),
            directory.join(format!("node-{recovered_id}.json")),
        )
        .await
        .expect("validated store constructs a fresh Raft node");
        assert!(!restarted.store.is_quarantined());
        nodes.push(restarted);
        observe("validated-reopen", &nodes);
        let exercise_recovered_leader =
            std::env::var_os("TRINCARO_TEST_RECOVERED_VOTER_ELECTION").is_some();
        let recovered = nodes.last().unwrap();
        wait_for_value(recovered, 1).await;
        if exercise_recovered_leader {
            // Exercise a legal election with the voter excluded by the old
            // predicate. The standard workspace uses autonomous elections.
            // Stop only the incumbent's periodic heartbeats for this
            // diagnostic. Let OpenRaft's existing lease expire before
            // requesting a vote, with all three listeners and elections live.
            nodes[0].raft.runtime_config().heartbeat(false);
            observe("diagnostic-heartbeats-paused", &nodes);
            tokio::time::sleep(Duration::from_millis(
                recovered.raft.config().election_timeout_max + 20,
            ))
            .await;
            recovered.raft.trigger().elect().await.unwrap();
        }
        let leader_index = tokio::time::timeout(Duration::from_secs(5), async {
            let start = tokio::time::Instant::now();
            let mut last_sample = None;
            loop {
                let elapsed = start.elapsed().as_millis();
                let sample = elapsed / 250;
                if last_sample != Some(sample) {
                    observe(&format!("reopen+{elapsed}ms"), &nodes);
                    last_sample = Some(sample);
                }
                for (index, node) in nodes.iter().enumerate() {
                    let metrics = node.raft.metrics().borrow().clone();
                    if exercise_recovered_leader && metrics.id != recovered_id {
                        continue;
                    }
                    if metrics
                        .membership_config
                        .membership()
                        .voter_ids()
                        .any(|id| id == metrics.id)
                        && let Some(applied) = node.store.applied_log_id()
                        && applied.index >= target.index
                        && applied.leader_id.term == metrics.current_term
                        && has_applied_ledger_quorum(&nodes, node, applied)
                    {
                        return index;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            observe("recovered-leader-timeout", &nodes);
            panic!("eligible leader with applied quorum after validated reopen");
        });
        nodes.swap(0, leader_index);
        observe("authoritative-read-ready", &nodes);
        assert_eq!(
            witnessed_ledger_reconciliation(&nodes, &receipt_ref).await,
            EffectReconciliation::HistoricalCommittedReceipt(Box::new(receipt.clone()))
        );
        assert_eq!(nodes[0].store.protected_value("resource-1"), Some(1));
        assert_history_passes(
            &[
                history_record(
                    "committed-before-quarantine",
                    1,
                    Some(2),
                    history_effect(&command),
                    history_effect_outcome(&committed),
                ),
                history_record(
                    "quarantined-read",
                    3,
                    Some(4),
                    HistoryOperation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "quarantine-r1".into(),
                        binding: b"quarantine-binding".to_vec(),
                    },
                    HistoryOutcome::ReconcileUnavailable,
                ),
                history_record(
                    "healthy-reconcile",
                    5,
                    Some(6),
                    HistoryOperation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "quarantine-r1".into(),
                        binding: b"quarantine-binding".to_vec(),
                    },
                    HistoryOutcome::ReconcileFound,
                ),
            ],
            HistoryStateObservation {
                holder: String::new(),
                epoch: 0,
                highest_fence: 0,
                resource: 1,
                retained_requests: 1,
            },
        );
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn isolated_minority_cannot_confirm_guarded_effect_while_majority_progresses() {
        let directory = directory();
        let (mut nodes, endpoints) = start_cluster(&directory).await;
        submit_grant(&nodes[0].raft, grant("holder-a", 0))
            .await
            .expect("grant");
        for node in &nodes {
            wait_for_authority(node, 1, "holder-a").await;
        }
        let retained = effect(
            "r-before-minority",
            b"before-minority",
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-a".into(),
                epoch: 1,
            },
        );
        assert!(matches!(
            submit_guarded_effect(&nodes[0].raft, retained.clone()).await,
            Ok(GuardedEffectApplyResult::Committed(_))
        ));
        for node in &nodes {
            wait_for_value(node, 1).await;
        }

        // Leave node 1 alone with a former leader role. Its client write may
        // time out, but it must not receive an applied/confirmed mutation.
        let follower_three = nodes.pop().expect("node 3");
        follower_three.shutdown().await;
        let follower_two = nodes.pop().expect("node 2");
        follower_two.shutdown().await;
        let isolated = nodes.pop().expect("node 1");
        let minority_attempt = tokio::time::timeout(
            Duration::from_millis(600),
            submit_guarded_effect(
                &isolated.raft,
                effect(
                    "r-minority",
                    b"minority-effect",
                    ReplicatedGuard::CurrentAuthority {
                        holder: "holder-a".into(),
                        epoch: 1,
                    },
                ),
            ),
        )
        .await;
        assert!(
            !matches!(
                minority_attempt,
                Ok(Ok(GuardedEffectApplyResult::Committed(_)))
            ),
            "an isolated minority must not confirm a guarded mutation"
        );
        assert_eq!(isolated.store.protected_value("resource-1"), Some(1));
        assert!(matches!(
            reconcile_effect(
                &isolated.raft,
                &isolated.store,
                &reference("r-before-minority", b"before-minority"),
            )
            .await,
            EffectReconciliation::ReconciliationUnavailable
        ));
        isolated.shutdown().await;

        // The two retained voter stores form the majority. They elect through
        // real TCP transport and can commit a distinct ordered Effect.
        let node_two = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "node-2".into(),
                node_incarnation: "minority-recovery-2".into(),
                raft_node_id: 2,
            },
            endpoints[1].clone(),
            directory.join("node-2.json"),
        )
        .await
        .expect("restart node 2");
        let node_three = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "node-3".into(),
                node_incarnation: "minority-recovery-3".into(),
                raft_node_id: 3,
            },
            endpoints[2].clone(),
            directory.join("node-3.json"),
        )
        .await
        .expect("restart node 3");
        let majority = vec![node_two, node_three];
        let eligible = BTreeSet::from([2, 3]);
        let leader_id = wait_for_any_leader(&[&majority[0].raft, &majority[1].raft], &eligible)
            .await
            .expect("remaining voters elect a leader");
        let leader = majority
            .iter()
            .find(|node| node.identity.raft_node_id == leader_id)
            .expect("replacement leader");
        assert!(matches!(
            submit_guarded_effect(
                &leader.raft,
                effect(
                    "r-majority",
                    b"majority-effect",
                    ReplicatedGuard::CurrentAuthority {
                        holder: "holder-a".into(),
                        epoch: 1,
                    },
                ),
            )
            .await,
            Ok(GuardedEffectApplyResult::Committed(_))
        ));
        for node in &majority {
            wait_for_value(node, 2).await;
        }
        assert!(matches!(
            reconcile_effect(
                &leader.raft,
                &leader.store,
                &reference("r-before-minority", b"before-minority"),
            )
            .await,
            EffectReconciliation::HistoricalCommittedReceipt(_)
        ));
        assert_history_passes(
            &[
                history_record(
                    "grant",
                    1,
                    Some(2),
                    HistoryOperation::Grant {
                        holder: "holder-a".into(),
                        expected_epoch: 0,
                    },
                    HistoryOutcome::GrantCommitted {
                        epoch: 1,
                        holder: "holder-a".into(),
                    },
                ),
                history_record(
                    "retained-effect",
                    3,
                    Some(4),
                    history_effect(&retained),
                    HistoryOutcome::EffectCommitted,
                ),
                history_record(
                    "isolated-reconcile",
                    5,
                    Some(6),
                    HistoryOperation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "r-before-minority".into(),
                        binding: b"before-minority".to_vec(),
                    },
                    HistoryOutcome::ReconcileUnavailable,
                ),
                history_record(
                    "majority-effect",
                    7,
                    Some(8),
                    history_effect(&effect(
                        "r-majority",
                        b"majority-effect",
                        ReplicatedGuard::CurrentAuthority {
                            holder: "holder-a".into(),
                            epoch: 1,
                        },
                    )),
                    HistoryOutcome::EffectCommitted,
                ),
                history_record(
                    "healthy-reconcile",
                    9,
                    Some(10),
                    HistoryOperation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "r-before-minority".into(),
                        binding: b"before-minority".to_vec(),
                    },
                    HistoryOutcome::ReconcileFound,
                ),
            ],
            HistoryStateObservation {
                holder: "holder-a".into(),
                epoch: 1,
                highest_fence: 0,
                resource: 2,
                retained_requests: 2,
            },
        );
        for node in majority {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_duplicates_capacity_snapshot_and_replay_keep_receipts() {
        let directory = directory();
        // This scenario binds every operation to voter 1. Failover has
        // separate scenarios which explicitly enable automatic elections.
        let (nodes, endpoints) = start_cluster_with_elections(&directory, false).await;
        submit_grant(&nodes[0].raft, grant("holder-a", 0))
            .await
            .expect("grant");
        let command = effect("r0", b"concurrent-r0", ReplicatedGuard::NoAuthority);
        let (left, right) = tokio::join!(
            submit_guarded_effect(&nodes[0].raft, command.clone()),
            submit_guarded_effect(&nodes[0].raft, command),
        );
        assert!(matches!(
            left,
            Ok(GuardedEffectApplyResult::Committed(_))
                | Ok(GuardedEffectApplyResult::HistoricalReceipt(_))
        ));
        assert!(matches!(
            right,
            Ok(GuardedEffectApplyResult::Committed(_))
                | Ok(GuardedEffectApplyResult::HistoricalReceipt(_))
        ));
        wait_for_value(&nodes[0], 1).await;
        for index in 1..D1C_REQUEST_CAPACITY {
            let result = submit_guarded_effect(
                &nodes[0].raft,
                effect(
                    &format!("r{index}"),
                    format!("binding-{index}").as_bytes(),
                    ReplicatedGuard::NoAuthority,
                ),
            )
            .await;
            assert!(
                matches!(result, Ok(GuardedEffectApplyResult::Committed(_))),
                "capacity setup request r{index}: {result:?}, voters={:?}",
                read_barrier_observation(&nodes)
            );
        }
        assert!(matches!(
            submit_guarded_effect(
                &nodes[0].raft,
                effect("overflow", b"overflow", ReplicatedGuard::NoAuthority)
            )
            .await,
            Ok(GuardedEffectApplyResult::RejectedCapacity)
        ));
        assert!(matches!(
            reconcile_effect(
                &nodes[0].raft,
                &nodes[0].store,
                &reference("r0", b"concurrent-r0")
            )
            .await,
            EffectReconciliation::HistoricalCommittedReceipt(_)
        ));
        nodes[0].raft.trigger().snapshot().await.expect("snapshot");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[0].store.snapshot_present() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("snapshot persists");
        assert_eq!(
            nodes[0].store.protected_value("resource-1"),
            Some(D1C_REQUEST_CAPACITY as i64)
        );
        for node in nodes {
            node.shutdown().await;
        }
        // A local snapshot/store reopen must retain all D1c machine fields.
        // It is intentionally a direct local recovery observation, not a
        // claim of remote snapshot installation or a linearizable read.
        let reopened = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "node-1".into(),
                node_incarnation: "snapshot-reopen-d1c".into(),
                raft_node_id: 1,
            },
            endpoints[0].clone(),
            directory.join("node-1.json"),
        )
        .await
        .expect("reopen snapshot-bearing store");
        assert_eq!(
            reopened.store.protected_value("resource-1"),
            Some(D1C_REQUEST_CAPACITY as i64)
        );
        assert!(matches!(
            reopened
                .store
                .reconcile_effect_unchecked(&reference("r0", b"concurrent-r0")),
            EffectReconciliation::HistoricalCommittedReceipt(_)
        ));
        reopened.shutdown().await;
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lagging_follower_installs_remote_snapshot_after_purged_history() {
        let directory = directory();
        let (mut nodes, endpoints) = start_cluster(&directory).await;
        submit_grant(&nodes[0].raft, grant("holder-a", 0))
            .await
            .expect("authority grant");
        assert!(matches!(
            install_fence(&nodes[0].raft, fence(8)).await,
            Ok(ReplicatedApplyResult::FenceInstalled { highest: 8, .. })
        ));
        for node in &nodes {
            wait_for_authority(node, 1, "holder-a").await;
        }

        // Stop voter 3 before the effects that will be represented by the
        // snapshot. Its persisted log will be too old once the leader purges.
        let lagging = nodes.pop().expect("node 3");
        let lagged_at = lagging
            .store
            .state
            .lock()
            .expect("store lock")
            .machine
            .last_applied
            .expect("bootstrap applied");
        lagging.shutdown().await;

        let r1 = effect(
            "snapshot-r1",
            b"snapshot-binding-r1",
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-a".into(),
                epoch: 1,
            },
        );
        let r2 = effect(
            "snapshot-r2",
            b"snapshot-binding-r2",
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-a".into(),
                epoch: 1,
            },
        );
        for command in [&r1, &r2] {
            assert!(matches!(
                submit_guarded_effect(&nodes[0].raft, command.clone()).await,
                Ok(GuardedEffectApplyResult::Committed(_))
            ));
        }
        for node in &nodes {
            wait_for_value(node, 2).await;
        }

        nodes[1]
            .raft
            .trigger()
            .snapshot()
            .await
            .expect("build durable snapshot on follower");
        let snapshot_log = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = nodes[1]
                    .store
                    .state
                    .lock()
                    .expect("store lock")
                    .snapshot
                    .clone();
                if let Some(snapshot) = snapshot {
                    return snapshot.meta.last_log_id.expect("snapshot log id");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("snapshot persisted before purge");
        assert!(snapshot_log.index > lagged_at.index);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[1].raft.metrics().borrow().snapshot == Some(snapshot_log) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("OpenRaft records durable snapshot before purge");

        let previous_leader = nodes.remove(0);
        previous_leader.shutdown().await;
        nodes[0]
            .raft
            .trigger()
            .purge_log(snapshot_log.index)
            .await
            .expect("request snapshot-covered purge");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[0]
                    .store
                    .purged_log_id()
                    .is_some_and(|purged| purged.index >= snapshot_log.index)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("leader records safe purge");

        let restarted_leader = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "node-1".into(),
                node_incarnation: "snapshot-purge-restart-1".into(),
                raft_node_id: 1,
            },
            endpoints[0].clone(),
            directory.join("node-1.json"),
        )
        .await
        .expect("restart peer for quorum");
        restarted_leader.raft.runtime_config().elect(false);
        nodes[0]
            .raft
            .trigger()
            .elect()
            .await
            .expect("trigger node 2 election");
        wait_for_leader(&nodes[0].raft, 2)
            .await
            .expect("purged snapshot holder becomes leader");

        let r3 = effect(
            "snapshot-r3",
            b"snapshot-binding-r3",
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-a".into(),
                epoch: 1,
            },
        );
        assert!(matches!(
            submit_guarded_effect(&nodes[0].raft, r3.clone()).await,
            Ok(GuardedEffectApplyResult::Committed(_))
        ));
        for node in &nodes {
            wait_for_value(node, 3).await;
        }

        // Refresh the leader-visible snapshot after the retained suffix is
        // applied. This prevents a concurrently scheduled replication worker
        // from sending the older pre-suffix image while the explicit
        // transport observation below sends a newer one.
        nodes[0]
            .raft
            .trigger()
            .snapshot()
            .await
            .expect("build post-suffix leader snapshot");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[0]
                    .raft
                    .metrics()
                    .borrow()
                    .snapshot
                    .is_some_and(|log_id| log_id.index > snapshot_log.index)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("leader publishes post-suffix snapshot");

        let recovered = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "node-3".into(),
                node_incarnation: "snapshot-catchup-3".into(),
                raft_node_id: 3,
            },
            endpoints[2].clone(),
            directory.join("node-3.json"),
        )
        .await
        .expect("restart lagging follower");
        send_snapshot_over_real_tcp(&nodes[0], &recovered.endpoint).await;
        assert!(
            recovered.store.snapshot_installation_count() > 0,
            "real TCP InstallSnapshot must reach durable state-machine installation"
        );
        nodes[0]
            .raft
            .trigger()
            .heartbeat()
            .await
            .expect("replicate post-snapshot suffix");
        wait_for_value(&recovered, 3).await;
        wait_for_authority(&recovered, 1, "holder-a").await;
        assert_eq!(recovered.store.highest_fence("resource-1"), Some(8));

        let retry = submit_guarded_effect(&nodes[0].raft, r1.clone())
            .await
            .expect("exact retry ordered after recovery");
        assert!(matches!(
            retry,
            GuardedEffectApplyResult::HistoricalReceipt(_)
        ));
        assert_eq!(nodes[0].store.protected_value("resource-1"), Some(3));

        let r4 = effect(
            "snapshot-r4",
            b"snapshot-binding-r4",
            ReplicatedGuard::CurrentAuthority {
                holder: "holder-a".into(),
                epoch: 1,
            },
        );
        assert!(matches!(
            submit_guarded_effect(&nodes[0].raft, r4.clone()).await,
            Ok(GuardedEffectApplyResult::Committed(_))
        ));
        wait_for_value(&recovered, 4).await;
        wait_for_value(&restarted_leader, 4).await;

        // The expected history is derived without production guard, apply,
        // snapshot, ledger, or receipt code. It includes duplicate recovery
        // and the post-snapshot suffix, then checks each recovered replica.
        let mut oracle = EffectOracle {
            holder: "holder-a".into(),
            epoch: 1,
            highest_fence: 8,
            ..Default::default()
        };
        assert_eq!(oracle_effect(&mut oracle, &r1), "committed");
        assert_eq!(oracle_effect(&mut oracle, &r2), "committed");
        assert_eq!(oracle_effect(&mut oracle, &r3), "committed");
        assert_eq!(oracle_effect(&mut oracle, &r1), "historical");
        assert_eq!(oracle_effect(&mut oracle, &r4), "committed");
        assert_eq!(oracle.value, 4);
        for node in [&nodes[0], &restarted_leader, &recovered] {
            let state = node.store.state.lock().expect("store lock");
            assert_eq!(
                state.machine.resources.get("resource-1"),
                Some(&oracle.value)
            );
            assert_eq!(state.machine.requests.len(), oracle.retained.len());
            assert_eq!(state.machine.receipts.len(), oracle.retained.len());
        }

        // D1d3 independently replays the observed command/retry history. The
        // snapshot transfer and purge are fault events, not application
        // commands; their concrete effect is checked above through real TCP
        // installation and recovered state, while this checker proves the
        // resulting observable operation history has a legal serialization.
        assert_history_passes(
            &[
                history_record(
                    "grant-a",
                    1,
                    Some(2),
                    HistoryOperation::Grant {
                        holder: "holder-a".into(),
                        expected_epoch: 0,
                    },
                    HistoryOutcome::GrantCommitted {
                        epoch: 1,
                        holder: "holder-a".into(),
                    },
                ),
                history_record(
                    "fence-8",
                    3,
                    Some(4),
                    HistoryOperation::Fence { token: 8 },
                    HistoryOutcome::FenceInstalled { highest: 8 },
                ),
                history_record(
                    "r1",
                    5,
                    Some(6),
                    history_effect(&r1),
                    HistoryOutcome::EffectCommitted,
                ),
                history_record(
                    "r2",
                    7,
                    Some(8),
                    history_effect(&r2),
                    HistoryOutcome::EffectCommitted,
                ),
                history_record(
                    "r3",
                    9,
                    Some(10),
                    history_effect(&r3),
                    HistoryOutcome::EffectCommitted,
                ),
                history_record(
                    "r1-retry",
                    11,
                    Some(12),
                    history_effect(&r1),
                    HistoryOutcome::EffectHistorical,
                ),
                history_record(
                    "r4",
                    13,
                    Some(14),
                    history_effect(&r4),
                    HistoryOutcome::EffectCommitted,
                ),
                history_record(
                    "r1-reconcile",
                    15,
                    Some(16),
                    HistoryOperation::Reconcile {
                        scope: "consumer-a".into(),
                        request_id: "snapshot-r1".into(),
                        binding: b"snapshot-binding-r1".to_vec(),
                    },
                    HistoryOutcome::ReconcileFound,
                ),
            ],
            HistoryStateObservation {
                holder: "holder-a".into(),
                epoch: 1,
                highest_fence: 8,
                resource: 4,
                retained_requests: 4,
            },
        );

        // A subsequent majority election still reconciles the pre-snapshot
        // retained request, proving the installed image remains usable.
        let old_leader = nodes.remove(0);
        old_leader.shutdown().await;
        let majority = vec![restarted_leader, recovered];
        let leader_id = wait_for_any_leader(
            &[&majority[0].raft, &majority[1].raft],
            &BTreeSet::from([1, 3]),
        )
        .await
        .expect("post-install majority elects leader");
        let leader = majority
            .iter()
            .find(|node| node.identity.raft_node_id == leader_id)
            .expect("elected node remains available");
        wait_for_value(leader, 4).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    reconcile_effect(
                        &leader.raft,
                        &leader.store,
                        &reference("snapshot-r1", b"snapshot-binding-r1"),
                    )
                    .await,
                    EffectReconciliation::HistoricalCommittedReceipt(_)
                ) {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("new leader reaches the historical receipt's linearizable read boundary");
        for node in majority {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test]
    async fn snapshot_staging_is_bounded_and_regressive_installation_fails_closed() {
        let directory = directory();
        let store = AuthorityStore::open(directory.join("node.json")).expect("open store");
        let mut staging = openraft::storage::RaftStateMachine::begin_receiving_snapshot(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).1,
        )
        .await
        .expect("begin bounded staging");
        let oversized = vec![0_u8; D1D1_MAX_SNAPSHOT_BYTES + 1];
        assert!(
            staging.write_all(&oversized).await.is_err(),
            "receiver must reject an oversized incomplete transfer"
        );
        assert!(!store.snapshot_present());

        let newer = LogId::new(openraft::CommittedLeaderId::new(1, 1), 2);
        let older = LogId::new(openraft::CommittedLeaderId::new(1, 1), 1);
        store
            .update(|state| {
                state.committed = Some(newer);
                state.machine.last_applied = Some(newer);
            })
            .expect("persist newer state");
        let old_machine = PersistedAuthorityMachine {
            last_applied: Some(older),
            ..Default::default()
        };
        let old_meta = SnapshotMeta {
            last_log_id: Some(older),
            last_membership: old_machine.membership.clone(),
            snapshot_id: "regressive".into(),
        };
        let bytes = serde_json::to_vec(&PersistedSnapshot {
            format_version: D1B_STORAGE_FORMAT_VERSION,
            meta: old_meta.clone(),
            machine: old_machine,
        })
        .expect("encode old snapshot");
        let error = openraft::storage::RaftStateMachine::install_snapshot(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(store.clone()).1,
            &old_meta,
            Box::new(BoundedSnapshot::from_bytes(bytes).expect("bounded snapshot")),
        )
        .await;
        assert!(error.is_err(), "regressive snapshot must not publish");
        assert_eq!(store.applied_log_id(), Some(newer));
        assert!(!store.snapshot_present());
        std::fs::remove_dir_all(directory).expect("remove test store");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn remote_snapshot_negative_paths_never_publish_partial_or_invalid_state() {
        let directory = directory();
        let (nodes, _) = start_cluster(&directory).await;
        assert!(matches!(
            submit_grant(&nodes[0].raft, grant("holder-a", 0)).await,
            Ok(AuthorityApplyResult::Granted { .. })
        ));
        nodes[0].raft.trigger().snapshot().await.expect("snapshot");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if nodes[0].store.snapshot_present() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("source snapshot");
        let (vote, meta, bytes) = remote_snapshot_parts(&nodes[0]).await;
        let receiver_path = directory.join("receiver.json");
        let receiver = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "receiver".into(),
                node_incarnation: "partial".into(),
                raft_node_id: 4,
            },
            LOOPBACK_EPHEMERAL.into(),
            receiver_path.clone(),
        )
        .await
        .expect("receiver starts");
        let mut network = TcpNetwork {
            target: receiver.endpoint.clone(),
            decision_identity: None,
        };
        assert!(
            !bytes.is_empty(),
            "serialized snapshot has a nonempty header"
        );
        let partial = 1;
        network
            .install_snapshot(
                InstallSnapshotRequest {
                    vote,
                    meta: meta.clone(),
                    offset: 0,
                    data: bytes[..partial].to_vec(),
                    done: false,
                },
                RPCOption::new(D1D1_PEER_HANDLER_TIMEOUT),
            )
            .await
            .expect("partial accepted");
        assert_eq!(receiver.store.snapshot_installation_count(), 0);
        assert!(!receiver.store.snapshot_present());
        receiver.shutdown().await;
        let reopened =
            AuthorityStore::open(&receiver_path).expect("partial staging is not durable state");
        assert!(!reopened.snapshot_present());

        let receiver = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "receiver".into(),
                node_incarnation: "complete".into(),
                raft_node_id: 4,
            },
            LOOPBACK_EPHEMERAL.into(),
            receiver_path.clone(),
        )
        .await
        .expect("receiver restarts");
        send_snapshot_over_real_tcp(&nodes[0], &receiver.endpoint).await;
        assert_eq!(receiver.store.snapshot_installation_count(), 1);
        let value = receiver.store.protected_value("resource-1");
        send_snapshot_over_real_tcp(&nodes[0], &receiver.endpoint).await;
        assert_eq!(
            receiver.store.snapshot_installation_count(),
            1,
            "duplicate installation is ignored"
        );
        assert_eq!(receiver.store.protected_value("resource-1"), value);

        let incompatible_schema_path = directory.join("incompatible-schema.json");
        let incompatible_schema = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "incompatible-schema".into(),
                node_incarnation: "incompatible-schema".into(),
                raft_node_id: 5,
            },
            LOOPBACK_EPHEMERAL.into(),
            incompatible_schema_path,
        )
        .await
        .expect("incompatible-schema receiver starts");
        let mut incompatible_image: PersistedSnapshot =
            serde_json::from_slice(&bytes).expect("valid source snapshot image");
        incompatible_image.format_version += 1;
        let incompatible_bytes =
            serde_json::to_vec(&incompatible_image).expect("encode incompatible schema image");
        let mut incompatible_schema_network = TcpNetwork {
            target: incompatible_schema.endpoint.clone(),
            decision_identity: None,
        };
        assert!(
            incompatible_schema_network
                .install_snapshot(
                    InstallSnapshotRequest {
                        vote,
                        meta: meta.clone(),
                        offset: 0,
                        data: incompatible_bytes,
                        done: true,
                    },
                    RPCOption::new(D1D1_PEER_HANDLER_TIMEOUT)
                )
                .await
                .is_err(),
            "well-formed incompatible schema must be rejected over TCP"
        );
        assert!(!incompatible_schema.store.snapshot_present());
        incompatible_schema.shutdown().await;

        let incompatible_metadata_path = directory.join("incompatible-metadata.json");
        let incompatible_metadata = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "incompatible-metadata".into(),
                node_incarnation: "incompatible-metadata".into(),
                raft_node_id: 6,
            },
            LOOPBACK_EPHEMERAL.into(),
            incompatible_metadata_path,
        )
        .await
        .expect("incompatible-metadata receiver starts");
        let mut mismatched_meta = meta.clone();
        mismatched_meta.snapshot_id.push_str("-mismatched");
        let mut incompatible_metadata_network = TcpNetwork {
            target: incompatible_metadata.endpoint.clone(),
            decision_identity: None,
        };
        assert!(
            incompatible_metadata_network
                .install_snapshot(
                    InstallSnapshotRequest {
                        vote,
                        meta: mismatched_meta,
                        offset: 0,
                        data: bytes.clone(),
                        done: true,
                    },
                    RPCOption::new(D1D1_PEER_HANDLER_TIMEOUT)
                )
                .await
                .is_err(),
            "well-formed metadata mismatch must be rejected over TCP"
        );
        assert!(!incompatible_metadata.store.snapshot_present());
        incompatible_metadata.shutdown().await;

        let invalid_path = directory.join("invalid.json");
        let invalid = AuthorityNode::start(
            RaftNodeIdentity {
                stable_node_identity: "invalid".into(),
                node_incarnation: "invalid".into(),
                raft_node_id: 5,
            },
            LOOPBACK_EPHEMERAL.into(),
            invalid_path.clone(),
        )
        .await
        .expect("invalid receiver starts");
        let mut invalid_network = TcpNetwork {
            target: invalid.endpoint.clone(),
            decision_identity: None,
        };
        assert!(
            invalid_network
                .install_snapshot(
                    InstallSnapshotRequest {
                        vote,
                        meta,
                        offset: 0,
                        data: b"not-a-snapshot".to_vec(),
                        done: true
                    },
                    RPCOption::new(D1D1_PEER_HANDLER_TIMEOUT)
                )
                .await
                .is_err()
        );
        assert!(!invalid.store.snapshot_present());
        invalid.shutdown().await;
        receiver.shutdown().await;
        for node in nodes {
            node.shutdown().await;
        }
        std::fs::remove_dir_all(directory).expect("remove stores");
    }

    #[test]
    fn persistent_node_identity_fails_closed_on_conflicting_reuse() {
        let directory = directory();
        let path = directory.join("node-1.json");
        let store = AuthorityStore::open(&path).expect("store opens");
        store
            .initialize_node(&identity(1), LEGACY_CLUSTER, None)
            .expect("identity stored");
        let error = store
            .initialize_node(&identity(2), LEGACY_CLUSTER, None)
            .expect_err("conflict rejected");
        assert!(matches!(error, AuthorityRuntimeError::IdentityConflict(_)));
        std::fs::remove_dir_all(directory).expect("remove test store");
    }

    #[test]
    fn corrupt_persistent_authority_store_fails_closed() {
        let directory = directory();
        let path = directory.join("node-1.json");
        std::fs::create_dir_all(&directory).expect("create test directory");
        std::fs::write(&path, b"not a raft store").expect("write corrupt bytes");
        assert!(matches!(
            AuthorityStore::open(&path),
            Err(AuthorityRuntimeError::CorruptStore(_))
        ));
        std::fs::remove_dir_all(directory).expect("remove test store");
    }

    #[test]
    fn failed_image_persistence_does_not_publish_a_volatile_guarded_effect() {
        let directory = directory();
        let store = AuthorityStore::open(directory.join("node.json")).expect("open store");
        let blocked_parent = directory.join("not-a-directory");
        std::fs::write(&blocked_parent, b"not a directory").expect("create blocker");
        let failing_store = AuthorityStore {
            path: Arc::new(blocked_parent.join("node.json")),
            d2_ownership: None,
            state: store.state.clone(),
            quarantined: store.quarantined.clone(),
            faults: store.faults.clone(),
            crash_after_durable_grant: store.crash_after_durable_grant.clone(),
            transfer_crash: store.transfer_crash.clone(),
            retirement_crash: store.retirement_crash.clone(),
            admission_crash: store.admission_crash.clone(),
            snapshot_installations: store.snapshot_installations.clone(),
        };

        let error = failing_store.update(|state| {
            apply_guarded_effect(
                &mut state.machine,
                &effect("r-io-failure", b"io-failure", ReplicatedGuard::NoAuthority),
                1,
            )
        });
        assert!(error.is_err(), "blocked replacement image must fail");
        assert_eq!(store.protected_value("resource-1"), None);
        let guard = store.state.lock().expect("authority store mutex poisoned");
        assert!(guard.machine.requests.is_empty());
        assert!(guard.machine.receipts.is_empty());
        drop(guard);
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[test]
    fn pre_replacement_faults_do_not_publish_or_quarantine_guarded_state() {
        for fault in [
            PersistenceFault::CreateTemporary,
            PersistenceFault::PartialWrite,
            PersistenceFault::FullWrite,
            PersistenceFault::FileSync,
            PersistenceFault::Rename,
        ] {
            let directory = directory();
            let path = directory.join("node.json");
            let store = AuthorityStore::open(&path).expect("open store");
            store.inject_persistence_fault(fault);
            let command = effect(
                "r-pre-replacement",
                b"pre-replacement",
                ReplicatedGuard::NoAuthority,
            );
            assert!(
                store
                    .update(|state| apply_guarded_effect(&mut state.machine, &command, 1))
                    .is_err(),
                "{fault:?} must fail the update"
            );
            assert_eq!(store.protected_value("resource-1"), None);
            assert!(!store.is_quarantined(), "{fault:?} is before replacement");
            drop(store);

            let reopened = AuthorityStore::open(&path).expect("prior complete image reopens");
            assert_eq!(reopened.protected_value("resource-1"), None);
            assert!(matches!(
                reopened.reconcile_effect_unchecked(&reference(
                    "r-pre-replacement",
                    b"pre-replacement"
                )),
                EffectReconciliation::NotFoundInConsistentSnapshot
            ));
            drop(reopened);
            std::fs::remove_dir_all(directory).expect("remove test stores");
        }
    }

    #[test]
    fn ambiguous_post_rename_fault_quarantines_until_validated_reopen() {
        for fault in [
            PersistenceFault::AfterRename,
            PersistenceFault::DirectorySync,
        ] {
            let directory = directory();
            let path = directory.join("node.json");
            let store = AuthorityStore::open(&path).expect("open store");
            let command = effect("r-ambiguous", b"ambiguous", ReplicatedGuard::NoAuthority);
            store.inject_persistence_fault(fault);
            assert!(
                store
                    .update(|state| apply_guarded_effect(&mut state.machine, &command, 1))
                    .is_err(),
                "{fault:?} is an ambiguous persistence result"
            );
            assert_eq!(
                store.protected_value("resource-1"),
                None,
                "volatile state is not published after an ambiguous error"
            );
            assert!(store.is_quarantined());
            assert!(
                store.update(|state| state.snapshot_index += 1).is_err(),
                "a quarantined store may not overwrite an ambiguous durable image"
            );
            drop(store);

            let reopened = AuthorityStore::open(&path).expect("validate actual replacement image");
            assert_eq!(reopened.protected_value("resource-1"), Some(1));
            assert!(matches!(
                reopened.reconcile_effect_unchecked(&reference("r-ambiguous", b"ambiguous")),
                EffectReconciliation::HistoricalCommittedReceipt(_)
            ));
            let replay = reopened
                .update(|state| apply_guarded_effect(&mut state.machine, &command, 2))
                .expect("exact retry persists historical result");
            assert!(matches!(
                replay,
                GuardedEffectApplyResult::HistoricalReceipt(_)
            ));
            assert_eq!(reopened.protected_value("resource-1"), Some(1));
            drop(reopened);
            std::fs::remove_dir_all(directory).expect("remove test stores");
        }
    }

    #[tokio::test]
    async fn ambiguous_persistence_quarantine_blocks_authoritative_reads_until_reopen() {
        let directory = directory();
        let path = directory.join("node.json");
        let store = AuthorityStore::open(&path).expect("open store");
        let command = effect(
            "r-quarantined",
            b"quarantined",
            ReplicatedGuard::NoAuthority,
        );
        store.inject_persistence_fault(PersistenceFault::AfterRename);
        assert!(
            store
                .update(|state| apply_guarded_effect(&mut state.machine, &command, 1))
                .is_err(),
            "post-rename failure is deliberately ambiguous"
        );
        assert!(store.is_quarantined());

        // The old in-process image lacks the receipt which is present in the
        // replacement image. Returning that absence as authoritative would
        // turn an ambiguous committed effect into a false negative.
        assert!(matches!(
            store.reconcile_effect_unchecked(&reference("r-quarantined", b"quarantined")),
            EffectReconciliation::ReconciliationUnavailable
        ));
        let mut adapter = store.clone();
        assert!(
            openraft::storage::RaftLogStorage::read_vote(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0
            )
            .await
            .is_err()
        );
        assert!(
            openraft::storage::RaftLogStorage::read_committed(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0
            )
            .await
            .is_err()
        );
        assert!(
            openraft::storage::RaftLogStorage::get_log_state(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0
            )
            .await
            .is_err()
        );
        assert!(
            RaftLogReader::try_get_log_entries(&mut adapter, ..)
                .await
                .is_err()
        );
        assert!(
            openraft::storage::RaftStateMachine::applied_state(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).1
            )
            .await
            .is_err()
        );
        assert!(
            openraft::storage::RaftStateMachine::get_current_snapshot(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).1
            )
            .await
            .is_err()
        );
        assert!(
            openraft::storage::RaftStateMachine::begin_receiving_snapshot(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).1
            )
            .await
            .is_err()
        );
        drop(adapter);
        drop(store);

        // Only a fresh AuthorityStore open validates the actual on-disk
        // image. A running Raft actor is deliberately not reused: it must be
        // reconstructed around this newly validated store.
        let reopened = AuthorityStore::open(&path).expect("reopen validates replacement image");
        assert!(matches!(
            reopened.reconcile_effect_unchecked(&reference("r-quarantined", b"quarantined")),
            EffectReconciliation::HistoricalCommittedReceipt(_)
        ));
        drop(reopened);
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test]
    async fn vote_log_and_snapshot_persistence_failures_are_reported_without_publication() {
        let directory = directory();
        let path = directory.join("node.json");
        let store = AuthorityStore::open(&path).expect("open store");
        let vote = Vote::new(1, 1);
        let entry = Entry {
            log_id: LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: EntryPayload::Blank,
        };

        let mut adapter = store.clone();
        store.inject_persistence_fault(PersistenceFault::FullWrite);
        assert!(
            openraft::storage::RaftLogStorage::save_vote(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0,
                &vote
            )
            .await
            .is_err()
        );
        assert_eq!(
            openraft::storage::RaftLogStorage::read_vote(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0
            )
            .await
            .expect("read vote"),
            None
        );

        store.inject_persistence_fault(PersistenceFault::FileSync);
        assert!(adapter.append_json([entry.clone()]).is_err());
        assert!(
            RaftLogReader::try_get_log_entries(&mut adapter, ..)
                .await
                .expect("read log")
                .is_empty()
        );

        store.inject_persistence_fault(PersistenceFault::FullWrite);
        assert!(
            RaftSnapshotBuilder::build_snapshot(&mut adapter)
                .await
                .is_err()
        );
        assert!(!store.snapshot_present());

        openraft::storage::RaftLogStorage::save_vote(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0,
            &vote,
        )
        .await
        .expect("successful vote persists");
        adapter
            .append_json([entry])
            .expect("successful log persists");
        drop(adapter);
        drop(store);

        let reopened = AuthorityStore::open(&path).expect("reopen complete image");
        let mut adapter = reopened.clone();
        assert_eq!(
            openraft::storage::RaftLogStorage::read_vote(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(adapter.clone()).0
            )
            .await
            .expect("read vote"),
            Some(vote)
        );
        assert_eq!(
            RaftLogReader::try_get_log_entries(&mut adapter, ..)
                .await
                .expect("read log")
                .len(),
            1
        );
        drop(adapter);
        drop(reopened);
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test]
    async fn ambiguous_snapshot_publication_quarantines_and_recovers_from_replacement_image() {
        let directory = directory();
        let path = directory.join("node.json");
        let store = AuthorityStore::open(&path).expect("open store");
        let mut adapter = store.clone();
        store.inject_persistence_fault(PersistenceFault::AfterRename);
        assert!(
            RaftSnapshotBuilder::build_snapshot(&mut adapter)
                .await
                .is_err()
        );
        assert!(
            !store.snapshot_present(),
            "failed publication stays volatile-old"
        );
        assert!(store.is_quarantined());
        drop(adapter);
        drop(store);

        let reopened =
            AuthorityStore::open(&path).expect("replacement image is validated on reopen");
        assert!(reopened.snapshot_present());
        drop(reopened);
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[tokio::test]
    async fn snapshot_install_and_covered_purge_faults_preserve_a_complete_recovery_basis() {
        let directory = directory();
        let source = AuthorityStore::open(directory.join("source.json")).expect("open source");
        let command = effect("r-snapshot", b"snapshot", ReplicatedGuard::NoAuthority);
        source
            .update(|state| {
                state.machine.last_applied =
                    Some(LogId::new(openraft::CommittedLeaderId::new(1, 1), 1));
                apply_guarded_effect(&mut state.machine, &command, 1)
            })
            .expect("persist source state");
        let mut source_adapter = source.clone();
        let snapshot = RaftSnapshotBuilder::build_snapshot(&mut source_adapter)
            .await
            .expect("build source snapshot");
        let bytes = snapshot.snapshot.bytes().to_vec();

        let target_path = directory.join("target.json");
        let target = AuthorityStore::open(&target_path).expect("open target");
        let target_adapter = target.clone();
        target.inject_persistence_fault(PersistenceFault::FullWrite);
        assert!(
            openraft::storage::RaftStateMachine::install_snapshot(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(target_adapter.clone()).1,
                &snapshot.meta,
                Box::new(BoundedSnapshot::from_bytes(bytes.clone()).expect("bounded snapshot"))
            )
            .await
            .is_err()
        );
        assert!(!target.snapshot_present());
        assert_eq!(target.protected_value("resource-1"), None);

        openraft::storage::RaftStateMachine::install_snapshot(
            &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(target_adapter.clone()).1,
            &snapshot.meta,
            Box::new(BoundedSnapshot::from_bytes(bytes).expect("bounded snapshot")),
        )
        .await
        .expect("complete snapshot installs");
        assert_eq!(target.protected_value("resource-1"), Some(1));
        assert_eq!(target.purged_log_id(), snapshot.meta.last_log_id);
        drop(target_adapter);
        drop(target);

        let reopened = AuthorityStore::open(&target_path).expect("installed image reopens");
        assert_eq!(reopened.protected_value("resource-1"), Some(1));
        assert!(matches!(
            reopened.reconcile_effect_unchecked(&reference("r-snapshot", b"snapshot")),
            EffectReconciliation::HistoricalCommittedReceipt(_)
        ));
        drop(reopened);

        let ambiguous_path = directory.join("ambiguous-install.json");
        let ambiguous = AuthorityStore::open(&ambiguous_path).expect("open ambiguous target");
        let ambiguous_adapter = ambiguous.clone();
        ambiguous.inject_persistence_fault(PersistenceFault::AfterRename);
        let source_machine = { source.state.lock().expect("source state").machine.clone() };
        let ambiguous_bytes = serde_json::to_vec(&PersistedSnapshot {
            format_version: D1B_STORAGE_FORMAT_VERSION,
            meta: snapshot.meta.clone(),
            machine: source_machine,
        })
        .expect("encode source snapshot");
        assert!(
            openraft::storage::RaftStateMachine::install_snapshot(
                &mut legacy::Adaptor::<AuthorityRaftTypes, _>::new(ambiguous_adapter.clone()).1,
                &snapshot.meta,
                Box::new(BoundedSnapshot::from_bytes(ambiguous_bytes).expect("bounded snapshot"))
            )
            .await
            .is_err()
        );
        assert!(!ambiguous.snapshot_present());
        assert!(ambiguous.is_quarantined());
        drop(ambiguous_adapter);
        drop(ambiguous);
        let recovered_ambiguous =
            AuthorityStore::open(&ambiguous_path).expect("replacement installation reopens");
        assert_eq!(recovered_ambiguous.protected_value("resource-1"), Some(1));
        drop(recovered_ambiguous);
        drop(source_adapter);
        drop(source);
        std::fs::remove_dir_all(directory).expect("remove test stores");
    }

    #[test]
    #[ignore = "manual D1d2 reference-storage characterization; timing is machine-dependent"]
    fn json_reference_storage_characterization() {
        let directory = directory();
        let path = directory.join("measurement.json");
        let store = AuthorityStore::open(&path).expect("open measurement store");
        for index in 0..D1C_REQUEST_CAPACITY {
            let command = effect(
                &format!("measure-{index}"),
                format!("measure-binding-{index}").as_bytes(),
                ReplicatedGuard::NoAuthority,
            );
            store
                .update(|state| {
                    apply_guarded_effect(&mut state.machine, &command, index as u64 + 1)
                })
                .expect("fill retained ledger");
        }
        let started = std::time::Instant::now();
        for _ in 0..100 {
            store
                .update(|state| state.snapshot_index += 1)
                .expect("full image replacement");
        }
        let elapsed = started.elapsed();
        let bytes = std::fs::metadata(&path)
            .expect("measurement image metadata")
            .len();
        eprintln!(
            "D1D2_JSON_REFERENCE replacements=100 retained_requests={} image_bytes={bytes} elapsed_ms={}",
            D1C_REQUEST_CAPACITY,
            elapsed.as_millis()
        );
        drop(store);
        std::fs::remove_dir_all(directory).expect("remove measurement store");
    }

    #[test]
    fn orphaned_replicated_ledger_record_fails_recovery_closed() {
        let directory = directory();
        let path = directory.join("node-1.json");
        std::fs::create_dir_all(&directory).expect("create test directory");
        let mut image = PersistedRaftStore::default();
        image.machine.requests.insert(
            request_key("consumer-a", "r1"),
            RetainedRequest {
                binding: b"binding".to_vec(),
                receipt_key: "missing".into(),
            },
        );
        std::fs::write(
            &path,
            serde_json::to_vec(&image).expect("encode corrupt ledger"),
        )
        .expect("write corrupt ledger");
        assert!(matches!(
            AuthorityStore::open(&path),
            Err(AuthorityRuntimeError::InconsistentStore(_))
        ));
        std::fs::remove_dir_all(directory).expect("remove test store");
    }

    #[test]
    fn d1b_v1_snapshot_image_migrates_additively_to_d1c_v2() {
        let directory = directory();
        let path = directory.join("node-1.json");
        std::fs::create_dir_all(&directory).expect("create test directory");
        let machine = PersistedAuthorityMachine::default();
        let mut image = PersistedRaftStore {
            format_version: 1,
            snapshot: Some(PersistedSnapshot {
                format_version: 1,
                meta: SnapshotMeta {
                    last_log_id: None,
                    last_membership: machine.membership.clone(),
                    snapshot_id: "d1b-v1".into(),
                },
                machine,
            }),
            ..Default::default()
        };
        // A D1b file has no D1c maps on disk; serde defaults reconstruct them.
        image.machine.resources.clear();
        std::fs::write(&path, serde_json::to_vec(&image).expect("encode v1 image"))
            .expect("write v1 image");
        let migrated = AuthorityStore::open(&path).expect("additive v1 migration");
        assert!(migrated.snapshot_present());
        let bytes = std::fs::read(&path).expect("read rewritten image");
        let rewritten: PersistedRaftStore =
            serde_json::from_slice(&bytes).expect("decode v2 image");
        assert_eq!(rewritten.format_version, D1B_STORAGE_FORMAT_VERSION);
        assert_eq!(
            rewritten.snapshot.expect("snapshot").format_version,
            D1B_STORAGE_FORMAT_VERSION
        );
        std::fs::remove_dir_all(directory).expect("remove test store");
    }

    #[test]
    fn unsupported_persistent_authority_format_fails_closed() {
        let directory = directory();
        let path = directory.join("node-1.json");
        std::fs::create_dir_all(&directory).expect("create test directory");
        let image = PersistedRaftStore {
            format_version: D1B_STORAGE_FORMAT_VERSION + 1,
            ..Default::default()
        };
        std::fs::write(
            &path,
            serde_json::to_vec(&image).expect("encode incompatible store"),
        )
        .expect("write incompatible store");
        assert!(matches!(
            AuthorityStore::open(&path),
            Err(AuthorityRuntimeError::InconsistentStore(_))
        ));
        std::fs::remove_dir_all(directory).expect("remove test store");
    }
}
