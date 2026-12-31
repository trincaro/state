//! Effectful shell foundation. The filesystem implementation is intentionally
//! small and exists only to exercise R3E-style durable command ordering.

// The private decision domain drives configured bootstrap. The transfer
// binding and ordered admission remain unused until the command checkpoint.
#[cfg_attr(not(test), allow(dead_code))]
mod authority_decision;
#[cfg(test)]
mod authority_decision_oracle;
// Isolated domain foundation. D2-B owns construction of trusted runtime witnesses.
pub mod consumer_grpc;
pub mod consumer_protocol;
pub mod durable_effect;
pub mod guarded_effect;
#[cfg_attr(not(test), allow(dead_code))]
mod peer_lifecycle;
pub mod raft_authority;
#[cfg(feature = "authority-redb")]
mod store;
#[cfg(feature = "authority-redb")]
pub use store::inspect::inspect_authority_store;
pub mod replicated_authority;

// D1d3 is a test-only, independent sequential specification and bounded
// concurrent-history checker. It is deliberately absent from production
// control flow and does not invoke the replicated apply implementation.
#[cfg(test)]
pub(crate) mod history_conformance;
#[cfg(test)]
mod test_child;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use redb::{Database, ReadableTable, TableDefinition};
#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use trincaro_state_kernel::{
    AuthenticatedEnvelope, Authentication, Candidate, CandidateDerivationInput, Command,
    DurableEvidenceSummary, DurableStreamSummary, EffectPreparationContext, EffectPreparationError,
    EffectSpec, NodeIdentity, NodeIncarnation, ObserverContext, ObserverProjection, PeerRef,
    PreparedEffectAttempt, PreparedEvidenceTransition, ProjectionReference, RetentionLimits,
    Revision, SemanticFingerprint, SigningKeyGeneration, State, StreamId, Transition,
};

pub trait DurableStore {
    fn durable_commit(&mut self, commands: &[Command]) -> Result<(), StoreError>;
}
/// R3E evidence-specific persistence capability.  Storage records remain
/// adapter data; only a successfully decoded summary becomes kernel state.
pub trait EvidenceDurableStore: DurableStore {
    fn durable_save_evidence_summary(
        &mut self,
        summary: &DurableEvidenceSummary,
        trust_policy_version: u64,
    ) -> Result<(), StoreError>;
    fn load_evidence_summary(&self) -> Result<Option<(DurableEvidenceSummary, u64)>, StoreError>;
}

/// A semantic persistence command.  It is a storage-neutral description of
/// one all-or-nothing transition, never a physical redb transaction or a
/// global snapshot requirement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableEvidenceTransition {
    pub expected_trust_policy_version: u64,
    pub mutations: Vec<DurableEvidenceMutation>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableEvidenceMutation {
    UpsertStreamSummary {
        stream: StreamId,
        summary: Box<DurableStreamSummary>,
    },
    UpdateSupersession {
        superseded: Vec<PeerRef>,
    },
    BindTrustPolicy {
        version: u64,
    },
}

/// The semantic recovery value is deliberately still global.  A V2 physical
/// backend will scan granular records into this value; it must not decode
/// storage rows directly into kernel internals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredEvidenceState {
    pub summary: DurableEvidenceSummary,
    pub trust_policy_version: u64,
}

/// New V2.1a contract used by the canonical runtime path.  Each call is one
/// atomic semantic durability boundary.  Redb V1 deliberately does not
/// implement this trait; V2.1b supplies its physical mapping.
pub trait GranularEvidenceDurableStore: DurableStore {
    fn durable_apply_evidence_transition(
        &mut self,
        transition: &DurableEvidenceTransition,
    ) -> Result<(), StoreError>;
    fn load_evidence_state(&self) -> Result<Option<RecoveredEvidenceState>, StoreError>;
}
#[derive(Debug, Eq, PartialEq)]
pub enum StoreError {
    Unavailable,
    Corrupt,
    UnsupportedVersion,
    MigrationRequired,
    TrustPolicyMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyStatus {
    Active,
    Retired,
    Revoked,
}
#[derive(Clone, Debug)]
pub struct TrustedKey {
    pub public_key: [u8; 32],
    pub status: KeyStatus,
}
#[derive(Clone, Debug, Default)]
pub struct LocalTrustPolicy {
    pub version: u64,
    keys: BTreeMap<(NodeIdentity, String, SigningKeyGeneration), TrustedKey>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationResult {
    Authenticated,
    InvalidSignature,
    UnknownTrust,
    RetiredOrRevoked,
}
impl LocalTrustPolicy {
    pub fn authorize(
        &mut self,
        node: NodeIdentity,
        incarnation: String,
        generation: SigningKeyGeneration,
        key: [u8; 32],
        status: KeyStatus,
    ) {
        self.keys.insert(
            (node, incarnation, generation),
            TrustedKey {
                public_key: key,
                status,
            },
        );
    }
    pub fn set_status(
        &mut self,
        node: &NodeIdentity,
        incarnation: &str,
        generation: &SigningKeyGeneration,
        status: KeyStatus,
    ) -> bool {
        match self
            .keys
            .get_mut(&(node.clone(), incarnation.to_owned(), generation.clone()))
        {
            Some(key) => {
                key.status = status;
                true
            }
            None => false,
        }
    }
    pub fn authenticate(&self, envelope: &AuthenticatedEnvelope) -> AuthenticationResult {
        let key = match self.keys.get(&(
            envelope.producer.node.clone(),
            envelope.producer.incarnation.0.clone(),
            envelope.key_generation.clone(),
        )) {
            Some(key) => key,
            None => return AuthenticationResult::UnknownTrust,
        };
        if key.status != KeyStatus::Active {
            return AuthenticationResult::RetiredOrRevoked;
        }
        let verifying = match VerifyingKey::from_bytes(&key.public_key) {
            Ok(key) => key,
            Err(_) => return AuthenticationResult::UnknownTrust,
        };
        let signature = match Signature::from_slice(&envelope.signature) {
            Ok(signature) => signature,
            Err(_) => return AuthenticationResult::InvalidSignature,
        };
        if verifying
            .verify(&envelope.canonical_signing_bytes(), &signature)
            .is_ok()
        {
            AuthenticationResult::Authenticated
        } else {
            AuthenticationResult::InvalidSignature
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ResourceLimits {
    pub max_envelope_bytes: usize,
    pub max_payload_bytes: usize,
    pub max_streams: usize,
    pub max_producers: usize,
    pub ingress_units: usize,
    pub verification_units: usize,
    pub producer_units: usize,
}
#[derive(Debug)]
pub struct Budget {
    capacity: usize,
    used: usize,
}
impl Budget {
    pub fn new(capacity: usize) -> Self {
        Self { capacity, used: 0 }
    }
    pub fn reserve(&mut self, units: usize) -> bool {
        if units > self.capacity.saturating_sub(self.used) {
            false
        } else {
            self.used += units;
            true
        }
    }
    pub fn release(&mut self, units: usize) {
        self.used = self.used.saturating_sub(units);
    }
    pub fn used(&self) -> usize {
        self.used
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishStatus {
    Accepted,
    Exact,
    Stale,
    Conflict,
    RejectedSuperseded,
    InvalidSignature,
    UnknownTrust,
    RetiredOrRevoked,
    ResourceRejected,
    StorageFailure,
    UnknownAfterDurable,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failpoint {
    None,
    BeforeDurable,
    AfterDurableBeforeResponse,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceKind {
    EvidenceReceived,
    AuthenticationEvaluated,
    ResourceAdmissionEvaluated,
    ReplayClassified,
    DurableTransitionRequested,
    DurableTransitionSucceeded,
    DurableTransitionFailed,
    EvidenceAccepted,
    RecoveryApplied,
    CompactionApplied,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticTrace {
    pub kind: TraceKind,
    pub node: Option<NodeIdentity>,
    pub incarnation: Option<NodeIncarnation>,
    pub revision: Option<Revision>,
    pub policy_version: u64,
}
pub struct EvidenceRuntime<S: DurableStore> {
    state: State,
    trust: LocalTrustPolicy,
    store: S,
    limits: ResourceLimits,
    ingress: Budget,
    verification: Budget,
    producers: BTreeMap<NodeIdentity, Budget>,
    streams: BTreeMap<String, ()>,
    available: bool,
    trace: VecDeque<SemanticTrace>,
    trace_capacity: usize,
}
impl<S: GranularEvidenceDurableStore> EvidenceRuntime<S> {
    pub fn new(store: S, trust: LocalTrustPolicy, limits: ResourceLimits) -> Self {
        Self {
            state: State::default(),
            trust,
            ingress: Budget::new(limits.ingress_units),
            verification: Budget::new(limits.verification_units),
            producers: BTreeMap::new(),
            streams: BTreeMap::new(),
            available: true,
            trace: VecDeque::new(),
            trace_capacity: 128,
            store,
            limits,
        }
    }
    /// Recovery is fail-closed: a malformed or incompatible summary is a
    /// `StoreError::Corrupt`, never an empty semantic state.
    pub fn recover(
        store: S,
        trust: LocalTrustPolicy,
        limits: ResourceLimits,
    ) -> Result<Self, StoreError> {
        let state = match store.load_evidence_state()? {
            Some(RecoveredEvidenceState {
                summary,
                trust_policy_version: persisted_trust_version,
            }) => {
                if persisted_trust_version != trust.version {
                    return Err(StoreError::TrustPolicyMismatch);
                }
                State::from_durable_evidence_summary(summary).map_err(|_| StoreError::Corrupt)?
            }
            None => State::default(),
        };
        let streams = state
            .durable_evidence_summary()
            .high_water
            .into_iter()
            .map(|(stream, _)| (stream_key(&stream), ()))
            .collect();
        Ok(Self {
            state,
            ingress: Budget::new(limits.ingress_units),
            verification: Budget::new(limits.verification_units),
            producers: BTreeMap::new(),
            streams,
            available: true,
            trace: VecDeque::from([SemanticTrace {
                kind: TraceKind::RecoveryApplied,
                node: None,
                incarnation: None,
                revision: None,
                policy_version: trust.version,
            }]),
            trace_capacity: 128,
            store,
            trust,
            limits,
        })
    }
    pub fn with_trace_capacity(mut self, capacity: usize) -> Self {
        self.trace_capacity = capacity;
        while self.trace.len() > capacity {
            self.trace.pop_front();
        }
        self
    }
    pub fn traces(&self) -> impl Iterator<Item = &SemanticTrace> {
        self.trace.iter()
    }

    /// Read-only observer projection sourced only from R4I-A accepted State.
    /// It exposes neither raw transport Evidence nor an authority grant.
    pub fn observer_projection(
        &self,
        observer: ObserverContext,
        reference: ProjectionReference,
    ) -> ObserverProjection {
        self.state.observer_projection(observer, reference)
    }

    /// Candidate construction remains in the kernel; this shell only exposes
    /// the accepted observer-relative projection to a local consumer.
    pub fn derive_candidate(
        &self,
        spec: &EffectSpec,
        input: CandidateDerivationInput,
        projection: &ObserverProjection,
    ) -> Result<Candidate, EffectPreparationError> {
        self.state.derive_candidate(spec, input, projection)
    }

    /// B1 prepares semantic obligations only. It deliberately does not
    /// acquire authority, validate a guard, call an EffectSink, or commit.
    pub fn prepare_effect_attempt(
        &self,
        spec: &EffectSpec,
        candidate: &Candidate,
        projection: &ObserverProjection,
        context: &EffectPreparationContext,
    ) -> Result<PreparedEffectAttempt, EffectPreparationError> {
        self.state
            .prepare_effect_attempt(spec, candidate, projection, context)
    }

    pub fn store(&self) -> &S {
        &self.store
    }
    fn emit(&mut self, kind: TraceKind, envelope: Option<&AuthenticatedEnvelope>) {
        if self.trace_capacity == 0 {
            return;
        }
        if self.trace.len() == self.trace_capacity {
            self.trace.pop_front();
        }
        self.trace.push_back(SemanticTrace {
            kind,
            node: envelope.map(|value| value.producer.node.clone()),
            incarnation: envelope.map(|value| value.producer.incarnation.clone()),
            revision: envelope.map(|value| value.revision),
            policy_version: self.trust.version,
        });
    }
    pub fn publish(
        &mut self,
        envelope: AuthenticatedEnvelope,
        payload: &[u8],
        failpoint: Failpoint,
    ) -> PublishStatus {
        if !self.available {
            return PublishStatus::StorageFailure;
        }
        self.emit(TraceKind::EvidenceReceived, Some(&envelope));
        if payload.len() > self.limits.max_payload_bytes
            || envelope.canonical_signing_bytes().len() > self.limits.max_envelope_bytes
        {
            return PublishStatus::ResourceRejected;
        }
        // Pre-auth work is charged only to bounded ingress/verification pools,
        // never the claimed producer field.
        if !self.ingress.reserve(payload.len()) {
            self.emit(TraceKind::ResourceAdmissionEvaluated, Some(&envelope));
            return PublishStatus::ResourceRejected;
        }
        if !self.verification.reserve(1) {
            self.ingress.release(payload.len());
            self.emit(TraceKind::ResourceAdmissionEvaluated, Some(&envelope));
            return PublishStatus::ResourceRejected;
        }
        let authentication = self.trust.authenticate(&envelope);
        self.emit(TraceKind::AuthenticationEvaluated, Some(&envelope));
        self.ingress.release(payload.len());
        self.verification.release(1);
        let kernel_auth = match authentication {
            AuthenticationResult::Authenticated => Authentication::Authenticated,
            AuthenticationResult::InvalidSignature => return PublishStatus::InvalidSignature,
            AuthenticationResult::UnknownTrust => return PublishStatus::UnknownTrust,
            AuthenticationResult::RetiredOrRevoked => return PublishStatus::RetiredOrRevoked,
        };
        if AuthenticatedEnvelope::payload_digest(payload) != envelope.payload_digest {
            return PublishStatus::InvalidSignature;
        }
        let producer = envelope.producer.node.clone();
        if !self.producers.contains_key(&producer)
            && self.producers.len() >= self.limits.max_producers
        {
            self.emit(TraceKind::ResourceAdmissionEvaluated, Some(&envelope));
            return PublishStatus::ResourceRejected;
        }
        let producer_budget = self
            .producers
            .entry(producer.clone())
            .or_insert_with(|| Budget::new(self.limits.producer_units));
        if !producer_budget.reserve(1) {
            self.emit(TraceKind::ResourceAdmissionEvaluated, Some(&envelope));
            return PublishStatus::ResourceRejected;
        }
        self.emit(TraceKind::ResourceAdmissionEvaluated, Some(&envelope));
        let publication = envelope.publication();
        let stream_key = stream_key(&publication.stream);
        if !self.streams.contains_key(&stream_key) && self.streams.len() >= self.limits.max_streams
        {
            self.producers
                .get_mut(&producer)
                .expect("producer exists")
                .release(1);
            self.emit(TraceKind::ResourceAdmissionEvaluated, Some(&envelope));
            return PublishStatus::ResourceRejected;
        }
        if failpoint == Failpoint::BeforeDurable {
            self.producers
                .get_mut(&producer)
                .expect("producer exists")
                .release(1);
            self.emit(TraceKind::DurableTransitionFailed, Some(&envelope));
            return PublishStatus::StorageFailure;
        }
        let prepared = self.state.prepare_publication(kernel_auth, publication);
        self.emit(TraceKind::ReplayClassified, Some(&envelope));
        if prepared.requires_durability() {
            self.emit(TraceKind::DurableTransitionRequested, Some(&envelope));
        }
        if let Some(durable) = durable_transition_from_prepared(&prepared, self.trust.version)
            && self
                .store
                .durable_apply_evidence_transition(&durable)
                .is_err()
        {
            // The current SPI does not expose a separate, definitive
            // non-commit result. Treat every adapter error conservatively:
            // recovery is required before this instance can make another
            // semantic decision.
            self.available = false;
            self.producers
                .get_mut(&producer)
                .expect("producer exists")
                .release(1);
            self.emit(TraceKind::DurableTransitionFailed, Some(&envelope));
            return PublishStatus::StorageFailure;
        }
        if prepared.requires_durability() {
            self.emit(TraceKind::DurableTransitionSucceeded, Some(&envelope));
        }
        if self
            .state
            .apply_prepared_evidence_transition(&prepared)
            .is_err()
        {
            // The durable command is already known committed. Stop this
            // instance rather than serving a stale in-memory projection; a
            // caller that did not observe a response must retry after recovery.
            self.available = false;
            self.producers
                .get_mut(&producer)
                .expect("producer exists")
                .release(1);
            return PublishStatus::UnknownAfterDurable;
        }
        self.streams.insert(stream_key, ());
        self.producers
            .get_mut(&producer)
            .expect("producer exists")
            .release(1);
        if failpoint == Failpoint::AfterDurableBeforeResponse {
            return PublishStatus::UnknownAfterDurable;
        }
        self.emit(TraceKind::EvidenceAccepted, Some(&envelope));
        match prepared.replay().expect("publication transition") {
            trincaro_state_kernel::Replay::NewCurrent => PublishStatus::Accepted,
            trincaro_state_kernel::Replay::Exact => PublishStatus::Exact,
            trincaro_state_kernel::Replay::Stale => PublishStatus::Stale,
            trincaro_state_kernel::Replay::Conflict => PublishStatus::Conflict,
            trincaro_state_kernel::Replay::RejectedSuperseded => PublishStatus::RejectedSuperseded,
            trincaro_state_kernel::Replay::RejectedAuthentication => unreachable!(),
        }
    }

    /// The explicit, trusted supersession transition.  It is durable before
    /// success is reported, so a delayed old incarnation remains excluded
    /// after recovery.
    pub fn supersede(&mut self, peer: PeerRef) -> Result<(), StoreError> {
        if !self.available {
            return Err(StoreError::Unavailable);
        }
        let prepared = self.state.prepare_supersession(peer);
        if let Some(durable) = durable_transition_from_prepared(&prepared, self.trust.version)
            && self
                .store
                .durable_apply_evidence_transition(&durable)
                .is_err()
        {
            self.available = false;
            return Err(StoreError::Unavailable);
        }
        if self
            .state
            .apply_prepared_evidence_transition(&prepared)
            .is_err()
        {
            self.available = false;
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }

    /// Compaction may remove a configured fingerprint only after the resulting
    /// summary is durable.  This implementation stores no evidence bodies, so
    /// it has no destructive body operation to perform afterwards.
    pub fn compact_drop_fingerprint(
        &mut self,
        stream: &StreamId,
        revision: Revision,
    ) -> Result<(), StoreError> {
        if !self.available {
            return Err(StoreError::Unavailable);
        }
        let prepared = self.state.prepare_drop_fingerprint(stream, revision);
        if let Some(durable) = durable_transition_from_prepared(&prepared, self.trust.version)
            && self
                .store
                .durable_apply_evidence_transition(&durable)
                .is_err()
        {
            self.available = false;
            return Err(StoreError::Unavailable);
        }
        if self
            .state
            .apply_prepared_evidence_transition(&prepared)
            .is_err()
        {
            self.available = false;
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }
}

fn durable_transition_from_prepared(
    prepared: &PreparedEvidenceTransition,
    trust_policy_version: u64,
) -> Option<DurableEvidenceTransition> {
    let mutation = if let Some(summary) = prepared.durable_stream_summary() {
        DurableEvidenceMutation::UpsertStreamSummary {
            stream: summary.stream.clone(),
            summary: Box::new(summary.clone()),
        }
    } else {
        let superseded = prepared.durable_supersession()?;
        DurableEvidenceMutation::UpdateSupersession {
            superseded: superseded.to_vec(),
        }
    };
    Some(DurableEvidenceTransition {
        expected_trust_policy_version: trust_policy_version,
        mutations: vec![
            DurableEvidenceMutation::BindTrustPolicy {
                version: trust_policy_version,
            },
            mutation,
        ],
    })
}

fn stream_key(stream: &StreamId) -> String {
    format!(
        "{}:{}:{}:{}",
        stream.producer.node.0, stream.producer.incarnation.0, stream.domain, stream.namespace
    )
}

const METADATA: TableDefinition<&str, &[u8]> = TableDefinition::new("metadata");
const SUMMARIES: TableDefinition<&str, &[u8]> = TableDefinition::new("summaries");
const STORAGE_VERSION_KEY: &str = "storage-version";
const SUMMARY_KEY: &str = "evidence-summary";
const TRUST_POLICY_VERSION_KEY: &str = "evidence-summary-trust-policy-version";
const NODE_IDENTITY_KEY: &str = "node-identity";
const STORAGE_VERSION: &[u8] = b"TRINCARO-STATE-R4IA-1";
/// A real embedded, pure-Rust backend selected for this increment's evidence
/// path. The event bytes are a deliberately narrow versioned record format.
pub struct RedbStore {
    database: Database,
}
impl RedbStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let existed = path.as_ref().exists();
        let database = Database::create(path).map_err(|_| StoreError::Unavailable)?;
        let write = database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        {
            let mut metadata = write
                .open_table(METADATA)
                .map_err(|_| StoreError::Unavailable)?;
            let existing = metadata
                .get(STORAGE_VERSION_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|version| version.value().to_vec());
            match existing {
                Some(version) if version == STORAGE_VERSION => {}
                Some(_) => return Err(StoreError::UnsupportedVersion),
                None if existed => return Err(StoreError::Corrupt),
                None => {
                    metadata
                        .insert(STORAGE_VERSION_KEY, STORAGE_VERSION)
                        .map_err(|_| StoreError::Unavailable)?;
                }
            }
            // Create the table as part of the same initial metadata write.
            write
                .open_table(SUMMARIES)
                .map_err(|_| StoreError::Unavailable)?;
        }
        write.commit().map_err(|_| StoreError::Unavailable)?;
        Ok(Self { database })
    }

    /// Keeps the logical node stable while requiring the runtime shell to
    /// provide a fresh process-lifetime incarnation at every startup.  There
    /// is intentionally no endpoint or wall-clock field here.
    pub fn start_local_node(
        &mut self,
        configured_identity: NodeIdentity,
        fresh_incarnation: NodeIncarnation,
    ) -> Result<LocalNodeIdentity, StoreError> {
        let write = self
            .database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        let node = {
            let mut metadata = write
                .open_table(METADATA)
                .map_err(|_| StoreError::Unavailable)?;
            let existing = metadata
                .get(NODE_IDENTITY_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            match existing {
                Some(value) => {
                    NodeIdentity(String::from_utf8(value).map_err(|_| StoreError::Corrupt)?)
                }
                None => {
                    metadata
                        .insert(NODE_IDENTITY_KEY, configured_identity.0.as_bytes())
                        .map_err(|_| StoreError::Unavailable)?;
                    configured_identity
                }
            }
        };
        write.commit().map_err(|_| StoreError::Unavailable)?;
        Ok(LocalNodeIdentity {
            node,
            incarnation: fresh_incarnation,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalNodeIdentity {
    pub node: NodeIdentity,
    pub incarnation: NodeIncarnation,
}
impl DurableStore for RedbStore {
    fn durable_commit(&mut self, commands: &[Command]) -> Result<(), StoreError> {
        // Generic R4 foundation callers have no evidence summary to write.
        // Record only that an adapter-side transition happened; R4I-A evidence
        // acceptance uses `durable_save_evidence_summary` below instead.
        let write = self
            .database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        {
            let mut table = write
                .open_table(METADATA)
                .map_err(|_| StoreError::Unavailable)?;
            let bytes = format!("{commands:?}").into_bytes();
            table
                .insert("last-generic-command", bytes.as_slice())
                .map_err(|_| StoreError::Unavailable)?;
        }
        write.commit().map_err(|_| StoreError::Unavailable)
    }
}
impl EvidenceDurableStore for RedbStore {
    fn durable_save_evidence_summary(
        &mut self,
        summary: &DurableEvidenceSummary,
        trust_policy_version: u64,
    ) -> Result<(), StoreError> {
        let encoded = encode_summary(summary);
        let write = self
            .database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        {
            let mut metadata = write
                .open_table(METADATA)
                .map_err(|_| StoreError::Unavailable)?;
            metadata
                .insert(
                    TRUST_POLICY_VERSION_KEY,
                    trust_policy_version.to_be_bytes().as_slice(),
                )
                .map_err(|_| StoreError::Unavailable)?;
            let mut table = write
                .open_table(SUMMARIES)
                .map_err(|_| StoreError::Unavailable)?;
            table
                .insert(SUMMARY_KEY, encoded.as_slice())
                .map_err(|_| StoreError::Unavailable)?;
        }
        write.commit().map_err(|_| StoreError::Unavailable)
    }

    fn load_evidence_summary(&self) -> Result<Option<(DurableEvidenceSummary, u64)>, StoreError> {
        let read = self
            .database
            .begin_read()
            .map_err(|_| StoreError::Unavailable)?;
        let table = read
            .open_table(SUMMARIES)
            .map_err(|_| StoreError::Corrupt)?;
        let bytes = match table.get(SUMMARY_KEY).map_err(|_| StoreError::Corrupt)? {
            Some(value) => value.value().to_vec(),
            None => return Ok(None),
        };
        let metadata = read.open_table(METADATA).map_err(|_| StoreError::Corrupt)?;
        let policy_version = metadata
            .get(TRUST_POLICY_VERSION_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .ok_or(StoreError::Corrupt)?
            .value()
            .try_into()
            .map(u64::from_be_bytes)
            .map_err(|_| StoreError::Corrupt)?;
        Ok(Some((decode_summary(&bytes)?, policy_version)))
    }
}

const V2_STREAM_SUMMARIES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("v2-stream-summaries");
const V2_SUPERSESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("v2-supersessions");
const V2_STORAGE_VERSION: &[u8] = b"TRINCARO-STATE-R4IA-2";
const V2_LAYOUT_KEY: &str = "v2-layout";
const V2_LAYOUT_VALUE: &[u8] = b"stream-summaries+supersessions";
const V2_STREAM_COUNT_KEY: &str = "v2-stream-count";
const V2_TRUST_POLICY_VERSION_KEY: &str = "v2-trust-policy-version";
const V2_NODE_IDENTITY_KEY: &str = "v2-node-identity";
const V2_STREAM_MAGIC: &[u8] = b"TSE-STREAM-2";
const MAX_STREAM_RECORD_BYTES: usize = 1024 * 1024;

/// State-owned write-set instrumentation. It describes encoded semantic
/// records, not redb's internal write amplification or filesystem I/O.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RedbV2WriteSet {
    pub stream_keys: Vec<String>,
    pub stream_record_bytes: usize,
    pub global_summary_bytes: usize,
}

/// Granular physical V2 adapter. Every `DurableEvidenceTransition` is mapped
/// to one redb write transaction. V1 data is intentionally rejected rather
/// than reinterpreted or migrated here.
pub struct RedbV2Store {
    database: Database,
    last_write_set: RedbV2WriteSet,
    fail_before_commit: bool,
}
impl RedbV2Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let existed = path.as_ref().exists();
        let database = Database::create(path).map_err(|_| StoreError::Unavailable)?;
        let write = database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        {
            let mut metadata = write
                .open_table(METADATA)
                .map_err(|_| StoreError::Unavailable)?;
            let version = metadata
                .get(STORAGE_VERSION_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            match version.as_deref() {
                Some(V2_STORAGE_VERSION) => {
                    let layout = metadata
                        .get(V2_LAYOUT_KEY)
                        .map_err(|_| StoreError::Unavailable)?
                        .map(|value| value.value().to_vec())
                        .ok_or(StoreError::Corrupt)?;
                    if layout != V2_LAYOUT_VALUE {
                        return Err(StoreError::Corrupt);
                    }
                    decode_v2_stream_count(
                        metadata
                            .get(V2_STREAM_COUNT_KEY)
                            .map_err(|_| StoreError::Unavailable)?
                            .ok_or(StoreError::Corrupt)?
                            .value(),
                    )?;
                }
                Some(STORAGE_VERSION) => return Err(StoreError::MigrationRequired),
                Some(_) => return Err(StoreError::UnsupportedVersion),
                None if existed => return Err(StoreError::Corrupt),
                None => {
                    metadata
                        .insert(STORAGE_VERSION_KEY, V2_STORAGE_VERSION)
                        .map_err(|_| StoreError::Unavailable)?;
                    metadata
                        .insert(V2_LAYOUT_KEY, V2_LAYOUT_VALUE)
                        .map_err(|_| StoreError::Unavailable)?;
                    metadata
                        .insert(V2_STREAM_COUNT_KEY, 0_u64.to_be_bytes().as_slice())
                        .map_err(|_| StoreError::Unavailable)?;
                }
            }
            write
                .open_table(V2_STREAM_SUMMARIES)
                .map_err(|_| StoreError::Unavailable)?;
            write
                .open_table(V2_SUPERSESSIONS)
                .map_err(|_| StoreError::Unavailable)?;
        }
        write.commit().map_err(|_| StoreError::Unavailable)?;
        Ok(Self {
            database,
            last_write_set: RedbV2WriteSet::default(),
            fail_before_commit: false,
        })
    }

    pub fn last_write_set(&self) -> &RedbV2WriteSet {
        &self.last_write_set
    }

    pub fn durable_stream_count(&self) -> Result<u64, StoreError> {
        let read = self
            .database
            .begin_read()
            .map_err(|_| StoreError::Unavailable)?;
        let metadata = read.open_table(METADATA).map_err(|_| StoreError::Corrupt)?;
        let version = metadata
            .get(STORAGE_VERSION_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .map(|value| value.value().to_vec());
        let layout = metadata
            .get(V2_LAYOUT_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .map(|value| value.value().to_vec());
        let count = metadata
            .get(V2_STREAM_COUNT_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .map(|value| value.value().to_vec());
        validate_v2_metadata_values(version.as_deref(), layout.as_deref(), count.as_deref())?;
        decode_v2_stream_count(count.as_deref().ok_or(StoreError::Corrupt)?)
    }

    #[cfg(test)]
    fn inject_precommit_failure(&mut self) {
        self.fail_before_commit = true;
    }

    pub fn stream_record(&self, stream: &StreamId) -> Result<Option<Vec<u8>>, StoreError> {
        let read = self
            .database
            .begin_read()
            .map_err(|_| StoreError::Unavailable)?;
        let table = read
            .open_table(V2_STREAM_SUMMARIES)
            .map_err(|_| StoreError::Corrupt)?;
        table
            .get(v2_stream_key(stream).as_str())
            .map_err(|_| StoreError::Corrupt)
            .map(|value| value.map(|record| record.value().to_vec()))
    }

    pub fn start_local_node(
        &mut self,
        configured_identity: NodeIdentity,
        fresh_incarnation: NodeIncarnation,
    ) -> Result<LocalNodeIdentity, StoreError> {
        let write = self
            .database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        let node = {
            let mut metadata = write
                .open_table(METADATA)
                .map_err(|_| StoreError::Unavailable)?;
            let version = metadata
                .get(STORAGE_VERSION_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            let layout = metadata
                .get(V2_LAYOUT_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            let count = metadata
                .get(V2_STREAM_COUNT_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            validate_v2_metadata_values(version.as_deref(), layout.as_deref(), count.as_deref())?;
            let existing = metadata
                .get(V2_NODE_IDENTITY_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            match existing {
                Some(value) => {
                    let value = String::from_utf8(value).map_err(|_| StoreError::Corrupt)?;
                    if value.is_empty() {
                        return Err(StoreError::Corrupt);
                    }
                    NodeIdentity(value)
                }
                None => {
                    if configured_identity.0.is_empty() {
                        return Err(StoreError::Corrupt);
                    }
                    metadata
                        .insert(V2_NODE_IDENTITY_KEY, configured_identity.0.as_bytes())
                        .map_err(|_| StoreError::Unavailable)?;
                    configured_identity
                }
            }
        };
        write.commit().map_err(|_| StoreError::Unavailable)?;
        Ok(LocalNodeIdentity {
            node,
            incarnation: fresh_incarnation,
        })
    }
}
impl DurableStore for RedbV2Store {
    fn durable_commit(&mut self, commands: &[Command]) -> Result<(), StoreError> {
        let write = self
            .database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        {
            let mut metadata = write
                .open_table(METADATA)
                .map_err(|_| StoreError::Unavailable)?;
            let version = metadata
                .get(STORAGE_VERSION_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            let layout = metadata
                .get(V2_LAYOUT_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            let count = metadata
                .get(V2_STREAM_COUNT_KEY)
                .map_err(|_| StoreError::Unavailable)?
                .map(|value| value.value().to_vec());
            validate_v2_metadata_values(version.as_deref(), layout.as_deref(), count.as_deref())?;
            metadata
                .insert(
                    "v2-last-generic-command",
                    format!("{commands:?}").as_bytes(),
                )
                .map_err(|_| StoreError::Unavailable)?;
        }
        write.commit().map_err(|_| StoreError::Unavailable)
    }
}
impl GranularEvidenceDurableStore for RedbV2Store {
    fn durable_apply_evidence_transition(
        &mut self,
        transition: &DurableEvidenceTransition,
    ) -> Result<(), StoreError> {
        if self.fail_before_commit {
            self.fail_before_commit = false;
            return Err(StoreError::Unavailable);
        }
        let write = self
            .database
            .begin_write()
            .map_err(|_| StoreError::Unavailable)?;
        let mut write_set = RedbV2WriteSet::default();
        let result = (|| {
            let (persisted_trust, mut stream_count) = {
                let metadata = write
                    .open_table(METADATA)
                    .map_err(|_| StoreError::Unavailable)?;
                let version = metadata
                    .get(STORAGE_VERSION_KEY)
                    .map_err(|_| StoreError::Unavailable)?
                    .map(|value| value.value().to_vec());
                let layout = metadata
                    .get(V2_LAYOUT_KEY)
                    .map_err(|_| StoreError::Unavailable)?
                    .map(|value| value.value().to_vec());
                let count = metadata
                    .get(V2_STREAM_COUNT_KEY)
                    .map_err(|_| StoreError::Unavailable)?
                    .map(|value| value.value().to_vec());
                validate_v2_metadata_values(
                    version.as_deref(),
                    layout.as_deref(),
                    count.as_deref(),
                )?;
                let trust = metadata
                    .get(V2_TRUST_POLICY_VERSION_KEY)
                    .map_err(|_| StoreError::Unavailable)?
                    .map(|value| decode_v2_stream_count(value.value()))
                    .transpose()?;
                let count = decode_v2_stream_count(
                    metadata
                        .get(V2_STREAM_COUNT_KEY)
                        .map_err(|_| StoreError::Unavailable)?
                        .ok_or(StoreError::Corrupt)?
                        .value(),
                )?;
                (trust, count)
            };
            if persisted_trust
                .is_some_and(|version| version != transition.expected_trust_policy_version)
            {
                return Err(StoreError::TrustPolicyMismatch);
            }
            let mut bound_trust = None;
            let mut seen_streams = BTreeSet::new();
            {
                let mut streams = write
                    .open_table(V2_STREAM_SUMMARIES)
                    .map_err(|_| StoreError::Unavailable)?;
                let mut supersessions = write
                    .open_table(V2_SUPERSESSIONS)
                    .map_err(|_| StoreError::Unavailable)?;
                for mutation in &transition.mutations {
                    match mutation {
                        DurableEvidenceMutation::BindTrustPolicy { version } => {
                            if *version != transition.expected_trust_policy_version
                                || bound_trust.replace(*version).is_some()
                            {
                                return Err(StoreError::TrustPolicyMismatch);
                            }
                        }
                        DurableEvidenceMutation::UpsertStreamSummary { stream, summary } => {
                            if summary.stream != *stream || !seen_streams.insert(stream.clone()) {
                                return Err(StoreError::Corrupt);
                            }
                            let key = v2_stream_key(stream);
                            if streams
                                .get(key.as_str())
                                .map_err(|_| StoreError::Unavailable)?
                                .is_none()
                            {
                                stream_count =
                                    stream_count.checked_add(1).ok_or(StoreError::Corrupt)?;
                            }
                            let record = encode_v2_stream_summary(summary)?;
                            write_set.stream_record_bytes = write_set
                                .stream_record_bytes
                                .checked_add(record.len())
                                .ok_or(StoreError::Corrupt)?;
                            write_set.stream_keys.push(key.clone());
                            streams
                                .insert(key.as_str(), record.as_slice())
                                .map_err(|_| StoreError::Unavailable)?;
                        }
                        DurableEvidenceMutation::UpdateSupersession { superseded } => {
                            supersessions
                                .retain(|_, _| false)
                                .map_err(|_| StoreError::Unavailable)?;
                            let mut unique = BTreeSet::new();
                            for peer in superseded {
                                if !unique.insert(peer.clone()) {
                                    return Err(StoreError::Corrupt);
                                }
                                let key = v2_peer_key(peer);
                                supersessions
                                    .insert(key.as_str(), b"1".as_slice())
                                    .map_err(|_| StoreError::Unavailable)?;
                            }
                        }
                    }
                }
            }
            if bound_trust != Some(transition.expected_trust_policy_version) {
                return Err(StoreError::TrustPolicyMismatch);
            }
            {
                let mut metadata = write
                    .open_table(METADATA)
                    .map_err(|_| StoreError::Unavailable)?;
                if persisted_trust.is_none() {
                    metadata
                        .insert(
                            V2_TRUST_POLICY_VERSION_KEY,
                            transition
                                .expected_trust_policy_version
                                .to_be_bytes()
                                .as_slice(),
                        )
                        .map_err(|_| StoreError::Unavailable)?;
                }
                metadata
                    .insert(V2_STREAM_COUNT_KEY, stream_count.to_be_bytes().as_slice())
                    .map_err(|_| StoreError::Unavailable)?;
            }
            Ok(())
        })();
        result?;
        write.commit().map_err(|_| StoreError::Unavailable)?;
        self.last_write_set = write_set;
        Ok(())
    }

    fn load_evidence_state(&self) -> Result<Option<RecoveredEvidenceState>, StoreError> {
        let read = self
            .database
            .begin_read()
            .map_err(|_| StoreError::Unavailable)?;
        let metadata = read.open_table(METADATA).map_err(|_| StoreError::Corrupt)?;
        let version = metadata
            .get(STORAGE_VERSION_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .map(|value| value.value().to_vec());
        let layout = metadata
            .get(V2_LAYOUT_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .map(|value| value.value().to_vec());
        let count = metadata
            .get(V2_STREAM_COUNT_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .map(|value| value.value().to_vec());
        validate_v2_metadata_values(version.as_deref(), layout.as_deref(), count.as_deref())?;
        if let Some(node) = metadata
            .get(V2_NODE_IDENTITY_KEY)
            .map_err(|_| StoreError::Corrupt)?
        {
            let node = String::from_utf8(node.value().to_vec()).map_err(|_| StoreError::Corrupt)?;
            if node.is_empty() {
                return Err(StoreError::Corrupt);
            }
        }
        let trust_policy_version = metadata
            .get(V2_TRUST_POLICY_VERSION_KEY)
            .map_err(|_| StoreError::Corrupt)?
            .map(|value| decode_v2_stream_count(value.value()))
            .transpose()?;
        let expected_count = decode_v2_stream_count(
            metadata
                .get(V2_STREAM_COUNT_KEY)
                .map_err(|_| StoreError::Corrupt)?
                .ok_or(StoreError::Corrupt)?
                .value(),
        )?;
        let streams = read
            .open_table(V2_STREAM_SUMMARIES)
            .map_err(|_| StoreError::Corrupt)?;
        let mut summary = DurableEvidenceSummary {
            high_water: vec![],
            fingerprints: vec![],
            conflicts: vec![],
            superseded: vec![],
        };
        let mut actual_count = 0_u64;
        for entry in streams.iter().map_err(|_| StoreError::Corrupt)? {
            let (key, value) = entry.map_err(|_| StoreError::Corrupt)?;
            let stream = decode_v2_stream_key(key.value())?;
            let stream_summary = decode_v2_stream_summary(value.value(), stream.clone())?;
            actual_count = actual_count.checked_add(1).ok_or(StoreError::Corrupt)?;
            if let Some(high_water) = stream_summary.high_water {
                summary.high_water.push((stream.clone(), high_water));
            }
            summary.fingerprints.extend(
                stream_summary
                    .fingerprints
                    .into_iter()
                    .map(|(revision, fingerprint)| ((stream.clone(), revision), fingerprint)),
            );
            summary.conflicts.extend(
                stream_summary
                    .conflicts
                    .into_iter()
                    .map(|revision| (stream.clone(), revision)),
            );
        }
        if actual_count != expected_count {
            return Err(StoreError::Corrupt);
        }
        let supersessions = read
            .open_table(V2_SUPERSESSIONS)
            .map_err(|_| StoreError::Corrupt)?;
        for entry in supersessions.iter().map_err(|_| StoreError::Corrupt)? {
            let (key, value) = entry.map_err(|_| StoreError::Corrupt)?;
            if value.value() != b"1" {
                return Err(StoreError::Corrupt);
            }
            summary.superseded.push(decode_v2_peer_key(key.value())?);
        }
        match trust_policy_version {
            Some(trust_policy_version) => Ok(Some(RecoveredEvidenceState {
                summary,
                trust_policy_version,
            })),
            None if actual_count == 0 && summary.superseded.is_empty() => Ok(None),
            None => Err(StoreError::Corrupt),
        }
    }
}

/// Explicit compatibility adapter for the retained V1 global-summary backend.
/// It exists only until V2.1b maps `GranularEvidenceDurableStore` directly to
/// redb records.  New runtime code must opt into this type by name; RedbStore
/// itself intentionally remains a V1-only `EvidenceDurableStore`.
pub struct V1GlobalSummaryAdapter<S: EvidenceDurableStore> {
    inner: S,
}
impl<S: EvidenceDurableStore> V1GlobalSummaryAdapter<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
    pub fn into_inner(self) -> S {
        self.inner
    }
}
impl<S: EvidenceDurableStore> DurableStore for V1GlobalSummaryAdapter<S> {
    fn durable_commit(&mut self, commands: &[Command]) -> Result<(), StoreError> {
        self.inner.durable_commit(commands)
    }
}
impl<S: EvidenceDurableStore> GranularEvidenceDurableStore for V1GlobalSummaryAdapter<S> {
    fn durable_apply_evidence_transition(
        &mut self,
        transition: &DurableEvidenceTransition,
    ) -> Result<(), StoreError> {
        let (mut summary, persisted_version) = self
            .inner
            .load_evidence_summary()?
            .map(|(summary, version)| (summary, Some(version)))
            .unwrap_or_else(|| {
                (
                    DurableEvidenceSummary {
                        high_water: vec![],
                        fingerprints: vec![],
                        conflicts: vec![],
                        superseded: vec![],
                    },
                    None,
                )
            });
        if persisted_version
            .is_some_and(|version| version != transition.expected_trust_policy_version)
        {
            return Err(StoreError::TrustPolicyMismatch);
        }
        let mut bound_version = None;
        for mutation in &transition.mutations {
            match mutation {
                DurableEvidenceMutation::BindTrustPolicy { version } => {
                    if *version != transition.expected_trust_policy_version {
                        return Err(StoreError::TrustPolicyMismatch);
                    }
                    bound_version = Some(*version);
                }
                DurableEvidenceMutation::UpsertStreamSummary {
                    stream,
                    summary: stream_summary,
                } => {
                    summary.high_water.retain(|(known, _)| known != stream);
                    summary
                        .fingerprints
                        .retain(|((known, _), _)| known != stream);
                    summary.conflicts.retain(|(known, _)| known != stream);
                    if let Some(high_water) = stream_summary.high_water {
                        summary.high_water.push((stream.clone(), high_water));
                    }
                    summary
                        .fingerprints
                        .extend(stream_summary.fingerprints.iter().map(
                            |(revision, fingerprint)| {
                                ((stream.clone(), *revision), fingerprint.clone())
                            },
                        ));
                    summary.conflicts.extend(
                        stream_summary
                            .conflicts
                            .iter()
                            .map(|revision| (stream.clone(), *revision)),
                    );
                }
                DurableEvidenceMutation::UpdateSupersession { superseded } => {
                    summary.superseded = superseded.clone();
                }
            }
        }
        self.inner.durable_save_evidence_summary(
            &summary,
            bound_version.ok_or(StoreError::TrustPolicyMismatch)?,
        )
    }

    fn load_evidence_state(&self) -> Result<Option<RecoveredEvidenceState>, StoreError> {
        self.inner.load_evidence_summary().map(|value| {
            value.map(|(summary, trust_policy_version)| RecoveredEvidenceState {
                summary,
                trust_policy_version,
            })
        })
    }
}

const SUMMARY_MAGIC: &[u8] = b"TSE-SUMMARY-1";
const MAX_SUMMARY_BYTES: usize = 32 * 1024 * 1024;
#[cfg(test)]
std::thread_local! {
    static GLOBAL_SUMMARY_ENCODE_CALLS: Cell<usize> = const { Cell::new(0) };
}

fn encode_string(output: &mut Vec<u8>, value: &str) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value.as_bytes());
}
fn encode_peer(output: &mut Vec<u8>, peer: &PeerRef) {
    encode_string(output, &peer.node.0);
    encode_string(output, &peer.incarnation.0);
}
fn encode_stream(output: &mut Vec<u8>, stream: &StreamId) {
    encode_peer(output, &stream.producer);
    encode_string(output, &stream.domain);
    encode_string(output, &stream.namespace);
}
fn encode_count(output: &mut Vec<u8>, count: usize) {
    output.extend_from_slice(&(count as u32).to_be_bytes());
}
fn encode_summary(summary: &DurableEvidenceSummary) -> Vec<u8> {
    #[cfg(test)]
    GLOBAL_SUMMARY_ENCODE_CALLS.with(|count| count.set(count.get().saturating_add(1)));
    let mut output = SUMMARY_MAGIC.to_vec();
    encode_count(&mut output, summary.high_water.len());
    for (stream, revision) in &summary.high_water {
        encode_stream(&mut output, stream);
        output.extend_from_slice(&revision.0.to_be_bytes());
    }
    encode_count(&mut output, summary.fingerprints.len());
    for ((stream, revision), fingerprint) in &summary.fingerprints {
        encode_stream(&mut output, stream);
        output.extend_from_slice(&revision.0.to_be_bytes());
        output.extend_from_slice(&fingerprint.0);
    }
    encode_count(&mut output, summary.conflicts.len());
    for (stream, revision) in &summary.conflicts {
        encode_stream(&mut output, stream);
        output.extend_from_slice(&revision.0.to_be_bytes());
    }
    encode_count(&mut output, summary.superseded.len());
    for peer in &summary.superseded {
        encode_peer(&mut output, peer);
    }
    output
}

fn take<'a>(input: &'a [u8], index: &mut usize, size: usize) -> Result<&'a [u8], StoreError> {
    let end = index.checked_add(size).ok_or(StoreError::Corrupt)?;
    let result = input.get(*index..end).ok_or(StoreError::Corrupt)?;
    *index = end;
    Ok(result)
}
fn decode_u32(input: &[u8], index: &mut usize) -> Result<usize, StoreError> {
    let bytes: [u8; 4] = take(input, index, 4)?
        .try_into()
        .map_err(|_| StoreError::Corrupt)?;
    Ok(u32::from_be_bytes(bytes) as usize)
}
fn decode_u64(input: &[u8], index: &mut usize) -> Result<u64, StoreError> {
    let bytes: [u8; 8] = take(input, index, 8)?
        .try_into()
        .map_err(|_| StoreError::Corrupt)?;
    Ok(u64::from_be_bytes(bytes))
}
fn decode_string(input: &[u8], index: &mut usize) -> Result<String, StoreError> {
    let length = decode_u32(input, index)?;
    let bytes = take(input, index, length)?;
    String::from_utf8(bytes.to_vec()).map_err(|_| StoreError::Corrupt)
}
fn decode_peer(input: &[u8], index: &mut usize) -> Result<PeerRef, StoreError> {
    Ok(PeerRef {
        node: NodeIdentity(decode_string(input, index)?),
        incarnation: NodeIncarnation(decode_string(input, index)?),
    })
}
fn decode_stream(input: &[u8], index: &mut usize) -> Result<StreamId, StoreError> {
    Ok(StreamId {
        producer: decode_peer(input, index)?,
        domain: decode_string(input, index)?,
        namespace: decode_string(input, index)?,
    })
}
fn decode_count(input: &[u8], index: &mut usize) -> Result<usize, StoreError> {
    let count = decode_u32(input, index)?;
    // At least one byte/entry must remain. This rejects hostile count fields
    // before they can drive unbounded allocation during recovery.
    if count > input.len().saturating_sub(*index) {
        return Err(StoreError::Corrupt);
    }
    Ok(count)
}
fn decode_summary(input: &[u8]) -> Result<DurableEvidenceSummary, StoreError> {
    if input.len() > MAX_SUMMARY_BYTES || !input.starts_with(SUMMARY_MAGIC) {
        return Err(StoreError::Corrupt);
    }
    let mut index = SUMMARY_MAGIC.len();
    let high_water = (0..decode_count(input, &mut index)?)
        .map(|_| {
            Ok((
                decode_stream(input, &mut index)?,
                Revision(decode_u64(input, &mut index)?),
            ))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let fingerprints = (0..decode_count(input, &mut index)?)
        .map(|_| {
            Ok((
                (
                    decode_stream(input, &mut index)?,
                    Revision(decode_u64(input, &mut index)?),
                ),
                SemanticFingerprint(
                    take(input, &mut index, 32)?
                        .try_into()
                        .map_err(|_| StoreError::Corrupt)?,
                ),
            ))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let conflicts = (0..decode_count(input, &mut index)?)
        .map(|_| {
            Ok((
                decode_stream(input, &mut index)?,
                Revision(decode_u64(input, &mut index)?),
            ))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let superseded = (0..decode_count(input, &mut index)?)
        .map(|_| decode_peer(input, &mut index))
        .collect::<Result<Vec<_>, StoreError>>()?;
    if index != input.len() {
        return Err(StoreError::Corrupt);
    }
    Ok(DurableEvidenceSummary {
        high_water,
        fingerprints,
        conflicts,
        superseded,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn hex_decode(text: &str) -> Result<Vec<u8>, StoreError> {
    if !text.len().is_multiple_of(2) {
        return Err(StoreError::Corrupt);
    }
    (0..text.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&text[index..index + 2], 16).map_err(|_| StoreError::Corrupt)
        })
        .collect()
}
fn v2_stream_key(stream: &StreamId) -> String {
    let mut bytes = Vec::new();
    encode_stream(&mut bytes, stream);
    hex_encode(&bytes)
}
fn v2_peer_key(peer: &PeerRef) -> String {
    let mut bytes = Vec::new();
    encode_peer(&mut bytes, peer);
    hex_encode(&bytes)
}
fn decode_v2_stream_key(key: &str) -> Result<StreamId, StoreError> {
    let bytes = hex_decode(key)?;
    let mut index = 0;
    let stream = decode_stream(&bytes, &mut index)?;
    if index != bytes.len() || stream.domain.is_empty() || stream.namespace.is_empty() {
        return Err(StoreError::Corrupt);
    }
    Ok(stream)
}
fn decode_v2_peer_key(key: &str) -> Result<PeerRef, StoreError> {
    let bytes = hex_decode(key)?;
    let mut index = 0;
    let peer = decode_peer(&bytes, &mut index)?;
    if index != bytes.len() || peer.node.0.is_empty() || peer.incarnation.0.is_empty() {
        return Err(StoreError::Corrupt);
    }
    Ok(peer)
}
fn decode_v2_stream_count(bytes: &[u8]) -> Result<u64, StoreError> {
    if bytes.len() != 8 {
        return Err(StoreError::Corrupt);
    }
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| StoreError::Corrupt)?,
    ))
}
fn validate_v2_metadata_values(
    version: Option<&[u8]>,
    layout: Option<&[u8]>,
    count: Option<&[u8]>,
) -> Result<(), StoreError> {
    let version = version.ok_or(StoreError::Corrupt)?;
    if version != V2_STORAGE_VERSION {
        return match version {
            STORAGE_VERSION => Err(StoreError::MigrationRequired),
            _ => Err(StoreError::UnsupportedVersion),
        };
    }
    if layout.ok_or(StoreError::Corrupt)? != V2_LAYOUT_VALUE {
        return Err(StoreError::Corrupt);
    }
    decode_v2_stream_count(count.ok_or(StoreError::Corrupt)?)?;
    Ok(())
}
fn encode_v2_stream_summary(summary: &DurableStreamSummary) -> Result<Vec<u8>, StoreError> {
    let fingerprint_count =
        u32::try_from(summary.fingerprints.len()).map_err(|_| StoreError::Corrupt)?;
    let conflict_count = u32::try_from(summary.conflicts.len()).map_err(|_| StoreError::Corrupt)?;
    let mut output = V2_STREAM_MAGIC.to_vec();
    match summary.high_water {
        Some(revision) => {
            output.push(1);
            output.extend_from_slice(&revision.0.to_be_bytes());
        }
        None => output.push(0),
    }
    output.extend_from_slice(&fingerprint_count.to_be_bytes());
    for (revision, fingerprint) in &summary.fingerprints {
        output.extend_from_slice(&revision.0.to_be_bytes());
        output.extend_from_slice(&fingerprint.0);
    }
    output.extend_from_slice(&conflict_count.to_be_bytes());
    for revision in &summary.conflicts {
        output.extend_from_slice(&revision.0.to_be_bytes());
    }
    if output.len() > MAX_STREAM_RECORD_BYTES {
        return Err(StoreError::Corrupt);
    }
    Ok(output)
}
fn decode_v2_stream_summary(
    bytes: &[u8],
    stream: StreamId,
) -> Result<DurableStreamSummary, StoreError> {
    if bytes.len() > MAX_STREAM_RECORD_BYTES || !bytes.starts_with(V2_STREAM_MAGIC) {
        return Err(StoreError::Corrupt);
    }
    let mut index = V2_STREAM_MAGIC.len();
    let high_water = match *take(bytes, &mut index, 1)?
        .first()
        .ok_or(StoreError::Corrupt)?
    {
        0 => None,
        1 => Some(Revision(decode_u64(bytes, &mut index)?)),
        _ => return Err(StoreError::Corrupt),
    };
    let fingerprint_count = decode_u32(bytes, &mut index)?;
    let limits = RetentionLimits::default();
    if fingerprint_count > limits.fingerprints_per_stream
        || fingerprint_count > bytes.len().saturating_sub(index) / 40
    {
        return Err(StoreError::Corrupt);
    }
    let mut fingerprints = Vec::with_capacity(fingerprint_count);
    let mut known_fingerprints = BTreeSet::new();
    for _ in 0..fingerprint_count {
        let revision = Revision(decode_u64(bytes, &mut index)?);
        let fingerprint = SemanticFingerprint(
            take(bytes, &mut index, 32)?
                .try_into()
                .map_err(|_| StoreError::Corrupt)?,
        );
        if !known_fingerprints.insert(revision) {
            return Err(StoreError::Corrupt);
        }
        fingerprints.push((revision, fingerprint));
    }
    let conflict_count = decode_u32(bytes, &mut index)?;
    if conflict_count > limits.conflicts_per_stream
        || conflict_count > bytes.len().saturating_sub(index) / 8
    {
        return Err(StoreError::Corrupt);
    }
    let mut conflicts = Vec::with_capacity(conflict_count);
    let mut known_conflicts = BTreeSet::new();
    for _ in 0..conflict_count {
        let revision = Revision(decode_u64(bytes, &mut index)?);
        if !known_conflicts.insert(revision) {
            return Err(StoreError::Corrupt);
        }
        conflicts.push(revision);
    }
    if index != bytes.len() {
        return Err(StoreError::Corrupt);
    }
    if let Some(high_water) = high_water {
        if fingerprints
            .iter()
            .any(|(revision, _)| *revision > high_water)
            || conflicts.iter().any(|revision| *revision > high_water)
        {
            return Err(StoreError::Corrupt);
        }
    } else if !fingerprints.is_empty() || !conflicts.is_empty() {
        return Err(StoreError::Corrupt);
    }
    Ok(DurableStreamSummary {
        stream,
        high_water,
        fingerprints,
        conflicts,
    })
}

pub struct FileStore {
    path: PathBuf,
}
impl FileStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let bytes = fs::read(&path).map_err(|_| StoreError::Unavailable)?;
            if !bytes.starts_with(b"TRINCARO-STATE-R4I-V1\n") {
                return Err(StoreError::UnsupportedVersion);
            }
        }
        Ok(Self { path })
    }
}
impl DurableStore for FileStore {
    fn durable_commit(&mut self, commands: &[Command]) -> Result<(), StoreError> {
        let mut record = b"TRINCARO-STATE-R4I-V1\n".to_vec();
        record.extend(format!("{commands:?}\n").as_bytes());
        let temporary = self.path.with_extension("tmp");
        fs::write(&temporary, record).map_err(|_| StoreError::Unavailable)?;
        fs::rename(temporary, &self.path).map_err(|_| StoreError::Unavailable)
    }
}

pub struct Runtime<S: DurableStore> {
    state: State,
    store: S,
}
impl<S: DurableStore> Runtime<S> {
    pub fn new(state: State, store: S) -> Self {
        Self { state, store }
    }
    pub fn apply(&mut self, transition: Transition) -> Result<Transition, StoreError> {
        self.store.durable_commit(&transition.commands)?;
        Ok(transition)
    }
    pub fn state_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use proptest::prelude::*;
    use sha2::Digest;
    use std::time::{SystemTime, UNIX_EPOCH};
    use trincaro_state_kernel::Command;
    use trincaro_state_kernel::{NodeIncarnation, Revision, SemanticFingerprint};
    struct Failing;
    impl DurableStore for Failing {
        fn durable_commit(&mut self, _: &[Command]) -> Result<(), StoreError> {
            Err(StoreError::Unavailable)
        }
    }
    #[test]
    fn failed_durable_store_is_not_success() {
        let mut runtime = Runtime::new(State::default(), Failing);
        assert_eq!(
            runtime.apply(Transition {
                replay: None,
                authority: None,
                commands: vec![Command::PersistSummary]
            }),
            Err(StoreError::Unavailable)
        );
    }

    fn signed() -> (AuthenticatedEnvelope, Vec<u8>, LocalTrustPolicy) {
        let secret = SigningKey::from_bytes(&[7; 32]);
        let payload = b"payload".to_vec();
        let producer = trincaro_state_kernel::PeerRef {
            node: NodeIdentity("node-1".into()),
            incarnation: NodeIncarnation("inc-1".into()),
        };
        let mut envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer: producer.clone(),
            key_generation: SigningKeyGeneration("k1".into()),
            domain: "machines".into(),
            namespace: "default".into(),
            revision: Revision(10),
            schema: "state.example/v1".into(),
            fingerprint: SemanticFingerprint::from_semantic_text("fp-a"),
            payload_digest: AuthenticatedEnvelope::payload_digest(&payload),
            credential_reference: "local".into(),
            signature: vec![],
        };
        envelope.signature = secret
            .sign(&envelope.canonical_signing_bytes())
            .to_bytes()
            .to_vec();
        let mut policy = LocalTrustPolicy::default();
        policy.authorize(
            producer.node,
            producer.incarnation.0,
            SigningKeyGeneration("k1".into()),
            secret.verifying_key().to_bytes(),
            KeyStatus::Active,
        );
        (envelope, payload, policy)
    }
    fn limits() -> ResourceLimits {
        ResourceLimits {
            max_envelope_bytes: 4096,
            max_payload_bytes: 4096,
            max_streams: 2,
            max_producers: 2,
            ingress_units: 4096,
            verification_units: 2,
            producer_units: 2,
        }
    }
    fn resign(envelope: &mut AuthenticatedEnvelope) {
        let secret = SigningKey::from_bytes(&[7; 32]);
        envelope.signature = secret
            .sign(&envelope.canonical_signing_bytes())
            .to_bytes()
            .to_vec();
    }
    fn store_path(label: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        std::env::temp_dir().join(format!("trincaro-r4ia-{label}-{stamp}.redb"))
    }
    #[test]
    fn authenticated_publish_classifies_replay() {
        let (envelope, payload, policy) = signed();
        let mut runtime = EvidenceRuntime::new(FailingOk, policy, limits());
        assert_eq!(
            runtime.publish(envelope.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(
            runtime.publish(envelope.clone(), &payload, Failpoint::None),
            PublishStatus::Exact
        );
        let mut altered = envelope;
        altered.revision = trincaro_state_kernel::Revision(7);
        assert_eq!(
            runtime.publish(altered, &payload, Failpoint::None),
            PublishStatus::InvalidSignature
        );
    }

    #[test]
    fn observer_projection_uses_only_accepted_runtime_evidence() {
        let (envelope, payload, policy) = signed();
        let mut runtime = EvidenceRuntime::new(FailingOk, policy, limits());
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        let projection = runtime.observer_projection(
            ObserverContext {
                identity: "local-consumer".into(),
            },
            ProjectionReference {
                identity: "runtime-accepted-evidence".into(),
                version: 1,
            },
        );
        assert_eq!(projection.evidence_references().count(), 1);
        assert_eq!(projection.context().identity, "local-consumer");
    }

    struct FailingOk;
    impl DurableStore for FailingOk {
        fn durable_commit(&mut self, _: &[Command]) -> Result<(), StoreError> {
            Ok(())
        }
    }
    impl GranularEvidenceDurableStore for FailingOk {
        fn durable_apply_evidence_transition(
            &mut self,
            _: &DurableEvidenceTransition,
        ) -> Result<(), StoreError> {
            Ok(())
        }
        fn load_evidence_state(&self) -> Result<Option<RecoveredEvidenceState>, StoreError> {
            Ok(None)
        }
    }

    #[derive(Clone, Default)]
    struct GranularSpyStore {
        streams: BTreeMap<StreamId, DurableStreamSummary>,
        superseded: Vec<PeerRef>,
        trust_policy_version: Option<u64>,
        writes: Vec<Vec<StreamId>>,
        fail_next: bool,
    }
    impl GranularSpyStore {
        fn written_streams(&self) -> &[Vec<StreamId>] {
            &self.writes
        }
        fn stream(&self, stream: &StreamId) -> Option<&DurableStreamSummary> {
            self.streams.get(stream)
        }
        fn recovered_summary(&self) -> DurableEvidenceSummary {
            let mut summary = DurableEvidenceSummary {
                high_water: vec![],
                fingerprints: vec![],
                conflicts: vec![],
                superseded: self.superseded.clone(),
            };
            for stream in self.streams.values() {
                if let Some(high_water) = stream.high_water {
                    summary.high_water.push((stream.stream.clone(), high_water));
                }
                summary.fingerprints.extend(stream.fingerprints.iter().map(
                    |(revision, fingerprint)| {
                        ((stream.stream.clone(), *revision), fingerprint.clone())
                    },
                ));
                summary.conflicts.extend(
                    stream
                        .conflicts
                        .iter()
                        .map(|revision| (stream.stream.clone(), *revision)),
                );
            }
            summary
        }
    }
    impl DurableStore for GranularSpyStore {
        fn durable_commit(&mut self, _: &[Command]) -> Result<(), StoreError> {
            Ok(())
        }
    }
    impl GranularEvidenceDurableStore for GranularSpyStore {
        fn durable_apply_evidence_transition(
            &mut self,
            transition: &DurableEvidenceTransition,
        ) -> Result<(), StoreError> {
            if self.fail_next {
                self.fail_next = false;
                return Err(StoreError::Unavailable);
            }
            if self
                .trust_policy_version
                .is_some_and(|version| version != transition.expected_trust_policy_version)
            {
                return Err(StoreError::TrustPolicyMismatch);
            }
            let mut streams = self.streams.clone();
            let mut superseded = self.superseded.clone();
            let mut trust_policy_version = self.trust_policy_version;
            let mut written = Vec::new();
            for mutation in &transition.mutations {
                match mutation {
                    DurableEvidenceMutation::UpsertStreamSummary { stream, summary } => {
                        streams.insert(stream.clone(), (**summary).clone());
                        written.push(stream.clone());
                    }
                    DurableEvidenceMutation::UpdateSupersession { superseded: next } => {
                        superseded = next.clone();
                    }
                    DurableEvidenceMutation::BindTrustPolicy { version } => {
                        if *version != transition.expected_trust_policy_version {
                            return Err(StoreError::TrustPolicyMismatch);
                        }
                        trust_policy_version = Some(*version);
                    }
                }
            }
            if trust_policy_version != Some(transition.expected_trust_policy_version) {
                return Err(StoreError::TrustPolicyMismatch);
            }
            self.streams = streams;
            self.superseded = superseded;
            self.trust_policy_version = trust_policy_version;
            self.writes.push(written);
            Ok(())
        }

        fn load_evidence_state(&self) -> Result<Option<RecoveredEvidenceState>, StoreError> {
            Ok(self
                .trust_policy_version
                .map(|trust_policy_version| RecoveredEvidenceState {
                    summary: self.recovered_summary(),
                    trust_policy_version,
                }))
        }
    }

    fn alternate_stream(envelope: &AuthenticatedEnvelope) -> AuthenticatedEnvelope {
        let mut alternate = envelope.clone();
        alternate.namespace = "secondary".into();
        alternate.fingerprint = SemanticFingerprint::from_semantic_text("fp-secondary");
        resign(&mut alternate);
        alternate
    }

    #[test]
    fn granular_spy_writes_only_the_affected_stream_and_recovers_both() {
        let (a, payload, policy) = signed();
        let b = alternate_stream(&a);
        let stream_a = a.publication().stream;
        let stream_b = b.publication().stream;
        let mut runtime =
            EvidenceRuntime::new(GranularSpyStore::default(), policy.clone(), limits());

        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(runtime.store().written_streams(), &[vec![stream_a.clone()]]);
        assert_eq!(
            runtime.publish(b.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(runtime.store().written_streams()[1], vec![stream_b.clone()]);
        let persisted_b = runtime
            .store()
            .stream(&stream_b)
            .cloned()
            .expect("B record");

        let mut a_next = a.clone();
        a_next.revision = Revision(11);
        a_next.fingerprint = SemanticFingerprint::from_semantic_text("fp-a-next");
        resign(&mut a_next);
        assert_eq!(
            runtime.publish(a_next, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(runtime.store().written_streams()[2], vec![stream_a.clone()]);
        assert_eq!(runtime.store().stream(&stream_b), Some(&persisted_b));

        let store = runtime.store().clone();
        let mut recovered =
            EvidenceRuntime::recover(store, policy, limits()).expect("recover granular");
        assert_eq!(
            recovered.publish(a, &payload, Failpoint::None),
            PublishStatus::Exact
        );
        assert_eq!(
            recovered.publish(b, &payload, Failpoint::None),
            PublishStatus::Exact
        );
    }

    #[test]
    fn granular_spy_preserves_replay_conflict_and_compaction_safety() {
        let (a, payload, policy) = signed();
        let b = alternate_stream(&a);
        let stream_a = a.publication().stream;
        let stream_b = b.publication().stream;
        let mut runtime =
            EvidenceRuntime::new(GranularSpyStore::default(), policy.clone(), limits());
        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(
            runtime.publish(b.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        let persisted_b = runtime
            .store()
            .stream(&stream_b)
            .cloned()
            .expect("B record");
        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::Exact
        );
        let mut conflict = a.clone();
        conflict.fingerprint = SemanticFingerprint::from_semantic_text("fp-conflict");
        resign(&mut conflict);
        assert_eq!(
            runtime.publish(conflict, &payload, Failpoint::None),
            PublishStatus::Conflict
        );
        runtime
            .compact_drop_fingerprint(&stream_a, Revision(10))
            .expect("compact A");
        assert_eq!(
            runtime.store().written_streams().last(),
            Some(&vec![stream_a.clone()])
        );
        assert_eq!(runtime.store().stream(&stream_b), Some(&persisted_b));

        let store = runtime.store().clone();
        let mut recovered =
            EvidenceRuntime::recover(store, policy, limits()).expect("recover granular");
        assert_eq!(
            recovered.publish(a, &payload, Failpoint::None),
            PublishStatus::Conflict
        );
    }

    #[test]
    fn granular_spy_makes_supersession_durable_without_stream_rewrites() {
        let (a, payload, policy) = signed();
        let stream_a = a.publication().stream;
        let peer = a.producer.clone();
        let mut runtime =
            EvidenceRuntime::new(GranularSpyStore::default(), policy.clone(), limits());
        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        runtime.supersede(peer).expect("supersede");
        assert_eq!(runtime.store().written_streams()[1], Vec::<StreamId>::new());
        assert!(runtime.store().stream(&stream_a).is_some());
        let store = runtime.store().clone();
        let mut recovered = EvidenceRuntime::recover(store, policy, limits()).expect("recover");
        assert_eq!(
            recovered.publish(a, &payload, Failpoint::None),
            PublishStatus::RejectedSuperseded
        );
    }

    #[test]
    fn granular_spy_does_not_persist_no_change_replays_or_rejections() {
        let (a, payload, policy) = signed();
        let mut runtime = EvidenceRuntime::new(GranularSpyStore::default(), policy, limits());
        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(runtime.store().written_streams().len(), 1);
        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::Exact
        );
        let mut stale = a.clone();
        stale.revision = Revision(7);
        stale.fingerprint = SemanticFingerprint::from_semantic_text("fp-no-write-stale");
        resign(&mut stale);
        assert_eq!(
            runtime.publish(stale, &payload, Failpoint::None),
            PublishStatus::Stale
        );
        assert_eq!(runtime.store().written_streams().len(), 1);
        runtime
            .supersede(a.producer.clone())
            .expect("durable supersession");
        assert_eq!(runtime.store().written_streams().len(), 2);
        assert_eq!(
            runtime.publish(a, &payload, Failpoint::None),
            PublishStatus::RejectedSuperseded
        );
        assert_eq!(runtime.store().written_streams().len(), 2);
    }

    #[test]
    fn granular_spy_failure_is_atomic_and_not_visible_to_runtime() {
        let (a, payload, policy) = signed();
        let mut runtime = EvidenceRuntime::new(
            GranularSpyStore {
                fail_next: true,
                ..GranularSpyStore::default()
            },
            policy,
            limits(),
        );
        assert_eq!(
            runtime.publish(a, &payload, Failpoint::None),
            PublishStatus::StorageFailure
        );
        assert!(runtime.store().streams.is_empty());
        assert!(runtime.store().written_streams().is_empty());
        assert_eq!(
            runtime.publish(signed().0, &payload, Failpoint::None),
            PublishStatus::StorageFailure,
            "storage-error outcome is conservatively unavailable until recovery"
        );

        let stream = StreamId {
            producer: PeerRef {
                node: NodeIdentity("n".into()),
                incarnation: NodeIncarnation("i".into()),
            },
            domain: "d".into(),
            namespace: "n".into(),
        };
        let transition = DurableEvidenceTransition {
            expected_trust_policy_version: 0,
            mutations: vec![
                DurableEvidenceMutation::BindTrustPolicy { version: 0 },
                DurableEvidenceMutation::UpsertStreamSummary {
                    stream: stream.clone(),
                    summary: Box::new(DurableStreamSummary {
                        stream: stream.clone(),
                        high_water: Some(Revision(1)),
                        fingerprints: vec![],
                        conflicts: vec![],
                    }),
                },
                DurableEvidenceMutation::UpdateSupersession {
                    superseded: vec![stream.producer.clone()],
                },
            ],
        };
        let mut store = GranularSpyStore {
            fail_next: true,
            ..GranularSpyStore::default()
        };
        assert_eq!(
            store.durable_apply_evidence_transition(&transition),
            Err(StoreError::Unavailable)
        );
        assert!(store.streams.is_empty());
        assert!(store.superseded.is_empty());
        assert!(store.trust_policy_version.is_none());
    }

    #[test]
    fn concurrent_same_stream_publications_cannot_regress_high_watermark() {
        let (a, payload, policy) = signed();
        let mut newer = a.clone();
        newer.revision = Revision(11);
        newer.fingerprint = SemanticFingerprint::from_semantic_text("fp-newer");
        resign(&mut newer);
        let runtime = std::sync::Arc::new(std::sync::Mutex::new(EvidenceRuntime::new(
            GranularSpyStore::default(),
            policy,
            limits(),
        )));
        let first = {
            let runtime = runtime.clone();
            let payload = payload.clone();
            std::thread::spawn(move || {
                runtime
                    .lock()
                    .expect("runtime lock")
                    .publish(newer, &payload, Failpoint::None)
            })
        };
        let second = {
            let runtime = runtime.clone();
            let payload = payload.clone();
            std::thread::spawn(move || {
                runtime
                    .lock()
                    .expect("runtime lock")
                    .publish(a, &payload, Failpoint::None)
            })
        };
        assert_eq!(
            first.join().expect("newer publish"),
            PublishStatus::Accepted
        );
        let older = second.join().expect("older publish");
        assert!(matches!(
            older,
            PublishStatus::Accepted | PublishStatus::Stale
        ));
        let runtime = runtime.lock().expect("runtime lock");
        let summary = runtime
            .store()
            .stream(&StreamId {
                producer: PeerRef {
                    node: NodeIdentity("node-1".into()),
                    incarnation: NodeIncarnation("inc-1".into()),
                },
                domain: "machines".into(),
                namespace: "default".into(),
            })
            .expect("stream summary");
        assert_eq!(summary.high_water, Some(Revision(11)));
    }

    #[test]
    fn redb_v2_writes_only_affected_stream_records() {
        let path = store_path("v2-granular");
        let (a, payload, policy) = signed();
        let b = alternate_stream(&a);
        let stream_a = a.publication().stream;
        let stream_b = b.publication().stream;
        let store = RedbV2Store::open(&path).expect("open V2");
        let mut runtime = EvidenceRuntime::new(store, policy, limits());
        GLOBAL_SUMMARY_ENCODE_CALLS.with(|count| count.set(0));

        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        let first = runtime.store().last_write_set().clone();
        assert_eq!(first.stream_keys, vec![v2_stream_key(&stream_a)]);
        assert!(first.stream_record_bytes > 0);
        assert_eq!(first.global_summary_bytes, 0);
        GLOBAL_SUMMARY_ENCODE_CALLS.with(|count| {
            assert_eq!(
                count.get(),
                0,
                "V2 publication must not invoke V1 global-summary serialization"
            );
        });
        assert_eq!(runtime.store().durable_stream_count().expect("count"), 1);
        let record_a = runtime
            .store()
            .stream_record(&stream_a)
            .expect("read A")
            .expect("A record");

        assert_eq!(
            runtime.publish(b.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(
            runtime.store().last_write_set().stream_keys,
            vec![v2_stream_key(&stream_b)]
        );
        assert_eq!(
            runtime.store().stream_record(&stream_a).expect("read A"),
            Some(record_a.clone())
        );
        assert_eq!(runtime.store().durable_stream_count().expect("count"), 2);
        let record_b = runtime
            .store()
            .stream_record(&stream_b)
            .expect("read B")
            .expect("B record");

        let mut a_next = a.clone();
        a_next.revision = Revision(11);
        a_next.fingerprint = SemanticFingerprint::from_semantic_text("fp-a-next");
        resign(&mut a_next);
        assert_eq!(
            runtime.publish(a_next, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        assert_eq!(
            runtime.store().last_write_set().stream_keys,
            vec![v2_stream_key(&stream_a)]
        );
        assert_eq!(
            runtime.store().stream_record(&stream_b).expect("read B"),
            Some(record_b.clone())
        );

        runtime
            .compact_drop_fingerprint(&stream_a, Revision(10))
            .expect("compact A");
        assert_eq!(
            runtime.store().last_write_set().stream_keys,
            vec![v2_stream_key(&stream_a)]
        );
        assert_eq!(
            runtime.store().stream_record(&stream_b).expect("read B"),
            Some(record_b.clone())
        );

        runtime
            .supersede(a.producer.clone())
            .expect("durable supersession");
        assert!(runtime.store().last_write_set().stream_keys.is_empty());
        assert_eq!(
            runtime.store().stream_record(&stream_b).expect("read B"),
            Some(record_b)
        );
        GLOBAL_SUMMARY_ENCODE_CALLS.with(|count| {
            assert_eq!(
                count.get(),
                0,
                "no V2 transition may serialize the V1 global summary"
            );
        });
        drop(runtime);
        std::fs::remove_file(path).expect("cleanup V2");
    }

    #[test]
    fn redb_v2_recovers_replay_conflict_compaction_and_supersession() {
        let path = store_path("v2-recovery");
        let (a, payload, policy) = signed();
        let stream = a.publication().stream;
        {
            let store = RedbV2Store::open(&path).expect("open V2");
            let mut runtime = EvidenceRuntime::new(store, policy.clone(), limits());
            assert_eq!(
                runtime.publish(a.clone(), &payload, Failpoint::None),
                PublishStatus::Accepted
            );
            let mut conflict = a.clone();
            conflict.fingerprint = SemanticFingerprint::from_semantic_text("fp-v2-conflict");
            resign(&mut conflict);
            assert_eq!(
                runtime.publish(conflict, &payload, Failpoint::None),
                PublishStatus::Conflict
            );
            runtime
                .compact_drop_fingerprint(&stream, Revision(10))
                .expect("compact conflict stream");
        }
        {
            let store = RedbV2Store::open(&path).expect("reopen V2");
            let mut runtime =
                EvidenceRuntime::recover(store, policy.clone(), limits()).expect("recover V2");
            assert_eq!(
                runtime.publish(a.clone(), &payload, Failpoint::None),
                PublishStatus::Conflict
            );
            let mut stale = a.clone();
            stale.revision = Revision(7);
            stale.fingerprint = SemanticFingerprint::from_semantic_text("fp-v2-old");
            resign(&mut stale);
            assert_eq!(
                runtime.publish(stale, &payload, Failpoint::None),
                PublishStatus::Stale
            );
            runtime.supersede(a.producer.clone()).expect("supersede V2");
        }
        let store = RedbV2Store::open(&path).expect("second V2 reopen");
        let mut runtime = EvidenceRuntime::recover(store, policy, limits()).expect("recover V2");
        assert_eq!(
            runtime.publish(a, &payload, Failpoint::None),
            PublishStatus::RejectedSuperseded
        );
        drop(runtime);
        std::fs::remove_file(path).expect("cleanup V2");
    }

    #[test]
    fn redb_v2_rejects_v1_mismatched_trust_and_malformed_required_state() {
        let v1_path = store_path("v2-rejects-v1");
        drop(RedbStore::open(&v1_path).expect("open V1"));
        assert_eq!(
            RedbV2Store::open(&v1_path).err(),
            Some(StoreError::MigrationRequired)
        );
        std::fs::remove_file(v1_path).expect("cleanup V1");

        let trust_path = store_path("v2-trust");
        let (a, payload, mut policy) = signed();
        policy.version = 1;
        {
            let store = RedbV2Store::open(&trust_path).expect("open V2");
            let mut runtime = EvidenceRuntime::new(store, policy.clone(), limits());
            assert_eq!(
                runtime.publish(a, &payload, Failpoint::None),
                PublishStatus::Accepted
            );
        }
        policy.version = 2;
        let store = RedbV2Store::open(&trust_path).expect("reopen V2");
        assert_eq!(
            EvidenceRuntime::recover(store, policy, limits()).err(),
            Some(StoreError::TrustPolicyMismatch)
        );
        std::fs::remove_file(trust_path).expect("cleanup trust");

        let malformed_path = store_path("v2-malformed");
        let (a, _, _) = signed();
        let stream = a.publication().stream;
        drop(RedbV2Store::open(&malformed_path).expect("initialize V2"));
        {
            let database = Database::create(&malformed_path).expect("open raw V2");
            let write = database.begin_write().expect("begin raw V2 write");
            {
                let mut metadata = write.open_table(METADATA).expect("metadata");
                metadata
                    .insert(V2_STREAM_COUNT_KEY, 1_u64.to_be_bytes().as_slice())
                    .expect("count");
                let mut streams = write.open_table(V2_STREAM_SUMMARIES).expect("streams");
                streams
                    .insert(v2_stream_key(&stream).as_str(), b"malformed".as_slice())
                    .expect("malformed stream");
            }
            write.commit().expect("commit malformed V2");
        }
        let store = RedbV2Store::open(&malformed_path).expect("open malformed V2 layout");
        assert_eq!(store.load_evidence_state(), Err(StoreError::Corrupt));
        drop(store);
        std::fs::remove_file(malformed_path).expect("cleanup malformed");
    }

    #[test]
    fn redb_v2_rejects_unknown_or_missing_required_metadata() {
        let unsupported_path = store_path("v2-unsupported");
        drop(RedbV2Store::open(&unsupported_path).expect("initialize V2"));
        {
            let database = Database::create(&unsupported_path).expect("open raw V2");
            let write = database.begin_write().expect("begin raw write");
            {
                let mut metadata = write.open_table(METADATA).expect("metadata");
                metadata
                    .insert(STORAGE_VERSION_KEY, b"unknown-format".as_slice())
                    .expect("unknown version");
            }
            write.commit().expect("commit unknown version");
        }
        assert_eq!(
            RedbV2Store::open(&unsupported_path).err(),
            Some(StoreError::UnsupportedVersion)
        );
        std::fs::remove_file(unsupported_path).expect("cleanup unsupported");

        let missing_path = store_path("v2-missing-metadata");
        drop(RedbV2Store::open(&missing_path).expect("initialize V2"));
        {
            let database = Database::create(&missing_path).expect("open raw V2");
            let write = database.begin_write().expect("begin raw write");
            {
                let mut metadata = write.open_table(METADATA).expect("metadata");
                metadata
                    .remove(STORAGE_VERSION_KEY)
                    .expect("remove storage version");
            }
            write.commit().expect("commit missing metadata");
        }
        assert_eq!(
            RedbV2Store::open(&missing_path).err(),
            Some(StoreError::Corrupt)
        );
        std::fs::remove_file(missing_path).expect("cleanup missing metadata");
    }

    #[test]
    fn redb_v2_recovery_uses_current_retired_key_policy() {
        let path = store_path("v2-retired-key");
        let (a, payload, mut policy) = signed();
        {
            let store = RedbV2Store::open(&path).expect("open V2");
            let mut runtime = EvidenceRuntime::new(store, policy.clone(), limits());
            assert_eq!(
                runtime.publish(a.clone(), &payload, Failpoint::None),
                PublishStatus::Accepted
            );
        }
        assert!(policy.set_status(
            &a.producer.node,
            &a.producer.incarnation.0,
            &a.key_generation,
            KeyStatus::Retired
        ));
        let store = RedbV2Store::open(&path).expect("reopen V2");
        let mut runtime = EvidenceRuntime::recover(store, policy, limits()).expect("recover V2");
        assert_eq!(
            runtime.publish(a, &payload, Failpoint::None),
            PublishStatus::RetiredOrRevoked
        );
        drop(runtime);
        std::fs::remove_file(path).expect("cleanup V2");
    }

    #[test]
    fn redb_v2_failure_is_atomic_and_not_visible_to_recovery() {
        let path = store_path("v2-failure");
        let (a, payload, policy) = signed();
        let mut store = RedbV2Store::open(&path).expect("open V2");
        store.inject_precommit_failure();
        let mut runtime = EvidenceRuntime::new(store, policy.clone(), limits());
        assert_eq!(
            runtime.publish(a.clone(), &payload, Failpoint::None),
            PublishStatus::StorageFailure
        );
        drop(runtime);
        let store = RedbV2Store::open(&path).expect("reopen V2");
        assert_eq!(store.durable_stream_count().expect("count"), 0);
        assert_eq!(store.load_evidence_state().expect("empty recovery"), None);
        let mut recovered = EvidenceRuntime::recover(store, policy, limits()).expect("recover V2");
        assert_eq!(
            recovered.publish(a, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        drop(recovered);
        std::fs::remove_file(path).expect("cleanup V2");
    }

    #[test]
    fn redb_v2_serialized_concurrent_publications_do_not_regress_high_watermark() {
        let path = store_path("v2-concurrent");
        let (older, payload, policy) = signed();
        let mut newer = older.clone();
        newer.revision = Revision(11);
        newer.fingerprint = SemanticFingerprint::from_semantic_text("fp-v2-newer");
        resign(&mut newer);
        let runtime = std::sync::Arc::new(std::sync::Mutex::new(EvidenceRuntime::new(
            RedbV2Store::open(&path).expect("open V2"),
            policy.clone(),
            limits(),
        )));
        let first = {
            let runtime = runtime.clone();
            let payload = payload.clone();
            std::thread::spawn(move || {
                runtime
                    .lock()
                    .expect("runtime lock")
                    .publish(newer, &payload, Failpoint::None)
            })
        };
        let second = {
            let runtime = runtime.clone();
            let payload = payload.clone();
            std::thread::spawn(move || {
                runtime
                    .lock()
                    .expect("runtime lock")
                    .publish(older, &payload, Failpoint::None)
            })
        };
        assert_eq!(
            first.join().expect("newer publication"),
            PublishStatus::Accepted
        );
        assert!(matches!(
            second.join().expect("older publication"),
            PublishStatus::Accepted | PublishStatus::Stale
        ));
        drop(runtime);
        let store = RedbV2Store::open(&path).expect("reopen V2");
        let mut recovered = EvidenceRuntime::recover(store, policy, limits()).expect("recover");
        let (mut stale, _, _) = signed();
        stale.revision = Revision(9);
        stale.fingerprint = SemanticFingerprint::from_semantic_text("fp-v2-stale");
        resign(&mut stale);
        assert_eq!(
            recovered.publish(stale, &payload, Failpoint::None),
            PublishStatus::Stale
        );
        drop(recovered);
        std::fs::remove_file(path).expect("cleanup V2");
    }

    #[test]
    fn redb_v2_atomic_multi_record_command_failure_has_no_partial_state() {
        let path = store_path("v2-atomic-multi");
        let (a, _, _) = signed();
        let stream = a.publication().stream;
        let transition = DurableEvidenceTransition {
            expected_trust_policy_version: 0,
            mutations: vec![
                DurableEvidenceMutation::BindTrustPolicy { version: 0 },
                DurableEvidenceMutation::UpsertStreamSummary {
                    stream: stream.clone(),
                    summary: Box::new(DurableStreamSummary {
                        stream: stream.clone(),
                        high_water: Some(Revision(10)),
                        fingerprints: vec![(
                            Revision(10),
                            SemanticFingerprint::from_semantic_text("fp-v2-atomic"),
                        )],
                        conflicts: vec![],
                    }),
                },
                DurableEvidenceMutation::UpdateSupersession {
                    superseded: vec![a.producer.clone()],
                },
            ],
        };
        let mut store = RedbV2Store::open(&path).expect("open V2");
        store.inject_precommit_failure();
        assert_eq!(
            store.durable_apply_evidence_transition(&transition),
            Err(StoreError::Unavailable)
        );
        assert_eq!(store.durable_stream_count().expect("count"), 0);
        assert_eq!(store.load_evidence_state().expect("empty recovery"), None);
        drop(store);
        std::fs::remove_file(path).expect("cleanup V2");
    }

    #[test]
    fn redb_recovery_preserves_stale_exact_and_conflict_classification() {
        let path = store_path("replay");
        let (envelope, payload, policy) = signed();
        {
            let store = RedbStore::open(&path).expect("open redb");
            let mut runtime =
                EvidenceRuntime::new(V1GlobalSummaryAdapter::new(store), policy.clone(), limits());
            assert_eq!(
                runtime.publish(envelope.clone(), &payload, Failpoint::None),
                PublishStatus::Accepted
            );
        }
        let store = RedbStore::open(&path).expect("reopen redb");
        let mut runtime =
            EvidenceRuntime::recover(V1GlobalSummaryAdapter::new(store), policy, limits())
                .expect("recover runtime");
        assert_eq!(
            runtime.publish(envelope.clone(), &payload, Failpoint::None),
            PublishStatus::Exact
        );
        let mut stale = envelope.clone();
        stale.revision = Revision(7);
        stale.fingerprint = SemanticFingerprint::from_semantic_text("fp-old");
        resign(&mut stale);
        assert_eq!(
            runtime.publish(stale, &payload, Failpoint::None),
            PublishStatus::Stale
        );
        let mut conflict = envelope;
        conflict.fingerprint = SemanticFingerprint::from_semantic_text("fp-b");
        resign(&mut conflict);
        assert_eq!(
            runtime.publish(conflict, &payload, Failpoint::None),
            PublishStatus::Conflict
        );
        std::fs::remove_file(path).expect("cleanup redb");
    }

    #[test]
    fn crash_after_durable_before_response_retries_as_exact() {
        let path = store_path("after-durable");
        let (envelope, payload, policy) = signed();
        {
            let store = RedbStore::open(&path).expect("open redb");
            let mut runtime =
                EvidenceRuntime::new(V1GlobalSummaryAdapter::new(store), policy.clone(), limits());
            assert_eq!(
                runtime.publish(
                    envelope.clone(),
                    &payload,
                    Failpoint::AfterDurableBeforeResponse
                ),
                PublishStatus::UnknownAfterDurable
            );
        }
        let store = RedbStore::open(&path).expect("reopen redb");
        let mut runtime =
            EvidenceRuntime::recover(V1GlobalSummaryAdapter::new(store), policy, limits())
                .expect("recover runtime");
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Exact
        );
        std::fs::remove_file(path).expect("cleanup redb");
    }

    #[test]
    fn durable_supersession_excludes_old_incarnation_after_recovery() {
        let path = store_path("supersession");
        let (envelope, payload, policy) = signed();
        {
            let store = RedbStore::open(&path).expect("open redb");
            let mut runtime =
                EvidenceRuntime::new(V1GlobalSummaryAdapter::new(store), policy.clone(), limits());
            assert_eq!(
                runtime.publish(envelope.clone(), &payload, Failpoint::None),
                PublishStatus::Accepted
            );
            runtime
                .supersede(envelope.producer.clone())
                .expect("durable supersede");
        }
        let store = RedbStore::open(&path).expect("reopen redb");
        let mut runtime =
            EvidenceRuntime::recover(V1GlobalSummaryAdapter::new(store), policy, limits())
                .expect("recover runtime");
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::RejectedSuperseded
        );
        std::fs::remove_file(path).expect("cleanup redb");
    }

    #[test]
    fn crash_before_durable_commit_does_not_create_acceptance() {
        let path = store_path("before-durable");
        let (envelope, payload, policy) = signed();
        {
            let store = RedbStore::open(&path).expect("open redb");
            let mut runtime =
                EvidenceRuntime::new(V1GlobalSummaryAdapter::new(store), policy.clone(), limits());
            assert_eq!(
                runtime.publish(envelope.clone(), &payload, Failpoint::BeforeDurable),
                PublishStatus::StorageFailure
            );
        }
        let store = RedbStore::open(&path).expect("reopen redb");
        let mut runtime =
            EvidenceRuntime::recover(V1GlobalSummaryAdapter::new(store), policy, limits())
                .expect("recover runtime");
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        std::fs::remove_file(path).expect("cleanup redb");
    }

    #[test]
    fn compaction_persists_reduced_safety_contract_before_recovery() {
        let path = store_path("compaction");
        let (envelope, payload, policy) = signed();
        let stream = envelope.publication().stream;
        {
            let store = RedbStore::open(&path).expect("open redb");
            let mut runtime =
                EvidenceRuntime::new(V1GlobalSummaryAdapter::new(store), policy.clone(), limits());
            assert_eq!(
                runtime.publish(envelope.clone(), &payload, Failpoint::None),
                PublishStatus::Accepted
            );
            runtime
                .compact_drop_fingerprint(&stream, Revision(10))
                .expect("durable compact summary");
        }
        let store = RedbStore::open(&path).expect("reopen redb");
        let mut runtime =
            EvidenceRuntime::recover(V1GlobalSummaryAdapter::new(store), policy, limits())
                .expect("recover runtime");
        // Safety-minimum compaction no longer promises exact replay; it does
        // preserve the high-watermark, so this cannot become New/Current.
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Stale
        );
        std::fs::remove_file(path).expect("cleanup redb");
    }

    #[test]
    fn retired_and_revoked_keys_never_authenticate() {
        let (envelope, payload, mut policy) = signed();
        assert!(policy.set_status(
            &envelope.producer.node,
            &envelope.producer.incarnation.0,
            &envelope.key_generation,
            KeyStatus::Retired
        ));
        let mut runtime = EvidenceRuntime::new(FailingOk, policy.clone(), limits());
        assert_eq!(
            runtime.publish(envelope.clone(), &payload, Failpoint::None),
            PublishStatus::RetiredOrRevoked
        );
        assert!(policy.set_status(
            &envelope.producer.node,
            &envelope.producer.incarnation.0,
            &envelope.key_generation,
            KeyStatus::Revoked
        ));
        let mut runtime = EvidenceRuntime::new(FailingOk, policy, limits());
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::RetiredOrRevoked
        );
    }

    #[test]
    fn redb_keeps_node_identity_and_requires_fresh_incarnation_input() {
        let path = store_path("node");
        {
            let mut store = RedbStore::open(&path).expect("open redb");
            let local = store
                .start_local_node(
                    NodeIdentity("local-node".into()),
                    NodeIncarnation("i1".into()),
                )
                .expect("first start");
            assert_eq!(local.node, NodeIdentity("local-node".into()));
            assert_eq!(local.incarnation, NodeIncarnation("i1".into()));
        }
        let mut store = RedbStore::open(&path).expect("reopen redb");
        let local = store
            .start_local_node(
                NodeIdentity("ignored-after-first-start".into()),
                NodeIncarnation("i2".into()),
            )
            .expect("second start");
        assert_eq!(local.node, NodeIdentity("local-node".into()));
        assert_eq!(local.incarnation, NodeIncarnation("i2".into()));
        std::fs::remove_file(path).expect("cleanup redb");
    }

    #[test]
    fn every_signed_scope_field_modification_fails_authentication() {
        let (envelope, _, policy) = signed();
        let mut modifications = Vec::new();
        let mut node = envelope.clone();
        node.producer.node = NodeIdentity("other-node".into());
        modifications.push(node);
        let mut incarnation = envelope.clone();
        incarnation.producer.incarnation = NodeIncarnation("other-incarnation".into());
        modifications.push(incarnation);
        let mut generation = envelope.clone();
        generation.key_generation = SigningKeyGeneration("k2".into());
        modifications.push(generation);
        let mut domain = envelope.clone();
        domain.domain = "other-domain".into();
        modifications.push(domain);
        let mut namespace = envelope.clone();
        namespace.namespace = "other-namespace".into();
        modifications.push(namespace);
        let mut revision = envelope.clone();
        revision.revision = Revision(11);
        modifications.push(revision);
        let mut schema = envelope.clone();
        schema.schema = "state.example/v2".into();
        modifications.push(schema);
        let mut fingerprint = envelope.clone();
        fingerprint.fingerprint = SemanticFingerprint::from_semantic_text("fp-b");
        modifications.push(fingerprint);
        let mut digest = envelope;
        digest.payload_digest[0] ^= 1;
        modifications.push(digest);
        assert!(modifications.into_iter().all(|modified| {
            policy.authenticate(&modified) != AuthenticationResult::Authenticated
        }));
    }

    #[test]
    fn malformed_summary_fuzz_smoke_never_recovers_as_state() {
        let mut seed = 0x4d595df4d0f33173_u64;
        for size in 0..512 {
            let mut bytes = vec![0_u8; size];
            for byte in &mut bytes {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *byte = seed as u8;
            }
            assert!(decode_summary(&bytes).is_err());
        }
    }

    #[test]
    fn recovery_rejects_trust_policy_version_mismatch_and_trace_is_bounded() {
        let path = store_path("trust-version");
        let (envelope, payload, mut policy) = signed();
        policy.version = 1;
        {
            let store = RedbStore::open(&path).expect("open redb");
            let mut runtime =
                EvidenceRuntime::new(V1GlobalSummaryAdapter::new(store), policy.clone(), limits())
                    .with_trace_capacity(2);
            assert_eq!(
                runtime.publish(envelope, &payload, Failpoint::None),
                PublishStatus::Accepted
            );
            assert!(runtime.traces().count() <= 2);
        }
        policy.version = 2;
        let store = RedbStore::open(&path).expect("reopen redb");
        assert_eq!(
            EvidenceRuntime::recover(V1GlobalSummaryAdapter::new(store), policy, limits()).err(),
            Some(StoreError::TrustPolicyMismatch)
        );
        std::fs::remove_file(path).expect("cleanup redb");
    }

    #[test]
    fn durable_success_emits_ordered_bounded_trace() {
        let (envelope, payload, policy) = signed();
        let mut runtime = EvidenceRuntime::new(FailingOk, policy, limits()).with_trace_capacity(16);
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        let kinds: Vec<_> = runtime.traces().map(|entry| entry.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TraceKind::EvidenceReceived,
                TraceKind::AuthenticationEvaluated,
                TraceKind::ResourceAdmissionEvaluated,
                TraceKind::ReplayClassified,
                TraceKind::DurableTransitionRequested,
                TraceKind::DurableTransitionSucceeded,
                TraceKind::EvidenceAccepted,
            ]
        );
    }

    #[test]
    fn rust_independently_matches_committed_r3b_v1_fixture() {
        let seed = [0x42; 32];
        let signing = SigningKey::from_bytes(&seed);
        let payload = b"payload=125.75\nsource=fixture";
        let envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer: trincaro_state_kernel::PeerRef {
                node: NodeIdentity("n:alpha-17".into()),
                incarnation: NodeIncarnation("inc/2026-10-08/β".into()),
            },
            key_generation: SigningKeyGeneration("key-generation-000000000042".into()),
            domain: "factory.example".into(),
            namespace: "line/temperature".into(),
            revision: Revision(0x0102_0304_0506_0708),
            schema: "temperature/v1".into(),
            fingerprint: SemanticFingerprint::from_semantic_text("semantic:temperature=125.75C"),
            payload_digest: AuthenticatedEnvelope::payload_digest(payload),
            credential_reference: "fixture-ca/sensor-alpha".into(),
            signature: include_bytes!("../../../testdata/r3b-v1/case-001.signature.hex").to_vec(),
        };
        let canonical = envelope.canonical_signing_bytes();
        assert_eq!(
            canonical.as_slice(),
            include_bytes!("../../../testdata/r3b-v1/case-001.canonical.bin")
        );
        let expected_digest = std::str::from_utf8(include_bytes!(
            "../../../testdata/r3b-v1/case-001.digest.hex"
        ))
        .expect("utf8")
        .trim();
        assert_eq!(hex(&sha2::Sha256::digest(&canonical)), expected_digest);
        let signature_hex = std::str::from_utf8(include_bytes!(
            "../../../testdata/r3b-v1/case-001.signature.hex"
        ))
        .expect("utf8")
        .trim();
        let signature = Signature::from_slice(&decode_hex(signature_hex)).expect("signature");
        let public_hex = std::str::from_utf8(include_bytes!(
            "../../../testdata/r3b-v1/case-001.public-key.hex"
        ))
        .expect("utf8")
        .trim();
        let public: [u8; 32] = decode_hex(public_hex)
            .try_into()
            .expect("public key length");
        VerifyingKey::from_bytes(&public)
            .expect("public key")
            .verify(&canonical, &signature)
            .expect("fixture signature");
        assert_eq!(signing.verifying_key().to_bytes(), public);
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
            .collect()
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn process_child_durable_then_exit_before_response() {
        let Ok(path) = std::env::var("TRINCARO_R4IA_CHILD_STORE") else {
            return;
        };
        let (envelope, payload, policy) = signed();
        let mut store = RedbStore::open(path).expect("child opens store");
        let first = store
            .start_local_node(
                NodeIdentity("process-node".into()),
                NodeIncarnation("ia".into()),
            )
            .expect("child identity");
        assert_eq!(first.incarnation, NodeIncarnation("ia".into()));
        let mut runtime =
            EvidenceRuntime::new(V1GlobalSummaryAdapter::new(store), policy, limits());
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        println!("DURABLE_COMMIT_CONFIRMED");
        std::process::exit(0);
    }

    #[test]
    fn process_child_v2_durable_then_exit_before_response() {
        let Ok(path) = std::env::var("TRINCARO_R4IA_V2_CHILD_STORE") else {
            return;
        };
        let (envelope, payload, policy) = signed();
        let mut store = RedbV2Store::open(path).expect("child opens V2 store");
        let first = store
            .start_local_node(
                NodeIdentity("process-node".into()),
                NodeIncarnation("ia".into()),
            )
            .expect("child V2 identity");
        assert_eq!(first.incarnation, NodeIncarnation("ia".into()));
        let mut runtime = EvidenceRuntime::new(store, policy, limits());
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        println!("V2_DURABLE_COMMIT_CONFIRMED");
        std::process::exit(0);
    }

    #[test]
    fn separate_process_durable_commit_recovers_as_exact() {
        let path = store_path("process-crash");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "tests::process_child_durable_then_exit_before_response",
                "--nocapture",
            ])
            .env("TRINCARO_R4IA_CHILD_STORE", &path)
            .output()
            .expect("spawn child");
        assert!(
            output.status.success(),
            "child stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("DURABLE_COMMIT_CONFIRMED"));
        let (envelope, payload, policy) = signed();
        let mut store = RedbStore::open(&path).expect("parent reopens store");
        let local = store
            .start_local_node(
                NodeIdentity("process-node".into()),
                NodeIncarnation("ib".into()),
            )
            .expect("parent identity");
        assert_eq!(local.node, NodeIdentity("process-node".into()));
        assert_eq!(local.incarnation, NodeIncarnation("ib".into()));
        let mut runtime =
            EvidenceRuntime::recover(V1GlobalSummaryAdapter::new(store), policy, limits())
                .expect("recover");
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Exact
        );
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn separate_process_v2_durable_commit_recovers_as_exact() {
        let path = store_path("process-crash-v2");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "tests::process_child_v2_durable_then_exit_before_response",
                "--nocapture",
            ])
            .env("TRINCARO_R4IA_V2_CHILD_STORE", &path)
            .output()
            .expect("spawn V2 child");
        assert!(
            output.status.success(),
            "child stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("V2_DURABLE_COMMIT_CONFIRMED"));
        let (envelope, payload, policy) = signed();
        let mut store = RedbV2Store::open(&path).expect("parent reopens V2 store");
        let local = store
            .start_local_node(
                NodeIdentity("process-node".into()),
                NodeIncarnation("ib".into()),
            )
            .expect("parent V2 identity");
        assert_eq!(local.node, NodeIdentity("process-node".into()));
        assert_eq!(local.incarnation, NodeIncarnation("ib".into()));
        let mut runtime = EvidenceRuntime::recover(store, policy, limits()).expect("recover V2");
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Exact
        );
        drop(runtime);
        std::fs::remove_file(path).expect("cleanup V2");
    }

    proptest! {
        #[test]
        fn budget_reserve_release_never_exceeds_capacity(operations in prop::collection::vec((0usize..16, any::<bool>()), 0..128)) {
            let mut budget = Budget::new(10);
            for (units, reserve) in operations {
                if reserve {
                    let _ = budget.reserve(units);
                } else {
                    budget.release(units);
                }
                prop_assert!(budget.used() <= 10);
            }
        }
    }
}
