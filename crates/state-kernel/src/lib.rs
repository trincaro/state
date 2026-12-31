//! Canonical pure semantic kernel foundation.
//! No I/O, async runtime, storage, clocks, randomness, protocol DTOs, or
//! concrete cryptography are permitted in this crate.

use sha2::{Digest, Sha256};
#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
std::thread_local! {
    static PREPARED_STREAM_STATE_COPIES: Cell<usize> = const { Cell::new(0) };
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeIdentity(pub String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeIncarnation(pub String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SigningKeyGeneration(pub String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PeerRef {
    pub node: NodeIdentity,
    pub incarnation: NodeIncarnation,
}
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Revision(pub u64);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SemanticFingerprint(pub [u8; 32]);
impl SemanticFingerprint {
    pub fn from_semantic_text(value: &str) -> Self {
        Self(Sha256::digest(value.as_bytes()).into())
    }
}
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StreamId {
    pub producer: PeerRef,
    pub domain: String,
    pub namespace: String,
}

/// Consumer-independent identifiers used by the R3A/R3D semantic layer.
/// They are deliberately semantic values rather than storage keys, endpoints,
/// or authority capabilities.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EffectSpecId(pub String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DependencyId(pub String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ObligationId(pub String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CandidateId(pub String);
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResourceId(pub String);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct VersionedIdentity {
    pub identity: String,
    pub version: u64,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ObserverContext {
    pub identity: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProjectionReference {
    pub identity: String,
    pub version: u64,
}

/// A semantic reference to retained accepted Evidence. It intentionally omits
/// payload, endpoint, relay, receive time, and transport connection identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EvidenceReference {
    pub stream: StreamId,
    pub revision: Revision,
    pub fingerprint: SemanticFingerprint,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceSelector {
    pub domain: String,
    pub namespace: String,
    pub producer: Option<PeerRef>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DependencyPolarity {
    Positive,
    Negative,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreshnessRequirement {
    NotRequired,
    CurrentProjection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletenessRequirement {
    NotRequired,
    PredicateClosed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustRequirement {
    NotRequired,
    Authenticated,
    Admitted,
    Influential,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultActor {
    Producer,
    Relay,
    AuthorityService,
    Sink,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FaultClass {
    Crash,
    Omission,
    Withholding,
    Replay,
    Equivocation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FaultAssumption {
    pub actor: FaultActor,
    pub class: FaultClass,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DependencySpec {
    pub id: DependencyId,
    pub selector: EvidenceSelector,
    pub polarity: DependencyPolarity,
    pub freshness: FreshnessRequirement,
    pub completeness: CompletenessRequirement,
    pub trust: TrustRequirement,
    pub fault_assumptions: Vec<FaultAssumption>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectOperation {
    pub identity: String,
    /// Canonical consumer-defined parameters. They are semantic input, not a
    /// request identity or a future sink receipt.
    pub parameters: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorityRequirement {
    /// No exclusive-authority guard is required. It does not relax binding,
    /// dependency, trust, freshness, completeness, or receipt obligations.
    NoAuthority,
    CurrentAuthorityGuard,
    MonotonicFenceGuard,
    LeaseGuard,
    ConsumerDefinedGuard {
        identity: String,
        version: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObligationPhase {
    Derivation,
    PreCommit,
    AtCommit,
    PostCommit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObligationKind {
    CandidateBinding,
    Dependency(DependencyId),
    AuthorityAtCommit,
    EffectReceipt,
    /// Decoders must map an unknown safety-critical protocol value here and
    /// the semantic kernel fails closed rather than treating it as optional.
    UnsupportedSafetyCritical(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticObligation {
    pub id: ObligationId,
    pub phase: ObligationPhase,
    pub kind: ObligationKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectSpec {
    pub id: EffectSpecId,
    pub version: u64,
    pub resource: ResourceId,
    pub operation: EffectOperation,
    pub dependencies: Vec<DependencySpec>,
    pub obligations: Vec<SemanticObligation>,
    pub authority: AuthorityRequirement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateBinding {
    pub effect_spec: VersionedIdentity,
    pub policy: VersionedIdentity,
    pub derivation: VersionedIdentity,
    pub configuration: VersionedIdentity,
    pub observer: ObserverContext,
    pub projection: ProjectionReference,
    pub evidence: Vec<EvidenceReference>,
    /// Explicit closure/freshness declarations used by this derivation. A
    /// candidate cannot silently be reused under a different closure basis.
    pub completeness: Vec<ProjectionCompleteness>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateDerivationInput {
    pub id: CandidateId,
    pub binding: CandidateBinding,
}

/// Advisory candidate. Its fields are private so only the semantic kernel can
/// construct a value after validating its binding against an observer view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Candidate {
    id: CandidateId,
    binding: CandidateBinding,
}

impl Candidate {
    pub fn id(&self) -> &CandidateId {
        &self.id
    }

    pub fn binding(&self) -> &CandidateBinding {
        &self.binding
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationAuthentication {
    Authenticated,
    DeclaredOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationAdmission {
    Admitted,
    NotAdmitted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObservationInfluence {
    Influential,
    NotInfluential,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedEvidence {
    reference: EvidenceReference,
    authentication: ObservationAuthentication,
    admission: ObservationAdmission,
    influence: ObservationInfluence,
    fresh: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionCompleteness {
    pub dependency: DependencyId,
    pub proof_reference: String,
    pub complete: bool,
    pub fresh: bool,
}

/// An observer-relative retained projection. `State::observer_projection`
/// creates observations only from accepted R3B/R3C State; it does not accept
/// raw transport Evidence as obligation input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverProjection {
    context: ObserverContext,
    reference: ProjectionReference,
    evidence: Vec<ObservedEvidence>,
    completeness: Vec<ProjectionCompleteness>,
}

impl ObserverProjection {
    pub fn context(&self) -> &ObserverContext {
        &self.context
    }

    pub fn reference(&self) -> &ProjectionReference {
        &self.reference
    }

    pub fn evidence_references(&self) -> impl Iterator<Item = &EvidenceReference> {
        self.evidence
            .iter()
            .map(|observation| &observation.reference)
    }

    /// Produces an observer-relative view restricted to explicitly permitted
    /// semantic domain/namespace pairs.  This is a presentation and consumer
    /// authorization boundary only: it neither creates Evidence nor upgrades
    /// authentication, admission, influence, freshness, or completeness.
    ///
    /// Completeness declarations are omitted deliberately.  A caller that is
    /// not entitled to the complete projection must not receive a closure
    /// declaration that could be reused as evidence for a negative dependency.
    pub fn restricted_to_scopes(&self, scopes: &BTreeSet<(String, String)>) -> Self {
        Self {
            context: self.context.clone(),
            reference: self.reference.clone(),
            evidence: self
                .evidence
                .iter()
                .filter(|observation| {
                    scopes.contains(&(
                        observation.reference.stream.domain.clone(),
                        observation.reference.stream.namespace.clone(),
                    ))
                })
                .cloned()
                .collect(),
            completeness: vec![],
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectPreparationContext {
    pub policy: VersionedIdentity,
    pub derivation: VersionedIdentity,
    pub configuration: VersionedIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CandidateBindingMismatch {
    EffectSpecIdentity,
    EffectSpecVersion,
    Policy,
    Derivation,
    Configuration,
    Observer,
    Projection,
    EvidenceReference,
    CompletenessContext,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EffectPreparationError {
    CandidateBinding(CandidateBindingMismatch),
    MissingDependency(DependencyId),
    UnmetFreshness(DependencyId),
    InsufficientCompleteness(DependencyId),
    InsufficientTrust(DependencyId),
    UnsatisfiedDependency(DependencyId),
    UnsatisfiedObligation(ObligationId),
    UnsupportedSemantics(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObligationSatisfaction {
    pub obligation: ObligationId,
    pub phase: ObligationPhase,
    pub satisfied: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AtCommitRequirement {
    Dependency(DependencyId),
    Authority(AuthorityRequirement),
}

/// Kernel-produced B1 result. It does not carry authority evidence, a fence,
/// a lease, a receipt, or a commit capability; B2 must validate its
/// `at_commit_requirements` at the atomic protected sink boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedEffectAttempt {
    effect_spec: VersionedIdentity,
    candidate: Candidate,
    resource: ResourceId,
    operation: EffectOperation,
    pre_commit: Vec<ObligationSatisfaction>,
    at_commit_requirements: Vec<AtCommitRequirement>,
    post_commit_obligations: Vec<ObligationId>,
}

impl PreparedEffectAttempt {
    pub fn effect_spec(&self) -> &VersionedIdentity {
        &self.effect_spec
    }

    pub fn candidate(&self) -> &Candidate {
        &self.candidate
    }

    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }

    pub fn operation(&self) -> &EffectOperation {
        &self.operation
    }

    pub fn pre_commit(&self) -> &[ObligationSatisfaction] {
        &self.pre_commit
    }

    pub fn at_commit_requirements(&self) -> &[AtCommitRequirement] {
        &self.at_commit_requirements
    }

    pub fn post_commit_obligations(&self) -> &[ObligationId] {
        &self.post_commit_obligations
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Publication {
    pub stream: StreamId,
    pub revision: Revision,
    pub fingerprint: SemanticFingerprint,
}

/// The complete safety representation which must survive a local restart.
/// It deliberately contains no payload bodies, endpoint observations, or
/// derived projections.  It is the R3C/R3E persistence boundary, not a wire
/// DTO or a storage-row type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableEvidenceSummary {
    pub high_water: Vec<(StreamId, Revision)>,
    pub fingerprints: Vec<((StreamId, Revision), SemanticFingerprint)>,
    pub conflicts: Vec<(StreamId, Revision)>,
    pub superseded: Vec<PeerRef>,
}

/// The physically granular recovery representation for one semantic stream.
/// It is derived from, and reconstructible into, the accepted global semantic
/// summary; it does not redefine replay semantics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableStreamSummary {
    pub stream: StreamId,
    pub high_water: Option<Revision>,
    pub fingerprints: Vec<(Revision, SemanticFingerprint)>,
    pub conflicts: Vec<Revision>,
}

/// R3C bounded-retention contract for this local runtime.  Both detailed
/// fingerprints and conservative conflict markers are per-stream windows;
/// evicting old detail leaves high-watermark stale safety intact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionLimits {
    pub fingerprints_per_stream: usize,
    pub conflicts_per_stream: usize,
}
impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            fingerprints_per_stream: 64,
            conflicts_per_stream: 64,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedEnvelope {
    pub format_version: u16,
    pub producer: PeerRef,
    pub key_generation: SigningKeyGeneration,
    pub domain: String,
    pub namespace: String,
    pub revision: Revision,
    pub schema: String,
    pub fingerprint: SemanticFingerprint,
    pub payload_digest: [u8; 32],
    pub credential_reference: String,
    pub signature: Vec<u8>,
}

impl AuthenticatedEnvelope {
    /// R3B v1 canonical signing scope, kept byte-for-byte compatible with the
    /// accepted Go reference: fixed field order, big-endian integers and
    /// u64 length-framed UTF-8. It excludes signature and all transport
    /// observations such as endpoint, route, relay, or received time.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(b"trincaro-state-authenticated-evidence-v1\0");
        output.extend_from_slice(&self.format_version.to_be_bytes());
        for value in [
            &self.producer.node.0,
            &self.producer.incarnation.0,
            &self.key_generation.0,
            &self.domain,
            &self.namespace,
        ] {
            let bytes = value.as_bytes();
            output.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            output.extend_from_slice(bytes);
        }
        output.extend_from_slice(&self.revision.0.to_be_bytes());
        let schema = self.schema.as_bytes();
        output.extend_from_slice(&(schema.len() as u64).to_be_bytes());
        output.extend_from_slice(schema);
        output.extend_from_slice(&self.fingerprint.0);
        output.extend_from_slice(&self.payload_digest);
        let credential = self.credential_reference.as_bytes();
        output.extend_from_slice(&(credential.len() as u64).to_be_bytes());
        output.extend_from_slice(credential);
        output
    }
    pub fn payload_digest(payload: &[u8]) -> [u8; 32] {
        Sha256::digest(payload).into()
    }
    pub fn publication(&self) -> Publication {
        Publication {
            stream: StreamId {
                producer: self.producer.clone(),
                domain: self.domain.clone(),
                namespace: self.namespace.clone(),
            },
            revision: self.revision,
            fingerprint: self.fingerprint.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authentication {
    Authenticated,
    DeclaredOnly,
    Invalid,
    UnknownTrust,
    Retired,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Replay {
    NewCurrent,
    Exact,
    Stale,
    Conflict,
    RejectedSuperseded,
    RejectedAuthentication,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityDecision {
    NotRequired,
    Current,
    Stale,
    FenceAccepted,
    FenceStale,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    PersistSummary,
    PersistFence { resource: String, fence: u64 },
    PersistEffect { request: String },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transition {
    pub replay: Option<Replay>,
    pub authority: Option<AuthorityDecision>,
    pub commands: Vec<Command>,
}

/// A kernel-produced transition that is safe to make durable before it is
/// made visible in memory. Its fields are private so shells cannot fabricate
/// a high-watermark, a conflict result, or supersession state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedEvidenceTransition {
    replay: Option<Replay>,
    commands: Vec<Command>,
    mutation: PreparedEvidenceMutation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PreparedEvidenceMutation {
    None,
    UpsertStream {
        expected: Box<DurableStreamSummary>,
        next: Box<DurableStreamSummary>,
    },
    AddSupersession {
        peer: PeerRef,
        expected_superseded: BTreeSet<PeerRef>,
        durable_superseded: Vec<PeerRef>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparedTransitionError {
    StaleBaseState,
}

impl PreparedEvidenceTransition {
    pub fn replay(&self) -> Option<Replay> {
        self.replay
    }

    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    pub fn requires_durability(&self) -> bool {
        !self.commands.is_empty()
    }

    /// The only stream record a shell may persist for this prepared action.
    pub fn durable_stream_summary(&self) -> Option<&DurableStreamSummary> {
        match &self.mutation {
            PreparedEvidenceMutation::UpsertStream { next, .. } => Some(next),
            PreparedEvidenceMutation::None | PreparedEvidenceMutation::AddSupersession { .. } => {
                None
            }
        }
    }

    /// A supersession is global semantic state and therefore carries its
    /// complete replacement representation only for that global transition.
    pub fn durable_supersession(&self) -> Option<&[PeerRef]> {
        match &self.mutation {
            PreparedEvidenceMutation::AddSupersession {
                durable_superseded, ..
            } => Some(durable_superseded),
            PreparedEvidenceMutation::None | PreparedEvidenceMutation::UpsertStream { .. } => None,
        }
    }

    fn transition(&self) -> Transition {
        Transition {
            replay: self.replay,
            authority: None,
            commands: self.commands.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct StreamEvidenceState {
    high_water: Option<Revision>,
    fingerprints: BTreeMap<Revision, SemanticFingerprint>,
    conflicts: BTreeSet<Revision>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct State {
    streams: BTreeMap<StreamId, StreamEvidenceState>,
    superseded: BTreeSet<PeerRef>,
    highest_fence: BTreeMap<String, u64>,
    committed_requests: BTreeSet<String>,
    retention: RetentionLimits,
}

impl State {
    pub fn with_retention_limits(retention: RetentionLimits) -> Self {
        Self {
            retention,
            ..Self::default()
        }
    }

    pub fn supersede(&mut self, peer: PeerRef) {
        let prepared = self.prepare_supersession(peer);
        self.apply_prepared_evidence_transition(&prepared)
            .expect("freshly prepared supersession must apply");
    }

    /// Deliberately weakens exact/conflict reconstruction for this historical
    /// revision while preserving stale replay and any already-recorded
    /// conflict marker.  This is the R3C safety-minimum compaction operation.
    pub fn drop_fingerprint(&mut self, stream: &StreamId, revision: Revision) {
        let prepared = self.prepare_drop_fingerprint(stream, revision);
        self.apply_prepared_evidence_transition(&prepared)
            .expect("freshly prepared compaction must apply");
    }

    pub fn retention_limits(&self) -> RetentionLimits {
        self.retention
    }

    pub fn retained_fingerprint_count(&self, stream: &StreamId) -> usize {
        self.streams
            .get(stream)
            .map_or(0, |state| state.fingerprints.len())
    }
    pub fn retained_conflict_count(&self, stream: &StreamId) -> usize {
        self.streams
            .get(stream)
            .map_or(0, |state| state.conflicts.len())
    }

    /// Builds an observer-relative projection from Evidence that has already
    /// passed the R3B/R3C acceptance path. The current R4I-A store has no
    /// clock/closure provider, so retained Evidence is deliberately reported
    /// as not fresh and no completeness assertion is manufactured here.
    pub fn observer_projection(
        &self,
        context: ObserverContext,
        reference: ProjectionReference,
    ) -> ObserverProjection {
        let evidence = self
            .streams
            .iter()
            .flat_map(|(stream, state)| {
                state
                    .fingerprints
                    .iter()
                    .map(move |(revision, fingerprint)| ObservedEvidence {
                        reference: EvidenceReference {
                            stream: stream.clone(),
                            revision: *revision,
                            fingerprint: fingerprint.clone(),
                        },
                        authentication: ObservationAuthentication::Authenticated,
                        admission: ObservationAdmission::Admitted,
                        influence: if self.superseded.contains(&stream.producer) {
                            ObservationInfluence::NotInfluential
                        } else {
                            ObservationInfluence::Influential
                        },
                        fresh: false,
                    })
            })
            .collect();
        ObserverProjection {
            context,
            reference,
            evidence,
            completeness: vec![],
        }
    }

    /// B1 receives completeness declarations explicitly rather than inferring
    /// closure from missing Evidence. A future provider must establish those
    /// declarations under its own contract; this method never treats absence
    /// as a closure proof.
    pub fn observer_projection_with_completeness(
        &self,
        context: ObserverContext,
        reference: ProjectionReference,
        completeness: Vec<ProjectionCompleteness>,
    ) -> ObserverProjection {
        let mut projection = self.observer_projection(context, reference);
        projection.completeness = completeness;
        projection
    }

    /// Candidate construction is kernel-owned and binds a derivation to the
    /// exact observer projection it used. A Candidate is advisory only.
    pub fn derive_candidate(
        &self,
        spec: &EffectSpec,
        input: CandidateDerivationInput,
        projection: &ObserverProjection,
    ) -> Result<Candidate, EffectPreparationError> {
        let binding = &input.binding;
        if binding.effect_spec.identity != spec.id.0 {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::EffectSpecIdentity,
            ));
        }
        if binding.effect_spec.version != spec.version {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::EffectSpecVersion,
            ));
        }
        if binding.observer != projection.context {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Observer,
            ));
        }
        if binding.projection != projection.reference {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Projection,
            ));
        }
        if binding.evidence.iter().any(|reference| {
            !projection
                .evidence
                .iter()
                .any(|observed| observed.reference == *reference)
        }) {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::EvidenceReference,
            ));
        }
        if binding.completeness != projection.completeness {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::CompletenessContext,
            ));
        }
        Ok(Candidate {
            id: input.id,
            binding: input.binding,
        })
    }

    /// Evaluates DERIVATION/PRE_COMMIT semantic obligations against the exact
    /// observer-relative projection. AT_COMMIT and POST_COMMIT obligations are
    /// preserved as requirements, never claimed satisfied by preparation.
    pub fn prepare_effect_attempt(
        &self,
        spec: &EffectSpec,
        candidate: &Candidate,
        projection: &ObserverProjection,
        context: &EffectPreparationContext,
    ) -> Result<PreparedEffectAttempt, EffectPreparationError> {
        self.validate_candidate_binding(spec, candidate, projection, context)?;
        self.validate_effect_spec(spec)?;
        let mut pre_commit = Vec::new();
        let mut at_commit_requirements = Vec::new();
        let mut post_commit_obligations = Vec::new();
        for obligation in &spec.obligations {
            match obligation.phase {
                ObligationPhase::Derivation | ObligationPhase::PreCommit => {
                    self.evaluate_obligation(spec, obligation, projection)?;
                    pre_commit.push(ObligationSatisfaction {
                        obligation: obligation.id.clone(),
                        phase: obligation.phase,
                        satisfied: true,
                    });
                }
                ObligationPhase::AtCommit => match &obligation.kind {
                    ObligationKind::Dependency(dependency) => {
                        at_commit_requirements
                            .push(AtCommitRequirement::Dependency(dependency.clone()));
                    }
                    ObligationKind::AuthorityAtCommit => at_commit_requirements
                        .push(AtCommitRequirement::Authority(spec.authority.clone())),
                    ObligationKind::CandidateBinding => {
                        return Err(EffectPreparationError::UnsupportedSemantics(
                            "candidate binding must be validated before commit".into(),
                        ));
                    }
                    ObligationKind::EffectReceipt => {
                        return Err(EffectPreparationError::UnsupportedSemantics(
                            "effect receipt is a post-commit obligation".into(),
                        ));
                    }
                    ObligationKind::UnsupportedSafetyCritical(value) => {
                        return Err(EffectPreparationError::UnsupportedSemantics(value.clone()));
                    }
                },
                ObligationPhase::PostCommit => match &obligation.kind {
                    ObligationKind::EffectReceipt | ObligationKind::Dependency(_) => {
                        post_commit_obligations.push(obligation.id.clone());
                    }
                    ObligationKind::UnsupportedSafetyCritical(value) => {
                        return Err(EffectPreparationError::UnsupportedSemantics(value.clone()));
                    }
                    _ => {
                        return Err(EffectPreparationError::UnsupportedSemantics(
                            "only receipt or dependency obligations may be post-commit".into(),
                        ));
                    }
                },
            }
        }
        Ok(PreparedEffectAttempt {
            effect_spec: VersionedIdentity {
                identity: spec.id.0.clone(),
                version: spec.version,
            },
            candidate: candidate.clone(),
            resource: spec.resource.clone(),
            operation: spec.operation.clone(),
            pre_commit,
            at_commit_requirements,
            post_commit_obligations,
        })
    }

    fn validate_candidate_binding(
        &self,
        spec: &EffectSpec,
        candidate: &Candidate,
        projection: &ObserverProjection,
        context: &EffectPreparationContext,
    ) -> Result<(), EffectPreparationError> {
        let binding = &candidate.binding;
        if binding.effect_spec.identity != spec.id.0 {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::EffectSpecIdentity,
            ));
        }
        if binding.effect_spec.version != spec.version {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::EffectSpecVersion,
            ));
        }
        if binding.policy != context.policy {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Policy,
            ));
        }
        if binding.derivation != context.derivation {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Derivation,
            ));
        }
        if binding.configuration != context.configuration {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Configuration,
            ));
        }
        if binding.observer != projection.context {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Observer,
            ));
        }
        if binding.projection != projection.reference {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Projection,
            ));
        }
        if binding.evidence.iter().any(|reference| {
            !projection
                .evidence
                .iter()
                .any(|observed| observed.reference == *reference)
        }) {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::EvidenceReference,
            ));
        }
        if binding.completeness != projection.completeness {
            return Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::CompletenessContext,
            ));
        }
        Ok(())
    }

    fn validate_effect_spec(&self, spec: &EffectSpec) -> Result<(), EffectPreparationError> {
        let mut dependencies = BTreeSet::new();
        for dependency in &spec.dependencies {
            if !dependencies.insert(dependency.id.clone()) {
                return Err(EffectPreparationError::UnsupportedSemantics(
                    "duplicate dependency identifier".into(),
                ));
            }
        }
        let mut obligations = BTreeSet::new();
        for obligation in &spec.obligations {
            if !obligations.insert(obligation.id.clone()) {
                return Err(EffectPreparationError::UnsupportedSemantics(
                    "duplicate obligation identifier".into(),
                ));
            }
            if let ObligationKind::Dependency(dependency) = &obligation.kind
                && !dependencies.contains(dependency)
            {
                return Err(EffectPreparationError::UnsupportedSemantics(
                    "obligation references unknown dependency".into(),
                ));
            }
        }
        Ok(())
    }

    fn evaluate_obligation(
        &self,
        spec: &EffectSpec,
        obligation: &SemanticObligation,
        projection: &ObserverProjection,
    ) -> Result<(), EffectPreparationError> {
        match &obligation.kind {
            ObligationKind::CandidateBinding => Ok(()),
            ObligationKind::Dependency(id) => {
                let dependency = spec
                    .dependencies
                    .iter()
                    .find(|dependency| dependency.id == *id)
                    .ok_or_else(|| {
                        EffectPreparationError::UnsupportedSemantics(
                            "obligation references unknown dependency".into(),
                        )
                    })?;
                match self.evaluate_dependency(dependency, projection) {
                    Err(EffectPreparationError::UnsatisfiedDependency(_)) => Err(
                        EffectPreparationError::UnsatisfiedObligation(obligation.id.clone()),
                    ),
                    result => result,
                }
            }
            ObligationKind::AuthorityAtCommit => Err(EffectPreparationError::UnsupportedSemantics(
                "authority is an at-commit obligation".into(),
            )),
            ObligationKind::EffectReceipt => Err(EffectPreparationError::UnsupportedSemantics(
                "effect receipt is a post-commit obligation".into(),
            )),
            ObligationKind::UnsupportedSafetyCritical(value) => {
                Err(EffectPreparationError::UnsupportedSemantics(value.clone()))
            }
        }
    }

    fn evaluate_dependency(
        &self,
        dependency: &DependencySpec,
        projection: &ObserverProjection,
    ) -> Result<(), EffectPreparationError> {
        let matching: Vec<_> = projection
            .evidence
            .iter()
            .filter(|observation| observation_matches(&observation.reference, &dependency.selector))
            .collect();
        match dependency.polarity {
            DependencyPolarity::Positive => {
                if matching.is_empty() {
                    return Err(EffectPreparationError::MissingDependency(
                        dependency.id.clone(),
                    ));
                }
                let trusted: Vec<_> = matching
                    .into_iter()
                    .filter(|observation| observation_meets_trust(observation, dependency.trust))
                    .collect();
                if trusted.is_empty() {
                    return Err(EffectPreparationError::InsufficientTrust(
                        dependency.id.clone(),
                    ));
                }
                if dependency.freshness == FreshnessRequirement::CurrentProjection
                    && trusted.iter().all(|observation| !observation.fresh)
                {
                    return Err(EffectPreparationError::UnmetFreshness(
                        dependency.id.clone(),
                    ));
                }
                Ok(())
            }
            DependencyPolarity::Negative => {
                // Absence is not evidence of absence: every negative
                // dependency requires an explicit predicate-closure contract.
                if dependency.completeness != CompletenessRequirement::PredicateClosed {
                    return Err(EffectPreparationError::InsufficientCompleteness(
                        dependency.id.clone(),
                    ));
                }
                let closure = projection.completeness.iter().find(|completeness| {
                    completeness.dependency == dependency.id && completeness.complete
                });
                let Some(closure) = closure else {
                    return Err(EffectPreparationError::InsufficientCompleteness(
                        dependency.id.clone(),
                    ));
                };
                if dependency.freshness == FreshnessRequirement::CurrentProjection && !closure.fresh
                {
                    return Err(EffectPreparationError::UnmetFreshness(
                        dependency.id.clone(),
                    ));
                }
                if matching
                    .iter()
                    .any(|observation| observation_meets_trust(observation, dependency.trust))
                {
                    return Err(EffectPreparationError::UnsatisfiedDependency(
                        dependency.id.clone(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn enforce_retention(&self, stream: &mut StreamEvidenceState) {
        let fingerprint_revisions: Vec<_> = stream.fingerprints.keys().copied().collect();
        for revision in fingerprint_revisions.into_iter().take(
            stream
                .fingerprints
                .len()
                .saturating_sub(self.retention.fingerprints_per_stream),
        ) {
            stream.fingerprints.remove(&revision);
        }
        let conflict_revisions: Vec<_> = stream.conflicts.iter().copied().collect();
        for revision in conflict_revisions.into_iter().take(
            stream
                .conflicts
                .len()
                .saturating_sub(self.retention.conflicts_per_stream),
        ) {
            // A forgotten conflict must not leave its old fingerprint able to
            // manufacture an Exact winner after the conflict horizon expires.
            stream.conflicts.remove(&revision);
            stream.fingerprints.remove(&revision);
        }
    }

    pub fn durable_evidence_summary(&self) -> DurableEvidenceSummary {
        DurableEvidenceSummary {
            high_water: self
                .streams
                .iter()
                .filter_map(|(stream, state)| {
                    state.high_water.map(|revision| (stream.clone(), revision))
                })
                .collect(),
            fingerprints: self
                .streams
                .iter()
                .flat_map(|(stream, state)| {
                    state
                        .fingerprints
                        .iter()
                        .map(move |(revision, fingerprint)| {
                            ((stream.clone(), *revision), fingerprint.clone())
                        })
                })
                .collect(),
            conflicts: self
                .streams
                .iter()
                .flat_map(|(stream, state)| {
                    state
                        .conflicts
                        .iter()
                        .map(move |revision| (stream.clone(), *revision))
                })
                .collect(),
            superseded: self.superseded.iter().cloned().collect(),
        }
    }

    pub fn durable_stream_summary(&self, stream: &StreamId) -> DurableStreamSummary {
        let state = self.streams.get(stream);
        DurableStreamSummary {
            stream: stream.clone(),
            high_water: state.and_then(|state| state.high_water),
            fingerprints: state.map_or_else(Vec::new, |state| {
                state
                    .fingerprints
                    .iter()
                    .map(|(revision, fingerprint)| (*revision, fingerprint.clone()))
                    .collect()
            }),
            conflicts: state
                .map_or_else(Vec::new, |state| state.conflicts.iter().copied().collect()),
        }
    }

    /// Reconstruct only from a validated durable safety representation.  The
    /// caller must never convert a corrupt backend row directly to `State`.
    pub fn from_durable_evidence_summary(
        summary: DurableEvidenceSummary,
    ) -> Result<Self, RecoveryError> {
        let mut state = Self::default();
        for (stream, revision) in summary.high_water {
            let stream_state = state.streams.entry(stream).or_default();
            if stream_state.high_water.replace(revision).is_some() {
                return Err(RecoveryError::DuplicateSummaryEntry);
            }
        }
        for ((stream, revision), fingerprint) in summary.fingerprints {
            if state
                .streams
                .entry(stream)
                .or_default()
                .fingerprints
                .insert(revision, fingerprint)
                .is_some()
            {
                return Err(RecoveryError::DuplicateSummaryEntry);
            }
        }
        for (stream, revision) in summary.conflicts {
            if !state
                .streams
                .entry(stream)
                .or_default()
                .conflicts
                .insert(revision)
            {
                return Err(RecoveryError::DuplicateSummaryEntry);
            }
        }
        for peer in summary.superseded {
            if !state.superseded.insert(peer) {
                return Err(RecoveryError::DuplicateSummaryEntry);
            }
        }
        Ok(state)
    }

    /// Pure localized preparation. Only the affected stream's bounded state is
    /// cloned, while the returned opaque transition carries both the durable
    /// projection and the exact post-commit in-memory mutation.
    pub fn prepare_publication(
        &self,
        authentication: Authentication,
        publication: Publication,
    ) -> PreparedEvidenceTransition {
        if authentication != Authentication::Authenticated {
            return PreparedEvidenceTransition {
                replay: Some(Replay::RejectedAuthentication),
                mutation: PreparedEvidenceMutation::None,
                commands: vec![],
            };
        }
        if self.superseded.contains(&publication.stream.producer) {
            return PreparedEvidenceTransition {
                replay: Some(Replay::RejectedSuperseded),
                mutation: PreparedEvidenceMutation::None,
                commands: vec![],
            };
        }
        let expected = self.durable_stream_summary(&publication.stream);
        let mut next = match self.streams.get(&publication.stream) {
            Some(stream) => {
                #[cfg(test)]
                PREPARED_STREAM_STATE_COPIES.with(|count| count.set(count.get() + 1));
                stream.clone()
            }
            None => StreamEvidenceState::default(),
        };
        let replay = if next.conflicts.contains(&publication.revision) {
            Replay::Conflict
        } else if let Some(prior) = next.fingerprints.get(&publication.revision) {
            if prior == &publication.fingerprint {
                Replay::Exact
            } else {
                next.conflicts.insert(publication.revision);
                Replay::Conflict
            }
        } else if publication.revision <= next.high_water.unwrap_or(Revision(0)) {
            Replay::Stale
        } else {
            next.high_water = Some(publication.revision);
            next.fingerprints
                .insert(publication.revision, publication.fingerprint);
            Replay::NewCurrent
        };
        if replay == Replay::NewCurrent || replay == Replay::Conflict {
            self.enforce_retention(&mut next);
        }
        let mutation = if replay == Replay::NewCurrent || replay == Replay::Conflict {
            PreparedEvidenceMutation::UpsertStream {
                expected: Box::new(expected),
                next: Box::new(DurableStreamSummary {
                    stream: publication.stream,
                    high_water: next.high_water,
                    fingerprints: next.fingerprints.into_iter().collect(),
                    conflicts: next.conflicts.into_iter().collect(),
                }),
            }
        } else {
            PreparedEvidenceMutation::None
        };
        PreparedEvidenceTransition {
            replay: Some(replay),
            mutation,
            commands: if replay == Replay::NewCurrent || replay == Replay::Conflict {
                vec![Command::PersistSummary]
            } else {
                vec![]
            },
        }
    }

    pub fn prepare_supersession(&self, peer: PeerRef) -> PreparedEvidenceTransition {
        if self.superseded.contains(&peer) {
            return PreparedEvidenceTransition {
                replay: None,
                commands: vec![],
                mutation: PreparedEvidenceMutation::None,
            };
        }
        let mut durable_superseded = self.superseded.clone();
        durable_superseded.insert(peer.clone());
        PreparedEvidenceTransition {
            replay: None,
            commands: vec![Command::PersistSummary],
            mutation: PreparedEvidenceMutation::AddSupersession {
                peer,
                expected_superseded: self.superseded.clone(),
                durable_superseded: durable_superseded.into_iter().collect(),
            },
        }
    }

    pub fn prepare_drop_fingerprint(
        &self,
        stream: &StreamId,
        revision: Revision,
    ) -> PreparedEvidenceTransition {
        let Some(current) = self.streams.get(stream) else {
            return PreparedEvidenceTransition {
                replay: None,
                commands: vec![],
                mutation: PreparedEvidenceMutation::None,
            };
        };
        let expected = self.durable_stream_summary(stream);
        let mut next = current.clone();
        if next.fingerprints.remove(&revision).is_none() {
            return PreparedEvidenceTransition {
                replay: None,
                commands: vec![],
                mutation: PreparedEvidenceMutation::None,
            };
        }
        PreparedEvidenceTransition {
            replay: None,
            commands: vec![Command::PersistSummary],
            mutation: PreparedEvidenceMutation::UpsertStream {
                expected: Box::new(expected),
                next: Box::new(DurableStreamSummary {
                    stream: stream.clone(),
                    high_water: next.high_water,
                    fingerprints: next.fingerprints.into_iter().collect(),
                    conflicts: next.conflicts.into_iter().collect(),
                }),
            },
        }
    }

    /// Applies only a transition prepared by this kernel. This is infallible:
    /// opaque prepared values contain bounded, validated kernel types and the
    /// runtime serializes prepare/commit/apply through one mutable State.
    pub fn apply_prepared_evidence_transition(
        &mut self,
        prepared: &PreparedEvidenceTransition,
    ) -> Result<(), PreparedTransitionError> {
        match &prepared.mutation {
            PreparedEvidenceMutation::None => Ok(()),
            PreparedEvidenceMutation::UpsertStream { expected, next } => {
                if self.durable_stream_summary(&next.stream) != **expected {
                    return Err(PreparedTransitionError::StaleBaseState);
                }
                self.streams.insert(
                    next.stream.clone(),
                    StreamEvidenceState {
                        high_water: next.high_water,
                        fingerprints: next.fingerprints.iter().cloned().collect(),
                        conflicts: next.conflicts.iter().copied().collect(),
                    },
                );
                Ok(())
            }
            PreparedEvidenceMutation::AddSupersession {
                peer,
                expected_superseded,
                ..
            } => {
                if self.superseded != *expected_superseded {
                    return Err(PreparedTransitionError::StaleBaseState);
                }
                self.superseded.insert(peer.clone());
                Ok(())
            }
        }
    }

    pub fn apply_publication(
        &mut self,
        authentication: Authentication,
        publication: Publication,
    ) -> Transition {
        let prepared = self.prepare_publication(authentication, publication);
        let transition = prepared.transition();
        self.apply_prepared_evidence_transition(&prepared)
            .expect("freshly prepared publication must apply");
        transition
    }

    pub fn validate_fence(&mut self, resource: String, fence: u64) -> Transition {
        let highest = self.highest_fence.get(&resource).copied().unwrap_or(0);
        let decision = if fence < highest {
            AuthorityDecision::FenceStale
        } else {
            self.highest_fence.insert(resource.clone(), fence);
            AuthorityDecision::FenceAccepted
        };
        Transition {
            replay: None,
            authority: Some(decision),
            commands: if decision == AuthorityDecision::FenceAccepted {
                vec![Command::PersistFence { resource, fence }]
            } else {
                vec![]
            },
        }
    }

    pub fn record_durable_effect(&mut self, request: String) -> Transition {
        self.committed_requests.insert(request.clone());
        Transition {
            replay: None,
            authority: Some(AuthorityDecision::NotRequired),
            commands: vec![Command::PersistEffect { request }],
        }
    }

    pub fn is_committed(&self, request: &str) -> bool {
        self.committed_requests.contains(request)
    }
}

fn observation_matches(reference: &EvidenceReference, selector: &EvidenceSelector) -> bool {
    reference.stream.domain == selector.domain
        && reference.stream.namespace == selector.namespace
        && selector
            .producer
            .as_ref()
            .is_none_or(|producer| producer == &reference.stream.producer)
}

fn observation_meets_trust(observation: &ObservedEvidence, requirement: TrustRequirement) -> bool {
    match requirement {
        TrustRequirement::NotRequired => true,
        TrustRequirement::Authenticated => {
            observation.authentication == ObservationAuthentication::Authenticated
        }
        TrustRequirement::Admitted => {
            observation.authentication == ObservationAuthentication::Authenticated
                && observation.admission == ObservationAdmission::Admitted
        }
        TrustRequirement::Influential => {
            observation.authentication == ObservationAuthentication::Authenticated
                && observation.admission == ObservationAdmission::Admitted
                && observation.influence == ObservationInfluence::Influential
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    DuplicateSummaryEntry,
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    fn peer() -> PeerRef {
        PeerRef {
            node: NodeIdentity("n".into()),
            incarnation: NodeIncarnation("i1".into()),
        }
    }
    fn publication(revision: u64, fingerprint: &str) -> Publication {
        Publication {
            stream: StreamId {
                producer: peer(),
                domain: "d".into(),
                namespace: "n".into(),
            },
            revision: Revision(revision),
            fingerprint: SemanticFingerprint::from_semantic_text(fingerprint),
        }
    }
    #[test]
    fn accepted_replay_semantics() {
        let mut state = State::default();
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, publication(10, "a"))
                .replay,
            Some(Replay::NewCurrent)
        );
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, publication(10, "a"))
                .replay,
            Some(Replay::Exact)
        );
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, publication(7, "old"))
                .replay,
            Some(Replay::Stale)
        );
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, publication(10, "b"))
                .replay,
            Some(Replay::Conflict)
        );
    }
    #[test]
    fn auth_and_supersession_do_not_bypass_kernel() {
        let mut state = State::default();
        assert_eq!(
            state
                .apply_publication(Authentication::DeclaredOnly, publication(1, "x"))
                .replay,
            Some(Replay::RejectedAuthentication)
        );
        state.supersede(peer());
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, publication(2, "x"))
                .replay,
            Some(Replay::RejectedSuperseded)
        );
    }
    #[test]
    fn fence_is_sink_observed() {
        let mut state = State::default();
        assert_eq!(
            state.validate_fence("r".into(), 8).authority,
            Some(AuthorityDecision::FenceAccepted)
        );
        assert_eq!(
            state.validate_fence("r".into(), 7).authority,
            Some(AuthorityDecision::FenceStale)
        );
    }
    #[test]
    fn canonical_scope_is_deterministic_and_excludes_endpoint() {
        let envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer: peer(),
            key_generation: SigningKeyGeneration("k1".into()),
            domain: "d".into(),
            namespace: "n".into(),
            revision: Revision(1),
            schema: "s".into(),
            fingerprint: SemanticFingerprint::from_semantic_text("f"),
            payload_digest: AuthenticatedEnvelope::payload_digest(b"payload"),
            credential_reference: "cred".into(),
            signature: vec![1],
        };
        assert_eq!(
            envelope.canonical_signing_bytes(),
            envelope.canonical_signing_bytes()
        );
        assert!(
            !envelope
                .canonical_signing_bytes()
                .windows(b"endpoint".len())
                .any(|v| v == b"endpoint")
        );
    }
    #[test]
    fn bounded_retention_never_turns_conflict_into_exact() {
        let stream = StreamId {
            producer: peer(),
            domain: "d".into(),
            namespace: "n".into(),
        };
        let mut state = State::with_retention_limits(RetentionLimits {
            fingerprints_per_stream: 1,
            conflicts_per_stream: 1,
        });
        let a = Publication {
            stream: stream.clone(),
            revision: Revision(10),
            fingerprint: SemanticFingerprint::from_semantic_text("a"),
        };
        let b = Publication {
            stream: stream.clone(),
            revision: Revision(10),
            fingerprint: SemanticFingerprint::from_semantic_text("b"),
        };
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, a.clone())
                .replay,
            Some(Replay::NewCurrent)
        );
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, b)
                .replay,
            Some(Replay::Conflict)
        );
        state.drop_fingerprint(&stream, Revision(10));
        assert_eq!(
            state
                .apply_publication(Authentication::Authenticated, a)
                .replay,
            Some(Replay::Conflict)
        );
        assert!(state.retained_fingerprint_count(&stream) <= 1);
        assert!(state.retained_conflict_count(&stream) <= 1);
    }

    #[test]
    fn prepared_publication_copies_only_its_affected_stream_state() {
        let mut state = State::default();
        for index in 0..128 {
            let publication = Publication {
                stream: StreamId {
                    producer: peer(),
                    domain: "d".into(),
                    namespace: format!("stream-{index}"),
                },
                revision: Revision(1),
                fingerprint: SemanticFingerprint::from_semantic_text(&format!("fp-{index}")),
            };
            state.apply_publication(Authentication::Authenticated, publication);
        }
        let target = Publication {
            stream: StreamId {
                producer: peer(),
                domain: "d".into(),
                namespace: "stream-64".into(),
            },
            revision: Revision(2),
            fingerprint: SemanticFingerprint::from_semantic_text("fp-target-next"),
        };
        PREPARED_STREAM_STATE_COPIES.with(|count| count.set(0));
        let prepared = state.prepare_publication(Authentication::Authenticated, target.clone());
        assert_eq!(prepared.replay(), Some(Replay::NewCurrent));
        PREPARED_STREAM_STATE_COPIES.with(|count| assert_eq!(count.get(), 1));
        assert_eq!(
            prepared
                .durable_stream_summary()
                .expect("affected summary")
                .stream,
            target.stream
        );
        state
            .apply_prepared_evidence_transition(&prepared)
            .expect("fresh prepared transition");
        assert_eq!(
            state
                .apply_publication(
                    Authentication::Authenticated,
                    Publication {
                        revision: Revision(1),
                        fingerprint: SemanticFingerprint::from_semantic_text("fp-0"),
                        stream: StreamId {
                            producer: peer(),
                            domain: "d".into(),
                            namespace: "stream-0".into(),
                        },
                    },
                )
                .replay,
            Some(Replay::Exact)
        );
    }

    #[test]
    fn stale_prepared_delta_is_rejected_without_mutating_state() {
        let mut state = State::default();
        let first = publication(1, "first");
        state.apply_publication(Authentication::Authenticated, first.clone());
        let stale = state.prepare_publication(
            Authentication::Authenticated,
            Publication {
                stream: first.stream.clone(),
                revision: Revision(2),
                fingerprint: SemanticFingerprint::from_semantic_text("stale-candidate"),
            },
        );
        state.apply_publication(
            Authentication::Authenticated,
            Publication {
                stream: first.stream.clone(),
                revision: Revision(3),
                fingerprint: SemanticFingerprint::from_semantic_text("newer"),
            },
        );
        assert_eq!(
            state.apply_prepared_evidence_transition(&stale),
            Err(PreparedTransitionError::StaleBaseState)
        );
        assert_eq!(
            state
                .apply_publication(
                    Authentication::Authenticated,
                    Publication {
                        stream: first.stream,
                        revision: Revision(2),
                        fingerprint: SemanticFingerprint::from_semantic_text("stale-candidate"),
                    },
                )
                .replay,
            Some(Replay::Stale)
        );
    }

    fn observer() -> ObserverContext {
        ObserverContext {
            identity: "observer-a".into(),
        }
    }

    fn projection_reference() -> ProjectionReference {
        ProjectionReference {
            identity: "accepted-evidence".into(),
            version: 1,
        }
    }

    fn preparation_context(policy_version: u64) -> EffectPreparationContext {
        EffectPreparationContext {
            policy: VersionedIdentity {
                identity: "placement-policy".into(),
                version: policy_version,
            },
            derivation: VersionedIdentity {
                identity: "deterministic-placement".into(),
                version: 1,
            },
            configuration: VersionedIdentity {
                identity: "consumer-config".into(),
                version: 1,
            },
        }
    }

    fn dependency(
        id: &str,
        polarity: DependencyPolarity,
        freshness: FreshnessRequirement,
        completeness: CompletenessRequirement,
        trust: TrustRequirement,
    ) -> DependencySpec {
        DependencySpec {
            id: DependencyId(id.into()),
            selector: EvidenceSelector {
                domain: "d".into(),
                namespace: "n".into(),
                producer: None,
            },
            polarity,
            freshness,
            completeness,
            trust,
            fault_assumptions: vec![FaultAssumption {
                actor: FaultActor::Producer,
                class: FaultClass::Crash,
            }],
        }
    }

    fn effect_spec(
        id: &str,
        version: u64,
        dependencies: Vec<DependencySpec>,
        authority: AuthorityRequirement,
    ) -> EffectSpec {
        let mut obligations = vec![SemanticObligation {
            id: ObligationId("candidate-binding".into()),
            phase: ObligationPhase::Derivation,
            kind: ObligationKind::CandidateBinding,
        }];
        obligations.extend(dependencies.iter().map(|dependency| SemanticObligation {
            id: ObligationId(format!("pre-{}", dependency.id.0)),
            phase: ObligationPhase::PreCommit,
            kind: ObligationKind::Dependency(dependency.id.clone()),
        }));
        obligations.push(SemanticObligation {
            id: ObligationId("authority-at-commit".into()),
            phase: ObligationPhase::AtCommit,
            kind: ObligationKind::AuthorityAtCommit,
        });
        obligations.push(SemanticObligation {
            id: ObligationId("receipt".into()),
            phase: ObligationPhase::PostCommit,
            kind: ObligationKind::EffectReceipt,
        });
        EffectSpec {
            id: EffectSpecId(id.into()),
            version,
            resource: ResourceId("resource-a".into()),
            operation: EffectOperation {
                identity: "update".into(),
                parameters: b"value".to_vec(),
            },
            dependencies,
            obligations,
            authority,
        }
    }

    fn candidate_input(
        spec: &EffectSpec,
        projection: &ObserverProjection,
        policy_version: u64,
    ) -> CandidateDerivationInput {
        CandidateDerivationInput {
            id: CandidateId("candidate-a".into()),
            binding: CandidateBinding {
                effect_spec: VersionedIdentity {
                    identity: spec.id.0.clone(),
                    version: spec.version,
                },
                policy: preparation_context(policy_version).policy,
                derivation: preparation_context(policy_version).derivation,
                configuration: preparation_context(policy_version).configuration,
                observer: projection.context.clone(),
                projection: projection.reference.clone(),
                evidence: projection.evidence_references().cloned().collect(),
                completeness: projection.completeness.clone(),
            },
        }
    }

    fn admitted_projection() -> (State, ObserverProjection) {
        let mut state = State::default();
        state.apply_publication(Authentication::Authenticated, publication(1, "good"));
        let projection = state.observer_projection(observer(), projection_reference());
        (state, projection)
    }

    #[test]
    fn candidate_binding_and_obligation_phases_are_separate() {
        let (state, projection) = admitted_projection();
        let spec = effect_spec(
            "generic-update",
            1,
            vec![dependency(
                "capability",
                DependencyPolarity::Positive,
                FreshnessRequirement::NotRequired,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Influential,
            )],
            AuthorityRequirement::NoAuthority,
        );
        let context = preparation_context(7);
        let candidate = state
            .derive_candidate(&spec, candidate_input(&spec, &projection, 7), &projection)
            .expect("bound candidate");
        let attempt = state
            .prepare_effect_attempt(&spec, &candidate, &projection, &context)
            .expect("prepared update attempt");
        assert_eq!(attempt.candidate().id(), &CandidateId("candidate-a".into()));
        assert_eq!(attempt.pre_commit().len(), 2);
        assert_eq!(
            attempt.at_commit_requirements(),
            &[AtCommitRequirement::Authority(
                AuthorityRequirement::NoAuthority
            )]
        );
        assert_eq!(
            attempt.post_commit_obligations(),
            &[ObligationId("receipt".into())]
        );
        // Prepared means semantic preflight only: it has no commit, receipt,
        // fence, lease, or authority-success API.
        assert!(!attempt.at_commit_requirements().is_empty());
    }

    #[test]
    fn candidate_version_policy_and_derivation_mismatches_fail_closed() {
        let (state, projection) = admitted_projection();
        let spec_v1 = effect_spec(
            "generic-update",
            1,
            vec![dependency(
                "capability",
                DependencyPolarity::Positive,
                FreshnessRequirement::NotRequired,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Influential,
            )],
            AuthorityRequirement::NoAuthority,
        );
        let candidate = state
            .derive_candidate(
                &spec_v1,
                candidate_input(&spec_v1, &projection, 1),
                &projection,
            )
            .expect("candidate v1");
        let mut spec_v2 = spec_v1.clone();
        spec_v2.version = 2;
        assert_eq!(
            state.prepare_effect_attempt(
                &spec_v2,
                &candidate,
                &projection,
                &preparation_context(1)
            ),
            Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::EffectSpecVersion
            ))
        );
        assert_eq!(
            state.prepare_effect_attempt(
                &spec_v1,
                &candidate,
                &projection,
                &preparation_context(2)
            ),
            Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Policy
            ))
        );
        let mut derivation_changed = preparation_context(1);
        derivation_changed.derivation.version = 2;
        assert_eq!(
            state.prepare_effect_attempt(&spec_v1, &candidate, &projection, &derivation_changed),
            Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Derivation
            ))
        );
        let mut configuration_changed = preparation_context(1);
        configuration_changed.configuration.version = 2;
        assert_eq!(
            state
                .prepare_effect_attempt(&spec_v1, &candidate, &projection, &configuration_changed,),
            Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::Configuration
            ))
        );
    }

    #[test]
    fn dependency_states_keep_freshness_trust_and_influence_distinct() {
        let (mut state, mut projection) = admitted_projection();
        let stale_spec = effect_spec(
            "fresh-update",
            1,
            vec![dependency(
                "fresh-capability",
                DependencyPolarity::Positive,
                FreshnessRequirement::CurrentProjection,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Influential,
            )],
            AuthorityRequirement::NoAuthority,
        );
        let stale_candidate = state
            .derive_candidate(
                &stale_spec,
                candidate_input(&stale_spec, &projection, 1),
                &projection,
            )
            .expect("candidate");
        assert_eq!(
            state.prepare_effect_attempt(
                &stale_spec,
                &stale_candidate,
                &projection,
                &preparation_context(1),
            ),
            Err(EffectPreparationError::UnmetFreshness(DependencyId(
                "fresh-capability".into()
            )))
        );
        projection.evidence[0].authentication = ObservationAuthentication::DeclaredOnly;
        let trust_spec = effect_spec(
            "trusted-update",
            1,
            vec![dependency(
                "trusted-capability",
                DependencyPolarity::Positive,
                FreshnessRequirement::NotRequired,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Authenticated,
            )],
            AuthorityRequirement::NoAuthority,
        );
        let candidate = state
            .derive_candidate(
                &trust_spec,
                candidate_input(&trust_spec, &projection, 1),
                &projection,
            )
            .expect("candidate");
        assert_eq!(
            state.prepare_effect_attempt(
                &trust_spec,
                &candidate,
                &projection,
                &preparation_context(1)
            ),
            Err(EffectPreparationError::InsufficientTrust(DependencyId(
                "trusted-capability".into()
            )))
        );
        state.supersede(peer());
        let not_influential = state.observer_projection(observer(), projection_reference());
        let influential_spec = effect_spec(
            "influential-update",
            1,
            vec![dependency(
                "influential-capability",
                DependencyPolarity::Positive,
                FreshnessRequirement::NotRequired,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Influential,
            )],
            AuthorityRequirement::NoAuthority,
        );
        let candidate = state
            .derive_candidate(
                &influential_spec,
                candidate_input(&influential_spec, &not_influential, 1),
                &not_influential,
            )
            .expect("candidate");
        assert_eq!(
            state.prepare_effect_attempt(
                &influential_spec,
                &candidate,
                &not_influential,
                &preparation_context(1),
            ),
            Err(EffectPreparationError::InsufficientTrust(DependencyId(
                "influential-capability".into()
            )))
        );
    }

    #[test]
    fn negative_dependencies_require_explicit_complete_fresh_closure() {
        let state = State::default();
        let dependency = dependency(
            "no-active-alarm",
            DependencyPolarity::Negative,
            FreshnessRequirement::CurrentProjection,
            CompletenessRequirement::PredicateClosed,
            TrustRequirement::Influential,
        );
        let spec = effect_spec(
            "safe-update",
            1,
            vec![dependency.clone()],
            AuthorityRequirement::NoAuthority,
        );
        let incomplete = state.observer_projection(observer(), projection_reference());
        let candidate = state
            .derive_candidate(&spec, candidate_input(&spec, &incomplete, 1), &incomplete)
            .expect("candidate");
        assert_eq!(
            state.prepare_effect_attempt(&spec, &candidate, &incomplete, &preparation_context(1)),
            Err(EffectPreparationError::InsufficientCompleteness(
                dependency.id.clone()
            ))
        );
        let stale_closure = state.observer_projection_with_completeness(
            observer(),
            projection_reference(),
            vec![ProjectionCompleteness {
                dependency: dependency.id.clone(),
                proof_reference: "alarm-frontier-v1".into(),
                complete: true,
                fresh: false,
            }],
        );
        let candidate = state
            .derive_candidate(
                &spec,
                candidate_input(&spec, &stale_closure, 1),
                &stale_closure,
            )
            .expect("candidate");
        assert_eq!(
            state.prepare_effect_attempt(
                &spec,
                &candidate,
                &stale_closure,
                &preparation_context(1)
            ),
            Err(EffectPreparationError::UnmetFreshness(
                dependency.id.clone()
            ))
        );
        let complete = state.observer_projection_with_completeness(
            observer(),
            projection_reference(),
            vec![ProjectionCompleteness {
                dependency: dependency.id.clone(),
                proof_reference: "alarm-frontier-v2".into(),
                complete: true,
                fresh: true,
            }],
        );
        let candidate = state
            .derive_candidate(&spec, candidate_input(&spec, &complete, 1), &complete)
            .expect("candidate");
        assert!(
            state
                .prepare_effect_attempt(&spec, &candidate, &complete, &preparation_context(1))
                .is_ok()
        );
        assert_eq!(
            state.prepare_effect_attempt(&spec, &candidate, &incomplete, &preparation_context(1)),
            Err(EffectPreparationError::CandidateBinding(
                CandidateBindingMismatch::CompletenessContext
            ))
        );
    }

    #[test]
    fn generic_update_scheduler_and_unknown_obligation_are_distinct() {
        let (state, projection) = admitted_projection();
        let update = effect_spec(
            "update-resource",
            1,
            vec![dependency(
                "value-source",
                DependencyPolarity::Positive,
                FreshnessRequirement::NotRequired,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Influential,
            )],
            AuthorityRequirement::NoAuthority,
        );
        let scheduler = effect_spec(
            "schedule-placement",
            1,
            vec![dependency(
                "worker-capability",
                DependencyPolarity::Positive,
                FreshnessRequirement::NotRequired,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Influential,
            )],
            AuthorityRequirement::CurrentAuthorityGuard,
        );
        for spec in [&update, &scheduler] {
            let candidate = state
                .derive_candidate(spec, candidate_input(spec, &projection, 1), &projection)
                .expect("generic candidate");
            let attempt = state
                .prepare_effect_attempt(spec, &candidate, &projection, &preparation_context(1))
                .expect("generic preparation");
            assert!(
                attempt
                    .at_commit_requirements()
                    .iter()
                    .any(|requirement| matches!(requirement, AtCommitRequirement::Authority(_)))
            );
        }
        let mut unsupported = update.clone();
        unsupported.obligations.push(SemanticObligation {
            id: ObligationId("future-unknown".into()),
            phase: ObligationPhase::PreCommit,
            kind: ObligationKind::UnsupportedSafetyCritical("future-v2-obligation".into()),
        });
        let candidate = state
            .derive_candidate(
                &unsupported,
                candidate_input(&unsupported, &projection, 1),
                &projection,
            )
            .expect("candidate");
        assert!(matches!(
            state.prepare_effect_attempt(
                &unsupported,
                &candidate,
                &projection,
                &preparation_context(1),
            ),
            Err(EffectPreparationError::UnsupportedSemantics(_))
        ));
    }

    #[test]
    fn missing_positive_evidence_and_no_authority_do_not_bypass_requirements() {
        let state = State::default();
        let projection = state.observer_projection(observer(), projection_reference());
        let spec = effect_spec(
            "update-needs-evidence",
            1,
            vec![dependency(
                "required-capability",
                DependencyPolarity::Positive,
                FreshnessRequirement::NotRequired,
                CompletenessRequirement::NotRequired,
                TrustRequirement::Influential,
            )],
            AuthorityRequirement::NoAuthority,
        );
        let candidate = state
            .derive_candidate(&spec, candidate_input(&spec, &projection, 1), &projection)
            .expect("candidate");
        assert_eq!(
            state.prepare_effect_attempt(&spec, &candidate, &projection, &preparation_context(1)),
            Err(EffectPreparationError::MissingDependency(DependencyId(
                "required-capability".into()
            )))
        );
    }

    proptest! {
        #[test]
        fn policy_version_binding_is_never_silently_reinterpreted(
            candidate_policy in 0_u64..32,
            current_policy in 0_u64..32,
        ) {
            let (state, projection) = admitted_projection();
            let spec = effect_spec(
                "property-update",
                1,
                vec![dependency(
                    "capability",
                    DependencyPolarity::Positive,
                    FreshnessRequirement::NotRequired,
                    CompletenessRequirement::NotRequired,
                    TrustRequirement::Influential,
                )],
                AuthorityRequirement::NoAuthority,
            );
            let candidate = state
                .derive_candidate(
                    &spec,
                    candidate_input(&spec, &projection, candidate_policy),
                    &projection,
                )
                .expect("candidate");
            let result = state.prepare_effect_attempt(
                &spec,
                &candidate,
                &projection,
                &preparation_context(current_policy),
            );
            if candidate_policy == current_policy {
                prop_assert!(result.is_ok());
            } else {
                prop_assert_eq!(
                    result,
                    Err(EffectPreparationError::CandidateBinding(
                        CandidateBindingMismatch::Policy
                    ))
                );
            }
        }
    }
}
