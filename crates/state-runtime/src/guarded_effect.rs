//! Volatile R4I-B2 reference authority/effect runtime.
//!
//! `TransactionalReferenceSink` deliberately uses one mutex for authority,
//! sink-local fence, AT_COMMIT predicates, and the protected value. It is a
//! reference linearization boundary, not a durable EffectSink and not a
//! distributed authority service.

use crate::{EvidenceRuntime, GranularEvidenceDurableStore};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use trincaro_state_kernel::{
    AtCommitRequirement, AuthorityRequirement, Candidate, CandidateDerivationInput, DependencyId,
    EffectPreparationContext, EffectPreparationError, EffectSpec, ObserverContext,
    ObserverProjection, PreparedEffectAttempt, ProjectionReference, ResourceId,
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AuthorityHolderId(pub String);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AuthorityGeneration(u64);

impl AuthorityGeneration {
    pub fn new(value: u64) -> Option<Self> {
        (value != 0).then_some(Self(value))
    }

    pub fn value(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FenceToken(u64);

impl FenceToken {
    pub fn new(value: u64) -> Option<Self> {
        (value != 0).then_some(Self(value))
    }

    pub fn value(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityEvidence {
    resource: ResourceId,
    holder: AuthorityHolderId,
    generation: AuthorityGeneration,
}

impl AuthorityEvidence {
    pub fn new(
        resource: ResourceId,
        holder: AuthorityHolderId,
        generation: AuthorityGeneration,
    ) -> Option<Self> {
        (!resource.0.is_empty() && !holder.0.is_empty()).then_some(Self {
            resource,
            holder,
            generation,
        })
    }

    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }

    pub fn holder(&self) -> &AuthorityHolderId {
        &self.holder
    }

    pub fn generation(&self) -> AuthorityGeneration {
        self.generation
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FenceEvidence {
    resource: ResourceId,
    token: FenceToken,
}

impl FenceEvidence {
    pub fn new(resource: ResourceId, token: FenceToken) -> Option<Self> {
        (!resource.0.is_empty()).then_some(Self { resource, token })
    }

    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }

    pub fn token(&self) -> FenceToken {
        self.token
    }
}

/// Lease data is carried separately from current authority. The reference sink
/// does not claim the clock/pause/delay contract needed to enforce it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseContext {
    pub resource: ResourceId,
    pub holder: AuthorityHolderId,
    pub expires_at: u64,
    pub clock_contract: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumerDefinedGuardContext {
    pub identity: String,
    pub version: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuardEvidence {
    NoAuthority,
    CurrentAuthority(AuthorityEvidence),
    MonotonicFence(FenceEvidence),
    Lease(LeaseContext),
    ConsumerDefined(ConsumerDefinedGuardContext),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EffectAttemptId(pub String);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RequestIdentity(pub String);

/// The request is bound to the resource/value embedded in the opaque prepared
/// attempt. `request_identity` is carried only as context: B2 has no dedup or
/// retry guarantee.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SinkCommitContext {
    pub attempt_id: EffectAttemptId,
    pub resource: ResourceId,
    pub value: Vec<u8>,
    pub request_identity: Option<RequestIdentity>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuardedCommitOutcome {
    CommittedNonDurable,
    RejectedBinding,
    RejectedObligation(DependencyId),
    RejectedAuthority,
    RejectedFence,
    UnsupportedGuardContract,
    SinkExecutionFailure,
    /// The reference sink never returns this; it is retained so callers do
    /// not conflate an actually unknown future sink result with a rejection.
    UnknownCommitOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceInstallOutcome {
    Installed,
    RejectedStale,
}

/// An observation provider is intentionally weaker than sink enforcement.
/// A returned observation must still be checked by `guarded_commit` under the
/// same boundary as the protected mutation.
pub trait AuthorityProvider {
    fn observe_current_authority(&self, resource: &ResourceId) -> Option<AuthorityEvidence>;
}

/// The only public mutation operation is guarded. There is deliberately no
/// `write` method that can be used to claim guarded safety without a guard.
pub trait EffectSink {
    fn guarded_commit(
        &self,
        attempt: &PreparedEffectAttempt,
        authority: GuardEvidence,
        context: SinkCommitContext,
    ) -> GuardedCommitOutcome;
}

#[derive(Default)]
struct SinkState {
    values: BTreeMap<ResourceId, Vec<u8>>,
    current_authority: BTreeMap<ResourceId, AuthorityEvidence>,
    highest_fence: BTreeMap<ResourceId, FenceToken>,
    at_commit_predicates: BTreeMap<(ResourceId, DependencyId), bool>,
    fail_next_commit: bool,
}

/// In-memory reference sink. One mutex is the complete atomic/linearizable
/// boundary for replacement, fence installation, predicate evaluation, and
/// protected mutation. Commit state is intentionally volatile and non-durable.
#[derive(Clone, Default)]
pub struct TransactionalReferenceSink {
    state: Arc<Mutex<SinkState>>,
}

impl TransactionalReferenceSink {
    pub fn replace_current_authority(&self, next: AuthorityEvidence) {
        let mut state = self.state.lock().expect("reference sink mutex poisoned");
        state.current_authority.insert(next.resource.clone(), next);
    }

    /// Installs a fence at this sink only. A token merely issued elsewhere does
    /// not call this method and therefore has no effect on sink-local safety.
    pub fn install_fence(&self, presented: FenceEvidence) -> FenceInstallOutcome {
        let mut state = self.state.lock().expect("reference sink mutex poisoned");
        match state.highest_fence.get(&presented.resource) {
            Some(highest) if presented.token < *highest => FenceInstallOutcome::RejectedStale,
            _ => {
                state
                    .highest_fence
                    .insert(presented.resource.clone(), presented.token);
                FenceInstallOutcome::Installed
            }
        }
    }

    /// Declares a predicate the sink itself can evaluate under its commit
    /// mutex. B2 refuses AT_COMMIT facts not registered in this local state.
    pub fn set_at_commit_predicate(
        &self,
        resource: ResourceId,
        dependency: DependencyId,
        value: bool,
    ) {
        let mut state = self.state.lock().expect("reference sink mutex poisoned");
        state
            .at_commit_predicates
            .insert((resource, dependency), value);
    }

    pub fn value(&self, resource: &ResourceId) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("reference sink mutex poisoned")
            .values
            .get(resource)
            .cloned()
    }

    pub fn highest_fence(&self, resource: &ResourceId) -> Option<FenceToken> {
        self.state
            .lock()
            .expect("reference sink mutex poisoned")
            .highest_fence
            .get(resource)
            .copied()
    }

    pub fn fail_next_commit(&self) {
        self.state
            .lock()
            .expect("reference sink mutex poisoned")
            .fail_next_commit = true;
    }

    pub(crate) fn validate_attempt_binding(
        attempt: &PreparedEffectAttempt,
        context: &SinkCommitContext,
    ) -> bool {
        attempt.resource() == &context.resource
            && attempt.operation().parameters == context.value
            && attempt.candidate().binding().effect_spec == *attempt.effect_spec()
    }

    pub(crate) fn authority_requirement(
        attempt: &PreparedEffectAttempt,
    ) -> Result<&AuthorityRequirement, GuardedCommitOutcome> {
        let mut requirement = None;
        for item in attempt.at_commit_requirements() {
            if let AtCommitRequirement::Authority(value) = item
                && requirement.replace(value).is_some()
            {
                return Err(GuardedCommitOutcome::RejectedBinding);
            }
        }
        requirement.ok_or(GuardedCommitOutcome::RejectedBinding)
    }
}

impl AuthorityProvider for TransactionalReferenceSink {
    fn observe_current_authority(&self, resource: &ResourceId) -> Option<AuthorityEvidence> {
        self.state
            .lock()
            .expect("reference sink mutex poisoned")
            .current_authority
            .get(resource)
            .cloned()
    }
}

impl EffectSink for TransactionalReferenceSink {
    fn guarded_commit(
        &self,
        attempt: &PreparedEffectAttempt,
        authority: GuardEvidence,
        context: SinkCommitContext,
    ) -> GuardedCommitOutcome {
        if !Self::validate_attempt_binding(attempt, &context) {
            return GuardedCommitOutcome::RejectedBinding;
        }
        let required_authority = match Self::authority_requirement(attempt) {
            Ok(requirement) => requirement,
            Err(outcome) => return outcome,
        };
        let mut state = self.state.lock().expect("reference sink mutex poisoned");
        for item in attempt.at_commit_requirements() {
            if let AtCommitRequirement::Dependency(dependency) = item
                && state
                    .at_commit_predicates
                    .get(&(context.resource.clone(), dependency.clone()))
                    != Some(&true)
            {
                return GuardedCommitOutcome::RejectedObligation(dependency.clone());
            }
        }
        let guard_outcome = match (required_authority, authority) {
            (AuthorityRequirement::NoAuthority, GuardEvidence::NoAuthority) => None,
            (
                AuthorityRequirement::CurrentAuthorityGuard,
                GuardEvidence::CurrentAuthority(value),
            ) => {
                if value.resource != context.resource
                    || state.current_authority.get(&context.resource) != Some(&value)
                {
                    Some(GuardedCommitOutcome::RejectedAuthority)
                } else {
                    None
                }
            }
            (AuthorityRequirement::MonotonicFenceGuard, GuardEvidence::MonotonicFence(value)) => {
                if value.resource != context.resource
                    || state
                        .highest_fence
                        .get(&context.resource)
                        .is_some_and(|highest| value.token < *highest)
                {
                    Some(GuardedCommitOutcome::RejectedFence)
                } else {
                    state
                        .highest_fence
                        .insert(context.resource.clone(), value.token);
                    None
                }
            }
            (AuthorityRequirement::LeaseGuard, GuardEvidence::Lease(_))
            | (
                AuthorityRequirement::ConsumerDefinedGuard { .. },
                GuardEvidence::ConsumerDefined(_),
            ) => Some(GuardedCommitOutcome::UnsupportedGuardContract),
            (AuthorityRequirement::LeaseGuard, _)
            | (AuthorityRequirement::ConsumerDefinedGuard { .. }, _)
            | (AuthorityRequirement::NoAuthority, _)
            | (AuthorityRequirement::CurrentAuthorityGuard, _)
            | (AuthorityRequirement::MonotonicFenceGuard, _) => {
                Some(GuardedCommitOutcome::RejectedAuthority)
            }
        };
        if let Some(outcome) = guard_outcome {
            return outcome;
        }
        if state.fail_next_commit {
            state.fail_next_commit = false;
            return GuardedCommitOutcome::SinkExecutionFailure;
        }
        state.values.insert(context.resource, context.value);
        GuardedCommitOutcome::CommittedNonDurable
    }
}

/// Thin composition of the R4I-A/B1 Evidence runtime with the B2 sink. It
/// exposes preparation and guarded execution, but no unguarded effect write.
pub struct GuardedEffectRuntime<S: GranularEvidenceDurableStore> {
    evidence: EvidenceRuntime<S>,
    sink: TransactionalReferenceSink,
}

impl<S: GranularEvidenceDurableStore> GuardedEffectRuntime<S> {
    pub fn new(evidence: EvidenceRuntime<S>, sink: TransactionalReferenceSink) -> Self {
        Self { evidence, sink }
    }

    pub fn evidence(&self) -> &EvidenceRuntime<S> {
        &self.evidence
    }

    pub fn evidence_mut(&mut self) -> &mut EvidenceRuntime<S> {
        &mut self.evidence
    }

    pub fn sink(&self) -> &TransactionalReferenceSink {
        &self.sink
    }

    pub fn observer_projection(
        &self,
        observer: ObserverContext,
        reference: ProjectionReference,
    ) -> ObserverProjection {
        self.evidence.observer_projection(observer, reference)
    }

    pub fn derive_candidate(
        &self,
        spec: &EffectSpec,
        input: CandidateDerivationInput,
        projection: &ObserverProjection,
    ) -> Result<Candidate, EffectPreparationError> {
        self.evidence.derive_candidate(spec, input, projection)
    }

    pub fn prepare_effect_attempt(
        &self,
        spec: &EffectSpec,
        candidate: &Candidate,
        projection: &ObserverProjection,
        context: &EffectPreparationContext,
    ) -> Result<PreparedEffectAttempt, EffectPreparationError> {
        self.evidence
            .prepare_effect_attempt(spec, candidate, projection, context)
    }

    pub fn guarded_commit(
        &self,
        attempt: &PreparedEffectAttempt,
        authority: GuardEvidence,
        context: SinkCommitContext,
    ) -> GuardedCommitOutcome {
        self.sink.guarded_commit(attempt, authority, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DurableEvidenceTransition, DurableStore, Failpoint, KeyStatus, LocalTrustPolicy,
        PublishStatus, RecoveredEvidenceState, ResourceLimits, StoreError,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::{Arc, Barrier};
    use trincaro_state_kernel::{
        AuthenticatedEnvelope, CandidateBinding, CandidateId, CompletenessRequirement,
        DependencyPolarity, DependencySpec, EffectOperation, EffectSpecId, FreshnessRequirement,
        NodeIdentity, NodeIncarnation, ObligationId, ObligationKind, ObligationPhase,
        ProjectionReference, Revision, SemanticFingerprint, SemanticObligation,
        SigningKeyGeneration, TrustRequirement, VersionedIdentity,
    };

    #[derive(Default)]
    struct TestStore;

    impl DurableStore for TestStore {
        fn durable_commit(
            &mut self,
            _: &[trincaro_state_kernel::Command],
        ) -> Result<(), StoreError> {
            Ok(())
        }
    }

    impl GranularEvidenceDurableStore for TestStore {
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

    fn limits() -> ResourceLimits {
        ResourceLimits {
            max_envelope_bytes: 4096,
            max_payload_bytes: 4096,
            max_streams: 4,
            max_producers: 4,
            ingress_units: 4096,
            verification_units: 4,
            producer_units: 4,
        }
    }

    fn signed_evidence() -> (AuthenticatedEnvelope, Vec<u8>, LocalTrustPolicy) {
        let signing_key = SigningKey::from_bytes(&[41; 32]);
        let payload = b"accepted-capability-evidence".to_vec();
        let producer = trincaro_state_kernel::PeerRef {
            node: NodeIdentity("b2-capability-producer".into()),
            incarnation: NodeIncarnation("b2-capability-incarnation".into()),
        };
        let mut envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer: producer.clone(),
            key_generation: SigningKeyGeneration("b2-test-key".into()),
            domain: "b2-capability".into(),
            namespace: "default".into(),
            revision: Revision(1),
            schema: "trincaro.test/b2-capability-v1".into(),
            fingerprint: SemanticFingerprint::from_semantic_text("b2-capability-present"),
            payload_digest: AuthenticatedEnvelope::payload_digest(&payload),
            credential_reference: "test-only".into(),
            signature: vec![],
        };
        envelope.signature = signing_key
            .sign(&envelope.canonical_signing_bytes())
            .to_bytes()
            .to_vec();
        let mut policy = LocalTrustPolicy::default();
        policy.authorize(
            producer.node,
            producer.incarnation.0,
            SigningKeyGeneration("b2-test-key".into()),
            signing_key.verifying_key().to_bytes(),
            KeyStatus::Active,
        );
        (envelope, payload, policy)
    }

    fn dependency(id: &str) -> DependencySpec {
        DependencySpec {
            id: DependencyId(id.into()),
            selector: trincaro_state_kernel::EvidenceSelector {
                domain: "b2-capability".into(),
                namespace: "default".into(),
                producer: None,
            },
            polarity: DependencyPolarity::Positive,
            // R4I-A has no clock/closure provider, so its accepted retained
            // projection correctly reports evidence as not fresh. B2 tests
            // sink authority, not a fabricated freshness oracle.
            freshness: FreshnessRequirement::NotRequired,
            completeness: CompletenessRequirement::NotRequired,
            trust: TrustRequirement::Influential,
            fault_assumptions: vec![],
        }
    }

    fn spec(
        id: &str,
        resource: &str,
        value: &[u8],
        authority: AuthorityRequirement,
        require_sink_predicate: bool,
    ) -> EffectSpec {
        let mut dependencies = vec![dependency("capability")];
        let mut obligations = vec![
            SemanticObligation {
                id: ObligationId("candidate-binding".into()),
                phase: ObligationPhase::Derivation,
                kind: ObligationKind::CandidateBinding,
            },
            SemanticObligation {
                id: ObligationId("capability-pre-commit".into()),
                phase: ObligationPhase::PreCommit,
                kind: ObligationKind::Dependency(DependencyId("capability".into())),
            },
        ];
        if require_sink_predicate {
            dependencies.push(dependency("sink-ready"));
            obligations.push(SemanticObligation {
                id: ObligationId("sink-ready-at-commit".into()),
                phase: ObligationPhase::AtCommit,
                kind: ObligationKind::Dependency(DependencyId("sink-ready".into())),
            });
        }
        obligations.push(SemanticObligation {
            id: ObligationId("authority-at-commit".into()),
            phase: ObligationPhase::AtCommit,
            kind: ObligationKind::AuthorityAtCommit,
        });
        obligations.push(SemanticObligation {
            id: ObligationId("receipt-after-commit".into()),
            phase: ObligationPhase::PostCommit,
            kind: ObligationKind::EffectReceipt,
        });
        EffectSpec {
            id: EffectSpecId(id.into()),
            version: 1,
            resource: ResourceId(resource.into()),
            operation: EffectOperation {
                identity: "update".into(),
                parameters: value.to_vec(),
            },
            dependencies,
            obligations,
            authority,
        }
    }

    fn preparation_context() -> EffectPreparationContext {
        EffectPreparationContext {
            policy: VersionedIdentity {
                identity: "b2-policy".into(),
                version: 1,
            },
            derivation: VersionedIdentity {
                identity: "b2-derivation".into(),
                version: 1,
            },
            configuration: VersionedIdentity {
                identity: "b2-configuration".into(),
                version: 1,
            },
        }
    }

    fn candidate_input(
        spec: &EffectSpec,
        projection: &ObserverProjection,
    ) -> CandidateDerivationInput {
        let context = preparation_context();
        CandidateDerivationInput {
            id: CandidateId(format!("candidate-{}", spec.id.0)),
            binding: CandidateBinding {
                effect_spec: VersionedIdentity {
                    identity: spec.id.0.clone(),
                    version: spec.version,
                },
                policy: context.policy,
                derivation: context.derivation,
                configuration: context.configuration,
                observer: projection.context().clone(),
                projection: projection.reference().clone(),
                evidence: projection.evidence_references().cloned().collect(),
                completeness: vec![],
            },
        }
    }

    fn prepared(
        spec: EffectSpec,
    ) -> (
        GuardedEffectRuntime<TestStore>,
        PreparedEffectAttempt,
        EffectSpec,
    ) {
        let (envelope, payload, policy) = signed_evidence();
        let mut runtime = GuardedEffectRuntime::new(
            EvidenceRuntime::new(TestStore, policy, limits()),
            TransactionalReferenceSink::default(),
        );
        assert_eq!(
            runtime
                .evidence_mut()
                .publish(envelope, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        let projection = runtime.observer_projection(
            ObserverContext {
                identity: "b2-observer".into(),
            },
            ProjectionReference {
                identity: "b2-projection".into(),
                version: 1,
            },
        );
        let candidate = runtime
            .derive_candidate(&spec, candidate_input(&spec, &projection), &projection)
            .expect("candidate derived from accepted evidence");
        let attempt = runtime
            .prepare_effect_attempt(&spec, &candidate, &projection, &preparation_context())
            .expect("prepared semantic attempt");
        (runtime, attempt, spec)
    }

    fn context(attempt: &PreparedEffectAttempt) -> SinkCommitContext {
        SinkCommitContext {
            attempt_id: EffectAttemptId(format!("attempt-{}", attempt.candidate().id().0)),
            resource: attempt.resource().clone(),
            value: attempt.operation().parameters.clone(),
            request_identity: None,
        }
    }

    fn authority(resource: &ResourceId, holder: &str, generation: u64) -> AuthorityEvidence {
        AuthorityEvidence::new(
            resource.clone(),
            AuthorityHolderId(holder.into()),
            AuthorityGeneration::new(generation).expect("non-zero generation"),
        )
        .expect("valid authority")
    }

    fn fence(resource: &ResourceId, value: u64) -> FenceEvidence {
        FenceEvidence::new(
            resource.clone(),
            FenceToken::new(value).expect("non-zero fence"),
        )
        .expect("valid fence")
    }

    #[test]
    fn no_authority_still_requires_obligations_and_commits_only_non_durably() {
        let update_spec = spec(
            "generic-update",
            "generic-update-resource",
            b"value-1",
            AuthorityRequirement::NoAuthority,
            true,
        );
        let (runtime, attempt, effect_spec) = prepared(update_spec);
        runtime.sink().set_at_commit_predicate(
            effect_spec.resource.clone(),
            DependencyId("sink-ready".into()),
            true,
        );
        assert_eq!(
            runtime.guarded_commit(&attempt, GuardEvidence::NoAuthority, context(&attempt)),
            GuardedCommitOutcome::CommittedNonDurable
        );
        assert_eq!(
            runtime.sink().value(&effect_spec.resource),
            Some(b"value-1".to_vec())
        );

        let blocked = spec(
            "generic-update-blocked",
            "blocked-resource",
            b"blocked",
            AuthorityRequirement::NoAuthority,
            true,
        );
        let (blocked_runtime, blocked_attempt, blocked_spec) = prepared(blocked);
        assert_eq!(
            blocked_runtime.guarded_commit(
                &blocked_attempt,
                GuardEvidence::NoAuthority,
                context(&blocked_attempt),
            ),
            GuardedCommitOutcome::RejectedObligation(DependencyId("sink-ready".into()))
        );
        assert_eq!(blocked_runtime.sink().value(&blocked_spec.resource), None);
    }

    #[test]
    fn current_authority_is_checked_at_the_same_boundary_as_mutation() {
        let spec = spec(
            "current-authority-update",
            "authority-resource",
            b"authorized",
            AuthorityRequirement::CurrentAuthorityGuard,
            false,
        );
        let (runtime, attempt, spec) = prepared(spec);
        let a7 = authority(&spec.resource, "scheduler-a7", 7);
        runtime.sink().replace_current_authority(a7.clone());
        let cached_observation = runtime
            .sink()
            .observe_current_authority(&spec.resource)
            .expect("authority observation");
        assert_eq!(
            runtime.guarded_commit(
                &attempt,
                GuardEvidence::CurrentAuthority(a7.clone()),
                context(&attempt),
            ),
            GuardedCommitOutcome::CommittedNonDurable
        );

        let a8 = authority(&spec.resource, "scheduler-a8", 8);
        runtime.sink().replace_current_authority(a8.clone());
        assert_eq!(
            runtime.guarded_commit(
                &attempt,
                GuardEvidence::CurrentAuthority(cached_observation),
                context(&attempt),
            ),
            GuardedCommitOutcome::RejectedAuthority
        );
        assert_eq!(
            runtime.guarded_commit(
                &attempt,
                GuardEvidence::CurrentAuthority(a8),
                context(&attempt),
            ),
            GuardedCommitOutcome::CommittedNonDurable
        );
    }

    #[test]
    fn monotonic_fence_is_sink_observed_not_globally_issued() {
        let spec = spec(
            "fenced-update",
            "fence-resource",
            b"fenced",
            AuthorityRequirement::MonotonicFenceGuard,
            false,
        );
        let (runtime, attempt, spec) = prepared(spec);
        let f7 = fence(&spec.resource, 7);
        let f8 = fence(&spec.resource, 8);
        // F8 may exist elsewhere, but without sink installation F7 is valid.
        let _issued_elsewhere = f8.clone();
        assert_eq!(
            runtime.guarded_commit(
                &attempt,
                GuardEvidence::MonotonicFence(f7.clone()),
                context(&attempt),
            ),
            GuardedCommitOutcome::CommittedNonDurable
        );
        assert_eq!(
            runtime.sink().install_fence(f8),
            FenceInstallOutcome::Installed
        );
        assert_eq!(
            runtime.guarded_commit(
                &attempt,
                GuardEvidence::MonotonicFence(f7),
                context(&attempt),
            ),
            GuardedCommitOutcome::RejectedFence
        );
    }

    #[test]
    fn at_commit_predicate_can_change_after_preparation_without_mutating_resource() {
        let spec = spec(
            "commit-predicate-update",
            "predicate-resource",
            b"must-not-write",
            AuthorityRequirement::NoAuthority,
            true,
        );
        let (runtime, attempt, spec) = prepared(spec);
        runtime.sink().set_at_commit_predicate(
            spec.resource.clone(),
            DependencyId("sink-ready".into()),
            true,
        );
        runtime.sink().set_at_commit_predicate(
            spec.resource.clone(),
            DependencyId("sink-ready".into()),
            false,
        );
        assert_eq!(
            runtime.guarded_commit(&attempt, GuardEvidence::NoAuthority, context(&attempt)),
            GuardedCommitOutcome::RejectedObligation(DependencyId("sink-ready".into()))
        );
        assert_eq!(runtime.sink().value(&spec.resource), None);
    }

    #[test]
    fn unsupported_lease_and_consumer_defined_guards_fail_closed() {
        let lease_spec = spec(
            "lease-update",
            "lease-resource",
            b"lease",
            AuthorityRequirement::LeaseGuard,
            false,
        );
        let (lease_runtime, lease_attempt, lease_spec) = prepared(lease_spec);
        assert_eq!(
            lease_runtime.guarded_commit(
                &lease_attempt,
                GuardEvidence::Lease(LeaseContext {
                    resource: lease_spec.resource.clone(),
                    holder: AuthorityHolderId("holder".into()),
                    expires_at: u64::MAX,
                    clock_contract: "not implemented by reference sink".into(),
                }),
                context(&lease_attempt),
            ),
            GuardedCommitOutcome::UnsupportedGuardContract
        );
        assert_eq!(lease_runtime.sink().value(&lease_spec.resource), None);

        let consumer_spec = spec(
            "consumer-guard-update",
            "consumer-guard-resource",
            b"consumer",
            AuthorityRequirement::ConsumerDefinedGuard {
                identity: "consumer-contract".into(),
                version: 1,
            },
            false,
        );
        let (consumer_runtime, consumer_attempt, consumer_spec) = prepared(consumer_spec);
        assert_eq!(
            consumer_runtime.guarded_commit(
                &consumer_attempt,
                GuardEvidence::ConsumerDefined(ConsumerDefinedGuardContext {
                    identity: "consumer-contract".into(),
                    version: 1,
                }),
                context(&consumer_attempt),
            ),
            GuardedCommitOutcome::UnsupportedGuardContract
        );
        assert_eq!(consumer_runtime.sink().value(&consumer_spec.resource), None);
    }

    #[test]
    fn binding_and_sink_failure_never_partially_modify_resource() {
        let spec = spec(
            "binding-update",
            "binding-resource",
            b"expected-value",
            AuthorityRequirement::NoAuthority,
            false,
        );
        let (runtime, attempt, spec) = prepared(spec);
        let mut wrong_context = context(&attempt);
        wrong_context.value = b"wrong-value".to_vec();
        assert_eq!(
            runtime.guarded_commit(&attempt, GuardEvidence::NoAuthority, wrong_context),
            GuardedCommitOutcome::RejectedBinding
        );
        runtime.sink().fail_next_commit();
        assert_eq!(
            runtime.guarded_commit(&attempt, GuardEvidence::NoAuthority, context(&attempt)),
            GuardedCommitOutcome::SinkExecutionFailure
        );
        assert_eq!(runtime.sink().value(&spec.resource), None);
    }

    #[test]
    fn replacement_and_effect_race_have_a_single_sink_linearization_order() {
        let spec = spec(
            "scheduler-placement",
            "scheduler-resource",
            b"placement-a",
            AuthorityRequirement::CurrentAuthorityGuard,
            false,
        );
        let (runtime, attempt, spec) = prepared(spec);
        let sink = runtime.sink().clone();
        let a7 = authority(&spec.resource, "scheduler-a7", 7);
        let a8 = authority(&spec.resource, "scheduler-a8", 8);
        sink.replace_current_authority(a7.clone());
        let barrier = Arc::new(Barrier::new(3));
        let effect_sink = sink.clone();
        let effect_attempt = attempt.clone();
        let effect_context = context(&attempt);
        let effect_barrier = barrier.clone();
        let effect = std::thread::spawn(move || {
            effect_barrier.wait();
            effect_sink.guarded_commit(
                &effect_attempt,
                GuardEvidence::CurrentAuthority(a7),
                effect_context,
            )
        });
        let replacement_sink = sink.clone();
        let replacement_barrier = barrier.clone();
        let replacement = std::thread::spawn(move || {
            replacement_barrier.wait();
            replacement_sink.replace_current_authority(a8.clone());
        });
        barrier.wait();
        let raced = effect.join().expect("effect thread");
        replacement.join().expect("replacement thread");
        assert!(matches!(
            raced,
            GuardedCommitOutcome::CommittedNonDurable | GuardedCommitOutcome::RejectedAuthority
        ));
        assert_eq!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::CurrentAuthority(authority(&spec.resource, "scheduler-a7", 7)),
                context(&attempt),
            ),
            GuardedCommitOutcome::RejectedAuthority
        );
        assert_eq!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::CurrentAuthority(authority(&spec.resource, "scheduler-a8", 8)),
                context(&attempt),
            ),
            GuardedCommitOutcome::CommittedNonDurable
        );
    }

    #[test]
    fn installed_higher_fence_and_old_effect_race_are_linearizable() {
        let spec = spec(
            "fence-race-update",
            "fence-race-resource",
            b"fence-race",
            AuthorityRequirement::MonotonicFenceGuard,
            false,
        );
        let (runtime, attempt, spec) = prepared(spec);
        let sink = runtime.sink().clone();
        let f7 = fence(&spec.resource, 7);
        let f8 = fence(&spec.resource, 8);
        let barrier = Arc::new(Barrier::new(3));
        let commit_sink = sink.clone();
        let commit_attempt = attempt.clone();
        let commit_context = context(&attempt);
        let commit_barrier = barrier.clone();
        let old_commit = std::thread::spawn(move || {
            commit_barrier.wait();
            commit_sink.guarded_commit(
                &commit_attempt,
                GuardEvidence::MonotonicFence(f7),
                commit_context,
            )
        });
        let install_sink = sink.clone();
        let install_barrier = barrier.clone();
        let install = std::thread::spawn(move || {
            install_barrier.wait();
            install_sink.install_fence(f8)
        });
        barrier.wait();
        assert!(matches!(
            old_commit.join().expect("old fence commit"),
            GuardedCommitOutcome::CommittedNonDurable | GuardedCommitOutcome::RejectedFence
        ));
        assert_eq!(
            install.join().expect("fence install"),
            FenceInstallOutcome::Installed
        );
        assert_eq!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::MonotonicFence(fence(&spec.resource, 7)),
                context(&attempt),
            ),
            GuardedCommitOutcome::RejectedFence
        );
    }

    #[test]
    fn concurrent_guarded_effects_have_atomic_whole_value_updates() {
        let first_spec = spec(
            "concurrent-one",
            "concurrent-resource",
            b"one",
            AuthorityRequirement::NoAuthority,
            false,
        );
        let second_spec = spec(
            "concurrent-two",
            "concurrent-resource",
            b"two",
            AuthorityRequirement::NoAuthority,
            false,
        );
        let (first_runtime, first_attempt, _) = prepared(first_spec);
        let (second_runtime, second_attempt, _) = prepared(second_spec);
        let sink = TransactionalReferenceSink::default();
        let barrier = Arc::new(Barrier::new(3));
        let one_sink = sink.clone();
        let one_attempt = first_attempt.clone();
        let one_context = context(&first_attempt);
        let one_barrier = barrier.clone();
        let one = std::thread::spawn(move || {
            one_barrier.wait();
            one_sink.guarded_commit(&one_attempt, GuardEvidence::NoAuthority, one_context)
        });
        let two_sink = sink.clone();
        let two_attempt = second_attempt.clone();
        let two_context = context(&second_attempt);
        let two_barrier = barrier.clone();
        let two = std::thread::spawn(move || {
            two_barrier.wait();
            two_sink.guarded_commit(&two_attempt, GuardEvidence::NoAuthority, two_context)
        });
        barrier.wait();
        assert_eq!(
            one.join().expect("first effect"),
            GuardedCommitOutcome::CommittedNonDurable
        );
        assert_eq!(
            two.join().expect("second effect"),
            GuardedCommitOutcome::CommittedNonDurable
        );
        assert!(matches!(
            sink.value(&ResourceId("concurrent-resource".into())),
            Some(value) if value == b"one" || value == b"two"
        ));
        // The attempts are prepared by the real evidence runtime, but their
        // sink is deliberately separate for this direct concurrency exercise.
        assert_eq!(
            first_runtime
                .sink()
                .value(&ResourceId("concurrent-resource".into())),
            None
        );
        assert_eq!(
            second_runtime
                .sink()
                .value(&ResourceId("concurrent-resource".into())),
            None
        );
    }
}
