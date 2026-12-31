//! Transport-independent R4I-C1 consumer contract and authorized local
//! dispatcher.
//!
//! This module deliberately has no socket, HTTP, TLS, JWT, or mTLS code.  A
//! future transport adapter must construct [`TrustedCallerContext`] only after
//! authenticating a peer, then invoke this dispatcher.  It is not valid for a
//! request DTO to select its own caller identity.

use crate::durable_effect::{
    DurableEffectSink, DurableGuardedCommitOutcome, DurableOutcomeReconciliation,
    DurableReconciliationReference, DurableRequestIdentity, DurableTransactionalReferenceSink,
    ExpectedDurableOperationBinding, ReconciliationInputError,
};
use crate::guarded_effect::{EffectAttemptId, GuardEvidence, RequestIdentity};
use crate::{EvidenceRuntime, Failpoint, GranularEvidenceDurableStore, PublishStatus};
use std::collections::{BTreeMap, BTreeSet};
use trincaro_state_kernel::{
    AuthenticatedEnvelope, CandidateDerivationInput, EffectPreparationContext,
    EffectPreparationError, EffectSpec, EvidenceReference, ObserverContext, ProjectionReference,
    ResourceId, VersionedIdentity,
};

/// C1 accepts exactly this transport-neutral contract.  C2 must negotiate a
/// compatible version rather than silently reinterpret requests.
pub const CONSUMER_PROTOCOL_V1: ConsumerProtocolVersion =
    ConsumerProtocolVersion { major: 1, minor: 0 };

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConsumerProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConsumerIdentity(pub String);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConsumerScope {
    pub domain: String,
    pub namespace: String,
}

impl ConsumerScope {
    pub fn is_valid(&self) -> bool {
        !self.domain.is_empty() && !self.namespace.is_empty()
    }
}

/// Trusted transport-derived caller identity.  Its field is private and C1
/// intentionally provides no public constructor: request content cannot claim
/// a principal.  C2 will be the only production constructor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedCallerContext {
    caller: ConsumerIdentity,
}

impl TrustedCallerContext {
    pub fn caller(&self) -> &ConsumerIdentity {
        &self.caller
    }

    /// Reserved for a future credential-verifying C2 transport adapter.
    #[allow(dead_code)] // C1 intentionally has no production transport yet.
    pub(crate) fn from_verified_transport(caller: ConsumerIdentity) -> Option<Self> {
        (!caller.0.is_empty()).then_some(Self { caller })
    }

    #[cfg(test)]
    fn test_authenticated(caller: &str) -> Self {
        Self::from_verified_transport(ConsumerIdentity(caller.into()))
            .expect("non-empty test principal")
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConsumerOperationKind {
    PublishEvidence,
    QueryObserverProjection,
    PrepareEffectAttempt,
    AttemptGuardedEffect,
    ReconcileEffectOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumerAuthorizationGrant {
    pub operations: BTreeSet<ConsumerOperationKind>,
    pub scopes: BTreeSet<ConsumerScope>,
    pub observers: BTreeSet<String>,
    pub resources: BTreeSet<ResourceId>,
    pub sink_domains: BTreeSet<String>,
}

impl ConsumerAuthorizationGrant {
    pub fn permits_operation(&self, operation: ConsumerOperationKind) -> bool {
        self.operations.contains(&operation)
    }
}

/// Trusted configuration, not a consumer request.  Every operation is denied
/// until a matching grant and a single-tenant sink-domain binding exist.
#[derive(Clone, Debug, Default)]
pub struct ConsumerAuthorizationPolicy {
    grants: BTreeMap<ConsumerIdentity, ConsumerAuthorizationGrant>,
    sink_consumers: BTreeMap<String, ConsumerIdentity>,
    decision_grant: Option<DecisionGrantV1>,
    lifecycle_grant: Option<crate::raft_authority::lifecycle::Registration>,
}

/// Dedicated internal C1 permission set. Public consumer operations have no
/// mapping to these permissions.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DecisionGrantV1 {
    pub(crate) grant_id: String,
    pub(crate) version: u64,
    pub(crate) principal: String,
    pub(crate) domain: String,
    pub(crate) namespace: String,
    pub(crate) resource_group: String,
    pub(crate) resource: String,
    pub(crate) submit: bool,
    pub(crate) disclose: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DecisionPermission {
    AuthorityTransition,
    ReconcileAuthorityTransition,
}

/// Retains the trusted caller and exact grant used to authorize the action.
/// Only C1 can construct this value.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct AuthorizedDecision<'a> {
    caller: &'a TrustedCallerContext,
    grant: &'a DecisionGrantV1,
    permission: DecisionPermission,
}

impl ConsumerAuthorizationPolicy {
    #[allow(dead_code)] // Installed by the private lifecycle reference-group driver.
    pub(crate) fn configure_lifecycle_grant(
        &mut self,
        grant: crate::raft_authority::lifecycle::Registration,
    ) -> bool {
        if self.lifecycle_grant.is_some() || !grant.valid() {
            return false;
        }
        self.lifecycle_grant = Some(grant);
        true
    }

    pub(crate) fn authorize_lifecycle(
        &self,
        caller: &TrustedCallerContext,
        committed: &crate::raft_authority::lifecycle::Registration,
        permissions: u16,
    ) -> bool {
        self.lifecycle_grant.as_ref() == Some(committed)
            && caller.caller().0 == committed.principal
            && committed.allows(permissions)
    }

    #[allow(dead_code)] // Installed by the internal reference-group bootstrap.
    pub(crate) fn configure_decision_grant(&mut self, grant: DecisionGrantV1) -> bool {
        if self.decision_grant.is_some() || !grant.valid() {
            return false;
        }
        self.decision_grant = Some(grant);
        true
    }

    pub(crate) fn matches_decision_grant(&self, expected: &DecisionGrantV1) -> bool {
        self.decision_grant.as_ref() == Some(expected)
    }

    #[allow(dead_code)] // Future internal proposal/reconciliation callers.
    pub(crate) fn authorize_decision<'a>(
        &'a self,
        caller: &'a TrustedCallerContext,
        committed: &DecisionGrantV1,
        scope: &ConsumerScope,
        resource: &ResourceId,
        access: DecisionAccess<'_>,
    ) -> Option<AuthorizedDecision<'a>> {
        let grant = self.decision_grant.as_ref()?;
        if grant != committed
            || caller.caller().0 != grant.principal
            || scope.domain != grant.domain
            || scope.namespace != grant.namespace
            || resource.0 != grant.resource
        {
            return None;
        }
        let permission = match access {
            DecisionAccess::Submit if grant.submit => DecisionPermission::AuthorityTransition,
            DecisionAccess::DiscloseScope if grant.disclose => {
                DecisionPermission::ReconcileAuthorityTransition
            }
            DecisionAccess::Disclose { retained_proposer }
                if grant.disclose && retained_proposer == caller.caller() =>
            {
                DecisionPermission::ReconcileAuthorityTransition
            }
            _ => return None,
        };
        Some(AuthorizedDecision {
            caller,
            grant,
            permission,
        })
    }

    pub fn grant(&mut self, caller: ConsumerIdentity, grant: ConsumerAuthorizationGrant) -> bool {
        if caller.0.is_empty()
            || grant.operations.is_empty()
            || grant.scopes.iter().any(|scope| !scope.is_valid())
            || grant.observers.iter().any(String::is_empty)
            || grant.resources.iter().any(|resource| resource.0.is_empty())
            || grant.sink_domains.iter().any(String::is_empty)
        {
            return false;
        }
        self.grants.insert(caller, grant);
        true
    }

    /// C1 intentionally supports one consumer identity per durable sink
    /// domain.  The B3 ledger scopes request identities to the sink domain;
    /// accepting multiple unrelated tenants in that same domain would weaken
    /// receipt isolation until a versioned multi-tenant ledger exists.
    pub fn bind_single_consumer_sink(
        &mut self,
        sink_domain: String,
        consumer: ConsumerIdentity,
    ) -> bool {
        if sink_domain.is_empty() || consumer.0.is_empty() {
            return false;
        }
        match self.sink_consumers.get(&sink_domain) {
            Some(existing) => existing == &consumer,
            None => {
                self.sink_consumers.insert(sink_domain, consumer);
                true
            }
        }
    }

    fn grant_for(&self, caller: &ConsumerIdentity) -> Option<&ConsumerAuthorizationGrant> {
        self.grants.get(caller)
    }

    fn caller_owns_sink(&self, caller: &ConsumerIdentity, sink_domain: &str) -> bool {
        self.sink_consumers.get(sink_domain) == Some(caller)
    }
}

#[allow(dead_code)] // Consumed by the next internal runtime checkpoint.
pub(crate) enum DecisionAccess<'a> {
    Submit,
    /// Authorizes the query scope before a read barrier and an owner lookup.
    DiscloseScope,
    /// The caller of this predicate must obtain the owner from authoritative
    /// retained history, never from a reconciliation request.
    Disclose {
        retained_proposer: &'a ConsumerIdentity,
    },
}

impl DecisionGrantV1 {
    pub(crate) fn valid(&self) -> bool {
        self.version != 0
            && (self.submit || self.disclose)
            && [
                &self.grant_id,
                &self.principal,
                &self.domain,
                &self.namespace,
                &self.resource_group,
                &self.resource,
            ]
            .into_iter()
            .all(|field| crate::authority_decision::valid_id(field))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsumerProtocolLimits {
    pub max_payload_bytes: usize,
    pub max_candidate_evidence_references: usize,
    pub max_candidate_completeness_entries: usize,
    pub max_projection_entries: usize,
    pub max_outstanding_attempts: usize,
}

impl Default for ConsumerProtocolLimits {
    fn default() -> Self {
        Self {
            max_payload_bytes: 64 * 1024,
            max_candidate_evidence_references: 128,
            max_candidate_completeness_entries: 32,
            max_projection_entries: 256,
            max_outstanding_attempts: 128,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredEffectSpec {
    pub scope: ConsumerScope,
    pub sink_domain: String,
    pub spec: EffectSpec,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PreparedAttemptHandle(String);

impl PreparedAttemptHandle {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parses the opaque process-local handle received from this dispatcher.
    /// Possession is insufficient: every use remains owner- and
    /// authorization-checked by `ConsumerDispatcher`.
    pub fn from_wire(value: String) -> Option<Self> {
        let suffix = value.strip_prefix("c1-attempt-")?;
        (!suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()))
            .then_some(Self(value))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedProjection {
    pub observer: ObserverContext,
    pub reference: ProjectionReference,
    pub evidence: Vec<EvidenceReference>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrepareEffectAttemptRequest {
    pub scope: ConsumerScope,
    pub effect_spec: VersionedIdentity,
    pub observer: ObserverContext,
    pub projection: ProjectionReference,
    pub candidate: CandidateDerivationInput,
    pub context: EffectPreparationContext,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptGuardedEffectRequest {
    pub handle: PreparedAttemptHandle,
    pub authority: GuardEvidence,
    pub attempt_id: EffectAttemptId,
    pub request_identity: RequestIdentity,
    /// C2b supplies the stable pre-submission reconciliation material it
    /// obtained from this same prepared attempt. C1 validates it before the
    /// durable sink can execute a mutation.
    pub reconciliation: Option<DurableReconciliationReference>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileEffectOutcomeRequest {
    pub handle: PreparedAttemptHandle,
}

/// Read-only reconciliation survives process-local attempt-handle loss. Its
/// scope remains explicit so C1 can authorize a historical receipt without
/// converting the receipt into a new effect authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconcileDurableEffectOutcomeRequest {
    pub scope: ConsumerScope,
    pub reference: DurableReconciliationReference,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsumerOperation {
    PublishEvidence {
        envelope: AuthenticatedEnvelope,
        payload: Vec<u8>,
    },
    QueryObserverProjection {
        observer: ObserverContext,
        projection: ProjectionReference,
    },
    PrepareEffectAttempt(PrepareEffectAttemptRequest),
    AttemptGuardedEffect(AttemptGuardedEffectRequest),
    ReconcileEffectOutcome(ReconcileEffectOutcomeRequest),
    ReconcileDurableEffectOutcome(ReconcileDurableEffectOutcomeRequest),
    /// A decoder must map unknown safety-critical wire operations here rather
    /// than treating them as optional input.
    UnknownSafetyCriticalOperation(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumerRequest {
    pub version: ConsumerProtocolVersion,
    pub operation: ConsumerOperation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsumerProtocolError {
    UnsupportedVersion(ConsumerProtocolVersion),
    UnsupportedSafetyCriticalOperation(String),
    Unauthorized,
    MalformedRequest,
    RequestTooLarge,
    ResponseTooLarge,
    UnknownEffectSpec,
    UnknownAttempt,
    AttemptCapacityExhausted,
    Preparation(EffectPreparationError),
    UnsupportedGuardContract,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsumerResponse {
    Publication(PublishStatus),
    Projection(AuthorizedProjection),
    Prepared(PreparedAttemptHandle),
    GuardedEffect(DurableGuardedCommitOutcome),
    Reconciled(DurableOutcomeReconciliation),
    Rejected(ConsumerProtocolError),
}

#[derive(Clone)]
struct StoredAttempt {
    owner: ConsumerIdentity,
    scope: ConsumerScope,
    sink_domain: String,
    attempt: trincaro_state_kernel::PreparedEffectAttempt,
    last_reconciliation: Option<(DurableRequestIdentity, ExpectedDurableOperationBinding)>,
}

/// In-process C1 dispatcher.  Its only mutable semantic path delegates to
/// `EvidenceRuntime::publish` or the existing durable guarded sink; it cannot
/// construct accepted Evidence, a prepared attempt, a receipt, or an
/// unguarded resource mutation itself.
pub struct ConsumerDispatcher<S: GranularEvidenceDurableStore> {
    evidence: EvidenceRuntime<S>,
    sink: DurableTransactionalReferenceSink,
    policy: ConsumerAuthorizationPolicy,
    limits: ConsumerProtocolLimits,
    effect_specs: BTreeMap<VersionedIdentity, RegisteredEffectSpec>,
    attempts: BTreeMap<PreparedAttemptHandle, StoredAttempt>,
    next_attempt: u64,
}

impl<S: GranularEvidenceDurableStore> ConsumerDispatcher<S> {
    pub fn new(
        evidence: EvidenceRuntime<S>,
        sink: DurableTransactionalReferenceSink,
        policy: ConsumerAuthorizationPolicy,
        limits: ConsumerProtocolLimits,
    ) -> Self {
        Self {
            evidence,
            sink,
            policy,
            limits,
            effect_specs: BTreeMap::new(),
            attempts: BTreeMap::new(),
            next_attempt: 0,
        }
    }

    /// Registers a trusted effect contract.  C1 supports dependencies only in
    /// the declared consumer scope, so authorization can filter the observer
    /// projection without hidden cross-tenant evidence influence.
    pub fn register_effect_spec(&mut self, registration: RegisteredEffectSpec) -> bool {
        if !registration.scope.is_valid()
            || registration.sink_domain.is_empty()
            || registration.spec.id.0.is_empty()
            || registration.spec.resource.0.is_empty()
            || registration.spec.operation.identity.is_empty()
            || registration.sink_domain != self.sink.domain()
            || registration.spec.dependencies.iter().any(|dependency| {
                dependency.selector.domain != registration.scope.domain
                    || dependency.selector.namespace != registration.scope.namespace
            })
        {
            return false;
        }
        let identity = VersionedIdentity {
            identity: registration.spec.id.0.clone(),
            version: registration.spec.version,
        };
        self.effect_specs.insert(identity, registration).is_none()
    }

    /// Test-only transport hook. It is intentionally unavailable to consumer
    /// requests and pauses only the real durable sink immediately before its
    /// protected transaction mutation.
    #[cfg(test)]
    pub(crate) fn install_durable_precommit_gate(
        &self,
        gate: std::sync::Arc<crate::durable_effect::DurableCommitGate>,
    ) {
        self.sink.install_precommit_gate(gate);
    }

    /// Test-only durable-sink teardown tracker used by the real gRPC fixture
    /// before it opens an independent redb handle after server shutdown.
    #[cfg(test)]
    pub(crate) fn durable_sink_drop_tracker(
        &self,
    ) -> std::sync::Arc<crate::durable_effect::DurableSinkDropTracker> {
        self.sink.drop_tracker()
    }

    pub fn dispatch(
        &mut self,
        caller: &TrustedCallerContext,
        request: ConsumerRequest,
    ) -> ConsumerResponse {
        if request.version != CONSUMER_PROTOCOL_V1 {
            return ConsumerResponse::Rejected(ConsumerProtocolError::UnsupportedVersion(
                request.version,
            ));
        }
        match request.operation {
            ConsumerOperation::UnknownSafetyCriticalOperation(value) => ConsumerResponse::Rejected(
                ConsumerProtocolError::UnsupportedSafetyCriticalOperation(value),
            ),
            ConsumerOperation::PublishEvidence { envelope, payload } => {
                self.publish(caller, envelope, payload)
            }
            ConsumerOperation::QueryObserverProjection {
                observer,
                projection,
            } => self.query_projection(caller, observer, projection),
            ConsumerOperation::PrepareEffectAttempt(request) => self.prepare(caller, request),
            ConsumerOperation::AttemptGuardedEffect(request) => self.attempt(caller, request),
            ConsumerOperation::ReconcileEffectOutcome(request) => self.reconcile(caller, request),
            ConsumerOperation::ReconcileDurableEffectOutcome(request) => {
                self.reconcile_durable(caller, request)
            }
        }
    }

    /// Read-only transport admission preflight.  It rejects unsupported,
    /// malformed, or unauthorized requests before they consume an RPC
    /// execution slot.  `dispatch` repeats these checks while holding the
    /// semantic dispatcher, so this preflight is not an authorization cache
    /// and cannot create a time-of-check privilege bypass.
    pub fn admission_preflight(
        &self,
        caller: &TrustedCallerContext,
        request: &ConsumerRequest,
    ) -> Result<(), ConsumerProtocolError> {
        if request.version != CONSUMER_PROTOCOL_V1 {
            return Err(ConsumerProtocolError::UnsupportedVersion(request.version));
        }
        match &request.operation {
            ConsumerOperation::UnknownSafetyCriticalOperation(value) => Err(
                ConsumerProtocolError::UnsupportedSafetyCriticalOperation(value.clone()),
            ),
            ConsumerOperation::PublishEvidence { envelope, payload } => {
                let scope = ConsumerScope {
                    domain: envelope.domain.clone(),
                    namespace: envelope.namespace.clone(),
                };
                if payload.len() > self.limits.max_payload_bytes || !scope.is_valid() {
                    return Err(ConsumerProtocolError::RequestTooLarge);
                }
                self.authorized(
                    caller,
                    ConsumerOperationKind::PublishEvidence,
                    Some(&scope),
                    None,
                    None,
                    None,
                )
                .then_some(())
                .ok_or(ConsumerProtocolError::Unauthorized)
            }
            ConsumerOperation::QueryObserverProjection {
                observer,
                projection: _,
            } => self
                .authorized(
                    caller,
                    ConsumerOperationKind::QueryObserverProjection,
                    None,
                    Some(observer),
                    None,
                    None,
                )
                .then_some(())
                .ok_or(ConsumerProtocolError::Unauthorized),
            ConsumerOperation::PrepareEffectAttempt(request) => {
                if !request.scope.is_valid()
                    || request.candidate.binding.evidence.len()
                        > self.limits.max_candidate_evidence_references
                    || request.candidate.binding.completeness.len()
                        > self.limits.max_candidate_completeness_entries
                {
                    return Err(ConsumerProtocolError::MalformedRequest);
                }
                let registration = self
                    .effect_specs
                    .get(&request.effect_spec)
                    .ok_or(ConsumerProtocolError::UnknownEffectSpec)?;
                (registration.scope == request.scope
                    && self.authorized(
                        caller,
                        ConsumerOperationKind::PrepareEffectAttempt,
                        Some(&request.scope),
                        Some(&request.observer),
                        Some(&registration.spec.resource),
                        Some(&registration.sink_domain),
                    ))
                .then_some(())
                .ok_or(ConsumerProtocolError::Unauthorized)
            }
            ConsumerOperation::AttemptGuardedEffect(request) => {
                let stored = self
                    .attempts
                    .get(&request.handle)
                    .ok_or(ConsumerProtocolError::UnknownAttempt)?;
                (stored.owner == *caller.caller()
                    && self.authorized(
                        caller,
                        ConsumerOperationKind::AttemptGuardedEffect,
                        Some(&stored.scope),
                        None,
                        Some(stored.attempt.resource()),
                        Some(&stored.sink_domain),
                    ))
                .then_some(())
                .ok_or(ConsumerProtocolError::Unauthorized)
            }
            ConsumerOperation::ReconcileEffectOutcome(request) => {
                let stored = self
                    .attempts
                    .get(&request.handle)
                    .ok_or(ConsumerProtocolError::UnknownAttempt)?;
                (stored.owner == *caller.caller()
                    && self.authorized(
                        caller,
                        ConsumerOperationKind::ReconcileEffectOutcome,
                        Some(&stored.scope),
                        None,
                        Some(stored.attempt.resource()),
                        Some(&stored.sink_domain),
                    ))
                .then_some(())
                .ok_or(ConsumerProtocolError::Unauthorized)
            }
            ConsumerOperation::ReconcileDurableEffectOutcome(request) => {
                let registration = self
                    .effect_specs
                    .get(request.reference.effect_spec())
                    .ok_or(ConsumerProtocolError::UnknownEffectSpec)?;
                (registration.scope == request.scope
                    && registration.sink_domain == request.reference.request().scope()
                    && registration.spec.resource == *request.reference.resource()
                    && self.authorized(
                        caller,
                        ConsumerOperationKind::ReconcileEffectOutcome,
                        Some(&request.scope),
                        None,
                        Some(request.reference.resource()),
                        Some(request.reference.request().scope()),
                    ))
                .then_some(())
                .ok_or(ConsumerProtocolError::Unauthorized)
            }
        }
    }

    fn publish(
        &mut self,
        caller: &TrustedCallerContext,
        envelope: AuthenticatedEnvelope,
        payload: Vec<u8>,
    ) -> ConsumerResponse {
        let scope = ConsumerScope {
            domain: envelope.domain.clone(),
            namespace: envelope.namespace.clone(),
        };
        if payload.len() > self.limits.max_payload_bytes || !scope.is_valid() {
            return ConsumerResponse::Rejected(ConsumerProtocolError::RequestTooLarge);
        }
        if !self.authorized(
            caller,
            ConsumerOperationKind::PublishEvidence,
            Some(&scope),
            None,
            None,
            None,
        ) {
            return ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized);
        }
        ConsumerResponse::Publication(self.evidence.publish(envelope, &payload, Failpoint::None))
    }

    fn query_projection(
        &self,
        caller: &TrustedCallerContext,
        observer: ObserverContext,
        reference: ProjectionReference,
    ) -> ConsumerResponse {
        let grant = match self.policy.grant_for(caller.caller()) {
            Some(grant)
                if grant.permits_operation(ConsumerOperationKind::QueryObserverProjection)
                    && grant.observers.contains(&observer.identity) =>
            {
                grant
            }
            _ => return ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized),
        };
        let scopes: BTreeSet<_> = grant
            .scopes
            .iter()
            .map(|scope| (scope.domain.clone(), scope.namespace.clone()))
            .collect();
        let view = self
            .evidence
            .observer_projection(observer.clone(), reference.clone())
            .restricted_to_scopes(&scopes);
        let evidence: Vec<_> = view.evidence_references().cloned().collect();
        if evidence.len() > self.limits.max_projection_entries {
            return ConsumerResponse::Rejected(ConsumerProtocolError::ResponseTooLarge);
        }
        ConsumerResponse::Projection(AuthorizedProjection {
            observer,
            reference,
            evidence,
        })
    }

    fn prepare(
        &mut self,
        caller: &TrustedCallerContext,
        request: PrepareEffectAttemptRequest,
    ) -> ConsumerResponse {
        if !request.scope.is_valid()
            || request.candidate.binding.evidence.len()
                > self.limits.max_candidate_evidence_references
            || request.candidate.binding.completeness.len()
                > self.limits.max_candidate_completeness_entries
        {
            return ConsumerResponse::Rejected(ConsumerProtocolError::MalformedRequest);
        }
        let Some(registration) = self.effect_specs.get(&request.effect_spec).cloned() else {
            return ConsumerResponse::Rejected(ConsumerProtocolError::UnknownEffectSpec);
        };
        if registration.scope != request.scope
            || !self.authorized(
                caller,
                ConsumerOperationKind::PrepareEffectAttempt,
                Some(&request.scope),
                Some(&request.observer),
                Some(&registration.spec.resource),
                Some(&registration.sink_domain),
            )
        {
            return ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized);
        }
        if self.attempts.len() >= self.limits.max_outstanding_attempts {
            return ConsumerResponse::Rejected(ConsumerProtocolError::AttemptCapacityExhausted);
        }
        let scopes = BTreeSet::from([(
            request.scope.domain.clone(),
            request.scope.namespace.clone(),
        )]);
        let projection = self
            .evidence
            .observer_projection(request.observer, request.projection)
            .restricted_to_scopes(&scopes);
        let candidate =
            match self
                .evidence
                .derive_candidate(&registration.spec, request.candidate, &projection)
            {
                Ok(candidate) => candidate,
                Err(error) => {
                    return ConsumerResponse::Rejected(ConsumerProtocolError::Preparation(error));
                }
            };
        let attempt = match self.evidence.prepare_effect_attempt(
            &registration.spec,
            &candidate,
            &projection,
            &request.context,
        ) {
            Ok(attempt) => attempt,
            Err(error) => {
                return ConsumerResponse::Rejected(ConsumerProtocolError::Preparation(error));
            }
        };
        let Some(next) = self.next_attempt.checked_add(1) else {
            return ConsumerResponse::Rejected(ConsumerProtocolError::AttemptCapacityExhausted);
        };
        self.next_attempt = next;
        let handle = PreparedAttemptHandle(format!("c1-attempt-{next}"));
        self.attempts.insert(
            handle.clone(),
            StoredAttempt {
                owner: caller.caller().clone(),
                scope: registration.scope,
                sink_domain: registration.sink_domain,
                attempt,
                last_reconciliation: None,
            },
        );
        ConsumerResponse::Prepared(handle)
    }

    fn attempt(
        &mut self,
        caller: &TrustedCallerContext,
        request: AttemptGuardedEffectRequest,
    ) -> ConsumerResponse {
        if request.request_identity.0.is_empty() || request.attempt_id.0.is_empty() {
            return ConsumerResponse::Rejected(ConsumerProtocolError::MalformedRequest);
        }
        let Some(stored) = self.attempts.get(&request.handle).cloned() else {
            return ConsumerResponse::Rejected(ConsumerProtocolError::UnknownAttempt);
        };
        if stored.owner != *caller.caller()
            || !self.authorized(
                caller,
                ConsumerOperationKind::AttemptGuardedEffect,
                Some(&stored.scope),
                None,
                Some(stored.attempt.resource()),
                Some(&stored.sink_domain),
            )
        {
            return ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized);
        }
        let Some(request_identity) =
            DurableRequestIdentity::new(stored.sink_domain.clone(), request.request_identity)
        else {
            return ConsumerResponse::Rejected(ConsumerProtocolError::MalformedRequest);
        };
        let context = crate::durable_effect::DurableSinkCommitContext {
            attempt_id: request.attempt_id,
            resource: stored.attempt.resource().clone(),
            value: stored.attempt.operation().parameters.clone(),
            request: request_identity.clone(),
        };
        let expected =
            match self
                .sink
                .expected_binding(&stored.attempt, &request.authority, &context)
            {
                Ok(expected) => expected,
                Err(ReconciliationInputError::UnsupportedGuardContract) => {
                    return ConsumerResponse::Rejected(
                        ConsumerProtocolError::UnsupportedGuardContract,
                    );
                }
                Err(ReconciliationInputError::RejectedBinding) => {
                    return ConsumerResponse::GuardedEffect(
                        DurableGuardedCommitOutcome::RejectedBinding,
                    );
                }
            };
        if let Some(reference) = &request.reconciliation
            && *reference != expected.reconciliation_reference()
        {
            return ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::RejectedBinding);
        }
        let outcome = self
            .sink
            .guarded_commit_durable(&stored.attempt, request.authority, context);
        if let Some(entry) = self.attempts.get_mut(&request.handle) {
            entry.last_reconciliation = Some((request_identity, expected));
        }
        ConsumerResponse::GuardedEffect(outcome)
    }

    fn reconcile(
        &self,
        caller: &TrustedCallerContext,
        request: ReconcileEffectOutcomeRequest,
    ) -> ConsumerResponse {
        let Some(stored) = self.attempts.get(&request.handle) else {
            return ConsumerResponse::Rejected(ConsumerProtocolError::UnknownAttempt);
        };
        if stored.owner != *caller.caller()
            || !self.authorized(
                caller,
                ConsumerOperationKind::ReconcileEffectOutcome,
                Some(&stored.scope),
                None,
                Some(stored.attempt.resource()),
                Some(&stored.sink_domain),
            )
        {
            return ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized);
        }
        let Some((request_identity, expected)) = &stored.last_reconciliation else {
            return ConsumerResponse::Rejected(ConsumerProtocolError::MalformedRequest);
        };
        ConsumerResponse::Reconciled(self.sink.reconcile_outcome(request_identity, expected))
    }

    /// Produces stable reconciliation material before a client submits an
    /// effect. It is authorized and caller-bound, but is intentionally not a
    /// durable attempt handle or authority capability.
    pub fn reconciliation_reference_for_attempt(
        &self,
        caller: &TrustedCallerContext,
        handle: &PreparedAttemptHandle,
        authority: &GuardEvidence,
        attempt_id: EffectAttemptId,
        request_identity: RequestIdentity,
    ) -> Result<DurableReconciliationReference, ConsumerProtocolError> {
        if request_identity.0.is_empty() || attempt_id.0.is_empty() {
            return Err(ConsumerProtocolError::MalformedRequest);
        }
        let stored = self
            .attempts
            .get(handle)
            .ok_or(ConsumerProtocolError::UnknownAttempt)?;
        if stored.owner != *caller.caller()
            || !self.authorized(
                caller,
                ConsumerOperationKind::AttemptGuardedEffect,
                Some(&stored.scope),
                None,
                Some(stored.attempt.resource()),
                Some(&stored.sink_domain),
            )
        {
            return Err(ConsumerProtocolError::Unauthorized);
        }
        let request = DurableRequestIdentity::new(stored.sink_domain.clone(), request_identity)
            .ok_or(ConsumerProtocolError::MalformedRequest)?;
        let context = crate::durable_effect::DurableSinkCommitContext {
            attempt_id,
            resource: stored.attempt.resource().clone(),
            value: stored.attempt.operation().parameters.clone(),
            request,
        };
        self.sink
            .expected_binding(&stored.attempt, authority, &context)
            .map(|expected| expected.reconciliation_reference())
            .map_err(|error| match error {
                ReconciliationInputError::UnsupportedGuardContract => {
                    ConsumerProtocolError::UnsupportedGuardContract
                }
                ReconciliationInputError::RejectedBinding => {
                    ConsumerProtocolError::MalformedRequest
                }
            })
    }

    fn reconcile_durable(
        &self,
        caller: &TrustedCallerContext,
        request: ReconcileDurableEffectOutcomeRequest,
    ) -> ConsumerResponse {
        if !request.scope.is_valid() {
            return ConsumerResponse::Rejected(ConsumerProtocolError::MalformedRequest);
        }
        let effect_spec = request.reference.effect_spec().clone();
        let Some(registration) = self.effect_specs.get(&effect_spec) else {
            return ConsumerResponse::Rejected(ConsumerProtocolError::UnknownEffectSpec);
        };
        if registration.scope != request.scope
            || registration.sink_domain != request.reference.request().scope()
            || registration.spec.resource != *request.reference.resource()
            || !self.authorized(
                caller,
                ConsumerOperationKind::ReconcileEffectOutcome,
                Some(&request.scope),
                None,
                Some(request.reference.resource()),
                Some(request.reference.request().scope()),
            )
        {
            return ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized);
        }
        let durable_request = request.reference.request().clone();
        let expected =
            ExpectedDurableOperationBinding::from_reconciliation_reference(request.reference);
        ConsumerResponse::Reconciled(self.sink.reconcile_outcome(&durable_request, &expected))
    }

    fn authorized(
        &self,
        caller: &TrustedCallerContext,
        operation: ConsumerOperationKind,
        scope: Option<&ConsumerScope>,
        observer: Option<&ObserverContext>,
        resource: Option<&ResourceId>,
        sink_domain: Option<&str>,
    ) -> bool {
        let Some(grant) = self.policy.grant_for(caller.caller()) else {
            return false;
        };
        grant.permits_operation(operation)
            && scope.is_none_or(|scope| grant.scopes.contains(scope))
            && observer.is_none_or(|observer| grant.observers.contains(&observer.identity))
            && resource.is_none_or(|resource| grant.resources.contains(resource))
            && sink_domain.is_none_or(|domain| {
                grant.sink_domains.contains(domain)
                    && self.policy.caller_owns_sink(caller.caller(), domain)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority_decision::tests::trusted_grant;
    use crate::{
        DurableEvidenceTransition, DurableStore, KeyStatus, LocalTrustPolicy,
        RecoveredEvidenceState, ResourceLimits, StoreError,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn decision_permissions_are_independent_and_use_authenticated_identity() {
        let legitimate = TrustedCallerContext::test_authenticated("reference-proposer");
        let outsider = TrustedCallerContext::test_authenticated("outsider");
        let mut grant = trusted_grant();
        for submit in [false, true] {
            for disclose in [false, true] {
                grant.submit = submit;
                grant.disclose = disclose;
                let mut policy = ConsumerAuthorizationPolicy::default();
                assert_eq!(
                    policy.configure_decision_grant(grant.clone()),
                    submit || disclose
                );
                for (case, caller, domain, namespace, resource, version, owner) in [
                    (
                        "valid",
                        &legitimate,
                        "reference",
                        "internal-control",
                        "resource-1",
                        1,
                        legitimate.caller(),
                    ),
                    (
                        "wrong domain",
                        &legitimate,
                        "other",
                        "internal-control",
                        "resource-1",
                        1,
                        legitimate.caller(),
                    ),
                    (
                        "wrong namespace",
                        &legitimate,
                        "reference",
                        "other",
                        "resource-1",
                        1,
                        legitimate.caller(),
                    ),
                    (
                        "wrong resource",
                        &legitimate,
                        "reference",
                        "internal-control",
                        "resource-2",
                        1,
                        legitimate.caller(),
                    ),
                    (
                        "wrong grant version",
                        &legitimate,
                        "reference",
                        "internal-control",
                        "resource-1",
                        2,
                        legitimate.caller(),
                    ),
                    (
                        "forged proposer",
                        &outsider,
                        "reference",
                        "internal-control",
                        "resource-1",
                        1,
                        legitimate.caller(),
                    ),
                    (
                        "receipt owned by another caller",
                        &legitimate,
                        "reference",
                        "internal-control",
                        "resource-1",
                        1,
                        outsider.caller(),
                    ),
                ] {
                    let mut configured = grant.clone();
                    configured.version = version;
                    let scope = ConsumerScope {
                        domain: domain.into(),
                        namespace: namespace.into(),
                    };
                    let resource = ResourceId(resource.into());
                    let expected_submit = crate::authority_decision_oracle::decision_permission(
                        case, submit, disclose, false,
                    );
                    let expected_disclose = crate::authority_decision_oracle::decision_permission(
                        case, submit, disclose, true,
                    );
                    assert_eq!(
                        policy
                            .authorize_decision(
                                caller,
                                &configured,
                                &scope,
                                &resource,
                                DecisionAccess::Submit
                            )
                            .is_some(),
                        expected_submit,
                        "{case}"
                    );
                    assert_eq!(
                        policy
                            .authorize_decision(
                                caller,
                                &configured,
                                &scope,
                                &resource,
                                DecisionAccess::Disclose {
                                    retained_proposer: owner
                                }
                            )
                            .is_some(),
                        expected_disclose,
                        "{case}"
                    );
                }
            }
        }
    }
    use trincaro_state_kernel::{
        AuthorityRequirement, CandidateBinding, CandidateId, CompletenessRequirement, DependencyId,
        DependencyPolarity, DependencySpec, EffectOperation, EffectSpecId, EvidenceSelector,
        FreshnessRequirement, NodeIdentity, NodeIncarnation, ObligationId, ObligationKind,
        ObligationPhase, PeerRef, Revision, SemanticFingerprint, SemanticObligation,
        SigningKeyGeneration, TrustRequirement,
    };

    static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

    #[derive(Default)]
    struct EvidenceStore;

    impl DurableStore for EvidenceStore {
        fn durable_commit(
            &mut self,
            _: &[trincaro_state_kernel::Command],
        ) -> Result<(), StoreError> {
            Ok(())
        }
    }

    impl GranularEvidenceDurableStore for EvidenceStore {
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

    fn temp_path(label: &str) -> PathBuf {
        let serial = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!("trincaro-c1-{label}-{nanos}-{serial}.redb"))
    }

    fn limits() -> ResourceLimits {
        ResourceLimits {
            max_envelope_bytes: 4096,
            max_payload_bytes: 4096,
            max_streams: 8,
            max_producers: 8,
            ingress_units: 4096,
            verification_units: 8,
            producer_units: 8,
        }
    }

    fn scope() -> ConsumerScope {
        ConsumerScope {
            domain: "capability".into(),
            namespace: "tenant-a".into(),
        }
    }

    fn observer() -> ObserverContext {
        ObserverContext {
            identity: "observer-a".into(),
        }
    }

    fn projection() -> ProjectionReference {
        ProjectionReference {
            identity: "projection-a".into(),
            version: 1,
        }
    }

    fn preparation_context() -> EffectPreparationContext {
        EffectPreparationContext {
            policy: VersionedIdentity {
                identity: "policy-a".into(),
                version: 1,
            },
            derivation: VersionedIdentity {
                identity: "derivation-a".into(),
                version: 1,
            },
            configuration: VersionedIdentity {
                identity: "configuration-a".into(),
                version: 1,
            },
        }
    }

    fn signed_envelope() -> (AuthenticatedEnvelope, Vec<u8>, LocalTrustPolicy) {
        signed_envelope_for(scope())
    }

    fn signed_envelope_for(
        evidence_scope: ConsumerScope,
    ) -> (AuthenticatedEnvelope, Vec<u8>, LocalTrustPolicy) {
        let key = SigningKey::from_bytes(&[91; 32]);
        let payload = b"capability-evidence".to_vec();
        let producer = PeerRef {
            node: NodeIdentity("evidence-producer".into()),
            incarnation: NodeIncarnation("incarnation-1".into()),
        };
        let mut envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer: producer.clone(),
            key_generation: SigningKeyGeneration("test-key".into()),
            domain: evidence_scope.domain,
            namespace: evidence_scope.namespace,
            revision: Revision(1),
            schema: "trincaro.test/capability-v1".into(),
            fingerprint: SemanticFingerprint::from_semantic_text("capability-a"),
            payload_digest: AuthenticatedEnvelope::payload_digest(&payload),
            credential_reference: "test-only".into(),
            signature: vec![],
        };
        envelope.signature = key
            .sign(&envelope.canonical_signing_bytes())
            .to_bytes()
            .to_vec();
        let mut trust = LocalTrustPolicy::default();
        trust.authorize(
            producer.node,
            producer.incarnation.0,
            SigningKeyGeneration("test-key".into()),
            key.verifying_key().to_bytes(),
            KeyStatus::Active,
        );
        (envelope, payload, trust)
    }

    fn registered_spec(authority: AuthorityRequirement) -> RegisteredEffectSpec {
        let dependency = DependencySpec {
            id: DependencyId("capability".into()),
            selector: EvidenceSelector {
                domain: scope().domain.clone(),
                namespace: scope().namespace.clone(),
                producer: None,
            },
            polarity: DependencyPolarity::Positive,
            freshness: FreshnessRequirement::NotRequired,
            completeness: CompletenessRequirement::NotRequired,
            trust: TrustRequirement::Influential,
            fault_assumptions: vec![],
        };
        RegisteredEffectSpec {
            scope: scope(),
            sink_domain: "sink-a".into(),
            spec: EffectSpec {
                id: EffectSpecId("update-v1".into()),
                version: 1,
                resource: ResourceId("resource-a".into()),
                operation: EffectOperation {
                    identity: "increment-i64-be".into(),
                    parameters: 1_i64.to_be_bytes().to_vec(),
                },
                dependencies: vec![dependency],
                obligations: vec![
                    SemanticObligation {
                        id: ObligationId("binding".into()),
                        phase: ObligationPhase::Derivation,
                        kind: ObligationKind::CandidateBinding,
                    },
                    SemanticObligation {
                        id: ObligationId("capability".into()),
                        phase: ObligationPhase::PreCommit,
                        kind: ObligationKind::Dependency(DependencyId("capability".into())),
                    },
                    SemanticObligation {
                        id: ObligationId("authority".into()),
                        phase: ObligationPhase::AtCommit,
                        kind: ObligationKind::AuthorityAtCommit,
                    },
                ],
                authority,
            },
        }
    }

    fn grant(operations: &[ConsumerOperationKind]) -> ConsumerAuthorizationGrant {
        ConsumerAuthorizationGrant {
            operations: operations.iter().copied().collect(),
            scopes: BTreeSet::from([scope()]),
            observers: BTreeSet::from([observer().identity]),
            resources: BTreeSet::from([ResourceId("resource-a".into())]),
            sink_domains: BTreeSet::from(["sink-a".into()]),
        }
    }

    fn dispatcher(
        authority: AuthorityRequirement,
    ) -> (ConsumerDispatcher<EvidenceStore>, TrustedCallerContext) {
        let (_, _, trust) = signed_envelope();
        let evidence = EvidenceRuntime::new(EvidenceStore, trust, limits());
        let sink = DurableTransactionalReferenceSink::open(
            temp_path("sink"),
            "sink-a".into(),
            crate::durable_effect::DurableSinkLimits {
                max_retained_requests: 8,
            },
        )
        .expect("sink");
        let caller = TrustedCallerContext::test_authenticated("consumer-a");
        let mut policy = ConsumerAuthorizationPolicy::default();
        assert!(policy.grant(
            caller.caller().clone(),
            grant(&[
                ConsumerOperationKind::PublishEvidence,
                ConsumerOperationKind::QueryObserverProjection,
                ConsumerOperationKind::PrepareEffectAttempt,
                ConsumerOperationKind::AttemptGuardedEffect,
                ConsumerOperationKind::ReconcileEffectOutcome,
            ]),
        ));
        assert!(policy.bind_single_consumer_sink("sink-a".into(), caller.caller().clone()));
        let mut dispatcher =
            ConsumerDispatcher::new(evidence, sink, policy, ConsumerProtocolLimits::default());
        assert!(dispatcher.register_effect_spec(registered_spec(authority)));
        (dispatcher, caller)
    }

    fn request(operation: ConsumerOperation) -> ConsumerRequest {
        ConsumerRequest {
            version: CONSUMER_PROTOCOL_V1,
            operation,
        }
    }

    fn publish(dispatcher: &mut ConsumerDispatcher<EvidenceStore>, caller: &TrustedCallerContext) {
        let (envelope, payload, _) = signed_envelope();
        assert_eq!(
            dispatcher.dispatch(
                caller,
                request(ConsumerOperation::PublishEvidence { envelope, payload })
            ),
            ConsumerResponse::Publication(PublishStatus::Accepted)
        );
    }

    fn prepare(
        dispatcher: &mut ConsumerDispatcher<EvidenceStore>,
        caller: &TrustedCallerContext,
    ) -> PreparedAttemptHandle {
        let projection_view = dispatcher.dispatch(
            caller,
            request(ConsumerOperation::QueryObserverProjection {
                observer: observer(),
                projection: projection(),
            }),
        );
        let ConsumerResponse::Projection(view) = projection_view else {
            panic!("authorized projection")
        };
        let context = preparation_context();
        let response = dispatcher.dispatch(
            caller,
            request(ConsumerOperation::PrepareEffectAttempt(
                PrepareEffectAttemptRequest {
                    scope: scope(),
                    effect_spec: VersionedIdentity {
                        identity: "update-v1".into(),
                        version: 1,
                    },
                    observer: observer(),
                    projection: projection(),
                    candidate: CandidateDerivationInput {
                        id: CandidateId("candidate-a".into()),
                        binding: CandidateBinding {
                            effect_spec: VersionedIdentity {
                                identity: "update-v1".into(),
                                version: 1,
                            },
                            policy: context.policy.clone(),
                            derivation: context.derivation.clone(),
                            configuration: context.configuration.clone(),
                            observer: observer(),
                            projection: projection(),
                            evidence: view.evidence,
                            completeness: vec![],
                        },
                    },
                    context,
                },
            )),
        );
        let ConsumerResponse::Prepared(handle) = response else {
            panic!("prepared attempt: {response:?}")
        };
        handle
    }

    fn attempt_request(handle: PreparedAttemptHandle, request_id: &str) -> ConsumerRequest {
        request(ConsumerOperation::AttemptGuardedEffect(
            AttemptGuardedEffectRequest {
                handle,
                authority: GuardEvidence::NoAuthority,
                attempt_id: EffectAttemptId(format!("attempt-{request_id}")),
                request_identity: RequestIdentity(request_id.into()),
                reconciliation: None,
            },
        ))
    }

    fn current_authority(resource: &ResourceId, holder: &str, generation: u64) -> GuardEvidence {
        GuardEvidence::CurrentAuthority(
            crate::guarded_effect::AuthorityEvidence::new(
                resource.clone(),
                crate::guarded_effect::AuthorityHolderId(holder.into()),
                crate::guarded_effect::AuthorityGeneration::new(generation)
                    .expect("non-zero generation"),
            )
            .expect("authority"),
        )
    }

    #[test]
    fn authorized_signed_evidence_projection_preparation_and_durable_retry() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::NoAuthority);
        publish(&mut dispatcher, &caller);
        let handle = prepare(&mut dispatcher, &caller);
        let first = dispatcher.dispatch(&caller, attempt_request(handle.clone(), "r1"));
        assert!(matches!(
            first,
            ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::Committed(_))
        ));
        let retry = dispatcher.dispatch(&caller, attempt_request(handle, "r1"));
        assert!(matches!(
            retry,
            ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::HistoricalReceipt(_))
        ));
        assert_eq!(
            dispatcher
                .sink
                .value(&ResourceId("resource-a".into()))
                .expect("value"),
            Some(1_i64.to_be_bytes().to_vec())
        );
    }

    #[test]
    fn untrusted_caller_cannot_publish_or_query_and_is_distinct_from_producer() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::NoAuthority);
        let other = TrustedCallerContext::test_authenticated("consumer-b");
        let (envelope, payload, _) = signed_envelope();
        assert_eq!(
            dispatcher.dispatch(
                &other,
                request(ConsumerOperation::PublishEvidence { envelope, payload })
            ),
            ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized)
        );
        assert_eq!(
            dispatcher.dispatch(
                &other,
                request(ConsumerOperation::QueryObserverProjection {
                    observer: observer(),
                    projection: projection(),
                })
            ),
            ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized)
        );
        assert_ne!(caller.caller().0, "evidence-producer");
    }

    #[test]
    fn projection_filters_unpermitted_domain_namespace_before_returning_references() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::NoAuthority);
        publish(&mut dispatcher, &caller);
        let (other_envelope, other_payload, _) = signed_envelope_for(ConsumerScope {
            domain: "capability".into(),
            namespace: "tenant-b".into(),
        });
        // Test setup injects a separately accepted R4I-A stream; it is not a
        // consumer dispatcher bypass used by the operation under test.
        assert_eq!(
            dispatcher
                .evidence
                .publish(other_envelope, &other_payload, Failpoint::None),
            PublishStatus::Accepted
        );
        let response = dispatcher.dispatch(
            &caller,
            request(ConsumerOperation::QueryObserverProjection {
                observer: observer(),
                projection: projection(),
            }),
        );
        let ConsumerResponse::Projection(view) = response else {
            panic!("authorized projection")
        };
        assert_eq!(view.evidence.len(), 1);
        assert_eq!(view.evidence[0].stream.namespace, "tenant-a");
    }

    #[test]
    fn handles_receipts_and_unknown_results_are_scoped_to_the_authorized_caller() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::NoAuthority);
        publish(&mut dispatcher, &caller);
        let handle = prepare(&mut dispatcher, &caller);
        dispatcher.sink.inject_response_loss_after_commit();
        let result = dispatcher.dispatch(&caller, attempt_request(handle.clone(), "r1"));
        assert_eq!(
            result,
            ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::UnknownCommitOutcome)
        );
        let other = TrustedCallerContext::test_authenticated("consumer-b");
        assert_eq!(
            dispatcher.dispatch(&other, attempt_request(handle.clone(), "r1")),
            ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized)
        );
        assert_eq!(
            dispatcher.dispatch(
                &other,
                request(ConsumerOperation::ReconcileEffectOutcome(
                    ReconcileEffectOutcomeRequest {
                        handle: handle.clone()
                    }
                ))
            ),
            ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized)
        );
        let reconciled = dispatcher.dispatch(
            &caller,
            request(ConsumerOperation::ReconcileEffectOutcome(
                ReconcileEffectOutcomeRequest { handle },
            )),
        );
        assert!(matches!(
            reconciled,
            ConsumerResponse::Reconciled(DurableOutcomeReconciliation::HistoricalCommittedReceipt(
                _
            ))
        ));
        assert_eq!(
            dispatcher
                .sink
                .value(&ResourceId("resource-a".into()))
                .expect("value"),
            Some(1_i64.to_be_bytes().to_vec())
        );
    }

    #[test]
    fn malformed_unsupported_and_authority_bypass_requests_fail_closed() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::NoAuthority);
        assert!(matches!(
            dispatcher.dispatch(
                &caller,
                ConsumerRequest {
                    version: ConsumerProtocolVersion { major: 9, minor: 0 },
                    operation: ConsumerOperation::UnknownSafetyCriticalOperation(
                        "future-guard".into()
                    ),
                }
            ),
            ConsumerResponse::Rejected(ConsumerProtocolError::UnsupportedVersion(_))
        ));
        assert!(matches!(
            dispatcher.dispatch(
                &caller,
                request(ConsumerOperation::UnknownSafetyCriticalOperation(
                    "future-guard".into()
                ))
            ),
            ConsumerResponse::Rejected(ConsumerProtocolError::UnsupportedSafetyCriticalOperation(
                _
            ))
        ));
        publish(&mut dispatcher, &caller);
        let handle = prepare(&mut dispatcher, &caller);
        assert_eq!(
            dispatcher.dispatch(
                &caller,
                request(ConsumerOperation::AttemptGuardedEffect(
                    AttemptGuardedEffectRequest {
                        handle,
                        authority: GuardEvidence::NoAuthority,
                        attempt_id: EffectAttemptId(String::new()),
                        request_identity: RequestIdentity("r1".into()),
                        reconciliation: None,
                    }
                ))
            ),
            ConsumerResponse::Rejected(ConsumerProtocolError::MalformedRequest)
        );
    }

    #[test]
    fn current_authority_remains_sink_enforced_and_same_request_scope_cannot_cross_consumer() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::CurrentAuthorityGuard);
        publish(&mut dispatcher, &caller);
        let handle = prepare(&mut dispatcher, &caller);
        let rejected = dispatcher.dispatch(&caller, attempt_request(handle.clone(), "r1"));
        assert_eq!(
            rejected,
            ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::RejectedAuthority)
        );
        let other = TrustedCallerContext::test_authenticated("consumer-b");
        assert_eq!(
            dispatcher.dispatch(&other, attempt_request(handle, "r1")),
            ConsumerResponse::Rejected(ConsumerProtocolError::Unauthorized)
        );
    }

    #[test]
    fn authorized_current_authority_commit_and_stale_replacement_are_sink_outcomes() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::CurrentAuthorityGuard);
        publish(&mut dispatcher, &caller);
        let handle = prepare(&mut dispatcher, &caller);
        let resource = ResourceId("resource-a".into());
        let authority_a7 = current_authority(&resource, "scheduler-a", 7);
        let GuardEvidence::CurrentAuthority(a7) = authority_a7.clone() else {
            unreachable!()
        };
        dispatcher
            .sink
            .replace_current_authority(a7)
            .expect("install A7");
        let committed = dispatcher.dispatch(
            &caller,
            request(ConsumerOperation::AttemptGuardedEffect(
                AttemptGuardedEffectRequest {
                    handle: handle.clone(),
                    authority: authority_a7,
                    attempt_id: EffectAttemptId("attempt-r1".into()),
                    request_identity: RequestIdentity("r1".into()),
                    reconciliation: None,
                },
            )),
        );
        assert!(matches!(
            committed,
            ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::Committed(_))
        ));
        let authority_a8 = current_authority(&resource, "scheduler-b", 8);
        let GuardEvidence::CurrentAuthority(a8) = authority_a8.clone() else {
            unreachable!()
        };
        dispatcher
            .sink
            .replace_current_authority(a8)
            .expect("replace A8");
        let stale = dispatcher.dispatch(
            &caller,
            request(ConsumerOperation::AttemptGuardedEffect(
                AttemptGuardedEffectRequest {
                    handle,
                    authority: current_authority(&resource, "scheduler-a", 7),
                    attempt_id: EffectAttemptId("attempt-r2".into()),
                    request_identity: RequestIdentity("r2".into()),
                    reconciliation: None,
                },
            )),
        );
        assert_eq!(
            stale,
            ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::RejectedAuthority)
        );
    }

    #[test]
    fn no_authority_never_bypasses_missing_semantic_dependency_or_unsupported_guard() {
        let (mut dispatcher, caller) = dispatcher(AuthorityRequirement::NoAuthority);
        let response = dispatcher.dispatch(
            &caller,
            request(ConsumerOperation::PrepareEffectAttempt(
                PrepareEffectAttemptRequest {
                    scope: scope(),
                    effect_spec: VersionedIdentity {
                        identity: "update-v1".into(),
                        version: 1,
                    },
                    observer: observer(),
                    projection: projection(),
                    candidate: CandidateDerivationInput {
                        id: CandidateId("missing-capability".into()),
                        binding: CandidateBinding {
                            effect_spec: VersionedIdentity {
                                identity: "update-v1".into(),
                                version: 1,
                            },
                            policy: preparation_context().policy,
                            derivation: preparation_context().derivation,
                            configuration: preparation_context().configuration,
                            observer: observer(),
                            projection: projection(),
                            evidence: vec![],
                            completeness: vec![],
                        },
                    },
                    context: preparation_context(),
                },
            )),
        );
        assert!(matches!(
            response,
            ConsumerResponse::Rejected(ConsumerProtocolError::Preparation(
                EffectPreparationError::MissingDependency(_)
            ))
        ));

        publish(&mut dispatcher, &caller);
        let handle = prepare(&mut dispatcher, &caller);
        let unsupported = dispatcher.dispatch(
            &caller,
            request(ConsumerOperation::AttemptGuardedEffect(
                AttemptGuardedEffectRequest {
                    handle,
                    authority: GuardEvidence::Lease(crate::guarded_effect::LeaseContext {
                        resource: ResourceId("resource-a".into()),
                        holder: crate::guarded_effect::AuthorityHolderId("holder".into()),
                        expires_at: 1,
                        clock_contract: "unverified-clock".into(),
                    }),
                    attempt_id: EffectAttemptId("attempt-unsupported".into()),
                    request_identity: RequestIdentity("r-unsupported".into()),
                    reconciliation: None,
                },
            )),
        );
        assert_eq!(
            unsupported,
            ConsumerResponse::Rejected(ConsumerProtocolError::UnsupportedGuardContract)
        );
    }
}
