//! D1e1's bounded, internal Evidence-to-authority decision vocabulary.
//!
//! Trusted bootstrap produces the opaque token used to initialize a store.
//! Recovery checks stored values against their canonical configuration identity.

use crate::consumer_protocol::{ConsumerAuthorizationPolicy, DecisionGrantV1};
use crate::{EvidenceRuntime, Failpoint, GranularEvidenceDurableStore, PublishStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use trincaro_state_kernel::{
    AuthenticatedEnvelope, EvidenceReference, ObserverContext, PeerRef, ProjectionReference,
    Revision, SemanticFingerprint, SigningKeyGeneration,
};

pub const BINDING_VERSION_V1: &str = "authority-transfer-binding-v1";
pub const CONFIG_VERSION_V1: &str = "authority-decision-configuration-v1";
pub const NO_RECOMMENDATION_NO_TRANSFER_V1: &str = "NoRecommendationNoTransferV1";
pub const MAX_CANDIDATES: usize = 8;
pub const MAX_BINDING_BYTES: usize = 8 * 1024;
const EVIDENCE_SCHEMA: &str = "trincaro.reference-holder-eligibility.v1";
const OBSERVER: &str = "reference-observer-v1";
const POLICY: &str = "reference-authority-policy-v1";
const DERIVATION: &str = "reference-derivation-v1";
const GUARD: &str = "r3d-v0";

pub(crate) fn valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
        && value.as_bytes()[0].is_ascii_alphanumeric()
}

fn framed(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn count(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&(len as u32).to_be_bytes());
}

fn optional_fence(out: &mut Vec<u8>, fence: Option<u64>) {
    out.push(u8::from(fence.is_some()));
    if let Some(fence) = fence {
        out.extend_from_slice(&fence.to_be_bytes());
    }
}

fn valid_set(ids: &[String]) -> bool {
    (1..=MAX_CANDIDATES).contains(&ids.len())
        && ids.iter().all(|id| valid_id(id))
        && ids.windows(2).all(|pair| pair[0] < pair[1])
}

/// Serialized reference, not a credential. Decoding cannot produce the
/// opaque bootstrap token.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceEvidenceQualificationV1 {
    evidence_id: String,
    source: String,
    source_incarnation: String,
    signing_key_generation: String,
    trust_policy_version: u64,
    domain: String,
    namespace: String,
    revision: u64,
    semantic_fingerprint: [u8; 32],
    signing_envelope_digest: [u8; 32],
    payload_digest: [u8; 32],
    resource_group: String,
    configuration: String,
    resource: String,
    candidate: String,
    observer: String,
    policy: String,
    derivation: String,
}

impl ReferenceEvidenceQualificationV1 {
    pub(crate) fn evidence_id(&self) -> &str {
        &self.evidence_id
    }

    pub fn validate(&self) -> Result<(), DecisionError> {
        let fields = [
            &self.evidence_id,
            &self.source,
            &self.source_incarnation,
            &self.signing_key_generation,
            &self.domain,
            &self.namespace,
            &self.resource_group,
            &self.configuration,
            &self.resource,
            &self.candidate,
            &self.observer,
            &self.policy,
            &self.derivation,
        ];
        if fields.iter().any(|field| !valid_id(field)) {
            return Err(DecisionError::Malformed);
        }
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) {
        for field in [
            EVIDENCE_SCHEMA,
            &self.evidence_id,
            &self.source,
            &self.source_incarnation,
            &self.signing_key_generation,
            &self.domain,
            &self.namespace,
            &self.resource_group,
            &self.configuration,
            &self.resource,
            &self.candidate,
            &self.observer,
            &self.policy,
            &self.derivation,
            "AcceptedForInfluenceV1",
            "StaticBootstrapOnly",
        ] {
            framed(out, field);
        }
        out.extend_from_slice(&self.trust_policy_version.to_be_bytes());
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.semantic_fingerprint);
        out.extend_from_slice(&self.signing_envelope_digest);
        out.extend_from_slice(&self.payload_digest);
    }
}

type ReferenceProposerGrantV1 = DecisionGrantV1;

/// Trusted bootstrap pins the exact publication and payload identity.
/// R4I-A Exact alone compares semantic identity and does not retain payloads.
pub(crate) struct ReferenceBootstrapV1 {
    pub(crate) producer: PeerRef,
    pub(crate) key_generation: SigningKeyGeneration,
    pub(crate) trust_policy_version: u64,
    pub(crate) revision: Revision,
    pub(crate) semantic_fingerprint: SemanticFingerprint,
    pub(crate) payload_digest: [u8; 32],
    pub(crate) proposer: DecisionGrantV1,
    pub(crate) configured_candidates: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PositiveTargetV1 {
    schema: String,
    resource_group: String,
    configuration: String,
    resource: String,
    candidate: String,
    observer: String,
    policy: String,
    policy_version: u64,
    derivation: String,
    derivation_version: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapError {
    Context,
    Publication(PublishStatus),
    Proposition,
    Authorization,
}

/// Recoverable record. Validation establishes consistency, under the local
/// storage trust assumption, independently of any bootstrap input.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DecisionConfigurationRecord {
    version: u32,
    fingerprint: [u8; 32],
    configuration: AuthorityDecisionConfigurationV1,
}

impl DecisionConfigurationRecord {
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub(crate) fn validate(&self) -> Result<(), DecisionError> {
        if self.version != 1
            || self.configuration.resource_group != crate::raft_authority::D1B_RESOURCE_GROUP
            || self.configuration.configuration != crate::raft_authority::D1B_CONFIGURATION
            || self.configuration.fingerprint()? != self.fingerprint
        {
            return Err(DecisionError::Malformed);
        }
        Ok(())
    }

    pub(crate) fn configuration(&self) -> &AuthorityDecisionConfigurationV1 {
        &self.configuration
    }
}

/// Only successful qualification produces this in-memory initialization
/// token. There is no deserializer or recovery conversion.
#[derive(Debug)]
pub(crate) struct ValidatedDecisionBootstrap(DecisionConfigurationRecord);

impl ValidatedDecisionBootstrap {
    pub(crate) fn record(&self) -> &DecisionConfigurationRecord {
        &self.0
    }

    pub(crate) fn qualify<S: GranularEvidenceDurableStore>(
        evidence: &mut EvidenceRuntime<S>,
        authorization: &ConsumerAuthorizationPolicy,
        expected: &ReferenceBootstrapV1,
        envelope: AuthenticatedEnvelope,
        payload: &[u8],
    ) -> Result<Self, BootstrapError> {
        if !authorization.matches_decision_grant(&expected.proposer) {
            return Err(BootstrapError::Authorization);
        }
        if payload.len() > 4096
            || envelope.format_version != 1
            || envelope.schema != EVIDENCE_SCHEMA
            || envelope.signature.len() != 64
            || envelope.producer != expected.producer
            || envelope.key_generation != expected.key_generation
            || envelope.revision != expected.revision
            || envelope.fingerprint != expected.semantic_fingerprint
            || envelope.payload_digest != expected.payload_digest
            || envelope.domain != expected.proposer.domain
            || envelope.namespace != expected.proposer.namespace
            || evidence.trust.version != expected.trust_policy_version
            || [
                &envelope.producer.node.0,
                &envelope.producer.incarnation.0,
                &envelope.key_generation.0,
                &envelope.domain,
                &envelope.namespace,
                &envelope.credential_reference,
            ]
            .into_iter()
            .any(|id| !valid_id(id))
        {
            return Err(BootstrapError::Context);
        }
        let publication = envelope.publication();
        let mut signed_envelope = Sha256::new();
        signed_envelope.update(envelope.canonical_signing_bytes());
        signed_envelope.update(&envelope.signature);
        let digest = signed_envelope.finalize().into();
        let payload_digest = envelope.payload_digest;
        let status = evidence.publish(envelope, payload, Failpoint::None);
        if !matches!(status, PublishStatus::Accepted | PublishStatus::Exact) {
            return Err(BootstrapError::Publication(status));
        }
        let reference = EvidenceReference {
            stream: publication.stream,
            revision: publication.revision,
            fingerprint: publication.fingerprint,
        };
        let projection = evidence.observer_projection(
            ObserverContext {
                identity: OBSERVER.into(),
            },
            ProjectionReference {
                identity: "reference-bootstrap-v1".into(),
                version: 1,
            },
        );
        if evidence
            .state
            .durable_stream_summary(&reference.stream)
            .high_water
            != Some(reference.revision)
            || !projection
                .evidence_references()
                .any(|item| item == &reference)
        {
            return Err(BootstrapError::Proposition);
        }
        // R4I-A excludes superseded and conflicted streams at publication.
        // D1e1 also requires the exact supported proposition. Unknown fields,
        // including clock expiry or liveness claims, have no V1 meaning.
        let target: PositiveTargetV1 =
            serde_json::from_slice(payload).map_err(|_| BootstrapError::Proposition)?;
        if target.schema != EVIDENCE_SCHEMA
            || target.resource_group != expected.proposer.resource_group
            || target.resource != expected.proposer.resource
            || target.policy_version != 1
            || target.derivation_version != 1
        {
            return Err(BootstrapError::Proposition);
        }
        let evidence_id = format!("revision-{}", reference.revision.0);
        let configuration = AuthorityDecisionConfigurationV1 {
            resource_group: target.resource_group.clone(),
            configuration: target.configuration.clone(),
            resource: target.resource.clone(),
            observer: target.observer.clone(),
            policy: target.policy.clone(),
            derivation: target.derivation.clone(),
            proposer: expected.proposer.clone(),
            configured_candidates: expected.configured_candidates.clone(),
            qualification: ReferenceEvidenceQualificationV1 {
                evidence_id,
                source: reference.stream.producer.node.0,
                source_incarnation: reference.stream.producer.incarnation.0,
                signing_key_generation: expected.key_generation.0.clone(),
                trust_policy_version: expected.trust_policy_version,
                domain: reference.stream.domain,
                namespace: reference.stream.namespace,
                revision: reference.revision.0,
                semantic_fingerprint: reference.fingerprint.0,
                signing_envelope_digest: digest,
                payload_digest,
                resource_group: target.resource_group,
                configuration: target.configuration,
                resource: target.resource,
                candidate: target.candidate,
                observer: target.observer,
                policy: target.policy,
                derivation: target.derivation,
            },
        };
        let record = DecisionConfigurationRecord {
            version: 1,
            fingerprint: configuration
                .fingerprint()
                .map_err(|_| BootstrapError::Proposition)?,
            configuration,
        };
        record.validate().map_err(|_| BootstrapError::Proposition)?;
        Ok(Self(record))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityDecisionConfigurationV1 {
    pub resource_group: String,
    pub configuration: String,
    pub resource: String,
    pub observer: String,
    pub policy: String,
    pub derivation: String,
    pub proposer: ReferenceProposerGrantV1,
    pub qualification: ReferenceEvidenceQualificationV1,
    pub configured_candidates: Vec<String>,
}

impl AuthorityDecisionConfigurationV1 {
    pub fn validate(&self) -> Result<(), DecisionError> {
        if [
            &self.resource_group,
            &self.configuration,
            &self.resource,
            &self.observer,
            &self.policy,
            &self.derivation,
            &self.proposer.grant_id,
            &self.proposer.principal,
            &self.proposer.domain,
            &self.proposer.namespace,
        ]
        .iter()
        .any(|field| !valid_id(field))
            || !valid_set(&self.configured_candidates)
            || !self.proposer.valid()
        {
            return Err(DecisionError::Malformed);
        }
        self.qualification.validate()?;
        if self.observer != OBSERVER
            || self.policy != POLICY
            || self.derivation != DERIVATION
            || self.proposer.resource_group != self.resource_group
            || self.proposer.resource != self.resource
            || self.qualification.resource_group != self.resource_group
            || self.qualification.configuration != self.configuration
            || self.qualification.resource != self.resource
            || self.qualification.domain != self.proposer.domain
            || self.qualification.namespace != self.proposer.namespace
            || self.qualification.observer != self.observer
            || self.qualification.policy != self.policy
            || self.qualification.derivation != self.derivation
            || !self
                .configured_candidates
                .contains(&self.qualification.candidate)
        {
            return Err(DecisionError::QualificationMismatch);
        }
        Ok(())
    }

    pub fn eligible_candidates(&self) -> Result<&[String], DecisionError> {
        self.validate()?;
        Ok(std::slice::from_ref(&self.qualification.candidate))
    }

    pub fn fingerprint(&self) -> Result<[u8; 32], DecisionError> {
        self.validate()?;
        let mut bytes = Vec::new();
        for value in [
            CONFIG_VERSION_V1,
            &self.resource_group,
            &self.configuration,
            &self.resource,
            &self.observer,
            &self.policy,
            &self.derivation,
            &self.proposer.grant_id,
            &self.proposer.principal,
            &self.proposer.domain,
            &self.proposer.namespace,
            NO_RECOMMENDATION_NO_TRANSFER_V1,
        ] {
            framed(&mut bytes, value);
        }
        bytes.extend_from_slice(&self.proposer.version.to_be_bytes());
        bytes.extend([
            u8::from(self.proposer.submit),
            u8::from(self.proposer.disclose),
        ]);
        self.qualification.encode(&mut bytes);
        count(&mut bytes, self.configured_candidates.len());
        for candidate in &self.configured_candidates {
            framed(&mut bytes, candidate);
        }
        Ok(Sha256::digest(bytes).into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AdvisoryRecommendationV1 {
    Ranked {
        strategy: String,
        version: u64,
        evaluation: String,
        evidence_used: String,
        evaluated_at: EvaluationContext,
        ranked: Vec<String>,
    },
    Abstain,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationContext {
    pub configuration_fingerprint: [u8; 32],
    pub epoch: u64,
    pub fence: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityTransferBindingV1 {
    pub request_scope: String,
    pub request_id: String,
    pub configuration_fingerprint: [u8; 32],
    pub proposer: String,
    pub proposer_grant: String,
    pub proposer_grant_version: u64,
    pub proposer_domain: String,
    pub proposer_namespace: String,
    pub resource_group: String,
    pub configuration: String,
    pub resource: String,
    pub intended_holder: String,
    pub expected_epoch: u64,
    pub expected_fence: Option<u64>,
    pub qualification: ReferenceEvidenceQualificationV1,
    pub observer: String,
    pub policy: String,
    pub derivation: String,
    pub eligible_candidates: Vec<String>,
    pub recommendation: AdvisoryRecommendationV1,
}

impl AuthorityTransferBindingV1 {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DecisionError> {
        let ids = [
            &self.request_scope,
            &self.request_id,
            &self.proposer,
            &self.proposer_grant,
            &self.proposer_domain,
            &self.proposer_namespace,
            &self.resource_group,
            &self.configuration,
            &self.resource,
            &self.intended_holder,
            &self.observer,
            &self.policy,
            &self.derivation,
        ];
        if ids.iter().any(|id| !valid_id(id))
            || !valid_set(&self.eligible_candidates)
            || self.expected_fence == Some(0)
        {
            return Err(DecisionError::Malformed);
        }
        self.qualification.validate()?;
        let mut out = Vec::new();
        framed(&mut out, BINDING_VERSION_V1);
        framed(&mut out, "AuthorityTransfer");
        for id in [
            &self.request_scope,
            &self.request_id,
            &self.resource_group,
            &self.configuration,
            &self.resource,
            &self.proposer,
            &self.proposer_grant,
        ] {
            framed(&mut out, id);
        }
        out.extend_from_slice(&self.proposer_grant_version.to_be_bytes());
        framed(&mut out, &self.proposer_domain);
        framed(&mut out, &self.proposer_namespace);
        framed(&mut out, &self.intended_holder);
        out.extend_from_slice(&self.expected_epoch.to_be_bytes());
        out.extend_from_slice(&self.configuration_fingerprint);
        optional_fence(&mut out, self.expected_fence);
        framed(&mut out, GUARD);
        framed(&mut out, &self.observer);
        self.qualification.encode(&mut out);
        framed(&mut out, &self.policy);
        framed(&mut out, &self.derivation);
        framed(&mut out, "positive-holder-eligibility-v1");
        count(&mut out, self.eligible_candidates.len());
        for candidate in &self.eligible_candidates {
            framed(&mut out, candidate);
        }
        match &self.recommendation {
            AdvisoryRecommendationV1::Abstain => out.push(0),
            AdvisoryRecommendationV1::Ranked {
                strategy,
                version,
                evaluation,
                evidence_used,
                evaluated_at,
                ranked,
            } => {
                if !valid_id(strategy)
                    || !valid_id(evaluation)
                    || !valid_id(evidence_used)
                    || evaluated_at.fence == Some(0)
                    || ranked.is_empty()
                    || ranked.len() > self.eligible_candidates.len()
                    || ranked
                        .iter()
                        .any(|candidate| !self.eligible_candidates.contains(candidate))
                    || BTreeSet::<_>::from_iter(ranked.iter()).len() != ranked.len()
                {
                    return Err(DecisionError::Malformed);
                }
                out.push(1);
                framed(&mut out, strategy);
                out.extend_from_slice(&version.to_be_bytes());
                framed(&mut out, evaluation);
                framed(&mut out, evidence_used);
                out.extend_from_slice(&evaluated_at.configuration_fingerprint);
                out.extend_from_slice(&evaluated_at.epoch.to_be_bytes());
                optional_fence(&mut out, evaluated_at.fence);
                count(&mut out, ranked.len());
                for candidate in ranked {
                    framed(&mut out, candidate);
                }
            }
        }
        framed(&mut out, "ordered-transfer-admission-v1");
        framed(&mut out, NO_RECOMMENDATION_NO_TRANSFER_V1);
        if out.len() > MAX_BINDING_BYTES {
            return Err(DecisionError::Malformed);
        }
        Ok(out)
    }

    /// Validate raw retained binding bytes against the corresponding typed
    /// value. Unknown versions, trailing data and noncanonical framing cannot
    /// compare equal. This does not decode or trust an arbitrary byte string.
    pub fn matches_canonical_bytes(&self, bytes: &[u8]) -> bool {
        (1..=MAX_BINDING_BYTES).contains(&bytes.len())
            && self
                .canonical_bytes()
                .is_ok_and(|canonical| canonical == bytes)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DecisionError {
    Malformed,
    QualificationMismatch,
    Unauthorized,
    Stale,
    NoRecommendation,
    Ineligible,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionState {
    pub epoch: u64,
    pub fence: Option<u64>,
}

/// Deterministic authoritative admission. It intentionally makes no calls and
/// treats every absent/invalid advisory result as no transfer under V1 policy.
pub fn admit(
    config: &AuthorityDecisionConfigurationV1,
    binding: &AuthorityTransferBindingV1,
    state: &DecisionState,
) -> Result<(), DecisionError> {
    config.validate()?;
    let fingerprint = config.fingerprint()?;
    let _ = binding.canonical_bytes()?;
    if !config.proposer.submit
        || binding.proposer != config.proposer.principal
        || binding.proposer_grant != config.proposer.grant_id
        || binding.proposer_grant_version != config.proposer.version
        || binding.proposer_domain != config.proposer.domain
        || binding.proposer_namespace != config.proposer.namespace
        || binding.request_scope != config.proposer.namespace
    {
        return Err(DecisionError::Unauthorized);
    }
    if binding.configuration_fingerprint != fingerprint
        || binding.resource_group != config.resource_group
        || binding.configuration != config.configuration
        || binding.resource != config.resource
        || binding.qualification != config.qualification
        || binding.observer != config.observer
        || binding.policy != config.policy
        || binding.derivation != config.derivation
        || binding.eligible_candidates != config.eligible_candidates()?
    {
        return Err(DecisionError::Stale);
    }
    if binding.expected_epoch != state.epoch || binding.expected_fence != state.fence {
        return Err(DecisionError::Stale);
    }
    if config.qualification.candidate != binding.intended_holder {
        return Err(DecisionError::Ineligible);
    }
    match &binding.recommendation {
        AdvisoryRecommendationV1::Ranked {
            ranked,
            evidence_used,
            evaluated_at,
            ..
        } if ranked.first() == Some(&binding.intended_holder)
            && evidence_used == &config.qualification.evidence_id
            && evaluated_at.configuration_fingerprint == fingerprint
            && evaluated_at.epoch == state.epoch
            && evaluated_at.fence == state.fence =>
        {
            Ok(())
        }
        _ => Err(DecisionError::NoRecommendation),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::authority_decision_oracle::{self as oracle, Advice};
    use crate::{KeyStatus, LocalTrustPolicy, RedbV2Store, ResourceLimits};
    use ed25519_dalek::{Signer, SigningKey};
    use trincaro_state_kernel::{NodeIdentity, NodeIncarnation};

    fn test_path(case: &str) -> std::path::PathBuf {
        static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "trincaro-d1e1-{}-{sequence}-{case}.redb",
            std::process::id()
        ))
    }

    pub(crate) fn trusted_grant() -> DecisionGrantV1 {
        DecisionGrantV1 {
            grant_id: "authority-transition-v1".into(),
            version: 1,
            principal: "reference-proposer".into(),
            domain: "reference".into(),
            namespace: "internal-control".into(),
            resource_group: "group-v1".into(),
            resource: "resource-1".into(),
            submit: true,
            disclose: true,
        }
    }

    fn signed_fixture(
        candidate: &str,
    ) -> (
        ReferenceBootstrapV1,
        AuthenticatedEnvelope,
        serde_json::Value,
        LocalTrustPolicy,
    ) {
        let payload = serde_json::json!({
            "schema": "trincaro.reference-holder-eligibility.v1",
            "resource_group": "group-v1", "configuration": "config-v1",
            "resource": "resource-1", "candidate": candidate,
            "observer": "reference-observer-v1", "policy": "reference-authority-policy-v1",
            "policy_version": 1, "derivation": "reference-derivation-v1", "derivation_version": 1
        });
        let producer = PeerRef {
            node: NodeIdentity("source-1".into()),
            incarnation: NodeIncarnation("incarnation-1".into()),
        };
        let generation = SigningKeyGeneration("key-1".into());
        let fingerprint = SemanticFingerprint::from_semantic_text("fixture-evidence-v1");
        let mut trust = LocalTrustPolicy {
            version: 2,
            ..LocalTrustPolicy::default()
        };
        trust.authorize(
            producer.node.clone(),
            producer.incarnation.0.clone(),
            generation.clone(),
            SigningKey::from_bytes(&[19; 32]).verifying_key().to_bytes(),
            KeyStatus::Active,
        );
        let expected = ReferenceBootstrapV1 {
            producer: producer.clone(),
            key_generation: generation.clone(),
            trust_policy_version: 2,
            revision: Revision(3),
            semantic_fingerprint: fingerprint.clone(),
            payload_digest: [0; 32],
            proposer: trusted_grant(),
            configured_candidates: vec!["holder-a".into(), "holder-b".into()],
        };
        let envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer,
            key_generation: generation,
            domain: "reference".into(),
            namespace: "internal-control".into(),
            revision: Revision(3),
            schema: EVIDENCE_SCHEMA.into(),
            fingerprint,
            payload_digest: [0; 32],
            credential_reference: "fixture-credential".into(),
            signature: vec![],
        };
        (expected, envelope, payload, trust)
    }

    fn sign_fixture(
        expected: &mut ReferenceBootstrapV1,
        envelope: &mut AuthenticatedEnvelope,
        payload: &[u8],
    ) {
        envelope.payload_digest = AuthenticatedEnvelope::payload_digest(payload);
        expected.payload_digest = envelope.payload_digest;
        envelope.signature = SigningKey::from_bytes(&[19; 32])
            .sign(&envelope.canonical_signing_bytes())
            .to_bytes()
            .to_vec();
    }

    fn evidence_runtime(
        directory: &std::path::Path,
        trust: LocalTrustPolicy,
    ) -> EvidenceRuntime<RedbV2Store> {
        let store = RedbV2Store::open(directory).expect("open fixture Evidence store");
        EvidenceRuntime::recover(
            store,
            trust,
            ResourceLimits {
                max_envelope_bytes: 4096,
                max_payload_bytes: 4096,
                max_streams: 2,
                max_producers: 2,
                ingress_units: 4096,
                verification_units: 1,
                producer_units: 1,
            },
        )
        .expect("recover fixture Evidence store")
    }

    pub(crate) fn qualify_fixture(
        path: &std::path::Path,
        candidate: &str,
    ) -> ValidatedDecisionBootstrap {
        qualify_fixture_with_permissions(path, candidate, true, true)
    }

    pub(crate) fn qualify_fixture_with_permissions(
        path: &std::path::Path,
        candidate: &str,
        submit: bool,
        disclose: bool,
    ) -> ValidatedDecisionBootstrap {
        let (mut expected, mut envelope, payload, trust) = signed_fixture(candidate);
        expected.proposer.submit = submit;
        expected.proposer.disclose = disclose;
        let payload = serde_json::to_vec(&payload).unwrap();
        sign_fixture(&mut expected, &mut envelope, &payload);
        let mut auth = ConsumerAuthorizationPolicy::default();
        assert!(auth.configure_decision_grant(expected.proposer.clone()));
        ValidatedDecisionBootstrap::qualify(
            &mut evidence_runtime(path, trust),
            &auth,
            &expected,
            envelope,
            &payload,
        )
        .expect("signed fixture qualifies")
    }

    #[test]
    fn real_evidence_bootstrap_rejects_bad_credentials_and_irrelevant_signed_records() {
        for case in [
            "bad-signature",
            "untrusted",
            "incarnation",
            "generation",
            "scope",
            "schema",
            "predicate",
            "expiry",
            "observer",
            "wrong-resource",
            "candidate",
            "duplicates",
            "grant",
            "policy-version",
            "payload-digest",
            "retired-key",
            "older-exact",
        ] {
            let (mut expected, mut envelope, mut payload, mut trust) = signed_fixture("holder-b");
            let mut auth = ConsumerAuthorizationPolicy::default();
            if case != "grant" {
                assert!(auth.configure_decision_grant(expected.proposer.clone()));
            }
            match case {
                "untrusted" => {
                    trust = LocalTrustPolicy {
                        version: 2,
                        ..LocalTrustPolicy::default()
                    };
                }
                "incarnation" => envelope.producer.incarnation.0 = "other-incarnation".into(),
                "generation" => envelope.key_generation.0 = "other-key".into(),
                "scope" => envelope.namespace = "other-namespace".into(),
                "schema" => envelope.schema = "other-schema".into(),
                "predicate" => {
                    payload["incumbent_failed"] = true.into();
                }
                "expiry" => {
                    payload["expires_at"] = 0.into();
                }
                "observer" => {
                    payload["observer"] = "other-observer".into();
                }
                "wrong-resource" => {
                    payload["resource"] = "other-resource".into();
                }
                "candidate" => {
                    payload["candidate"] = "unconfigured".into();
                }
                "duplicates" => expected.configured_candidates.push("holder-b".into()),
                "policy-version" => {
                    payload["policy_version"] = 2.into();
                }
                "retired-key" => {
                    assert!(trust.set_status(
                        &expected.producer.node,
                        &expected.producer.incarnation.0,
                        &expected.key_generation,
                        KeyStatus::Retired
                    ));
                }
                _ => {}
            }
            let mut payload = serde_json::to_vec(&payload).unwrap();
            sign_fixture(&mut expected, &mut envelope, &payload);
            if case == "bad-signature" {
                envelope.signature[0] ^= 1;
            }
            if case == "payload-digest" {
                payload.push(b' ');
            }
            let path = test_path(case);
            let mut runtime = evidence_runtime(&path, trust);
            if case == "older-exact" {
                assert_eq!(
                    runtime.publish(envelope.clone(), &payload, Failpoint::None),
                    PublishStatus::Accepted
                );
                let mut newer = envelope.clone();
                newer.revision = Revision(4);
                newer.signature = SigningKey::from_bytes(&[19; 32])
                    .sign(&newer.canonical_signing_bytes())
                    .to_bytes()
                    .to_vec();
                assert_eq!(
                    runtime.publish(newer, &payload, Failpoint::None),
                    PublishStatus::Accepted
                );
            }
            let result = ValidatedDecisionBootstrap::qualify(
                &mut runtime,
                &auth,
                &expected,
                envelope,
                &payload,
            );
            let error = match case {
                "bad-signature" | "payload-digest" => {
                    BootstrapError::Publication(PublishStatus::InvalidSignature)
                }
                "untrusted" => BootstrapError::Publication(PublishStatus::UnknownTrust),
                "retired-key" => BootstrapError::Publication(PublishStatus::RetiredOrRevoked),
                "incarnation" | "generation" | "scope" | "schema" => BootstrapError::Context,
                "grant" => BootstrapError::Authorization,
                _ => BootstrapError::Proposition,
            };
            assert_eq!(result.unwrap_err(), error, "{case}");
            drop(runtime);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn authentic_bootstrap_accepted_exact_and_shape_only_recovery_are_distinct() {
        let path = test_path("d1e1-qualified");
        let first = qualify_fixture(&path, "holder-b");
        let exact = qualify_fixture(&path, "holder-b");
        assert_eq!(first.record(), exact.record());
        let (reference, _) = oracle::fixture();
        let expected = oracle::qualify(&reference)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(
            first
                .record()
                .configuration()
                .eligible_candidates()
                .unwrap(),
            expected
        );
        let mut persisted = serde_json::to_value(first.record()).unwrap();
        for (field, replacement) in [
            ("version", 2.into()),
            ("fingerprint", serde_json::json!(vec![0; 32])),
        ] {
            let mut invalid = persisted.clone();
            invalid[field] = replacement;
            let decoded: DecisionConfigurationRecord = serde_json::from_value(invalid).unwrap();
            assert_eq!(decoded.validate(), Err(DecisionError::Malformed));
        }
        persisted["configuration"]["qualification"]["candidate"] = "holder-a".into();
        let decoded: DecisionConfigurationRecord = serde_json::from_value(persisted).unwrap();
        assert_eq!(decoded.validate(), Err(DecisionError::Malformed));
        std::fs::remove_file(path).unwrap();
    }

    fn config() -> AuthorityDecisionConfigurationV1 {
        AuthorityDecisionConfigurationV1 {
            resource_group: "group-v1".into(),
            configuration: "config-v1".into(),
            resource: "resource-1".into(),
            observer: "reference-observer-v1".into(),
            policy: "reference-authority-policy-v1".into(),
            derivation: "reference-derivation-v1".into(),
            proposer: ReferenceProposerGrantV1 {
                grant_id: "authority-transition-v1".into(),
                version: 1,
                principal: "reference-proposer".into(),
                domain: "reference".into(),
                namespace: "internal-control".into(),
                resource_group: "group-v1".into(),
                resource: "resource-1".into(),
                submit: true,
                disclose: true,
            },
            qualification: ReferenceEvidenceQualificationV1 {
                evidence_id: "evidence-1".into(),
                source: "source-1".into(),
                source_incarnation: "incarnation-1".into(),
                signing_key_generation: "key-1".into(),
                trust_policy_version: 2,
                domain: "reference".into(),
                namespace: "internal-control".into(),
                revision: 3,
                semantic_fingerprint: [4; 32],
                signing_envelope_digest: [5; 32],
                payload_digest: [6; 32],
                resource_group: "group-v1".into(),
                configuration: "config-v1".into(),
                resource: "resource-1".into(),
                candidate: "holder-b".into(),
                observer: "reference-observer-v1".into(),
                policy: "reference-authority-policy-v1".into(),
                derivation: "reference-derivation-v1".into(),
            },
            configured_candidates: vec!["holder-a".into(), "holder-b".into()],
        }
    }
    fn binding(c: &AuthorityDecisionConfigurationV1) -> AuthorityTransferBindingV1 {
        AuthorityTransferBindingV1 {
            request_scope: "internal-control".into(),
            request_id: "request-1".into(),
            configuration_fingerprint: c.fingerprint().unwrap(),
            proposer: "reference-proposer".into(),
            proposer_grant: "authority-transition-v1".into(),
            proposer_grant_version: 1,
            proposer_domain: "reference".into(),
            proposer_namespace: "internal-control".into(),
            resource_group: "group-v1".into(),
            configuration: "config-v1".into(),
            resource: "resource-1".into(),
            intended_holder: "holder-b".into(),
            expected_epoch: 0,
            expected_fence: Some(7),
            qualification: c.qualification.clone(),
            observer: "reference-observer-v1".into(),
            policy: "reference-authority-policy-v1".into(),
            derivation: "reference-derivation-v1".into(),
            eligible_candidates: vec!["holder-b".into()],
            recommendation: AdvisoryRecommendationV1::Ranked {
                strategy: "reference-strategy-v1".into(),
                version: 1,
                evaluation: "evaluation-1".into(),
                evidence_used: "evidence-1".into(),
                evaluated_at: EvaluationContext {
                    configuration_fingerprint: c.fingerprint().unwrap(),
                    epoch: 0,
                    fence: Some(7),
                },
                ranked: vec!["holder-b".into()],
            },
        }
    }
    #[test]
    fn new_request_predicates_agree_with_independent_oracle() {
        let c = config();
        let (reference, baseline) = oracle::fixture();
        let state = DecisionState {
            epoch: 0,
            fence: Some(7),
        };
        assert_eq!(
            c.eligible_candidates().unwrap(),
            oracle::qualify(&reference)
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>()
        );
        for case in [
            "valid",
            "stale-epoch",
            "stale-fence",
            "context",
            "scope",
            "proposer",
            "grant",
            "ineligible",
            "abstain",
            "out-of-set",
            "duplicate",
            "stale-advice",
            "wrong-reference",
        ] {
            let mut p = baseline.clone();
            let mut b = binding(&c);
            match case {
                "valid" => {}
                "stale-epoch" => {
                    p.epoch = 1;
                    b.expected_epoch = 1;
                }
                "stale-fence" => {
                    p.fence = None;
                    b.expected_fence = None;
                }
                "context" => {
                    p.context.configuration = 2;
                    b.configuration_fingerprint = [0; 32];
                }
                "scope" => {
                    p.context.scope = "outside";
                    b.request_scope = "outside".into();
                }
                "proposer" => {
                    p.context.proposer = "outsider";
                    b.proposer = "outsider".into();
                }
                "grant" => {
                    p.context.grant = 2;
                    b.proposer_grant_version = 2;
                }
                "ineligible" => {
                    p.holder = "holder-a";
                    b.intended_holder = "holder-a".into();
                }
                "abstain" => {
                    p.advice = Advice::Abstain;
                    b.recommendation = AdvisoryRecommendationV1::Abstain;
                }
                other => {
                    let AdvisoryRecommendationV1::Ranked {
                        ranked,
                        evaluated_at,
                        evidence_used,
                        ..
                    } = &mut b.recommendation
                    else {
                        unreachable!()
                    };
                    match other {
                        "out-of-set" => {
                            p.advice = Advice::Ranked(vec!["holder-a"]);
                            *ranked = vec!["holder-a".into()];
                        }
                        "duplicate" => {
                            p.advice = Advice::Ranked(vec!["holder-b", "holder-b"]);
                            ranked.push("holder-b".into());
                        }
                        "stale-advice" => {
                            p.advice = Advice::Stale;
                            evaluated_at.epoch = 1;
                        }
                        "wrong-reference" => {
                            p.advice = Advice::Failure;
                            *evidence_used = "wrong-reference".into();
                        }
                        _ => unreachable!(),
                    }
                }
            }
            let expected = oracle::admit_new(&reference, &p, state.epoch, state.fence);
            let actual = admit(&c, &b, &state);
            assert_eq!(actual.is_ok(), expected.is_ok(), "{case}");
            match expected {
                Err(oracle::Rejection::Unauthorized) => {
                    assert_eq!(actual, Err(DecisionError::Unauthorized))
                }
                Err(oracle::Rejection::Stale) => assert_eq!(actual, Err(DecisionError::Stale)),
                Err(oracle::Rejection::Ineligible) => {
                    assert_eq!(actual, Err(DecisionError::Ineligible))
                }
                Err(oracle::Rejection::NoRecommendation) => assert!(matches!(
                    actual,
                    Err(DecisionError::Malformed | DecisionError::NoRecommendation)
                )),
                _ => {}
            }
        }
    }

    #[test]
    fn configuration_and_encoding_bounds() {
        let c = config();
        let mut b = binding(&c);
        let (reference, _) = oracle::fixture();
        let mut scoped = reference.clone();
        scoped.evidence.scope = "other-scope";
        let mut wrong = c.clone();
        wrong.qualification.namespace = "other-scope".into();
        assert!(oracle::qualify(&scoped).is_err());
        assert_eq!(wrong.validate(), Err(DecisionError::QualificationMismatch));
        let mut same_name = c.clone();
        same_name.qualification.payload_digest[0] ^= 1;
        assert_ne!(same_name.fingerprint(), c.fingerprint());
        for holders in [
            vec![],
            vec!["a".into(), "a".into()],
            vec!["z".into(), "a".into()],
            vec!["a".into(); 9],
        ] {
            wrong.configured_candidates = holders.clone();
            assert_eq!(wrong.validate(), Err(DecisionError::Malformed));
            b.eligible_candidates = holders;
            assert_eq!(b.canonical_bytes(), Err(DecisionError::Malformed));
        }
        for id in [
            "".into(),
            "é".into(),
            "/leading".into(),
            "with space".into(),
            "a".repeat(129),
        ] {
            b.eligible_candidates = vec![id];
            assert_eq!(b.canonical_bytes(), Err(DecisionError::Malformed));
        }
        b = binding(&c);
        b.request_id = "a".repeat(128);
        assert!(b.canonical_bytes().unwrap().len() <= 8192);
        b.request_id.push('a');
        assert_eq!(b.canonical_bytes(), Err(DecisionError::Malformed));
    }

    pub(crate) fn independent_transfer_vector_fixture() -> AuthorityTransferBindingV1 {
        let mut b = binding(&config());
        b.configuration_fingerprint = [9; 32];
        b.recommendation = AdvisoryRecommendationV1::Abstain;
        b
    }

    #[test]
    fn canonical_binding_matches_independent_v1_vector() {
        let mut b = binding(&config());
        b.configuration_fingerprint = [9; 32];
        b.recommendation = AdvisoryRecommendationV1::Abstain;
        let vector = oracle::abstaining_binding_vector();
        assert_eq!(b.canonical_bytes().unwrap(), vector);
        assert!(b.matches_canonical_bytes(&vector));
        assert!(b.clone().matches_canonical_bytes(&vector));
        let mut bad_frame = vector.clone();
        bad_frame[3] = 0;
        let mut future = vector.clone();
        future[4 + "authority-transfer-binding-v1".len() - 1] = b'2';
        let mut trailing = vector.clone();
        trailing.push(0);
        for invalid in [
            bad_frame,
            future,
            trailing,
            vec![0; 8193],
            vector[..vector.len() - 1].to_vec(),
        ] {
            assert!(!b.matches_canonical_bytes(&invalid));
        }
        b.expected_fence = None;
        assert!(!b.matches_canonical_bytes(&vector));
    }

    #[test]
    fn candidate_set_has_one_canonical_order_but_advice_preserves_rank() {
        let mut b = binding(&config());
        b.eligible_candidates = (0..8).map(|i| format!("{i}{}", "a".repeat(127))).collect();
        let AdvisoryRecommendationV1::Ranked { ranked, .. } = &mut b.recommendation else {
            unreachable!()
        };
        *ranked = b.eligible_candidates.clone();
        let ranked_bytes = b.canonical_bytes().unwrap();
        assert!(ranked_bytes.len() < 8192);
        let AdvisoryRecommendationV1::Ranked { ranked, .. } = &mut b.recommendation else {
            unreachable!()
        };
        ranked.reverse();
        assert_ne!(b.canonical_bytes().unwrap(), ranked_bytes);
        b.eligible_candidates.reverse();
        assert_eq!(b.canonical_bytes(), Err(DecisionError::Malformed));
    }
}
