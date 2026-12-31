//! Trusted in-process host for the fixed D2 profile. See ADR-0014.
//! All inputs are operator configuration, never client-supplied authority.
use super::*;
#[cfg(feature = "authority-redb")]
mod observation;
use crate::authority_decision::ReferenceBootstrapV1;
use crate::consumer_protocol::DecisionGrantV1;
pub use crate::peer_lifecycle::ordered::ApplyResult as AdmissionResult;
use crate::{EvidenceRuntime, RedbV2Store};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::num::NonZeroU64;
use trincaro_state_kernel::{
    AuthenticatedEnvelope, PeerRef, Revision, SemanticFingerprint, SigningKeyGeneration,
};

/// Pins from the trusted configuration, independent of the submitted publication.
pub struct BootstrapPins {
    pub producer: PeerRef,
    pub key_generation: SigningKeyGeneration,
    pub trust_policy_version: u64,
    pub revision: Revision,
    pub semantic_fingerprint: SemanticFingerprint,
    pub payload_digest: [u8; 32],
    pub configured_candidates: Vec<String>,
    /// Expected DecisionGrantV1, not the policy being checked.
    pub proposer_json: Vec<u8>,
    pub lifecycle_domain: String,
    pub lifecycle_grant: String,
    pub lifecycle_version: u64,
    pub permissions: u16,
}

/// Cannot be deserialized or obtained from reopening another voter.
pub struct Foundation {
    boot: ValidatedDecisionBootstrap,
    registration: lifecycle::Registration,
}

fn invalid(reason: &str) -> AuthorityRuntimeError {
    AuthorityRuntimeError::IdentityConflict(reason.to_owned())
}

impl Foundation {
    pub fn qualify(
        evidence: &mut EvidenceRuntime<RedbV2Store>,
        pins: BootstrapPins,
        static_grant_json: &[u8],
        envelope: AuthenticatedEnvelope,
        payload: &[u8],
    ) -> Result<Self, AuthorityRuntimeError> {
        let grant: DecisionGrantV1 = serde_json::from_slice(static_grant_json)
            .map_err(|_| invalid("invalid static grant"))?;
        let mut policy = ConsumerAuthorizationPolicy::default();
        if !policy.configure_decision_grant(grant) {
            return Err(invalid("invalid decision authorization"));
        }
        let expected = ReferenceBootstrapV1 {
            producer: pins.producer,
            key_generation: pins.key_generation,
            trust_policy_version: pins.trust_policy_version,
            revision: pins.revision,
            semantic_fingerprint: pins.semantic_fingerprint,
            payload_digest: pins.payload_digest,
            proposer: serde_json::from_slice(&pins.proposer_json)
                .map_err(|_| invalid("invalid proposer pin"))?,
            configured_candidates: pins.configured_candidates,
        };
        let boot =
            ValidatedDecisionBootstrap::qualify(evidence, &policy, &expected, envelope, payload)
                .map_err(|_| invalid("decision bootstrap refused"))?;
        let registration = lifecycle::Registration::new(
            boot.record(),
            pins.lifecycle_domain,
            pins.lifecycle_grant,
            pins.lifecycle_version,
            pins.permissions,
        )
        .ok_or_else(|| invalid("invalid registration"))?;
        Ok(Self { boot, registration })
    }

    pub fn compatibility(&self) -> [u8; 32] {
        self.registration
            .peer_identity(self.boot.record().fingerprint())
    }

    /// Once per new group, in the exclusive registry working directory.
    /// The caller reserves a never-reused prefix before this call.
    #[cfg(feature = "authority-redb")]
    pub fn provision_registry(
        &self,
        prefix: NonZeroU64,
        descriptor: &[u8],
    ) -> Result<(), AuthorityRuntimeError> {
        provision_d2_registry(prefix.get(), &self.boot, &self.registration, descriptor)
    }
}

/// One local voter. Supply the entire consumer trust-root fingerprint inventory.
pub struct Voter {
    pub identity: RaftNodeIdentity,
    pub home: PathBuf,
    pub descriptor: Vec<u8>,
    pub root: CertificateDer<'static>,
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub consumer_roots: Vec<[u8; 32]>,
    pub policy_revision: NonZeroU64,
}

/// Backend choice for trusted host configuration, never a storage detector.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Backend {
    Json,
    Redb,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Profile {
    D1Only,
    D2,
}

impl Profile {
    pub fn fresh(self, requested: Option<Backend>) -> Result<Backend, AuthorityRuntimeError> {
        let backend = requested.unwrap_or(match self {
            Self::D1Only => Backend::Json,
            Self::D2 => Backend::Redb,
        });
        if backend == Backend::Redb {
            if self == Self::D1Only {
                return Err(invalid("redb requires D2"));
            }
            if !cfg!(feature = "authority-redb") {
                return Err(invalid("redb requires authority-redb feature"));
            }
        }
        Ok(backend)
    }
}

/// Storage-specific capabilities are not interchangeable. Only RedbHost
/// supports ADR-0015 consumer service and ADR-0016 observation.
pub enum Hosted {
    Json(JsonHost),
    #[cfg(feature = "authority-redb")]
    Redb(RedbHost),
}
pub struct Json;
pub type JsonHost = D2Host<Json>;
pub struct Redb;
#[cfg(feature = "authority-redb")]
pub type RedbHost = D2Host<Redb>;

pub struct D2Host<B> {
    marker: std::marker::PhantomData<B>,
    pub(crate) node: AuthorityNode,
    #[cfg(feature = "authority-redb")]
    pub(crate) consumer_roots: Vec<[u8; 32]>,
    #[cfg(feature = "authority-redb")]
    pub(crate) servicing: std::sync::atomic::AtomicBool,
    operator: d2_process::Operator,
    fresh: bool,
}

/// Compute the immutable group pin from independently provisioned static material.
pub fn descriptor_digest(descriptor: &[u8]) -> Result<[u8; 32], AuthorityRuntimeError> {
    peer_trust::PeerTrustV1::from_json(descriptor)
        .map(|p| p.d2_digest())
        .map_err(|_| invalid("invalid descriptor"))
}

trait Storage {
    const BACKEND: Backend;
}
impl Storage for Json {
    const BACKEND: Backend = Backend::Json;
}
#[cfg(feature = "authority-redb")]
impl Storage for Redb {
    const BACKEND: Backend = Backend::Redb;
}

impl Voter {
    /// Under exclusive custody of a positively identified fresh group.
    pub async fn create_d2(
        self,
        foundation: &Foundation,
        requested: Option<Backend>,
    ) -> Result<Hosted, AuthorityRuntimeError> {
        match Profile::D2.fresh(requested)? {
            Backend::Json => self.json(Some(foundation)).await,
            #[cfg(feature = "authority-redb")]
            Backend::Redb => self.create_redb(foundation).await.map(Hosted::Redb),
            #[cfg(not(feature = "authority-redb"))]
            Backend::Redb => Err(invalid("redb requires authority-redb feature")),
        }
    }

    /// The original backend is mandatory. Never try the other backend.
    pub async fn reopen_d2(self, backend: Backend) -> Result<Hosted, AuthorityRuntimeError> {
        match backend {
            Backend::Json => self.json(None).await,
            #[cfg(feature = "authority-redb")]
            Backend::Redb => self.reopen_redb().await.map(Hosted::Redb),
            #[cfg(not(feature = "authority-redb"))]
            Backend::Redb => Err(invalid("redb requires authority-redb feature")),
        }
    }

    async fn json(self, foundation: Option<&Foundation>) -> Result<Hosted, AuthorityRuntimeError> {
        // Existing JSON D2 ownership is a sibling lock. Require a fenced
        // parent throughout startup, including this mode check.
        if !self.home.is_absolute() || !self.home.parent().is_some_and(Path::is_dir) {
            return Err(invalid("expected absolute JSON path with existing parent"));
        }
        let temporary = self.home.with_extension("tmp");
        if temporary == self.home
            || !matches!(temporary.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(invalid("JSON temporary path not clear"));
        }
        match (foundation.is_some(), self.home.symlink_metadata()) {
            (true, Err(e)) if e.kind() == std::io::ErrorKind::NotFound => (),
            (false, Ok(meta)) if meta.is_file() => (),
            _ => return Err(invalid("JSON store conflicts with requested mode")),
        }
        self.start::<Json>(foundation).await.map(Hosted::Json)
    }

    #[cfg(feature = "authority-redb")]
    pub async fn create_redb(
        self,
        foundation: &Foundation,
    ) -> Result<RedbHost, AuthorityRuntimeError> {
        self.start::<Redb>(Some(foundation)).await
    }

    #[cfg(feature = "authority-redb")]
    pub async fn reopen_redb(self) -> Result<RedbHost, AuthorityRuntimeError> {
        self.start::<Redb>(None).await
    }

    async fn start<B: Storage>(
        self,
        foundation: Option<&Foundation>,
    ) -> Result<D2Host<B>, AuthorityRuntimeError> {
        let backend = match B::BACKEND {
            Backend::Json => "json",
            Backend::Redb => {
                let cwd = std::env::current_dir().map_err(AuthorityRuntimeError::Storage)?;
                if self.home.parent() != Some(cwd.as_path())
                    || self.home == cwd.join("sid-assignments")
                {
                    return Err(invalid("expected absolute sibling store path"));
                }
                if foundation.is_some() {
                    "experimental-redb-create"
                } else {
                    "experimental-redb-reopen"
                }
            }
        };
        #[cfg(feature = "authority-redb")]
        let consumer_roots = self.consumer_roots.clone();
        let provision = SecureProvision {
            backend: Some(backend.to_owned()),
            descriptor: self.descriptor,
            root: self.root,
            chain: self.chain,
            key: self.key,
            consumer_roots: self.consumer_roots,
        };
        let (node, operator) = AuthorityNode::start_d2(
            self.identity,
            self.home,
            foundation.map(|f| &f.boot),
            foundation.map(|f| &f.registration),
            provision,
            self.policy_revision,
        )
        .await?;
        Ok(D2Host {
            marker: std::marker::PhantomData,
            #[cfg(feature = "authority-redb")]
            consumer_roots,
            #[cfg(feature = "authority-redb")]
            servicing: std::sync::atomic::AtomicBool::new(false),
            node,
            operator,
            fresh: foundation.is_some(),
        })
    }
}

/// Non-serializable offer tied to its originating local host and typed witness.
pub struct Offer<'a, B = Redb> {
    host: &'a D2Host<B>,
    remote: Option<d2_process::DirectHello>,
    identity: (u64, u64, [u8; 16]),
}

impl<B> Offer<'_, B> {
    /// Registered voter, expected generation and exact boot nonce.
    pub fn identity(&self) -> (u64, u64, [u8; 16]) {
        self.identity
    }

    /// Only after independent operator approval of this exact offer and custody.
    /// Supply an empty record; retain it across cancellation. A refusal before
    /// staging leaves it empty. Once staged, even a lost reply requires status.
    pub async fn approve(self, record: &mut Option<AdmissionRecord>) -> Option<AdmissionResult> {
        if record.is_some() {
            return None;
        }
        let node = &self.host.node;
        let runtime = node.d2.as_ref()?;
        let _slot = runtime.command_permit.try_acquire().ok()?;
        if node.store.is_quarantined() || !node.store.owned() {
            return None;
        }
        let approved = runtime.process.approve(&self.host.operator, self.remote)?;
        let saved = record.insert(AdmissionRecord {
            selector: approved.command().clone(),
            history: None,
        });
        let outcome = node.d2_submit(&approved).await?;
        saved.history = d2::CommittedApproval::from_ordered_application(&approved, outcome);
        Some(outcome)
    }
}

/// Selector and optional original applied proof; neither can authorize replay.
pub struct AdmissionRecord {
    selector: d2::Command,
    history: Option<d2::CommittedApproval>,
}

pub use crate::peer_lifecycle::ordered::ReadResult as AdmissionStatus;

impl<B> D2Host<B> {
    /// Designated initializer only. No formation on ordinary reopen.
    pub async fn initialize_group(&mut self) -> Result<(), AuthorityRuntimeError> {
        if !self.fresh {
            return Err(invalid("not a fresh voter"));
        }
        self.fresh = false;
        self.node.initialize_secure().await
    }

    /// Operator obtains this on the current leader before binding a candidate.
    pub async fn generation(&self, voter: u64) -> Option<u64> {
        self.node.d2_generation(&self.operator, voter).await
    }

    pub fn bind_candidate(&self, expected: u64) -> bool {
        self.node.d2_bind_offer(&self.operator, expected)
    }

    pub async fn offer(&mut self, voter: u64) -> Option<Offer<'_, B>> {
        let expected = self.generation(voter).await?;
        let (remote, identity) = if voter == self.node.identity.raft_node_id {
            if !self.bind_candidate(expected) {
                return None;
            }
            (None, self.node.d2.as_ref()?.process.bound_identity()?)
        } else {
            let hello = self.node.d2_remote_hello(voter).await?;
            let identity = hello.offer_identity();
            (Some(hello), identity)
        };
        if (identity.0, identity.1) != (voter, expected) {
            return None;
        }
        Some(Offer {
            host: self,
            remote,
            identity,
        })
    }

    /// Barrier-backed exact status. No inferred success from a generation.
    pub async fn reconcile(&self, record: &AdmissionRecord) -> AdmissionStatus {
        self.node
            .d2_reconcile(&self.operator, &record.selector, record.history.as_ref())
            .await
    }

    /// Local participation observation, not an authoritative read.
    pub fn active(&self) -> bool {
        self.node.d2_active()
    }

    pub async fn shutdown(self) {
        self.node.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_policy() {
        for p in [Profile::D1Only, Profile::D2] {
            assert_eq!(p.fresh(Some(Backend::Json)).unwrap(), Backend::Json);
        }
        assert_eq!(Profile::D1Only.fresh(None).unwrap(), Backend::Json);
        assert!(Profile::D1Only.fresh(Some(Backend::Redb)).is_err());
        for selection in [None, Some(Backend::Redb)] {
            let r = Profile::D2.fresh(selection);
            if cfg!(feature = "authority-redb") {
                assert_eq!(r.unwrap(), Backend::Redb);
            } else {
                assert!(r.is_err());
            }
        }
    }
}
