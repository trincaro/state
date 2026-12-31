//! R4I-C2a gRPC/mTLS adapter for the narrow C1 consumer surface.
//!
//! This module owns neither Evidence authentication nor consumer authorization:
//! it extracts a caller only from an already verified TLS peer certificate and
//! delegates each operation to `ConsumerDispatcher`.

use crate::consumer_protocol::{
    AttemptGuardedEffectRequest as LocalAttemptGuardedEffectRequest, CONSUMER_PROTOCOL_V1,
    ConsumerDispatcher, ConsumerOperation, ConsumerProtocolError, ConsumerProtocolVersion,
    ConsumerRequest, ConsumerResponse, ConsumerScope,
    PrepareEffectAttemptRequest as LocalPrepareEffectAttemptRequest,
    ReconcileDurableEffectOutcomeRequest, TrustedCallerContext,
};
use crate::durable_effect::{
    DurableEffectReceipt as LocalDurableEffectReceipt, DurableGuardedCommitOutcome,
    DurableOutcomeReconciliation, DurableReconciliationReference as LocalReconciliationReference,
    ReceiptGuardContext,
};
use crate::guarded_effect::{
    AuthorityEvidence, AuthorityGeneration, AuthorityHolderId, ConsumerDefinedGuardContext,
    EffectAttemptId, FenceEvidence, FenceToken, GuardEvidence, LeaseContext, RequestIdentity,
};
use crate::{GranularEvidenceDurableStore, PublishStatus};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinError;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use trincaro_state_kernel::{
    AuthenticatedEnvelope, CandidateBinding, CandidateDerivationInput, CandidateId,
    EffectOperation, EffectPreparationContext, EvidenceReference as KernelEvidenceReference,
    NodeIdentity, NodeIncarnation, ObserverContext, PeerRef, ProjectionCompleteness,
    ProjectionReference, Revision, SemanticFingerprint, SigningKeyGeneration, StreamId,
    VersionedIdentity,
};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

#[allow(clippy::result_large_err)]
pub mod proto {
    tonic::include_proto!("trincaro.state.consumer.v1");
}

use proto::consumer_service_server::{ConsumerService, ConsumerServiceServer};
#[cfg(feature = "authority-redb")]
pub mod d1f;

use proto::{
    AttemptGuardedEffectRequest as WireAttemptGuardedEffectRequest, AttemptGuardedEffectResponse,
    CandidateBinding as WireCandidateBinding,
    CandidateDerivationInput as WireCandidateDerivationInput, ConsumerScope as WireConsumerScope,
    DurableEffectReceipt as WireDurableEffectReceipt,
    DurableReconciliationReference as WireReconciliationReference, EffectOutcomeKind,
    EffectPreparationContext as WireEffectPreparationContext, EvidenceEnvelope, EvidenceReference,
    GuardEvidence as WireGuardEvidence, GuardKind,
    PrepareEffectAttemptRequest as WirePrepareEffectAttemptRequest, PrepareEffectAttemptResponse,
    PreparedAttemptReference, ProjectionCompleteness as WireProjectionCompleteness, ProjectionKind,
    PublicationStatus, PublishEvidenceRequest, PublishEvidenceResponse,
    QueryObserverProjectionRequest, QueryObserverProjectionResponse,
    ReconcileEffectOutcomeRequest as WireReconcileEffectOutcomeRequest,
    ReconcileEffectOutcomeResponse, VersionedIdentity as WireVersionedIdentity,
};

/// Server-only TLS material. The caller does not supply any of these values.
#[derive(Clone)]
pub struct MtlsServerConfig {
    identity: Identity,
    client_ca: Certificate,
}

impl MtlsServerConfig {
    pub fn from_pem(
        server_certificate_pem: impl AsRef<[u8]>,
        server_private_key_pem: impl AsRef<[u8]>,
        trusted_client_ca_pem: impl AsRef<[u8]>,
    ) -> Self {
        Self {
            identity: Identity::from_pem(server_certificate_pem, server_private_key_pem),
            client_ca: Certificate::from_pem(trusted_client_ca_pem),
        }
    }

    fn tls_config(&self) -> ServerTlsConfig {
        ServerTlsConfig::new()
            .identity(self.identity.clone())
            .client_ca_root(self.client_ca.clone())
    }
}

/// Exact DNS-SAN identity mappings. CN fallback and wildcard matching are
/// intentionally unavailable.  Rustls validates the chain, validity period,
/// and client-auth suitability before a request reaches this map.
#[derive(Clone, Debug, Default)]
pub struct CertificatePrincipalMap {
    dns_san_to_principal: BTreeMap<String, crate::consumer_protocol::ConsumerIdentity>,
}

impl CertificatePrincipalMap {
    pub fn bind_dns_san(
        &mut self,
        dns_san: String,
        principal: crate::consumer_protocol::ConsumerIdentity,
    ) -> bool {
        if dns_san.is_empty()
            || principal.0.is_empty()
            || dns_san.contains('*')
            || self.dns_san_to_principal.contains_key(&dns_san)
        {
            return false;
        }
        self.dns_san_to_principal.insert(dns_san, principal);
        true
    }

    fn caller_from_verified_certificate(&self, der: &[u8]) -> Option<TrustedCallerContext> {
        let (_, certificate) = x509_parser::certificate::X509Certificate::from_der(der).ok()?;
        let san = certificate.subject_alternative_name().ok().flatten()?;
        let mut matched = None;
        for name in &san.value.general_names {
            let GeneralName::DNSName(value) = name else {
                continue;
            };
            let Some(principal) = self.dns_san_to_principal.get::<str>(value) else {
                continue;
            };
            if matched.replace(principal.clone()).is_some() {
                // A certificate carrying multiple mapped identities is
                // ambiguous and therefore denied rather than privileged.
                return None;
            }
        }
        TrustedCallerContext::from_verified_transport(matched?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrpcTransportLimits {
    pub max_decoding_message_bytes: usize,
    pub max_encoding_message_bytes: usize,
}

impl Default for GrpcTransportLimits {
    fn default() -> Self {
        Self {
            max_decoding_message_bytes: 64 * 1024,
            max_encoding_message_bytes: 64 * 1024,
        }
    }
}

/// Bounds the lifetime and owned blocking execution used by the transport
/// adapter. This is not an authority, lease, Evidence-freshness, or sink
/// deadline; it only limits how long this RPC adapter waits for a result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcLifecycleLimits {
    /// The largest client-supplied gRPC deadline accepted by this server.
    pub max_deadline: Duration,
    /// A bounded, server-owned set of synchronous State operations. A task
    /// admitted here remains owned by the server if its RPC future is dropped.
    pub max_in_flight_operations: usize,
}

/// Bounded, transport-local admission controls.  The global active limit is
/// the existing [`RpcLifecycleLimits::max_in_flight_operations`]; it is not
/// duplicated here.  Every other value is independent bounded bookkeeping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcAdmissionLimits {
    pub max_active_per_principal: usize,
    pub max_waiting_global: usize,
    pub max_waiting_per_principal: usize,
    pub max_tracked_principals: usize,
    pub global_refill_per_second: u64,
    pub global_burst: u64,
    pub principal_refill_per_second: u64,
    pub principal_burst: u64,
}

impl Default for RpcAdmissionLimits {
    fn default() -> Self {
        Self {
            max_active_per_principal: 8,
            max_waiting_global: 64,
            max_waiting_per_principal: 16,
            max_tracked_principals: 64,
            global_refill_per_second: 64,
            global_burst: 32,
            principal_refill_per_second: 16,
            principal_burst: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcAdmissionConfigError {
    ZeroBound,
    PerPrincipalActiveExceedsGlobal,
    PerPrincipalWaitingExceedsGlobal,
    TrackedPrincipalsTooSmall,
}

impl std::fmt::Display for RpcAdmissionConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroBound => formatter.write_str("RPC admission limits cannot be zero"),
            Self::PerPrincipalActiveExceedsGlobal => {
                formatter.write_str("per-principal active limit exceeds global execution limit")
            }
            Self::PerPrincipalWaitingExceedsGlobal => {
                formatter.write_str("per-principal waiting limit exceeds global waiting limit")
            }
            Self::TrackedPrincipalsTooSmall => {
                formatter.write_str("tracked principal limit must cover one waiting principal")
            }
        }
    }
}

impl std::error::Error for RpcAdmissionConfigError {}

/// Bounded, cardinality-free operational counters.  They deliberately do not
/// expose principal names, credentials, request identifiers, or receipts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RpcAdmissionDiagnostics {
    pub admitted: u64,
    pub rejected_queue_full: u64,
    pub rejected_principal_queue_full: u64,
    pub rejected_tracked_principals_full: u64,
    pub cancelled_before_admission: u64,
    pub deadline_before_admission: u64,
    pub completed: u64,
    pub peak_active: usize,
    pub peak_waiting: usize,
    pub active: usize,
    pub waiting: usize,
    pub total_admission_wait: Duration,
    pub max_admission_wait: Duration,
}

#[derive(Debug)]
struct TokenBucket {
    tokens: u64,
    last_refill: Instant,
}

impl TokenBucket {
    fn full(capacity: u64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: Instant, rate: u64, capacity: u64) {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let added = elapsed
            .as_nanos()
            .saturating_mul(u128::from(rate))
            .checked_div(1_000_000_000)
            .unwrap_or(0);
        let added = u64::try_from(added).unwrap_or(u64::MAX);
        if added > 0 {
            self.tokens = self.tokens.saturating_add(added).min(capacity);
            self.last_refill = now;
        }
    }

    fn wait_for_token(&self, now: Instant, rate: u64) -> Duration {
        if self.tokens > 0 {
            return Duration::ZERO;
        }
        let nanos_per_token = 1_000_000_000_u128.div_ceil(u128::from(rate));
        let elapsed = now.saturating_duration_since(self.last_refill).as_nanos();
        let remaining = nanos_per_token.saturating_sub(elapsed);
        Duration::from_nanos(u64::try_from(remaining).unwrap_or(u64::MAX))
    }
}

#[derive(Debug)]
struct PrincipalAdmissionState {
    active: usize,
    waiting: usize,
    bucket: TokenBucket,
}

#[derive(Debug)]
struct WaitingAdmission {
    id: u64,
    principal: crate::consumer_protocol::ConsumerIdentity,
    queued_at: Instant,
}

#[derive(Debug)]
struct AdmissionState {
    active: usize,
    next_id: u64,
    waiting: VecDeque<WaitingAdmission>,
    principals: BTreeMap<crate::consumer_protocol::ConsumerIdentity, PrincipalAdmissionState>,
    global_bucket: TokenBucket,
    last_granted: Option<crate::consumer_protocol::ConsumerIdentity>,
    diagnostics: RpcAdmissionDiagnostics,
}

#[derive(Debug)]
struct AdmissionController {
    global_active_limit: usize,
    limits: RpcAdmissionLimits,
    state: Mutex<AdmissionState>,
    changed: Notify,
}

#[derive(Debug)]
struct AdmissionPermit {
    controller: Arc<AdmissionController>,
    principal: crate::consumer_protocol::ConsumerIdentity,
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        self.controller.release(&self.principal);
    }
}

struct AdmissionWaiter {
    controller: Arc<AdmissionController>,
    id: Option<u64>,
}

#[derive(Debug, Default)]
struct SupervisorState {
    closing: bool,
    running: usize,
}

/// Owns admitted blocking work independently from an individual RPC response.
/// Shutdown stops new supervision registrations and drains every already
/// admitted task before releasing the service's dispatcher/database handles.
#[derive(Debug, Default)]
struct RpcExecutionSupervisor {
    state: Mutex<SupervisorState>,
    changed: Notify,
}

impl RpcExecutionSupervisor {
    #[allow(clippy::result_large_err)]
    fn register(&self) -> Result<(), Status> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Status::internal("RPC execution supervisor is unavailable"))?;
        if state.closing {
            return Err(Status::unavailable("RPC server is draining"));
        }
        state.running = state.running.checked_add(1).ok_or_else(|| {
            Status::resource_exhausted("bounded RPC execution supervision is exhausted")
        })?;
        Ok(())
    }

    fn complete(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.running = state.running.saturating_sub(1);
        }
        self.changed.notify_waiters();
    }

    async fn close_and_drain(&self) {
        loop {
            let changed = self.changed.notified();
            let drained = match self.state.lock() {
                Ok(mut state) => {
                    state.closing = true;
                    state.running == 0
                }
                Err(_) => true,
            };
            if drained {
                return;
            }
            changed.await;
        }
    }
}

impl AdmissionWaiter {
    #[allow(clippy::result_large_err)]
    fn new(
        controller: Arc<AdmissionController>,
        principal: crate::consumer_protocol::ConsumerIdentity,
    ) -> Result<Self, Status> {
        let id = controller.enqueue(principal)?;
        Ok(Self {
            controller,
            id: Some(id),
        })
    }

    fn disarm(&mut self) {
        self.id = None;
    }

    fn deadline_expired(&mut self) {
        if let Some(id) = self.id.take() {
            self.controller.remove_waiter(id, true);
        }
    }
}

impl Drop for AdmissionWaiter {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.controller.remove_waiter(id, false);
        }
    }
}

impl AdmissionController {
    fn new(
        global_active_limit: usize,
        limits: RpcAdmissionLimits,
    ) -> Result<Arc<Self>, RpcAdmissionConfigError> {
        if global_active_limit == 0
            || limits.max_active_per_principal == 0
            || limits.max_waiting_global == 0
            || limits.max_waiting_per_principal == 0
            || limits.max_tracked_principals == 0
            || limits.global_refill_per_second == 0
            || limits.global_burst == 0
            || limits.principal_refill_per_second == 0
            || limits.principal_burst == 0
        {
            return Err(RpcAdmissionConfigError::ZeroBound);
        }
        if limits.max_active_per_principal > global_active_limit {
            return Err(RpcAdmissionConfigError::PerPrincipalActiveExceedsGlobal);
        }
        if limits.max_waiting_per_principal > limits.max_waiting_global {
            return Err(RpcAdmissionConfigError::PerPrincipalWaitingExceedsGlobal);
        }
        if limits.max_tracked_principals < 1 {
            return Err(RpcAdmissionConfigError::TrackedPrincipalsTooSmall);
        }
        let now = Instant::now();
        Ok(Arc::new(Self {
            global_active_limit,
            limits,
            state: Mutex::new(AdmissionState {
                active: 0,
                next_id: 0,
                waiting: VecDeque::new(),
                principals: BTreeMap::new(),
                global_bucket: TokenBucket::full(limits.global_burst, now),
                last_granted: None,
                diagnostics: RpcAdmissionDiagnostics::default(),
            }),
            changed: Notify::new(),
        }))
    }

    fn diagnostics(&self) -> RpcAdmissionDiagnostics {
        self.state
            .lock()
            .map(|state| state.diagnostics)
            .unwrap_or_default()
    }

    #[allow(clippy::result_large_err)]
    fn enqueue(
        &self,
        principal: crate::consumer_protocol::ConsumerIdentity,
    ) -> Result<u64, Status> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Status::internal("RPC admission controller is unavailable"))?;
        if state.waiting.len() >= self.limits.max_waiting_global {
            state.diagnostics.rejected_queue_full =
                state.diagnostics.rejected_queue_full.saturating_add(1);
            return Err(Status::resource_exhausted(
                "bounded RPC admission queue is full",
            ));
        }
        if !state.principals.contains_key(&principal)
            && state.principals.len() >= self.limits.max_tracked_principals
        {
            state.diagnostics.rejected_tracked_principals_full = state
                .diagnostics
                .rejected_tracked_principals_full
                .saturating_add(1);
            return Err(Status::resource_exhausted(
                "bounded RPC principal accounting is full",
            ));
        }
        let now = Instant::now();
        if state
            .principals
            .get(&principal)
            .is_some_and(|entry| entry.waiting >= self.limits.max_waiting_per_principal)
        {
            state.diagnostics.rejected_principal_queue_full = state
                .diagnostics
                .rejected_principal_queue_full
                .saturating_add(1);
            return Err(Status::resource_exhausted(
                "per-principal RPC admission queue is full",
            ));
        }
        state.next_id = state
            .next_id
            .checked_add(1)
            .ok_or_else(|| Status::resource_exhausted("RPC admission ticket space is exhausted"))?;
        let id = state.next_id;
        let entry = state
            .principals
            .entry(principal.clone())
            .or_insert_with(|| PrincipalAdmissionState {
                active: 0,
                waiting: 0,
                bucket: TokenBucket::full(self.limits.principal_burst, now),
            });
        entry.waiting += 1;
        state.waiting.push_back(WaitingAdmission {
            id,
            principal,
            queued_at: now,
        });
        state.diagnostics.waiting = state.waiting.len();
        state.diagnostics.peak_waiting = state.diagnostics.peak_waiting.max(state.waiting.len());
        drop(state);
        self.changed.notify_waiters();
        Ok(id)
    }

    fn remove_waiter(&self, id: u64, deadline: bool) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(index) = state.waiting.iter().position(|waiting| waiting.id == id) else {
            return;
        };
        let waiting = state.waiting.remove(index).expect("waiting index exists");
        if let Some(principal) = state.principals.get_mut(&waiting.principal) {
            principal.waiting = principal.waiting.saturating_sub(1);
        }
        if deadline {
            state.diagnostics.deadline_before_admission = state
                .diagnostics
                .deadline_before_admission
                .saturating_add(1);
        } else {
            state.diagnostics.cancelled_before_admission = state
                .diagnostics
                .cancelled_before_admission
                .saturating_add(1);
        }
        Self::prune_principal(&mut state, &waiting.principal);
        state.diagnostics.waiting = state.waiting.len();
        drop(state);
        self.changed.notify_waiters();
    }

    fn prune_principal(
        state: &mut AdmissionState,
        principal: &crate::consumer_protocol::ConsumerIdentity,
    ) {
        if state
            .principals
            .get(principal)
            .is_some_and(|entry| entry.active == 0 && entry.waiting == 0)
        {
            state.principals.remove(principal);
        }
    }

    fn release(&self, principal: &crate::consumer_protocol::ConsumerIdentity) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.active = state.active.saturating_sub(1);
        if let Some(entry) = state.principals.get_mut(principal) {
            entry.active = entry.active.saturating_sub(1);
        }
        Self::prune_principal(&mut state, principal);
        state.diagnostics.active = state.active;
        state.diagnostics.completed = state.diagnostics.completed.saturating_add(1);
        drop(state);
        self.changed.notify_waiters();
    }

    fn selected_ticket(
        state: &mut AdmissionState,
        limits: RpcAdmissionLimits,
        global_active_limit: usize,
        now: Instant,
    ) -> Option<usize> {
        if state.active >= global_active_limit {
            return None;
        }
        state
            .global_bucket
            .refill(now, limits.global_refill_per_second, limits.global_burst);
        if state.global_bucket.tokens == 0 {
            return None;
        }
        let eligible = |principal_identity: &crate::consumer_protocol::ConsumerIdentity,
                        state: &mut AdmissionState| {
            let principal = state.principals.get_mut(principal_identity)?;
            principal.bucket.refill(
                now,
                limits.principal_refill_per_second,
                limits.principal_burst,
            );
            (principal.active < limits.max_active_per_principal && principal.bucket.tokens > 0)
                .then_some(())
        };
        // Prefer a different eligible principal from the last one. This is
        // bounded round-robin, not a latency guarantee for unbounded work.
        if let Some(last) = state.last_granted.clone() {
            for index in 0..state.waiting.len() {
                let principal = state.waiting[index].principal.clone();
                if principal != last && eligible(&principal, state).is_some() {
                    return Some(index);
                }
            }
        }
        for index in 0..state.waiting.len() {
            let principal = state.waiting[index].principal.clone();
            if eligible(&principal, state).is_some() {
                return Some(index);
            }
        }
        None
    }

    #[allow(clippy::result_large_err)]
    fn try_admit(self: &Arc<Self>, id: u64) -> Result<Option<AdmissionPermit>, Status> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Status::internal("RPC admission controller is unavailable"))?;
        let now = Instant::now();
        let Some(index) =
            Self::selected_ticket(&mut state, self.limits, self.global_active_limit, now)
        else {
            return Ok(None);
        };
        if state.waiting[index].id != id {
            return Ok(None);
        }
        let waiting = state
            .waiting
            .remove(index)
            .expect("selected waiting ticket exists");
        let principal = state
            .principals
            .get_mut(&waiting.principal)
            .expect("selected principal exists");
        principal.waiting = principal.waiting.saturating_sub(1);
        principal.active += 1;
        principal.bucket.tokens = principal.bucket.tokens.saturating_sub(1);
        state.global_bucket.tokens = state.global_bucket.tokens.saturating_sub(1);
        state.active += 1;
        state.last_granted = Some(waiting.principal.clone());
        state.diagnostics.admitted = state.diagnostics.admitted.saturating_add(1);
        state.diagnostics.active = state.active;
        state.diagnostics.waiting = state.waiting.len();
        state.diagnostics.peak_active = state.diagnostics.peak_active.max(state.active);
        let wait = now.saturating_duration_since(waiting.queued_at);
        state.diagnostics.total_admission_wait =
            state.diagnostics.total_admission_wait.saturating_add(wait);
        state.diagnostics.max_admission_wait = state.diagnostics.max_admission_wait.max(wait);
        Ok(Some(AdmissionPermit {
            controller: self.clone(),
            principal: waiting.principal,
        }))
    }

    fn next_wakeup(&self, principal: &crate::consumer_protocol::ConsumerIdentity) -> Duration {
        let Ok(mut state) = self.state.lock() else {
            return Duration::from_millis(1);
        };
        let now = Instant::now();
        state.global_bucket.refill(
            now,
            self.limits.global_refill_per_second,
            self.limits.global_burst,
        );
        let global = state
            .global_bucket
            .wait_for_token(now, self.limits.global_refill_per_second);
        let principal_wait = state
            .principals
            .get_mut(principal)
            .map(|entry| {
                entry.bucket.refill(
                    now,
                    self.limits.principal_refill_per_second,
                    self.limits.principal_burst,
                );
                entry
                    .bucket
                    .wait_for_token(now, self.limits.principal_refill_per_second)
            })
            .unwrap_or(Duration::ZERO);
        let wait = global.max(principal_wait);
        if wait.is_zero() {
            // Capacity release and queue changes notify waiters; this fallback
            // bounds recovery if such a notification is lost.
            Duration::from_millis(100)
        } else {
            wait
        }
    }

    #[allow(clippy::result_large_err)]
    async fn acquire(
        self: &Arc<Self>,
        principal: crate::consumer_protocol::ConsumerIdentity,
        deadline: Instant,
    ) -> Result<AdmissionPermit, Status> {
        let mut waiter = AdmissionWaiter::new(self.clone(), principal.clone())?;
        loop {
            if Instant::now() >= deadline {
                waiter.deadline_expired();
                return Err(Status::deadline_exceeded(
                    "RPC deadline expired before admission",
                ));
            }
            if let Some(permit) = self.try_admit(waiter.id.expect("armed admission waiter"))? {
                waiter.disarm();
                return Ok(permit);
            }
            let now = Instant::now();
            if now >= deadline {
                waiter.deadline_expired();
                return Err(Status::deadline_exceeded(
                    "RPC deadline expired before admission",
                ));
            }
            let wake_after = self
                .next_wakeup(&principal)
                .min(deadline.duration_since(now));
            let notified = self.changed.notified();
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(wake_after) => {}
            }
        }
    }
}

impl Default for RpcLifecycleLimits {
    fn default() -> Self {
        Self {
            max_deadline: Duration::from_secs(10),
            max_in_flight_operations: 32,
        }
    }
}

/// Ephemeral transport lifecycle stages. They are intentionally not
/// persisted: only the durable request ledger and receipt establish whether an
/// Effect committed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RpcLifecycleStage {
    Received,
    AuthenticatedAuthorized,
    StructurallyValidated,
    WaitingForAdmission,
    Admitted,
    Executing,
    DurableCommitInProgress,
    DefinitiveRejection,
    ConfirmedDurableCommit,
    AmbiguousOutcome,
    ResponseDeliveredOrLost,
}

/// Test-only asynchronous admission pause. Dropping a request while it is
/// waiting here proves that it has not yet entered the owned blocking domain.
#[cfg(test)]
struct PreAdmissionGate {
    entered: tokio::sync::Notify,
    released: tokio::sync::Notify,
    deadline_after_entry: Option<Duration>,
}

#[cfg(test)]
impl PreAdmissionGate {
    fn new() -> Self {
        Self {
            entered: tokio::sync::Notify::new(),
            released: tokio::sync::Notify::new(),
            deadline_after_entry: None,
        }
    }

    fn with_deadline_after_entry(duration: Duration) -> Self {
        Self {
            deadline_after_entry: Some(duration),
            ..Self::new()
        }
    }

    async fn wait(&self) {
        self.entered.notify_one();
        self.released.notified().await;
    }

    async fn wait_until_entered(&self) {
        self.entered.notified().await;
    }

    fn release(&self) {
        self.released.notify_waiters();
    }
}

/// A cloneable service wrapper with a single bounded dispatcher critical
/// section. C2a exposes only C1's publish and projection operations.
pub struct GrpcConsumerService<S: GranularEvidenceDurableStore + Send> {
    dispatcher: Arc<Mutex<ConsumerDispatcher<S>>>,
    principals: CertificatePrincipalMap,
    tls: MtlsServerConfig,
    limits: GrpcTransportLimits,
    lifecycle_limits: RpcLifecycleLimits,
    admission_limits: RpcAdmissionLimits,
    admission: Arc<AdmissionController>,
    supervisor: Arc<RpcExecutionSupervisor>,
    #[cfg(test)]
    pre_admission_gate: Option<Arc<PreAdmissionGate>>,
}

impl<S: GranularEvidenceDurableStore + Send> Clone for GrpcConsumerService<S> {
    fn clone(&self) -> Self {
        Self {
            dispatcher: self.dispatcher.clone(),
            principals: self.principals.clone(),
            tls: self.tls.clone(),
            limits: self.limits,
            lifecycle_limits: self.lifecycle_limits,
            admission_limits: self.admission_limits,
            admission: self.admission.clone(),
            supervisor: self.supervisor.clone(),
            #[cfg(test)]
            pre_admission_gate: self.pre_admission_gate.clone(),
        }
    }
}

impl<S: GranularEvidenceDurableStore + Send + 'static> GrpcConsumerService<S> {
    pub fn new(
        dispatcher: ConsumerDispatcher<S>,
        tls: MtlsServerConfig,
        principals: CertificatePrincipalMap,
        limits: GrpcTransportLimits,
    ) -> Self {
        let lifecycle_limits = RpcLifecycleLimits::default();
        let admission_limits = RpcAdmissionLimits::default();
        Self {
            dispatcher: Arc::new(Mutex::new(dispatcher)),
            principals,
            tls,
            limits,
            lifecycle_limits,
            admission_limits,
            admission: AdmissionController::new(
                lifecycle_limits.max_in_flight_operations,
                admission_limits,
            )
            .expect("default RPC admission limits are valid"),
            supervisor: Arc::new(RpcExecutionSupervisor::default()),
            #[cfg(test)]
            pre_admission_gate: None,
        }
    }

    /// Selects explicit bounded transport lifecycle limits. A zero-sized
    /// execution domain is invalid because no request could ever be admitted.
    pub fn with_lifecycle_limits(mut self, limits: RpcLifecycleLimits) -> Self {
        assert!(
            !limits.max_deadline.is_zero() && limits.max_in_flight_operations > 0,
            "RPC lifecycle limits must admit bounded execution"
        );
        self.admission =
            AdmissionController::new(limits.max_in_flight_operations, self.admission_limits)
                .expect("existing RPC admission limits remain valid");
        self.lifecycle_limits = limits;
        self
    }

    /// Configures the bounded per-principal queues and token buckets. The
    /// existing lifecycle execution limit remains the sole global active-work
    /// bound, avoiding a second counter for the same capacity.
    pub fn try_with_admission_limits(
        mut self,
        limits: RpcAdmissionLimits,
    ) -> Result<Self, RpcAdmissionConfigError> {
        self.admission =
            AdmissionController::new(self.lifecycle_limits.max_in_flight_operations, limits)?;
        self.admission_limits = limits;
        Ok(self)
    }

    pub fn admission_diagnostics(&self) -> RpcAdmissionDiagnostics {
        self.admission.diagnostics()
    }

    #[cfg(test)]
    fn with_pre_admission_gate(mut self, gate: Arc<PreAdmissionGate>) -> Self {
        self.pre_admission_gate = Some(gate);
        self
    }

    /// Starts only an mTLS listener. There is intentionally no plaintext
    /// production `serve` alternative.
    pub async fn bind_and_serve_with_shutdown<F>(
        self,
        listen_address: SocketAddr,
        shutdown: F,
    ) -> Result<(), std::io::Error>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind(listen_address).await?;
        self.serve_with_shutdown(listener, shutdown)
            .await
            .map_err(std::io::Error::other)
    }

    /// Starts only an mTLS listener. There is intentionally no plaintext
    /// production `serve` alternative.
    pub async fn serve_with_shutdown<F>(
        self,
        listener: TcpListener,
        shutdown: F,
    ) -> Result<(), tonic::transport::Error>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let limits = self.limits;
        let tls = self.tls.tls_config();
        let supervisor = self.supervisor.clone();
        let service = ConsumerServiceServer::new(self)
            .max_decoding_message_size(limits.max_decoding_message_bytes)
            .max_encoding_message_size(limits.max_encoding_message_bytes);
        Server::builder()
            .tls_config(tls)?
            .add_service(service)
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                shutdown.await;
                supervisor.close_and_drain().await;
            })
            .await
    }

    #[allow(clippy::result_large_err)]
    fn caller<T>(&self, request: &Request<T>) -> Result<TrustedCallerContext, Status> {
        let info = request
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .ok_or_else(|| Status::unauthenticated("mandatory mutual TLS is missing"))?;
        let certificates = info
            .peer_certs()
            .ok_or_else(|| Status::unauthenticated("client certificate is missing"))?;
        let certificate = certificates
            .first()
            .ok_or_else(|| Status::unauthenticated("client certificate is missing"))?;
        self.principals
            .caller_from_verified_certificate(certificate.as_ref())
            .ok_or_else(|| Status::permission_denied("verified client certificate is unmapped"))
    }

    #[allow(clippy::result_large_err)]
    fn execution_budget<T>(&self, request: &Request<T>) -> Result<Duration, Status> {
        let requested = request
            .metadata()
            .get("grpc-timeout")
            .map(|value| parse_grpc_timeout(value.as_encoded_bytes()))
            .transpose()?
            .unwrap_or(self.lifecycle_limits.max_deadline);
        if requested > self.lifecycle_limits.max_deadline {
            return Err(Status::resource_exhausted(
                "RPC deadline exceeds the configured maximum budget",
            ));
        }
        if requested.is_zero() {
            return Err(Status::deadline_exceeded("RPC deadline already expired"));
        }
        Ok(requested)
    }

    /// Admits synchronous semantic work into a bounded, server-owned blocking
    /// domain. Once the task has been spawned, dropping the RPC future only
    /// drops the caller's observation; it neither cancels nor rolls back an
    /// in-flight durable sink operation.
    #[allow(clippy::result_large_err)]
    async fn dispatch_with_lifecycle(
        &self,
        caller: TrustedCallerContext,
        request: ConsumerRequest,
        budget: Duration,
        protected_effect: bool,
    ) -> Result<ConsumerResponse, Status> {
        let started = Instant::now();
        let _received = RpcLifecycleStage::Received;
        if started.elapsed() >= budget {
            return Err(Status::deadline_exceeded(
                "RPC deadline expired before execution",
            ));
        }
        let _authenticated = RpcLifecycleStage::AuthenticatedAuthorized;
        let _structurally_validated = RpcLifecycleStage::StructurallyValidated;
        match self.dispatcher.try_lock() {
            Ok(dispatcher) => dispatcher
                .admission_preflight(&caller, &request)
                .map_err(dispatch_error)?,
            Err(std::sync::TryLockError::WouldBlock) => {
                // A prior synchronous semantic transition owns the dispatcher
                // mutex. Do not block an async transport worker here: bounded
                // admission accounts for this request, and `dispatch` repeats
                // the authorization/structure check while holding the mutex
                // immediately before semantic execution.
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(Status::internal("consumer dispatcher is unavailable"));
            }
        }
        #[cfg(test)]
        if protected_effect && let Some(gate) = &self.pre_admission_gate {
            let remaining = budget.saturating_sub(started.elapsed());
            let remaining = gate
                .deadline_after_entry
                .map_or(remaining, |limit| limit.min(remaining));
            if tokio::time::timeout(remaining, gate.wait()).await.is_err() {
                return Err(Status::deadline_exceeded(
                    "RPC deadline expired before admission",
                ));
            }
        }
        let _waiting = RpcLifecycleStage::WaitingForAdmission;
        let deadline = started + budget;
        let permit = self
            .admission
            .acquire(caller.caller().clone(), deadline)
            .await?;
        self.supervisor.register()?;
        let dispatcher = self.dispatcher.clone();
        let supervisor = self.supervisor.clone();
        let remaining = budget.saturating_sub(started.elapsed());
        #[allow(clippy::result_large_err)]
        let task = tokio::task::spawn_blocking(move || {
            // The permit remains owned until execution finishes, including
            // after an RPC cancellation or timeout response.
            let _permit = permit;
            let _admitted = RpcLifecycleStage::Admitted;
            let _executing = RpcLifecycleStage::Executing;
            let _commit = protected_effect.then_some(RpcLifecycleStage::DurableCommitInProgress);
            let mut dispatcher = dispatcher
                .lock()
                .map_err(|_| Status::internal("consumer dispatcher is unavailable"))?;
            let response = dispatcher.dispatch(&caller, request);
            let _completion = completion_stage(&response);
            Ok::<_, Status>(response)
        });
        // A separate server-owned supervisor retains the JoinHandle after the
        // RPC response future is dropped. The semaphore bounds the number of
        // those supervisors and their blocking operations together.
        let (completion, observed_completion) = oneshot::channel();
        tokio::spawn(async move {
            let _ = completion.send(task.await);
            supervisor.complete();
        });
        match tokio::time::timeout(remaining, observed_completion).await {
            Ok(Ok(Ok(result))) => {
                let _response = RpcLifecycleStage::ResponseDeliveredOrLost;
                result
            }
            Ok(Ok(Err(error))) => Err(join_error_status(error)),
            Ok(Err(_)) => Err(Status::unavailable(
                "owned RPC execution supervisor became unavailable",
            )),
            // The server-owned supervisor retains the blocking JoinHandle;
            // only this caller's observation timed out. The durable result is
            // determined exclusively by the sink and is recoverable through
            // ReconcileEffectOutcome.
            Err(_) => Err(Status::deadline_exceeded(
                "RPC deadline expired after execution admission; reconcile any effect request",
            )),
        }
    }
}

fn completion_stage(response: &ConsumerResponse) -> RpcLifecycleStage {
    match response {
        ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::Committed(_))
        | ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::HistoricalReceipt(_)) => {
            RpcLifecycleStage::ConfirmedDurableCommit
        }
        ConsumerResponse::GuardedEffect(DurableGuardedCommitOutcome::UnknownCommitOutcome) => {
            RpcLifecycleStage::AmbiguousOutcome
        }
        ConsumerResponse::Rejected(_) | ConsumerResponse::GuardedEffect(_) => {
            RpcLifecycleStage::DefinitiveRejection
        }
        ConsumerResponse::Publication(_)
        | ConsumerResponse::Projection(_)
        | ConsumerResponse::Prepared(_)
        | ConsumerResponse::Reconciled(_) => RpcLifecycleStage::ResponseDeliveredOrLost,
    }
}

fn join_error_status(error: JoinError) -> Status {
    if error.is_cancelled() {
        Status::unavailable("owned RPC execution was cancelled before completion")
    } else {
        Status::internal("owned RPC execution failed")
    }
}

#[allow(clippy::result_large_err)]
fn parse_grpc_timeout(value: &[u8]) -> Result<Duration, Status> {
    let value = std::str::from_utf8(value)
        .map_err(|_| Status::invalid_argument("malformed grpc-timeout"))?;
    if value.len() < 2 || value.len() > 9 {
        return Err(Status::invalid_argument("malformed grpc-timeout"));
    }
    let (digits, unit) = value.split_at(value.len() - 1);
    let amount = digits
        .parse::<u64>()
        .map_err(|_| Status::invalid_argument("malformed grpc-timeout"))?;
    let duration = match unit {
        "H" => amount.checked_mul(60 * 60).map(Duration::from_secs),
        "M" => amount.checked_mul(60).map(Duration::from_secs),
        "S" => Some(Duration::from_secs(amount)),
        "m" => Some(Duration::from_millis(amount)),
        "u" => Some(Duration::from_micros(amount)),
        "n" => Some(Duration::from_nanos(amount)),
        _ => None,
    };
    duration.ok_or_else(|| Status::invalid_argument("malformed grpc-timeout"))
}

#[tonic::async_trait]
impl<S: GranularEvidenceDurableStore + Send + 'static> ConsumerService for GrpcConsumerService<S> {
    async fn publish_evidence(
        &self,
        request: Request<PublishEvidenceRequest>,
    ) -> Result<Response<PublishEvidenceResponse>, Status> {
        let budget = self.execution_budget(&request)?;
        let caller = self.caller(&request)?;
        let request = request.into_inner();
        let version = decode_version(request.protocol_version)?;
        let envelope = decode_envelope(request.envelope)?;
        let response = self
            .dispatch_with_lifecycle(
                caller,
                ConsumerRequest {
                    version,
                    operation: ConsumerOperation::PublishEvidence {
                        envelope,
                        payload: request.payload,
                    },
                },
                budget,
                false,
            )
            .await?;
        match response {
            ConsumerResponse::Publication(status) => Ok(Response::new(PublishEvidenceResponse {
                status: publication_status(status) as i32,
            })),
            ConsumerResponse::Rejected(error) => Err(dispatch_error(error)),
            _ => Err(Status::internal(
                "dispatcher returned an invalid publish response",
            )),
        }
    }

    async fn query_observer_projection(
        &self,
        request: Request<QueryObserverProjectionRequest>,
    ) -> Result<Response<QueryObserverProjectionResponse>, Status> {
        let budget = self.execution_budget(&request)?;
        let caller = self.caller(&request)?;
        let request = request.into_inner();
        let version = decode_version(request.protocol_version)?;
        if ProjectionKind::try_from(request.projection_kind).ok()
            != Some(ProjectionKind::RetainedAcceptedReferences)
        {
            return Err(Status::invalid_argument(
                "unsupported safety-critical projection kind",
            ));
        }
        if request.observer_identity.is_empty() || request.projection_identity.is_empty() {
            return Err(Status::invalid_argument(
                "observer/projection identity is required",
            ));
        }
        let response = self
            .dispatch_with_lifecycle(
                caller,
                ConsumerRequest {
                    version,
                    operation: ConsumerOperation::QueryObserverProjection {
                        observer: trincaro_state_kernel::ObserverContext {
                            identity: request.observer_identity,
                        },
                        projection: ProjectionReference {
                            identity: request.projection_identity,
                            version: request.projection_version,
                        },
                    },
                },
                budget,
                false,
            )
            .await?;
        match response {
            ConsumerResponse::Projection(view) => {
                Ok(Response::new(QueryObserverProjectionResponse {
                    evidence: view.evidence.into_iter().map(encode_reference).collect(),
                }))
            }
            ConsumerResponse::Rejected(error) => Err(dispatch_error(error)),
            _ => Err(Status::internal(
                "dispatcher returned an invalid projection response",
            )),
        }
    }

    async fn prepare_effect_attempt(
        &self,
        request: Request<WirePrepareEffectAttemptRequest>,
    ) -> Result<Response<PrepareEffectAttemptResponse>, Status> {
        let budget = self.execution_budget(&request)?;
        let caller = self.caller(&request)?;
        let request = request.into_inner();
        let version = decode_version(request.protocol_version)?;
        let scope = decode_scope(request.scope)?;
        let effect_spec = decode_versioned(request.effect_spec)?;
        let observer = decode_observer(&request.observer_identity)?;
        let projection =
            decode_projection(&request.projection_identity, request.projection_version)?;
        let candidate = decode_candidate(request.candidate)?;
        let context = decode_preparation_context(request.context)?;
        let authority = decode_guard(request.planned_guard)?;
        let attempt_id = decode_nonempty_attempt_id(request.attempt_id)?;
        let request_identity = decode_nonempty_request_identity(request.request_identity)?;
        let response = self
            .dispatch_with_lifecycle(
                caller.clone(),
                ConsumerRequest {
                    version,
                    operation: ConsumerOperation::PrepareEffectAttempt(
                        LocalPrepareEffectAttemptRequest {
                            scope,
                            effect_spec,
                            observer,
                            projection,
                            candidate,
                            context,
                        },
                    ),
                },
                budget,
                false,
            )
            .await?;
        let ConsumerResponse::Prepared(handle) = response else {
            return match response {
                ConsumerResponse::Rejected(error) => Err(dispatch_error(error)),
                _ => Err(Status::internal(
                    "dispatcher returned an invalid prepare response",
                )),
            };
        };
        let reference = self
            .dispatcher
            .lock()
            .map_err(|_| Status::internal("consumer dispatcher is unavailable"))?
            .reconciliation_reference_for_attempt(
                &caller,
                &handle,
                &authority,
                attempt_id,
                request_identity,
            )
            .map_err(dispatch_error)?;
        Ok(Response::new(PrepareEffectAttemptResponse {
            prepared: Some(PreparedAttemptReference {
                handle: handle.as_str().into(),
                reconciliation: Some(encode_reconciliation_reference(&reference)),
            }),
        }))
    }

    async fn attempt_guarded_effect(
        &self,
        request: Request<WireAttemptGuardedEffectRequest>,
    ) -> Result<Response<AttemptGuardedEffectResponse>, Status> {
        let budget = self.execution_budget(&request)?;
        let caller = self.caller(&request)?;
        let request = request.into_inner();
        let version = decode_version(request.protocol_version)?;
        let handle = decode_handle(request.handle)?;
        let authority = decode_guard(request.guard)?;
        let attempt_id = decode_nonempty_attempt_id(request.attempt_id)?;
        let request_identity = decode_nonempty_request_identity(request.request_identity)?;
        let reconciliation = decode_reconciliation_reference(request.reconciliation)?;
        if reconciliation.request().request() != &request_identity {
            return Err(Status::invalid_argument(
                "request identity does not match reconciliation reference",
            ));
        }
        let response = self
            .dispatch_with_lifecycle(
                caller,
                ConsumerRequest {
                    version,
                    operation: ConsumerOperation::AttemptGuardedEffect(
                        LocalAttemptGuardedEffectRequest {
                            handle,
                            authority,
                            attempt_id,
                            request_identity,
                            reconciliation: Some(reconciliation),
                        },
                    ),
                },
                budget,
                true,
            )
            .await?;
        match response {
            ConsumerResponse::GuardedEffect(outcome) => {
                #[cfg(test)]
                if matches!(&outcome, DurableGuardedCommitOutcome::UnknownCommitOutcome)
                    && std::env::var_os("TRINCARO_C2B_TEST_EXIT_AFTER_DURABLE_COMMIT").is_some()
                {
                    // Process-recovery test hook: B3 has already completed
                    // the redb transaction, but no RPC response is emitted.
                    std::process::exit(86);
                }
                Ok(Response::new(encode_commit_outcome(outcome)))
            }
            ConsumerResponse::Rejected(error) => Err(dispatch_error(error)),
            _ => Err(Status::internal(
                "dispatcher returned an invalid effect response",
            )),
        }
    }

    async fn reconcile_effect_outcome(
        &self,
        request: Request<WireReconcileEffectOutcomeRequest>,
    ) -> Result<Response<ReconcileEffectOutcomeResponse>, Status> {
        let budget = self.execution_budget(&request)?;
        let caller = self.caller(&request)?;
        let request = request.into_inner();
        let version = decode_version(request.protocol_version)?;
        let scope = decode_scope(request.scope)?;
        let reference = decode_reconciliation_reference(request.reconciliation)?;
        let response = self
            .dispatch_with_lifecycle(
                caller,
                ConsumerRequest {
                    version,
                    operation: ConsumerOperation::ReconcileDurableEffectOutcome(
                        ReconcileDurableEffectOutcomeRequest { scope, reference },
                    ),
                },
                budget,
                false,
            )
            .await?;
        match response {
            ConsumerResponse::Reconciled(outcome) => {
                Ok(Response::new(encode_reconciliation_outcome(outcome)))
            }
            ConsumerResponse::Rejected(error) => Err(dispatch_error(error)),
            _ => Err(Status::internal(
                "dispatcher returned an invalid reconciliation response",
            )),
        }
    }
}

#[allow(clippy::result_large_err)]
fn decode_version(
    value: Option<proto::ProtocolVersion>,
) -> Result<ConsumerProtocolVersion, Status> {
    let Some(value) = value else {
        return Err(Status::failed_precondition("protocol version is required"));
    };
    let major = u16::try_from(value.major)
        .map_err(|_| Status::failed_precondition("unsupported protocol major"))?;
    let minor = u16::try_from(value.minor)
        .map_err(|_| Status::failed_precondition("unsupported protocol minor"))?;
    let version = ConsumerProtocolVersion { major, minor };
    if version != CONSUMER_PROTOCOL_V1 {
        return Err(Status::failed_precondition("unsupported protocol version"));
    }
    Ok(version)
}

#[allow(clippy::result_large_err)]
fn decode_envelope(value: Option<EvidenceEnvelope>) -> Result<AuthenticatedEnvelope, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument("evidence envelope is required"));
    };
    let format_version = u16::try_from(value.format_version)
        .map_err(|_| Status::invalid_argument("invalid envelope format version"))?;
    let fingerprint: [u8; 32] = value
        .semantic_fingerprint
        .try_into()
        .map_err(|_| Status::invalid_argument("semantic fingerprint must be 32 bytes"))?;
    let payload_digest: [u8; 32] = value
        .payload_digest
        .try_into()
        .map_err(|_| Status::invalid_argument("payload digest must be 32 bytes"))?;
    if value.producer_node_identity.is_empty()
        || value.producer_incarnation.is_empty()
        || value.signing_key_generation.is_empty()
        || value.domain.is_empty()
        || value.namespace.is_empty()
        || value.schema.is_empty()
        || value.credential_reference.is_empty()
        || value.signature.is_empty()
    {
        return Err(Status::invalid_argument(
            "required Evidence fields are missing",
        ));
    }
    Ok(AuthenticatedEnvelope {
        format_version,
        producer: PeerRef {
            node: NodeIdentity(value.producer_node_identity),
            incarnation: NodeIncarnation(value.producer_incarnation),
        },
        key_generation: SigningKeyGeneration(value.signing_key_generation),
        domain: value.domain,
        namespace: value.namespace,
        revision: Revision(value.revision),
        schema: value.schema,
        fingerprint: SemanticFingerprint(fingerprint),
        payload_digest,
        credential_reference: value.credential_reference,
        signature: value.signature,
    })
}

#[allow(clippy::result_large_err)]
fn decode_scope(value: Option<WireConsumerScope>) -> Result<ConsumerScope, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument("consumer scope is required"));
    };
    let scope = ConsumerScope {
        domain: value.domain,
        namespace: value.namespace,
    };
    scope
        .is_valid()
        .then_some(scope)
        .ok_or_else(|| Status::invalid_argument("consumer scope is malformed"))
}

#[allow(clippy::result_large_err)]
fn decode_versioned(value: Option<WireVersionedIdentity>) -> Result<VersionedIdentity, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument("versioned identity is required"));
    };
    (!value.identity.is_empty())
        .then_some(VersionedIdentity {
            identity: value.identity,
            version: value.version,
        })
        .ok_or_else(|| Status::invalid_argument("versioned identity is malformed"))
}

#[allow(clippy::result_large_err)]
fn decode_observer(value: &str) -> Result<ObserverContext, Status> {
    (!value.is_empty())
        .then_some(ObserverContext {
            identity: value.into(),
        })
        .ok_or_else(|| Status::invalid_argument("observer identity is required"))
}

#[allow(clippy::result_large_err)]
fn decode_projection(value: &str, version: u64) -> Result<ProjectionReference, Status> {
    (!value.is_empty())
        .then_some(ProjectionReference {
            identity: value.into(),
            version,
        })
        .ok_or_else(|| Status::invalid_argument("projection identity is required"))
}

#[allow(clippy::result_large_err)]
fn decode_candidate(
    value: Option<WireCandidateDerivationInput>,
) -> Result<CandidateDerivationInput, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument("candidate is required"));
    };
    if value.candidate_id.is_empty() {
        return Err(Status::invalid_argument("candidate identity is required"));
    }
    let binding = decode_candidate_binding(value.binding)?;
    Ok(CandidateDerivationInput {
        id: CandidateId(value.candidate_id),
        binding,
    })
}

#[allow(clippy::result_large_err)]
fn decode_candidate_binding(
    value: Option<WireCandidateBinding>,
) -> Result<CandidateBinding, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument("candidate binding is required"));
    };
    let evidence = value
        .evidence
        .into_iter()
        .map(decode_evidence_reference)
        .collect::<Result<Vec<_>, _>>()?;
    let completeness = value
        .completeness
        .into_iter()
        .map(decode_completeness)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CandidateBinding {
        effect_spec: decode_versioned(value.effect_spec)?,
        policy: decode_versioned(value.policy)?,
        derivation: decode_versioned(value.derivation)?,
        configuration: decode_versioned(value.configuration)?,
        observer: decode_observer(&value.observer_identity)?,
        projection: decode_projection(&value.projection_identity, value.projection_version)?,
        evidence,
        completeness,
    })
}

#[allow(clippy::result_large_err)]
fn decode_evidence_reference(value: EvidenceReference) -> Result<KernelEvidenceReference, Status> {
    let fingerprint: [u8; 32] = value
        .semantic_fingerprint
        .try_into()
        .map_err(|_| Status::invalid_argument("evidence fingerprint must be 32 bytes"))?;
    if value.producer_node_identity.is_empty()
        || value.producer_incarnation.is_empty()
        || value.domain.is_empty()
        || value.namespace.is_empty()
    {
        return Err(Status::invalid_argument("evidence reference is malformed"));
    }
    Ok(KernelEvidenceReference {
        stream: StreamId {
            producer: PeerRef {
                node: NodeIdentity(value.producer_node_identity),
                incarnation: NodeIncarnation(value.producer_incarnation),
            },
            domain: value.domain,
            namespace: value.namespace,
        },
        revision: Revision(value.revision),
        fingerprint: SemanticFingerprint(fingerprint),
    })
}

#[allow(clippy::result_large_err)]
fn decode_completeness(
    value: WireProjectionCompleteness,
) -> Result<ProjectionCompleteness, Status> {
    if value.dependency_id.is_empty() || value.proof_reference.is_empty() {
        return Err(Status::invalid_argument(
            "projection completeness is malformed",
        ));
    }
    Ok(ProjectionCompleteness {
        dependency: trincaro_state_kernel::DependencyId(value.dependency_id),
        proof_reference: value.proof_reference,
        complete: value.complete,
        fresh: value.fresh,
    })
}

#[allow(clippy::result_large_err)]
fn decode_preparation_context(
    value: Option<WireEffectPreparationContext>,
) -> Result<EffectPreparationContext, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument(
            "effect preparation context is required",
        ));
    };
    Ok(EffectPreparationContext {
        policy: decode_versioned(value.policy)?,
        derivation: decode_versioned(value.derivation)?,
        configuration: decode_versioned(value.configuration)?,
    })
}

#[allow(clippy::result_large_err)]
fn decode_guard(value: Option<WireGuardEvidence>) -> Result<GuardEvidence, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument("guard evidence is required"));
    };
    match GuardKind::try_from(value.kind).ok() {
        Some(GuardKind::NoAuthority) => Ok(GuardEvidence::NoAuthority),
        Some(GuardKind::CurrentAuthority) => {
            let generation = AuthorityGeneration::new(value.authority_generation)
                .ok_or_else(|| Status::invalid_argument("authority generation is required"))?;
            AuthorityEvidence::new(
                trincaro_state_kernel::ResourceId(value.resource),
                AuthorityHolderId(value.authority_holder),
                generation,
            )
            .map(GuardEvidence::CurrentAuthority)
            .ok_or_else(|| Status::invalid_argument("authority evidence is malformed"))
        }
        Some(GuardKind::MonotonicFence) => FenceEvidence::new(
            trincaro_state_kernel::ResourceId(value.resource),
            FenceToken::new(value.fence_token)
                .ok_or_else(|| Status::invalid_argument("fence token is required"))?,
        )
        .map(GuardEvidence::MonotonicFence)
        .ok_or_else(|| Status::invalid_argument("fence evidence is malformed")),
        Some(GuardKind::Lease) => {
            if value.resource.is_empty()
                || value.authority_holder.is_empty()
                || value.lease_clock_contract.is_empty()
            {
                return Err(Status::invalid_argument("lease evidence is malformed"));
            }
            Ok(GuardEvidence::Lease(LeaseContext {
                resource: trincaro_state_kernel::ResourceId(value.resource),
                holder: AuthorityHolderId(value.authority_holder),
                expires_at: value.lease_expires_at,
                clock_contract: value.lease_clock_contract,
            }))
        }
        Some(GuardKind::ConsumerDefined) => {
            if value.consumer_guard_identity.is_empty() {
                return Err(Status::invalid_argument("consumer guard is malformed"));
            }
            Ok(GuardEvidence::ConsumerDefined(
                ConsumerDefinedGuardContext {
                    identity: value.consumer_guard_identity,
                    version: value.consumer_guard_version,
                },
            ))
        }
        Some(GuardKind::Unspecified) | None => Err(Status::invalid_argument(
            "unsupported safety-critical guard kind",
        )),
    }
}

#[allow(clippy::result_large_err)]
fn decode_handle(value: String) -> Result<crate::consumer_protocol::PreparedAttemptHandle, Status> {
    crate::consumer_protocol::PreparedAttemptHandle::from_wire(value)
        .ok_or_else(|| Status::invalid_argument("prepared attempt handle is malformed"))
}

#[allow(clippy::result_large_err)]
fn decode_nonempty_attempt_id(value: String) -> Result<EffectAttemptId, Status> {
    (!value.is_empty())
        .then_some(EffectAttemptId(value))
        .ok_or_else(|| Status::invalid_argument("effect attempt identity is required"))
}

#[allow(clippy::result_large_err)]
fn decode_nonempty_request_identity(value: String) -> Result<RequestIdentity, Status> {
    (!value.is_empty())
        .then_some(RequestIdentity(value))
        .ok_or_else(|| Status::invalid_argument("request identity is required"))
}

#[allow(clippy::result_large_err)]
fn decode_reconciliation_reference(
    value: Option<WireReconciliationReference>,
) -> Result<LocalReconciliationReference, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument(
            "reconciliation reference is required",
        ));
    };
    let request = crate::durable_effect::DurableRequestIdentity::new(
        value.sink_domain,
        decode_nonempty_request_identity(value.request_identity)?,
    )
    .ok_or_else(|| Status::invalid_argument("reconciliation sink domain is required"))?;
    let guard = decode_receipt_guard(value.guard)?;
    LocalReconciliationReference::from_parts(
        request,
        value.operation_binding,
        decode_versioned(value.effect_spec)?,
        CandidateId(value.candidate_id),
        trincaro_state_kernel::ResourceId(value.resource),
        EffectOperation {
            identity: value.operation_identity,
            parameters: value.operation_parameters,
        },
        guard,
    )
    .ok_or_else(|| Status::invalid_argument("reconciliation reference is malformed"))
}

#[allow(clippy::result_large_err)]
fn decode_receipt_guard(value: Option<WireGuardEvidence>) -> Result<ReceiptGuardContext, Status> {
    let Some(value) = value else {
        return Err(Status::invalid_argument("receipt guard is required"));
    };
    match GuardKind::try_from(value.kind).ok() {
        Some(GuardKind::NoAuthority) => Ok(ReceiptGuardContext::NoAuthority),
        Some(GuardKind::CurrentAuthority) => Ok(ReceiptGuardContext::current_authority(
            AuthorityHolderId(value.authority_holder),
            AuthorityGeneration::new(value.authority_generation)
                .ok_or_else(|| Status::invalid_argument("authority generation is required"))?,
        )),
        Some(GuardKind::MonotonicFence) => Ok(ReceiptGuardContext::monotonic_fence(
            FenceToken::new(value.fence_token)
                .ok_or_else(|| Status::invalid_argument("fence token is required"))?,
        )),
        _ => Err(Status::invalid_argument(
            "unsupported durable receipt guard contract",
        )),
    }
}

fn encode_reconciliation_reference(
    value: &LocalReconciliationReference,
) -> WireReconciliationReference {
    WireReconciliationReference {
        sink_domain: value.request().scope().into(),
        request_identity: value.request().request().0.clone(),
        operation_binding: value.binding().to_vec(),
        effect_spec: Some(encode_versioned(value.effect_spec())),
        candidate_id: value.candidate().0.clone(),
        resource: value.resource().0.clone(),
        operation_identity: value.operation().identity.clone(),
        operation_parameters: value.operation().parameters.clone(),
        guard: Some(encode_receipt_guard(value.guard())),
    }
}

fn encode_versioned(value: &VersionedIdentity) -> WireVersionedIdentity {
    WireVersionedIdentity {
        identity: value.identity.clone(),
        version: value.version,
    }
}

fn encode_receipt_guard(value: &ReceiptGuardContext) -> WireGuardEvidence {
    match value {
        ReceiptGuardContext::NoAuthority => WireGuardEvidence {
            kind: GuardKind::NoAuthority as i32,
            ..WireGuardEvidence::default()
        },
        ReceiptGuardContext::CurrentAuthority { holder, generation } => WireGuardEvidence {
            kind: GuardKind::CurrentAuthority as i32,
            authority_holder: holder.0.clone(),
            authority_generation: generation.value(),
            ..WireGuardEvidence::default()
        },
        ReceiptGuardContext::MonotonicFence(token) => WireGuardEvidence {
            kind: GuardKind::MonotonicFence as i32,
            fence_token: token.value(),
            ..WireGuardEvidence::default()
        },
    }
}

fn encode_receipt(value: LocalDurableEffectReceipt) -> WireDurableEffectReceipt {
    WireDurableEffectReceipt {
        sink_domain: value.request().scope().into(),
        request_identity: value.request().request().0.clone(),
        effect_spec: Some(encode_versioned(value.effect_spec())),
        candidate_id: value.candidate().0.clone(),
        resource: value.resource().0.clone(),
        operation_identity: value.operation().identity.clone(),
        operation_parameters: value.operation().parameters.clone(),
        commit_sequence: value.commit_sequence(),
        guard: Some(encode_receipt_guard(value.guard())),
        storage_version: value.storage_version().into(),
    }
}

fn encode_commit_outcome(value: DurableGuardedCommitOutcome) -> AttemptGuardedEffectResponse {
    let mut response = AttemptGuardedEffectResponse::default();
    response.outcome = match value {
        DurableGuardedCommitOutcome::Committed(receipt) => {
            response.receipt = Some(encode_receipt(receipt));
            EffectOutcomeKind::ConfirmedDurableCommit
        }
        DurableGuardedCommitOutcome::HistoricalReceipt(receipt) => {
            response.receipt = Some(encode_receipt(receipt));
            EffectOutcomeKind::HistoricalCommittedReceipt
        }
        DurableGuardedCommitOutcome::RejectedBinding => EffectOutcomeKind::RejectedBinding,
        DurableGuardedCommitOutcome::RejectedRequestConflict => {
            EffectOutcomeKind::RequestBindingConflict
        }
        DurableGuardedCommitOutcome::RejectedObligation(dependency) => {
            response.dependency_id = dependency.0;
            EffectOutcomeKind::RejectedObligation
        }
        DurableGuardedCommitOutcome::RejectedAuthority => EffectOutcomeKind::RejectedAuthority,
        DurableGuardedCommitOutcome::RejectedFence => EffectOutcomeKind::RejectedFence,
        DurableGuardedCommitOutcome::RejectedCapacity => EffectOutcomeKind::RejectedCapacity,
        DurableGuardedCommitOutcome::UnsupportedGuardContract => {
            EffectOutcomeKind::UnsupportedGuardContract
        }
        DurableGuardedCommitOutcome::DefinitivePreCommitFailure => {
            EffectOutcomeKind::DefinitivePrecommitFailure
        }
        DurableGuardedCommitOutcome::UnknownCommitOutcome => {
            EffectOutcomeKind::UnknownCommitOutcome
        }
    } as i32;
    response
}

fn encode_reconciliation_outcome(
    value: DurableOutcomeReconciliation,
) -> ReconcileEffectOutcomeResponse {
    let mut response = ReconcileEffectOutcomeResponse::default();
    response.outcome = match value {
        DurableOutcomeReconciliation::HistoricalCommittedReceipt(receipt) => {
            response.receipt = Some(encode_receipt(*receipt));
            EffectOutcomeKind::HistoricalCommittedReceipt
        }
        DurableOutcomeReconciliation::RequestBindingConflict => {
            EffectOutcomeKind::RequestBindingConflict
        }
        DurableOutcomeReconciliation::NotFoundInConsistentSnapshot => {
            EffectOutcomeKind::NotFoundInConsistentSnapshot
        }
        DurableOutcomeReconciliation::ReconciliationUnavailable => {
            EffectOutcomeKind::ReconciliationUnavailable
        }
        DurableOutcomeReconciliation::CorruptOrInconsistentDurableState => {
            EffectOutcomeKind::CorruptOrInconsistentDurableState
        }
    } as i32;
    response
}

fn encode_reference(value: trincaro_state_kernel::EvidenceReference) -> EvidenceReference {
    EvidenceReference {
        producer_node_identity: value.stream.producer.node.0,
        producer_incarnation: value.stream.producer.incarnation.0,
        domain: value.stream.domain,
        namespace: value.stream.namespace,
        revision: value.revision.0,
        semantic_fingerprint: value.fingerprint.0.to_vec(),
    }
}

fn publication_status(value: PublishStatus) -> PublicationStatus {
    match value {
        PublishStatus::Accepted => PublicationStatus::Accepted,
        PublishStatus::Exact => PublicationStatus::Exact,
        PublishStatus::Stale => PublicationStatus::Stale,
        PublishStatus::Conflict => PublicationStatus::Conflict,
        PublishStatus::RejectedSuperseded => PublicationStatus::RejectedSuperseded,
        PublishStatus::InvalidSignature => PublicationStatus::InvalidSignature,
        PublishStatus::UnknownTrust => PublicationStatus::UnknownTrust,
        PublishStatus::RetiredOrRevoked => PublicationStatus::RetiredOrRevoked,
        PublishStatus::ResourceRejected => PublicationStatus::ResourceRejected,
        PublishStatus::StorageFailure => PublicationStatus::StorageFailure,
        PublishStatus::UnknownAfterDurable => PublicationStatus::UnknownAfterDurable,
    }
}

fn dispatch_error(error: ConsumerProtocolError) -> Status {
    match error {
        ConsumerProtocolError::Unauthorized => {
            Status::permission_denied("operation is unauthorized")
        }
        ConsumerProtocolError::UnsupportedVersion(_)
        | ConsumerProtocolError::UnsupportedSafetyCriticalOperation(_) => {
            Status::failed_precondition("unsupported consumer protocol semantics")
        }
        ConsumerProtocolError::MalformedRequest | ConsumerProtocolError::UnknownAttempt => {
            Status::invalid_argument("malformed consumer request")
        }
        ConsumerProtocolError::RequestTooLarge
        | ConsumerProtocolError::ResponseTooLarge
        | ConsumerProtocolError::AttemptCapacityExhausted => {
            Status::resource_exhausted("consumer request or response exceeds configured bounds")
        }
        ConsumerProtocolError::UnknownEffectSpec
        | ConsumerProtocolError::Preparation(_)
        | ConsumerProtocolError::UnsupportedGuardContract => {
            Status::failed_precondition("consumer request is semantically rejected")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consumer_protocol::{
        ConsumerAuthorizationGrant, ConsumerAuthorizationPolicy, ConsumerIdentity,
        ConsumerOperationKind, ConsumerProtocolLimits, ConsumerScope,
    };
    use crate::durable_effect::{DurableSinkLimits, DurableTransactionalReferenceSink};
    use crate::test_child::{TestChild, publish_ready};
    use crate::{
        DurableEvidenceTransition, DurableStore, KeyStatus, LocalTrustPolicy,
        RecoveredEvidenceState, ResourceLimits, StoreError,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use rcgen::{
        BasicConstraints, Certificate as RcgenCertificate, CertificateParams, DnType,
        ExtendedKeyUsagePurpose, IsCa, date_time_ymd,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::sync::{mpsc, oneshot};
    use tonic::Code;
    use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
    use trincaro_state_kernel::{
        AuthenticatedEnvelope, AuthorityRequirement, EffectOperation, EffectSpec, EffectSpecId,
        NodeIdentity, NodeIncarnation, ObligationId, ObligationKind, ObligationPhase, PeerRef,
        ResourceId, Revision, SemanticFingerprint, SemanticObligation, SigningKeyGeneration,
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

    #[derive(Clone)]
    struct ClientMaterial {
        certificate_pem: String,
        key_pem: String,
    }

    struct TestPki {
        ca_pem: String,
        server_certificate_pem: String,
        server_key_pem: String,
        trusted: ClientMaterial,
        secondary: ClientMaterial,
        restricted: ClientMaterial,
        unmapped: ClientMaterial,
        untrusted: ClientMaterial,
        expired: ClientMaterial,
        server_auth_only: ClientMaterial,
    }

    impl TestPki {
        fn new() -> Self {
            let mut ca_params = CertificateParams::new(vec![]);
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "TRINCARO C2a test CA");
            let ca = RcgenCertificate::from_params(ca_params).expect("test CA");
            let ca_pem = ca.serialize_pem().expect("CA PEM");
            let server =
                signed_certificate(&ca, "localhost", ExtendedKeyUsagePurpose::ServerAuth, false);
            let trusted = signed_certificate(
                &ca,
                "consumer-a.test",
                ExtendedKeyUsagePurpose::ClientAuth,
                false,
            );
            let restricted = signed_certificate(
                &ca,
                "consumer-limited.test",
                ExtendedKeyUsagePurpose::ClientAuth,
                false,
            );
            let secondary = signed_certificate(
                &ca,
                "consumer-b.test",
                ExtendedKeyUsagePurpose::ClientAuth,
                false,
            );
            let unmapped = signed_certificate(
                &ca,
                "unmapped.test",
                ExtendedKeyUsagePurpose::ClientAuth,
                false,
            );
            let expired = signed_certificate(
                &ca,
                "expired.test",
                ExtendedKeyUsagePurpose::ClientAuth,
                true,
            );
            let server_auth_only = signed_certificate(
                &ca,
                "server-auth-only.test",
                ExtendedKeyUsagePurpose::ServerAuth,
                false,
            );

            let mut other_ca_params = CertificateParams::new(vec![]);
            other_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let other_ca = RcgenCertificate::from_params(other_ca_params).expect("other CA");
            let untrusted = signed_certificate(
                &other_ca,
                "consumer-a.test",
                ExtendedKeyUsagePurpose::ClientAuth,
                false,
            );
            Self {
                ca_pem,
                server_certificate_pem: server.certificate_pem,
                server_key_pem: server.key_pem,
                trusted,
                secondary,
                restricted,
                unmapped,
                untrusted,
                expired,
                server_auth_only,
            }
        }

        fn server_config(&self) -> MtlsServerConfig {
            MtlsServerConfig::from_pem(
                self.server_certificate_pem.as_bytes(),
                self.server_key_pem.as_bytes(),
                self.ca_pem.as_bytes(),
            )
        }
    }

    fn signed_certificate(
        ca: &RcgenCertificate,
        dns_name: &str,
        usage: ExtendedKeyUsagePurpose,
        expired: bool,
    ) -> ClientMaterial {
        let mut params = CertificateParams::new(vec![dns_name.into()]);
        params.extended_key_usages = vec![usage];
        if expired {
            params.not_before = date_time_ymd(2018, 1, 1);
            params.not_after = date_time_ymd(2019, 1, 1);
        }
        let certificate = RcgenCertificate::from_params(params).expect("test certificate");
        ClientMaterial {
            certificate_pem: certificate
                .serialize_pem_with_signer(ca)
                .expect("signed certificate"),
            key_pem: certificate.serialize_private_key_pem(),
        }
    }

    fn temp_path(label: &str) -> PathBuf {
        let serial = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("trincaro-c2a-{label}-{nanos}-{serial}.redb"))
    }

    fn resource_limits() -> ResourceLimits {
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

    fn scope(namespace: &str) -> ConsumerScope {
        ConsumerScope {
            domain: "capability".into(),
            namespace: namespace.into(),
        }
    }

    fn policy() -> ConsumerAuthorizationPolicy {
        let mut policy = ConsumerAuthorizationPolicy::default();
        let all_operations = BTreeSet::from([
            ConsumerOperationKind::PublishEvidence,
            ConsumerOperationKind::QueryObserverProjection,
            ConsumerOperationKind::PrepareEffectAttempt,
            ConsumerOperationKind::AttemptGuardedEffect,
            ConsumerOperationKind::ReconcileEffectOutcome,
        ]);
        assert!(policy.grant(
            ConsumerIdentity("consumer-a".into()),
            ConsumerAuthorizationGrant {
                operations: all_operations,
                scopes: BTreeSet::from([scope("tenant-a")]),
                observers: BTreeSet::from(["observer-a".into()]),
                resources: BTreeSet::from([
                    ResourceId("grpc-counter".into()),
                    ResourceId("grpc-authority-counter".into()),
                ]),
                sink_domains: BTreeSet::from(["grpc-sink".into()]),
            },
        ));
        assert!(policy.grant(
            ConsumerIdentity("consumer-limited".into()),
            ConsumerAuthorizationGrant {
                operations: BTreeSet::from([ConsumerOperationKind::QueryObserverProjection]),
                scopes: BTreeSet::from([scope("tenant-a")]),
                observers: BTreeSet::from(["other-observer".into()]),
                resources: BTreeSet::from([ResourceId("unused".into())]),
                sink_domains: BTreeSet::from(["grpc-sink".into()]),
            },
        ));
        // Effect operations are absent in C2a. The binding exists only to
        // keep the C1 policy configuration valid and deny future operations.
        assert!(
            policy.bind_single_consumer_sink(
                "grpc-sink".into(),
                ConsumerIdentity("consumer-a".into())
            )
        );
        policy
    }

    fn signed_envelope(
        namespace: &str,
        valid_signature: bool,
    ) -> (AuthenticatedEnvelope, Vec<u8>, LocalTrustPolicy) {
        let signing_key = SigningKey::from_bytes(&[123; 32]);
        let payload = b"grpc-capability".to_vec();
        let producer = PeerRef {
            node: NodeIdentity("evidence-producer".into()),
            incarnation: NodeIncarnation("evidence-incarnation".into()),
        };
        let mut envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer: producer.clone(),
            key_generation: SigningKeyGeneration("grpc-test-key".into()),
            domain: "capability".into(),
            namespace: namespace.into(),
            revision: Revision(1),
            schema: "trincaro.test/grpc-capability-v1".into(),
            fingerprint: SemanticFingerprint::from_semantic_text("grpc-capability"),
            payload_digest: AuthenticatedEnvelope::payload_digest(&payload),
            credential_reference: "test-only".into(),
            signature: vec![],
        };
        envelope.signature = signing_key
            .sign(&envelope.canonical_signing_bytes())
            .to_bytes()
            .to_vec();
        if !valid_signature {
            envelope.signature[0] ^= 1;
        }
        let mut trust = LocalTrustPolicy::default();
        trust.authorize(
            producer.node,
            producer.incarnation.0,
            SigningKeyGeneration("grpc-test-key".into()),
            signing_key.verifying_key().to_bytes(),
            KeyStatus::Active,
        );
        (envelope, payload, trust)
    }

    fn dispatcher_at(
        sink_path: PathBuf,
        response_loss: bool,
        precommit_gate: Option<Arc<crate::durable_effect::DurableCommitGate>>,
    ) -> ConsumerDispatcher<EvidenceStore> {
        let (_, _, trust) = signed_envelope("tenant-a", true);
        let evidence = crate::EvidenceRuntime::new(EvidenceStore, trust, resource_limits());
        let sink = DurableTransactionalReferenceSink::open(
            sink_path,
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("sink");
        if response_loss {
            sink.inject_response_loss_after_commit();
        }
        let mut dispatcher = ConsumerDispatcher::new(
            evidence,
            sink,
            policy(),
            ConsumerProtocolLimits {
                max_payload_bytes: 1024,
                max_candidate_evidence_references: 8,
                max_candidate_completeness_entries: 4,
                max_projection_entries: 8,
                max_outstanding_attempts: 4,
            },
        );
        if let Some(gate) = precommit_gate {
            dispatcher.install_durable_precommit_gate(gate);
        }
        assert!(
            dispatcher.register_effect_spec(crate::consumer_protocol::RegisteredEffectSpec {
                scope: scope("tenant-a"),
                sink_domain: "grpc-sink".into(),
                spec: EffectSpec {
                    id: EffectSpecId("grpc-increment-v1".into()),
                    version: 1,
                    resource: ResourceId("grpc-counter".into()),
                    operation: EffectOperation {
                        identity: "increment-i64-be".into(),
                        parameters: 1_i64.to_be_bytes().to_vec(),
                    },
                    dependencies: vec![],
                    obligations: vec![
                        SemanticObligation {
                            id: ObligationId("binding".into()),
                            phase: ObligationPhase::Derivation,
                            kind: ObligationKind::CandidateBinding,
                        },
                        SemanticObligation {
                            id: ObligationId("authority".into()),
                            phase: ObligationPhase::AtCommit,
                            kind: ObligationKind::AuthorityAtCommit,
                        },
                    ],
                    authority: AuthorityRequirement::NoAuthority,
                },
            })
        );
        assert!(
            dispatcher.register_effect_spec(crate::consumer_protocol::RegisteredEffectSpec {
                scope: scope("tenant-a"),
                sink_domain: "grpc-sink".into(),
                spec: EffectSpec {
                    id: EffectSpecId("grpc-current-authority-v1".into()),
                    version: 1,
                    resource: ResourceId("grpc-authority-counter".into()),
                    operation: EffectOperation {
                        identity: "increment-i64-be".into(),
                        parameters: 1_i64.to_be_bytes().to_vec(),
                    },
                    dependencies: vec![],
                    obligations: vec![
                        SemanticObligation {
                            id: ObligationId("binding".into()),
                            phase: ObligationPhase::Derivation,
                            kind: ObligationKind::CandidateBinding,
                        },
                        SemanticObligation {
                            id: ObligationId("authority".into()),
                            phase: ObligationPhase::AtCommit,
                            kind: ObligationKind::AuthorityAtCommit,
                        },
                    ],
                    authority: AuthorityRequirement::CurrentAuthorityGuard,
                },
            })
        );
        dispatcher
    }

    fn domain_dispatcher(
        sink_path: PathBuf,
        principal: &str,
        sink_domain: &str,
        namespace: &str,
        resource: &str,
        effect_id: &str,
    ) -> ConsumerDispatcher<EvidenceStore> {
        let (_, _, trust) = signed_envelope(namespace, true);
        let evidence = crate::EvidenceRuntime::new(EvidenceStore, trust, resource_limits());
        let sink = DurableTransactionalReferenceSink::open(
            sink_path,
            sink_domain.into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("domain sink");
        let identity = ConsumerIdentity(principal.into());
        let mut policy = ConsumerAuthorizationPolicy::default();
        assert!(policy.grant(
            identity.clone(),
            ConsumerAuthorizationGrant {
                operations: BTreeSet::from([
                    ConsumerOperationKind::PublishEvidence,
                    ConsumerOperationKind::QueryObserverProjection,
                    ConsumerOperationKind::PrepareEffectAttempt,
                    ConsumerOperationKind::AttemptGuardedEffect,
                    ConsumerOperationKind::ReconcileEffectOutcome,
                ]),
                scopes: BTreeSet::from([scope(namespace)]),
                observers: BTreeSet::from(["observer-a".into()]),
                resources: BTreeSet::from([ResourceId(resource.into())]),
                sink_domains: BTreeSet::from([sink_domain.into()]),
            },
        ));
        assert!(policy.bind_single_consumer_sink(sink_domain.into(), identity));
        let mut dispatcher = ConsumerDispatcher::new(
            evidence,
            sink,
            policy,
            ConsumerProtocolLimits {
                max_payload_bytes: 1024,
                max_candidate_evidence_references: 8,
                max_candidate_completeness_entries: 4,
                max_projection_entries: 8,
                max_outstanding_attempts: 4,
            },
        );
        assert!(
            dispatcher.register_effect_spec(crate::consumer_protocol::RegisteredEffectSpec {
                scope: scope(namespace),
                sink_domain: sink_domain.into(),
                spec: EffectSpec {
                    id: EffectSpecId(effect_id.into()),
                    version: 1,
                    resource: ResourceId(resource.into()),
                    operation: EffectOperation {
                        identity: "increment-i64-be".into(),
                        parameters: 1_i64.to_be_bytes().to_vec()
                    },
                    dependencies: vec![],
                    obligations: vec![
                        SemanticObligation {
                            id: ObligationId("binding".into()),
                            phase: ObligationPhase::Derivation,
                            kind: ObligationKind::CandidateBinding
                        },
                        SemanticObligation {
                            id: ObligationId("authority".into()),
                            phase: ObligationPhase::AtCommit,
                            kind: ObligationKind::AuthorityAtCommit
                        },
                    ],
                    authority: AuthorityRequirement::NoAuthority,
                },
            })
        );
        dispatcher
    }

    struct RunningServer {
        address: SocketAddr,
        shutdown: oneshot::Sender<()>,
        task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
        admission: Arc<AdmissionController>,
        // The dispatcher is the sole owner chain for the test fixture's
        // durable sink. Keep only a weak diagnostic handle so teardown can
        // establish that tonic has released all per-connection service clones
        // before the test attempts an exclusive redb reopen.
        dispatcher: std::sync::Weak<Mutex<ConsumerDispatcher<EvidenceStore>>>,
        // This reaches zero only after every fixture sink's `Arc<Database>`
        // has been dropped, rather than merely after its strong count became
        // zero while redb is still releasing the file lock.
        sink_drop_tracker: Arc<crate::durable_effect::DurableSinkDropTracker>,
    }

    async fn start_server(pki: &TestPki) -> RunningServer {
        start_server_with_response_loss(pki, false).await
    }

    async fn start_server_with_response_loss(pki: &TestPki, response_loss: bool) -> RunningServer {
        start_server_at(pki, temp_path("sink"), response_loss).await
    }

    async fn start_server_at(
        pki: &TestPki,
        sink_path: PathBuf,
        response_loss: bool,
    ) -> RunningServer {
        start_server_at_with_gates(pki, sink_path, response_loss, None, None).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_domain_server(
        pki: &TestPki,
        sink_path: PathBuf,
        dns_san: &str,
        principal: &str,
        sink_domain: &str,
        namespace: &str,
        resource: &str,
        effect_id: &str,
    ) -> RunningServer {
        let mut mappings = CertificatePrincipalMap::default();
        assert!(mappings.bind_dns_san(dns_san.into(), ConsumerIdentity(principal.into())));
        let service = GrpcConsumerService::new(
            domain_dispatcher(
                sink_path,
                principal,
                sink_domain,
                namespace,
                resource,
                effect_id,
            ),
            pki.server_config(),
            mappings,
            GrpcTransportLimits {
                max_decoding_message_bytes: 2048,
                max_encoding_message_bytes: 2048,
            },
        );
        let admission = service.admission.clone();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("domain listener");
        let address = listener.local_addr().expect("domain address");
        let (shutdown, receive_shutdown) = oneshot::channel();
        let dispatcher = Arc::downgrade(&service.dispatcher);
        let sink_drop_tracker = service
            .dispatcher
            .lock()
            .expect("test dispatcher")
            .durable_sink_drop_tracker();
        let task = tokio::spawn(service.serve_with_shutdown(listener, async move {
            let _ = receive_shutdown.await;
        }));
        RunningServer {
            address,
            shutdown,
            task,
            admission,
            dispatcher,
            sink_drop_tracker,
        }
    }

    async fn start_server_at_with_gate(
        pki: &TestPki,
        sink_path: PathBuf,
        response_loss: bool,
        precommit_gate: Option<Arc<crate::durable_effect::DurableCommitGate>>,
    ) -> RunningServer {
        start_server_at_with_gates(pki, sink_path, response_loss, precommit_gate, None).await
    }

    async fn start_server_at_with_gates(
        pki: &TestPki,
        sink_path: PathBuf,
        response_loss: bool,
        precommit_gate: Option<Arc<crate::durable_effect::DurableCommitGate>>,
        pre_admission_gate: Option<Arc<PreAdmissionGate>>,
    ) -> RunningServer {
        start_server_at_with_controls(
            pki,
            sink_path,
            response_loss,
            precommit_gate,
            pre_admission_gate,
            RpcLifecycleLimits::default(),
            RpcAdmissionLimits::default(),
        )
        .await
    }

    async fn start_server_at_with_controls(
        pki: &TestPki,
        sink_path: PathBuf,
        response_loss: bool,
        precommit_gate: Option<Arc<crate::durable_effect::DurableCommitGate>>,
        pre_admission_gate: Option<Arc<PreAdmissionGate>>,
        lifecycle_limits: RpcLifecycleLimits,
        admission_limits: RpcAdmissionLimits,
    ) -> RunningServer {
        let mut mappings = CertificatePrincipalMap::default();
        assert!(mappings.bind_dns_san(
            "consumer-a.test".into(),
            ConsumerIdentity("consumer-a".into())
        ));
        assert!(mappings.bind_dns_san(
            "consumer-limited.test".into(),
            ConsumerIdentity("consumer-limited".into())
        ));
        let mut service = GrpcConsumerService::new(
            dispatcher_at(sink_path, response_loss, precommit_gate),
            pki.server_config(),
            mappings,
            GrpcTransportLimits {
                max_decoding_message_bytes: 2048,
                max_encoding_message_bytes: 2048,
            },
        )
        .try_with_admission_limits(admission_limits)
        .expect("valid admission limits")
        .with_lifecycle_limits(lifecycle_limits);
        if let Some(gate) = pre_admission_gate {
            service = service.with_pre_admission_gate(gate);
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let admission = service.admission.clone();
        let (shutdown, receive_shutdown) = oneshot::channel();
        let dispatcher = Arc::downgrade(&service.dispatcher);
        let sink_drop_tracker = service
            .dispatcher
            .lock()
            .expect("test dispatcher")
            .durable_sink_drop_tracker();
        let task = tokio::spawn(service.serve_with_shutdown(listener, async move {
            let _ = receive_shutdown.await;
        }));
        RunningServer {
            address,
            shutdown,
            task,
            admission,
            dispatcher,
            sink_drop_tracker,
        }
    }

    impl RunningServer {
        async fn stop(self) {
            self.shutdown.send(()).expect("shutdown request");
            self.task
                .await
                .expect("server task")
                .expect("server result");
            tokio::time::timeout(Duration::from_secs(2), async {
                while self.dispatcher.upgrade().is_some() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "gRPC test server shutdown retained {} dispatcher owner(s)",
                    self.dispatcher.strong_count()
                )
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while self.sink_drop_tracker.owners() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "gRPC test server shutdown retained {} redb database owner(s)",
                    self.sink_drop_tracker.owners()
                )
            });
        }
    }

    async fn client(
        server: &RunningServer,
        pki: &TestPki,
        material: Option<&ClientMaterial>,
    ) -> Result<
        proto::consumer_service_client::ConsumerServiceClient<Channel>,
        tonic::transport::Error,
    > {
        client_to_address(server.address, pki, material).await
    }

    async fn client_to_address(
        address: SocketAddr,
        pki: &TestPki,
        material: Option<&ClientMaterial>,
    ) -> Result<
        proto::consumer_service_client::ConsumerServiceClient<Channel>,
        tonic::transport::Error,
    > {
        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(pki.ca_pem.as_bytes()))
            .domain_name("localhost");
        if let Some(material) = material {
            tls = tls.identity(Identity::from_pem(
                material.certificate_pem.as_bytes(),
                material.key_pem.as_bytes(),
            ));
        }
        let endpoint = Endpoint::from_shared(format!("https://127.0.0.1:{}", address.port()))
            .expect("endpoint")
            .tls_config(tls)
            .expect("TLS config");
        let channel = endpoint.connect().await?;
        Ok(proto::consumer_service_client::ConsumerServiceClient::new(
            channel,
        ))
    }

    struct DomainWorkloadResult {
        prepared: PreparedAttemptReference,
        latencies: [Duration; 5],
    }

    async fn execute_domain_workload(
        mut client: proto::consumer_service_client::ConsumerServiceClient<Channel>,
        namespace: &str,
        effect_id: &str,
        request_identity: &str,
    ) -> DomainWorkloadResult {
        let (envelope, payload, _) = signed_envelope(namespace, true);
        let started = Instant::now();
        assert_eq!(
            client
                .publish_evidence(PublishEvidenceRequest {
                    protocol_version: version(),
                    envelope: Some(wire_envelope(&envelope)),
                    payload
                })
                .await
                .expect("domain publication")
                .into_inner()
                .status,
            PublicationStatus::Accepted as i32
        );
        let publish = started.elapsed();
        let started = Instant::now();
        assert_eq!(
            client
                .query_observer_projection(domain_query())
                .await
                .expect("domain projection")
                .into_inner()
                .evidence
                .len(),
            1
        );
        let projection = started.elapsed();
        let started = Instant::now();
        let prepared = client
            .prepare_effect_attempt(domain_prepare(request_identity, namespace, effect_id))
            .await
            .expect("domain prepare")
            .into_inner()
            .prepared
            .expect("domain handle");
        let prepare = started.elapsed();
        let started = Instant::now();
        assert_eq!(
            client
                .attempt_guarded_effect(effect_attempt(prepared.clone()))
                .await
                .expect("domain commit")
                .into_inner()
                .outcome,
            EffectOutcomeKind::ConfirmedDurableCommit as i32
        );
        let attempt = started.elapsed();
        let started = Instant::now();
        assert_eq!(
            client
                .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                    protocol_version: version(),
                    scope: Some(WireConsumerScope {
                        domain: "capability".into(),
                        namespace: namespace.into()
                    }),
                    reconciliation: prepared.reconciliation.clone(),
                })
                .await
                .expect("domain reconcile")
                .into_inner()
                .outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );
        DomainWorkloadResult {
            prepared,
            latencies: [publish, projection, prepare, attempt, started.elapsed()],
        }
    }

    fn wire_envelope(envelope: &AuthenticatedEnvelope) -> EvidenceEnvelope {
        EvidenceEnvelope {
            format_version: u32::from(envelope.format_version),
            producer_node_identity: envelope.producer.node.0.clone(),
            producer_incarnation: envelope.producer.incarnation.0.clone(),
            signing_key_generation: envelope.key_generation.0.clone(),
            domain: envelope.domain.clone(),
            namespace: envelope.namespace.clone(),
            revision: envelope.revision.0,
            schema: envelope.schema.clone(),
            semantic_fingerprint: envelope.fingerprint.0.to_vec(),
            payload_digest: envelope.payload_digest.to_vec(),
            credential_reference: envelope.credential_reference.clone(),
            signature: envelope.signature.clone(),
        }
    }

    fn version() -> Option<proto::ProtocolVersion> {
        Some(proto::ProtocolVersion { major: 1, minor: 0 })
    }

    fn query() -> QueryObserverProjectionRequest {
        QueryObserverProjectionRequest {
            protocol_version: version(),
            observer_identity: "observer-a".into(),
            projection_identity: "projection-a".into(),
            projection_version: 1,
            projection_kind: ProjectionKind::RetainedAcceptedReferences as i32,
        }
    }

    fn wire_versioned(identity: &str, version: u64) -> Option<WireVersionedIdentity> {
        Some(WireVersionedIdentity {
            identity: identity.into(),
            version,
        })
    }

    fn no_authority_guard() -> Option<WireGuardEvidence> {
        Some(WireGuardEvidence {
            kind: GuardKind::NoAuthority as i32,
            ..WireGuardEvidence::default()
        })
    }

    fn effect_prepare(request_identity: &str) -> WirePrepareEffectAttemptRequest {
        effect_prepare_for(request_identity, "grpc-increment-v1", no_authority_guard())
    }

    fn domain_prepare(
        request_identity: &str,
        namespace: &str,
        effect_id: &str,
    ) -> WirePrepareEffectAttemptRequest {
        let mut request = effect_prepare_for(request_identity, effect_id, no_authority_guard());
        request.scope.as_mut().expect("scope").namespace = namespace.into();
        request
            .candidate
            .as_mut()
            .expect("candidate")
            .binding
            .as_mut()
            .expect("binding")
            .effect_spec = wire_versioned(effect_id, 1);
        request.context = Some(WireEffectPreparationContext {
            policy: wire_versioned("policy-a", 1),
            derivation: wire_versioned("derivation-a", 1),
            configuration: wire_versioned("configuration-a", 1),
        });
        request
    }

    fn domain_query() -> QueryObserverProjectionRequest {
        query()
    }

    fn effect_prepare_for(
        request_identity: &str,
        effect_spec_identity: &str,
        planned_guard: Option<WireGuardEvidence>,
    ) -> WirePrepareEffectAttemptRequest {
        let policy = wire_versioned("policy-a", 1);
        let derivation = wire_versioned("derivation-a", 1);
        let configuration = wire_versioned("configuration-a", 1);
        WirePrepareEffectAttemptRequest {
            protocol_version: version(),
            scope: Some(WireConsumerScope {
                domain: "capability".into(),
                namespace: "tenant-a".into(),
            }),
            effect_spec: wire_versioned(effect_spec_identity, 1),
            observer_identity: "observer-a".into(),
            projection_identity: "projection-a".into(),
            projection_version: 1,
            candidate: Some(WireCandidateDerivationInput {
                candidate_id: "grpc-candidate-a".into(),
                binding: Some(WireCandidateBinding {
                    effect_spec: wire_versioned(effect_spec_identity, 1),
                    policy: policy.clone(),
                    derivation: derivation.clone(),
                    configuration: configuration.clone(),
                    observer_identity: "observer-a".into(),
                    projection_identity: "projection-a".into(),
                    projection_version: 1,
                    evidence: vec![],
                    completeness: vec![],
                }),
            }),
            context: Some(WireEffectPreparationContext {
                policy,
                derivation,
                configuration,
            }),
            request_identity: request_identity.into(),
            attempt_id: format!("attempt-{request_identity}"),
            planned_guard,
        }
    }

    fn effect_attempt(prepared: PreparedAttemptReference) -> WireAttemptGuardedEffectRequest {
        effect_attempt_with_guard(prepared, no_authority_guard())
    }

    fn effect_attempt_with_guard(
        prepared: PreparedAttemptReference,
        guard: Option<WireGuardEvidence>,
    ) -> WireAttemptGuardedEffectRequest {
        WireAttemptGuardedEffectRequest {
            protocol_version: version(),
            handle: prepared.handle,
            guard,
            attempt_id: prepared
                .reconciliation
                .as_ref()
                .map(|reference| format!("attempt-{}", reference.request_identity))
                .expect("reconciliation reference"),
            request_identity: prepared
                .reconciliation
                .as_ref()
                .map(|reference| reference.request_identity.clone())
                .expect("reconciliation reference"),
            reconciliation: prepared.reconciliation,
        }
    }

    /// Small C4 consumer-visible oracle.  It intentionally does not invoke
    /// the dispatcher, admission controller, gRPC outcome mapping, or sink
    /// guard evaluator.  It models only the bounded successful trace below:
    /// a verified caller may publish/query, a prepared request commits once,
    /// exact retry/reconciliation expose its historical receipt, and a
    /// changed binding conflicts.
    #[derive(Default)]
    struct ConsumerProtocolOracle {
        requests: BTreeMap<String, Vec<u8>>,
        counter: i64,
    }

    impl ConsumerProtocolOracle {
        fn publication(&self, caller_authorized: bool, signature_valid: bool) -> PublicationStatus {
            match (caller_authorized, signature_valid) {
                (false, _) => PublicationStatus::Unspecified,
                (true, true) => PublicationStatus::Accepted,
                (true, false) => PublicationStatus::InvalidSignature,
            }
        }

        fn attempt(&mut self, request_identity: &str, binding: &[u8]) -> EffectOutcomeKind {
            match self.requests.get(request_identity) {
                Some(existing) if existing == binding => {
                    EffectOutcomeKind::HistoricalCommittedReceipt
                }
                // C1 detects a changed reconciliation reference before the
                // sink can resolve the durable request ledger.
                Some(_) => EffectOutcomeKind::RejectedBinding,
                None => {
                    self.requests
                        .insert(request_identity.into(), binding.to_vec());
                    self.counter += 1;
                    EffectOutcomeKind::ConfirmedDurableCommit
                }
            }
        }

        fn reconcile(&self, request_identity: &str, binding: &[u8]) -> EffectOutcomeKind {
            match self.requests.get(request_identity) {
                Some(existing) if existing == binding => {
                    EffectOutcomeKind::HistoricalCommittedReceipt
                }
                Some(_) => EffectOutcomeKind::RequestBindingConflict,
                None => EffectOutcomeKind::NotFoundInConsistentSnapshot,
            }
        }
    }

    fn workload_latency_summary(samples: &mut [Duration]) -> (u128, u128, u128, f64) {
        assert!(!samples.is_empty(), "workload requires samples");
        samples.sort_unstable();
        let percentile = |percent: usize| {
            samples[(samples.len() * percent).div_ceil(100).saturating_sub(1)].as_micros()
        };
        let elapsed = samples.iter().copied().sum::<Duration>();
        (
            percentile(50),
            percentile(95),
            percentile(99),
            samples.len() as f64 / elapsed.as_secs_f64(),
        )
    }

    /// Machine-dependent C4 characterization.  It remains ignored in normal
    /// CI because its timing output is evidence, not a correctness threshold.
    /// Run with `cargo test -p trincaro-state-runtime
    /// c4_end_to_end_mtls_workload_characterization -- --ignored --nocapture
    /// --test-threads=1`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "manual end-to-end mTLS/redb workload characterization"]
    async fn c4_end_to_end_mtls_workload_characterization() {
        const SAMPLES: usize = 4;
        let pki = TestPki::new();
        let database = temp_path("c4-workload");
        let server = start_server_at(&pki, database.clone(), false).await;
        let mut client = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted mTLS client");
        let (envelope, payload, _) = signed_envelope("tenant-a", true);

        let mut publication = Vec::with_capacity(SAMPLES);
        let mut projection = Vec::with_capacity(SAMPLES);
        let mut preparation = Vec::with_capacity(SAMPLES);
        let mut attempt = Vec::with_capacity(SAMPLES);
        let mut reconciliation = Vec::with_capacity(SAMPLES);
        let mut prepared = Vec::with_capacity(SAMPLES);
        for index in 0..SAMPLES {
            let started = Instant::now();
            let response = client
                .publish_evidence(PublishEvidenceRequest {
                    protocol_version: version(),
                    envelope: Some(wire_envelope(&envelope)),
                    payload: payload.clone(),
                })
                .await
                .expect("publication")
                .into_inner();
            publication.push(started.elapsed());
            assert_eq!(
                response.status,
                if index == 0 {
                    PublicationStatus::Accepted as i32
                } else {
                    PublicationStatus::Exact as i32
                }
            );

            let started = Instant::now();
            let view = client
                .query_observer_projection(query())
                .await
                .expect("projection")
                .into_inner();
            projection.push(started.elapsed());
            assert_eq!(view.evidence.len(), 1);

            let started = Instant::now();
            let handle = client
                .prepare_effect_attempt(effect_prepare(&format!("c4-workload-r{index}")))
                .await
                .expect("preparation")
                .into_inner()
                .prepared
                .expect("prepared handle");
            preparation.push(started.elapsed());
            prepared.push(handle);
        }

        let mut confirmed = 0usize;
        let mut historical = 0usize;
        let mut reconciled = 0usize;
        for handle in &prepared {
            let started = Instant::now();
            let outcome = client
                .attempt_guarded_effect(effect_attempt(handle.clone()))
                .await
                .expect("durable guarded attempt")
                .into_inner();
            attempt.push(started.elapsed());
            match EffectOutcomeKind::try_from(outcome.outcome).expect("known outcome") {
                EffectOutcomeKind::ConfirmedDurableCommit => confirmed += 1,
                EffectOutcomeKind::HistoricalCommittedReceipt => historical += 1,
                other => panic!("unexpected workload effect outcome {other:?}"),
            }

            let started = Instant::now();
            let outcome = client
                .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                    protocol_version: version(),
                    scope: Some(WireConsumerScope {
                        domain: "capability".into(),
                        namespace: "tenant-a".into(),
                    }),
                    reconciliation: handle.reconciliation.clone(),
                })
                .await
                .expect("read-only reconciliation")
                .into_inner();
            reconciliation.push(started.elapsed());
            assert_eq!(
                outcome.outcome,
                EffectOutcomeKind::HistoricalCommittedReceipt as i32
            );
            reconciled += 1;
        }

        let labels = [
            ("publish", &mut publication),
            ("projection", &mut projection),
            ("prepare", &mut preparation),
            ("attempt", &mut attempt),
            ("reconcile", &mut reconciliation),
        ];
        for (label, samples) in labels {
            let (p50, p95, p99, throughput) = workload_latency_summary(samples);
            println!(
                "C4 e2e {label}: attempted={} admitted={} completed={} rejected=0 p50_us={p50} p95_us={p95} p99_us={p99} ops_per_sec={throughput:.2}",
                SAMPLES, SAMPLES, SAMPLES,
            );
        }
        let diagnostics = server.admission.diagnostics();
        println!(
            "C4 e2e admission: active={} waiting={} peak_active={} peak_waiting={} admitted={} queue_rejected={} principal_queue_rejected={}",
            diagnostics.active,
            diagnostics.waiting,
            diagnostics.peak_active,
            diagnostics.peak_waiting,
            diagnostics.admitted,
            diagnostics.rejected_queue_full,
            diagnostics.rejected_principal_queue_full,
        );
        assert_eq!(confirmed, SAMPLES);
        assert_eq!(historical, 0);
        assert_eq!(reconciled, SAMPLES);
        assert_eq!(diagnostics.active, 0);
        assert_eq!(diagnostics.waiting, 0);
        server.stop().await;

        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen sink");
        let recovery = recovered.recover().expect("recover workload state");
        assert_eq!(recovery.requests, SAMPLES as u64);
        assert_eq!(recovery.receipts, SAMPLES as u64);
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("counter"),
            Some((SAMPLES as i64).to_be_bytes().to_vec())
        );
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "manual multi-principal mTLS/redb workload characterization"]
    async fn c4_multi_principal_separate_sink_workload_characterization() {
        let pki = TestPki::new();
        let database_a = temp_path("c4-domain-a");
        let database_b = temp_path("c4-domain-b");
        // Two independently configured servers are the supported topology:
        // no ingress, dispatcher, admission controller, scheduler, or redb
        // sink is shared across principals.
        let server_a = start_domain_server(
            &pki,
            database_a.clone(),
            "consumer-a.test",
            "consumer-a",
            "grpc-sink-a",
            "tenant-a",
            "grpc-counter-a",
            "grpc-increment-a-v1",
        )
        .await;
        let server_b = start_domain_server(
            &pki,
            database_b.clone(),
            "consumer-b.test",
            "consumer-b",
            "grpc-sink-b",
            "tenant-b",
            "grpc-counter-b",
            "grpc-increment-b-v1",
        )
        .await;
        let client_a = client(&server_a, &pki, Some(&pki.trusted))
            .await
            .expect("A client");
        let client_b = client(&server_b, &pki, Some(&pki.secondary))
            .await
            .expect("B client");
        let (a, b) = tokio::join!(
            execute_domain_workload(client_a, "tenant-a", "grpc-increment-a-v1", "c4-a-r1"),
            execute_domain_workload(client_b, "tenant-b", "grpc-increment-b-v1", "c4-b-r1"),
        );
        for (principal, result) in [("A", &a), ("B", &b)] {
            println!(
                "C4 multi-principal {principal}: publish_us={} projection_us={} prepare_us={} attempt_us={} reconcile_us={}",
                result.latencies[0].as_micros(),
                result.latencies[1].as_micros(),
                result.latencies[2].as_micros(),
                result.latencies[3].as_micros(),
                result.latencies[4].as_micros(),
            );
        }
        // A certificate accepted by A's endpoint is unmapped at B's endpoint,
        // and conversely; cross-principal receipt lookup cannot reach C1.
        let mut a_at_b = client(&server_b, &pki, Some(&pki.trusted))
            .await
            .expect("A TLS to B");
        assert_eq!(
            a_at_b
                .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                    protocol_version: version(),
                    scope: Some(WireConsumerScope {
                        domain: "capability".into(),
                        namespace: "tenant-b".into()
                    }),
                    reconciliation: b.prepared.reconciliation.clone(),
                })
                .await
                .expect_err("A cannot read B receipt")
                .code(),
            Code::PermissionDenied
        );
        let mut b_at_a = client(&server_a, &pki, Some(&pki.secondary))
            .await
            .expect("B TLS to A");
        assert_eq!(
            b_at_a
                .prepare_effect_attempt(domain_prepare("cross", "tenant-a", "grpc-increment-a-v1"))
                .await
                .expect_err("B cannot prepare at A")
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(server_a.admission.diagnostics().active, 0);
        assert_eq!(server_b.admission.diagnostics().active, 0);
        server_a.stop().await;
        server_b.stop().await;
        for (database, domain, resource) in [
            (database_a, "grpc-sink-a", "grpc-counter-a"),
            (database_b, "grpc-sink-b", "grpc-counter-b"),
        ] {
            let recovered = DurableTransactionalReferenceSink::open(
                database.clone(),
                domain.into(),
                DurableSinkLimits {
                    max_retained_requests: 4,
                },
            )
            .expect("reopen domain sink");
            let state = recovered.recover().expect("domain recovery");
            assert_eq!((state.requests, state.receipts), (1, 1));
            assert_eq!(
                recovered
                    .value(&ResourceId(resource.into()))
                    .expect("domain counter"),
                Some(1_i64.to_be_bytes().to_vec())
            );
            drop(recovered);
            let _ = std::fs::remove_file(database);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c4_independent_consumer_oracle_matches_authenticated_five_rpc_trace() {
        let pki = TestPki::new();
        let database = temp_path("c4-oracle");
        let server = start_server_at(&pki, database.clone(), false).await;
        let mut oracle = ConsumerProtocolOracle::default();
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted mTLS client");

        let (valid, payload, _) = signed_envelope("tenant-a", true);
        let published = trusted
            .publish_evidence(PublishEvidenceRequest {
                protocol_version: version(),
                envelope: Some(wire_envelope(&valid)),
                payload,
            })
            .await
            .expect("authorized publication")
            .into_inner();
        assert_eq!(published.status, oracle.publication(true, true) as i32);

        let projection = trusted
            .query_observer_projection(query())
            .await
            .expect("authorized projection")
            .into_inner();
        assert_eq!(projection.evidence.len(), 1);

        let prepared = trusted
            .prepare_effect_attempt(effect_prepare("c4-oracle-r1"))
            .await
            .expect("authorized preparation")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let binding = prepared
            .reconciliation
            .as_ref()
            .expect("reconciliation reference")
            .operation_binding
            .clone();
        let expected = oracle.attempt("c4-oracle-r1", &binding);
        let committed = trusted
            .attempt_guarded_effect(effect_attempt(prepared.clone()))
            .await
            .expect("guarded durable commit")
            .into_inner();
        assert_eq!(committed.outcome, expected as i32);
        assert!(committed.receipt.is_some());

        let expected_retry = oracle.attempt("c4-oracle-r1", &binding);
        let retried = trusted
            .attempt_guarded_effect(effect_attempt(prepared.clone()))
            .await
            .expect("exact durable retry")
            .into_inner();
        assert_eq!(retried.outcome, expected_retry as i32);

        let expected_reconciliation = oracle.reconcile("c4-oracle-r1", &binding);
        let reconciled = trusted
            .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                protocol_version: version(),
                scope: Some(WireConsumerScope {
                    domain: "capability".into(),
                    namespace: "tenant-a".into(),
                }),
                reconciliation: prepared.reconciliation.clone(),
            })
            .await
            .expect("read-only reconciliation")
            .into_inner();
        assert_eq!(reconciled.outcome, expected_reconciliation as i32);

        let mut conflicting = prepared;
        conflicting
            .reconciliation
            .as_mut()
            .expect("reconciliation reference")
            .operation_binding
            .push(0xff);
        let expected_conflict = oracle.attempt(
            "c4-oracle-r1",
            &conflicting
                .reconciliation
                .as_ref()
                .expect("changed binding")
                .operation_binding,
        );
        let conflict = trusted
            .attempt_guarded_effect(effect_attempt(conflicting))
            .await
            .expect("application binding conflict")
            .into_inner();
        assert_eq!(conflict.outcome, expected_conflict as i32);
        assert_eq!(oracle.counter, 1);

        let mut restricted = client(&server, &pki, Some(&pki.restricted))
            .await
            .expect("restricted mTLS client");
        let (invalid, invalid_payload, _) = signed_envelope("tenant-a", false);
        assert_eq!(
            oracle.publication(false, false),
            PublicationStatus::Unspecified
        );
        assert_eq!(
            restricted
                .publish_evidence(PublishEvidenceRequest {
                    protocol_version: version(),
                    envelope: Some(wire_envelope(&invalid)),
                    payload: invalid_payload,
                })
                .await
                .expect_err("authorization precedes semantic publication")
                .code(),
            Code::PermissionDenied
        );

        server.stop().await;
        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen sink");
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("counter"),
            Some(oracle.counter.to_be_bytes().to_vec())
        );
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trusted_mtls_client_publishes_and_queries_real_dispatcher() {
        let pki = TestPki::new();
        let server = start_server(&pki).await;
        let mut active_client = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("client");
        let (envelope, payload, _) = signed_envelope("tenant-a", true);
        let published = active_client
            .publish_evidence(PublishEvidenceRequest {
                protocol_version: version(),
                envelope: Some(wire_envelope(&envelope)),
                payload,
            })
            .await
            .expect("publish")
            .into_inner();
        assert_eq!(published.status, PublicationStatus::Accepted as i32);
        let view = active_client
            .query_observer_projection(query())
            .await
            .expect("query")
            .into_inner();
        assert_eq!(view.evidence.len(), 1);
        assert_eq!(view.evidence[0].producer_node_identity, "evidence-producer");
        server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authenticated_effect_rpc_deduplicates_and_reconciles_without_handle_reuse() {
        let pki = TestPki::new();
        let server = start_server(&pki).await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let prepared = trusted
            .prepare_effect_attempt(effect_prepare("effect-r1"))
            .await
            .expect("prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let committed = trusted
            .attempt_guarded_effect(effect_attempt(prepared.clone()))
            .await
            .expect("commit")
            .into_inner();
        assert_eq!(
            committed.outcome,
            EffectOutcomeKind::ConfirmedDurableCommit as i32
        );
        assert!(committed.receipt.is_some());
        let historical = trusted
            .attempt_guarded_effect(effect_attempt(prepared.clone()))
            .await
            .expect("exact retry")
            .into_inner();
        assert_eq!(
            historical.outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );
        let reconciled = trusted
            .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                protocol_version: version(),
                scope: Some(WireConsumerScope {
                    domain: "capability".into(),
                    namespace: "tenant-a".into(),
                }),
                reconciliation: prepared.reconciliation.clone(),
            })
            .await
            .expect("reconcile")
            .into_inner();
        assert_eq!(
            reconciled.outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );

        let mut restricted = client(&server, &pki, Some(&pki.restricted))
            .await
            .expect("restricted client");
        assert_eq!(
            restricted
                .attempt_guarded_effect(effect_attempt(prepared.clone()))
                .await
                .expect_err("cross-caller handle")
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            restricted
                .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                    protocol_version: version(),
                    scope: Some(WireConsumerScope {
                        domain: "capability".into(),
                        namespace: "tenant-a".into(),
                    }),
                    reconciliation: prepared.reconciliation,
                })
                .await
                .expect_err("cross-caller receipt")
                .code(),
            Code::PermissionDenied
        );
        server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_grpc_duplicate_requests_commit_once_and_return_a_receipt() {
        let pki = TestPki::new();
        let server = start_server(&pki).await;
        let mut preparer = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("preparer");
        let prepared = preparer
            .prepare_effect_attempt(effect_prepare("concurrent-r1"))
            .await
            .expect("prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let mut first = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("first client");
        let mut second = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("second client");
        let (first, second) = tokio::join!(
            first.attempt_guarded_effect(effect_attempt(prepared.clone())),
            second.attempt_guarded_effect(effect_attempt(prepared.clone())),
        );
        let mut outcomes = [
            first.expect("first attempt").into_inner().outcome,
            second.expect("second attempt").into_inner().outcome,
        ];
        outcomes.sort_unstable();
        assert_eq!(
            outcomes,
            [
                EffectOutcomeKind::ConfirmedDurableCommit as i32,
                EffectOutcomeKind::HistoricalCommittedReceipt as i32,
            ]
        );
        let mut conflicting = prepared.clone();
        conflicting
            .reconciliation
            .as_mut()
            .expect("reconciliation reference")
            .operation_binding
            .push(0xff);
        let conflict = preparer
            .attempt_guarded_effect(effect_attempt(conflicting))
            .await
            .expect("application binding rejection")
            .into_inner();
        assert_eq!(conflict.outcome, EffectOutcomeKind::RejectedBinding as i32);
        server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn effect_rpc_authorization_is_independent_of_sink_authority_and_unsupported_guards() {
        let pki = TestPki::new();
        let server = start_server(&pki).await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let stale_authority = Some(WireGuardEvidence {
            kind: GuardKind::CurrentAuthority as i32,
            resource: "grpc-authority-counter".into(),
            authority_holder: "scheduler-a".into(),
            authority_generation: 7,
            ..WireGuardEvidence::default()
        });
        let prepared = trusted
            .prepare_effect_attempt(effect_prepare_for(
                "authority-r1",
                "grpc-current-authority-v1",
                stale_authority.clone(),
            ))
            .await
            .expect("authorized preparation")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let rejected = trusted
            .attempt_guarded_effect(effect_attempt_with_guard(prepared, stale_authority))
            .await
            .expect("semantic authority rejection")
            .into_inner();
        assert_eq!(
            rejected.outcome,
            EffectOutcomeKind::RejectedAuthority as i32
        );
        assert_eq!(
            trusted
                .prepare_effect_attempt(effect_prepare_for(
                    "lease-r1",
                    "grpc-increment-v1",
                    Some(WireGuardEvidence {
                        kind: GuardKind::Lease as i32,
                        resource: "grpc-counter".into(),
                        authority_holder: "holder".into(),
                        lease_expires_at: 1,
                        lease_clock_contract: "unverified".into(),
                        ..WireGuardEvidence::default()
                    }),
                ))
                .await
                .expect_err("unsupported lease guard")
                .code(),
            Code::FailedPrecondition
        );
        server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lost_response_is_unknown_then_reconciles_over_a_new_mtls_connection() {
        let pki = TestPki::new();
        let server = start_server_with_response_loss(&pki, true).await;
        let mut active_client = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let prepared = active_client
            .prepare_effect_attempt(effect_prepare("effect-lost"))
            .await
            .expect("prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let outcome = active_client
            .attempt_guarded_effect(effect_attempt(prepared.clone()))
            .await
            .expect("application outcome")
            .into_inner();
        assert_eq!(
            outcome.outcome,
            EffectOutcomeKind::UnknownCommitOutcome as i32
        );
        drop(active_client);
        let mut reconnected = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("reconnected client");
        let reconciled = reconnected
            .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                protocol_version: version(),
                scope: Some(WireConsumerScope {
                    domain: "capability".into(),
                    namespace: "tenant-a".into(),
                }),
                reconciliation: prepared.reconciliation,
            })
            .await
            .expect("reconciliation")
            .into_inner();
        assert_eq!(
            reconciled.outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );
        server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expired_effect_deadline_prevents_any_protected_mutation() {
        let pki = TestPki::new();
        let database = temp_path("expired-deadline");
        let admission_gate = Arc::new(PreAdmissionGate::with_deadline_after_entry(
            Duration::from_millis(25),
        ));
        let server = start_server_at_with_gates(
            &pki,
            database.clone(),
            false,
            None,
            Some(admission_gate.clone()),
        )
        .await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let prepared = trusted
            .prepare_effect_attempt(effect_prepare("deadline-expired-r1"))
            .await
            .expect("prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let request = Request::new(effect_attempt(prepared));
        let operation = tokio::spawn(async move { trusted.attempt_guarded_effect(request).await });
        tokio::time::timeout(Duration::from_secs(5), admission_gate.wait_until_entered())
            .await
            .expect("effect reaches pre-admission gate");
        let rejected = tokio::time::timeout(Duration::from_secs(5), operation)
            .await
            .expect("server rejects at its pre-admission deadline")
            .expect("deadline client task")
            .expect_err("expired effect deadline");
        assert_eq!(rejected.code(), Code::DeadlineExceeded);
        assert_eq!(rejected.message(), "RPC deadline expired before admission");
        // `RunningServer::stop` also observes release of every tonic service
        // clone that owns this fixture's dispatcher and durable sink before
        // this independent exclusive reopen.
        server.stop().await;
        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen durable sink");
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("read resource"),
            None
        );
        let recovery = recovered.recover().expect("recover empty sink state");
        assert_eq!(recovery.resources, 0);
        assert_eq!(recovery.requests, 0);
        assert_eq!(recovery.receipts, 0);
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn malformed_and_excessive_deadlines_are_rejected_before_dispatch() {
        let pki = TestPki::new();
        let server = start_server(&pki).await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let mut excessive = Request::new(effect_prepare("deadline-excessive-r1"));
        excessive.set_timeout(Duration::from_secs(11));
        assert_eq!(
            trusted
                .prepare_effect_attempt(excessive)
                .await
                .expect_err("deadline over server maximum")
                .code(),
            Code::ResourceExhausted
        );
        let mut malformed = Request::new(effect_prepare("deadline-malformed-r1"));
        malformed
            .metadata_mut()
            .insert("grpc-timeout", "malformed".parse().expect("metadata value"));
        assert_eq!(
            trusted
                .prepare_effect_attempt(malformed)
                .await
                .expect_err("malformed deadline")
                .code(),
            Code::InvalidArgument
        );
        server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_while_waiting_for_execution_prevents_a_new_effect() {
        let pki = TestPki::new();
        let database = temp_path("deadline-before-admission");
        let admission_gate = Arc::new(PreAdmissionGate::new());
        let server = start_server_at_with_gates(
            &pki,
            database.clone(),
            false,
            None,
            Some(admission_gate.clone()),
        )
        .await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let prepared = trusted
            .prepare_effect_attempt(effect_prepare("deadline-before-admission-r1"))
            .await
            .expect("prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let reconciliation = prepared.reconciliation.clone();
        let entered = admission_gate.wait_until_entered();
        tokio::pin!(entered);
        let mut request = Request::new(effect_attempt(prepared));
        request.set_timeout(Duration::from_secs(1));
        let operation = tokio::spawn(async move { trusted.attempt_guarded_effect(request).await });
        tokio::time::timeout(Duration::from_secs(5), entered)
            .await
            .expect("effect reaches pre-admission gate before the client deadline");
        let result = tokio::time::timeout(Duration::from_secs(5), operation).await;
        // Client timeout can precede server cancellation. Keep admission
        // closed through shutdown so a late handler cannot mutate the sink.
        let deadline = result
            .expect("client deadline fires while admission is held")
            .expect("deadline client task")
            .expect_err("deadline before admission");
        assert!(deadline.code() == Code::DeadlineExceeded || deadline.code() == Code::Cancelled);

        let mut reconnected = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("reconnected client");
        let reconciled = reconnected
            .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                protocol_version: version(),
                scope: Some(WireConsumerScope {
                    domain: "capability".into(),
                    namespace: "tenant-a".into(),
                }),
                reconciliation,
            })
            .await
            .expect("read-only reconciliation")
            .into_inner();
        assert_eq!(
            reconciled.outcome,
            EffectOutcomeKind::NotFoundInConsistentSnapshot as i32
        );
        server.stop().await;
        admission_gate.release();
        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen durable sink");
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("read resource"),
            None
        );
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deadline_after_commit_admission_requires_reconciliation_not_rollback() {
        let pki = TestPki::new();
        let database = temp_path("deadline-after-admission");
        let gate = Arc::new(crate::durable_effect::DurableCommitGate::new());
        let server =
            start_server_at_with_gate(&pki, database.clone(), false, Some(gate.clone())).await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let prepared = trusted
            .prepare_effect_attempt(effect_prepare("deadline-inflight-r1"))
            .await
            .expect("prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let reconciliation = prepared.reconciliation.clone();
        let exact_retry = prepared.clone();
        let mut request = Request::new(effect_attempt(prepared));
        request.set_timeout(Duration::from_secs(1));
        let attempt = tokio::spawn(async move { trusted.attempt_guarded_effect(request).await });
        let entered = gate.clone();
        tokio::task::spawn_blocking(move || entered.wait_until_entered())
            .await
            .expect("gate wait");
        let response = tokio::time::timeout(Duration::from_secs(5), attempt).await;
        gate.release();
        let timed_out = response
            .expect("client deadline fires while the durable transaction is held")
            .expect("attempt task")
            .expect_err("deadline result");
        // Tonic may surface the server-side gRPC timeout as either the
        // protocol deadline status or a stream cancellation. Neither is an
        // application-level rejection, and reconciliation is authoritative.
        assert!(matches!(
            timed_out.code(),
            Code::DeadlineExceeded | Code::Cancelled
        ));

        let mut reconnected = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("reconnected client");
        let reconciled = reconnected
            .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                protocol_version: version(),
                scope: Some(WireConsumerScope {
                    domain: "capability".into(),
                    namespace: "tenant-a".into(),
                }),
                reconciliation,
            })
            .await
            .expect("read-only reconciliation")
            .into_inner();
        assert_eq!(
            reconciled.outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );
        let exact = reconnected
            .attempt_guarded_effect(effect_attempt(exact_retry))
            .await
            .expect("exact retry after deadline")
            .into_inner();
        assert_eq!(
            exact.outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );
        let replacement = reconnected
            .prepare_effect_attempt(effect_prepare("deadline-inflight-r2"))
            .await
            .expect("new request preparation")
            .into_inner()
            .prepared
            .expect("new prepared reference");
        let new_request = reconnected
            .attempt_guarded_effect(effect_attempt(replacement))
            .await
            .expect("new request is distinct from reconciliation")
            .into_inner();
        assert_eq!(
            new_request.outcome,
            EffectOutcomeKind::ConfirmedDurableCommit as i32
        );
        server.stop().await;
        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen durable sink");
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("read resource"),
            Some(2_i64.to_be_bytes().to_vec())
        );
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_client_cannot_abort_an_admitted_durable_commit() {
        let pki = TestPki::new();
        let database = temp_path("cancelled-inflight");
        let gate = Arc::new(crate::durable_effect::DurableCommitGate::new());
        let server =
            start_server_at_with_gate(&pki, database.clone(), false, Some(gate.clone())).await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("trusted client");
        let prepared = trusted
            .prepare_effect_attempt(effect_prepare("cancelled-inflight-r1"))
            .await
            .expect("prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let reconciliation = prepared.reconciliation.clone();
        let operation = tokio::spawn(async move {
            trusted
                .attempt_guarded_effect(effect_attempt(prepared))
                .await
        });
        let entered = gate.clone();
        tokio::task::spawn_blocking(move || entered.wait_until_entered())
            .await
            .expect("gate wait");
        operation.abort();
        assert!(
            operation
                .await
                .expect_err("client cancellation")
                .is_cancelled()
        );
        gate.release();

        let mut reconnected = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("reconnected client");
        let reconciled = reconnected
            .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                protocol_version: version(),
                scope: Some(WireConsumerScope {
                    domain: "capability".into(),
                    namespace: "tenant-a".into(),
                }),
                reconciliation,
            })
            .await
            .expect("reconcile cancelled operation")
            .into_inner();
        assert_eq!(
            reconciled.outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );
        server.stop().await;
        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen durable sink");
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("read resource"),
            Some(1_i64.to_be_bytes().to_vec())
        );
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    /// Invoked only by the parent process-recovery test below. The server has
    /// no plaintext test mode: it uses the same mTLS adapter as C2a/C2b.
    #[test]
    fn grpc_process_child_server() {
        let Ok(database) = std::env::var("TRINCARO_C2B_CHILD_DATABASE") else {
            return;
        };
        let tls = MtlsServerConfig::from_pem(
            std::env::var("TRINCARO_C2B_CHILD_SERVER_CERT").expect("server certificate"),
            std::env::var("TRINCARO_C2B_CHILD_SERVER_KEY").expect("server key"),
            std::env::var("TRINCARO_C2B_CHILD_CLIENT_CA").expect("client CA"),
        );
        let mut principals = CertificatePrincipalMap::default();
        assert!(principals.bind_dns_san(
            "consumer-a.test".into(),
            ConsumerIdentity("consumer-a".into())
        ));
        let runtime = tokio::runtime::Runtime::new().expect("child runtime");
        runtime.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("gRPC child loopback listener");
            let trace_readiness = std::env::var_os("TRINCARO_TEST_READ_TRACE").is_some();
            let started = std::time::Instant::now();
            if trace_readiness {
                eprintln!(
                    "grpc-fixture pid={} listener bound, opening dispatcher",
                    std::process::id()
                );
            }
            let service = GrpcConsumerService::new(
                dispatcher_at(PathBuf::from(database), true, None),
                tls,
                principals,
                GrpcTransportLimits {
                    max_decoding_message_bytes: 2048,
                    max_encoding_message_bytes: 2048,
                },
            );
            publish_ready(&(
                std::process::id(),
                listener.local_addr().expect("gRPC child address"),
            ));
            if trace_readiness {
                eprintln!(
                    "grpc-fixture pid={} readiness published elapsed_us={}",
                    std::process::id(),
                    started.elapsed().as_micros()
                );
            }
            service
                .serve_with_shutdown(listener, std::future::pending())
                .await
                .expect("child server");
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_process_server_restart_reconciles_without_a_prepared_handle() {
        let pki = TestPki::new();
        let database = temp_path("process-rpc");
        let executable = std::env::current_exe().expect("test executable");
        let mut command = Command::new(executable);
        command
            .args([
                "--exact",
                "consumer_grpc::tests::grpc_process_child_server",
                "--nocapture",
            ])
            .env("TRINCARO_C2B_CHILD_DATABASE", database.as_os_str())
            .env(
                "TRINCARO_C2B_CHILD_SERVER_CERT",
                &pki.server_certificate_pem,
            )
            .env("TRINCARO_C2B_CHILD_SERVER_KEY", &pki.server_key_pem)
            .env("TRINCARO_C2B_CHILD_CLIENT_CA", &pki.ca_pem)
            .env("TRINCARO_C2B_TEST_EXIT_AFTER_DURABLE_COMMIT", "1");
        let mut child = TestChild::spawn(&mut command, database.with_extension("grpc-ready"));
        let (pid, address): (u32, SocketAddr) = child.ready().await;
        assert_eq!(pid, child.id());
        let mut process_client = client_to_address(address, &pki, Some(&pki.trusted))
            .await
            .expect("child client");
        let prepared = process_client
            .prepare_effect_attempt(effect_prepare("process-r1"))
            .await
            .expect("child prepare")
            .into_inner()
            .prepared
            .expect("prepared reference");
        let unknown = process_client
            .attempt_guarded_effect(effect_attempt(prepared.clone()))
            .await
            .expect_err("response must be lost after durable child commit");
        assert!(matches!(unknown.code(), Code::Unavailable | Code::Unknown));
        assert_eq!(child.exit().await.code(), Some(86), "durable commit exit");

        let restarted = start_server_at(&pki, database.clone(), false).await;
        let mut after_restart = client(&restarted, &pki, Some(&pki.trusted))
            .await
            .expect("restarted client");
        assert_eq!(
            after_restart
                .attempt_guarded_effect(effect_attempt(prepared.clone()))
                .await
                .expect_err("stale process-local handle")
                .code(),
            Code::InvalidArgument
        );
        let reconciliation = after_restart
            .reconcile_effect_outcome(WireReconcileEffectOutcomeRequest {
                protocol_version: version(),
                scope: Some(WireConsumerScope {
                    domain: "capability".into(),
                    namespace: "tenant-a".into(),
                }),
                reconciliation: prepared.reconciliation,
            })
            .await
            .expect("reconcile after process restart")
            .into_inner();
        assert_eq!(
            reconciliation.outcome,
            EffectOutcomeKind::HistoricalCommittedReceipt as i32
        );
        restarted.stop().await;
        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen durable sink after server shutdown");
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("read recovered value"),
            Some(1_i64.to_be_bytes().to_vec())
        );
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invalid_tls_principals_and_forged_metadata_do_not_reach_dispatcher() {
        let pki = TestPki::new();
        let server = start_server(&pki).await;

        let mut unmapped = client(&server, &pki, Some(&pki.unmapped))
            .await
            .expect("client");
        let mut request = Request::new(query());
        request.metadata_mut().insert(
            "x-trincaro-principal",
            "consumer-a".parse().expect("metadata"),
        );
        assert_eq!(
            unmapped
                .query_observer_projection(request)
                .await
                .expect_err("unmapped principal")
                .code(),
            Code::PermissionDenied
        );

        // A tonic Channel may be constructed before it performs the TLS
        // handshake.  Exercise an RPC so these cases prove that unauthenticated
        // peers cannot reach the dispatcher.
        for material in [
            None,
            Some(&pki.untrusted),
            Some(&pki.expired),
            Some(&pki.server_auth_only),
        ] {
            match client(&server, &pki, material).await {
                Err(_) => {}
                Ok(mut rejected) => {
                    assert!(rejected.query_observer_projection(query()).await.is_err());
                }
            }
        }
        server.stop().await;
    }

    #[tokio::test]
    async fn peer_certificate_grants_no_consumer_enrollment() {
        let (peer_root, certificate_pem, key_pem) =
            crate::raft_authority::peer_trust::tests::consumer_peer_fixture();
        let credential = ClientMaterial {
            certificate_pem,
            key_pem,
        };
        let mut pki = TestPki::new();
        let consumer = start_server(&pki).await;
        if let Ok(mut rejected) = client(&consumer, &pki, Some(&credential)).await {
            assert!(rejected.query_observer_projection(query()).await.is_err());
        }
        let mut enrolled = client(&consumer, &pki, Some(&pki.trusted)).await.unwrap();
        enrolled.query_observer_projection(query()).await.unwrap();
        consumer.stop().await;

        // Test the independent enrollment boundary with a TLS-valid client.
        // The extra CA exists only in this test fixture.
        pki.ca_pem.push_str(&peer_root);
        let consumer = start_server(&pki).await;
        let mut authenticated = client(&consumer, &pki, Some(&credential)).await.unwrap();
        assert_eq!(
            authenticated
                .query_observer_projection(query())
                .await
                .unwrap_err()
                .code(),
            Code::PermissionDenied
        );
        consumer.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn authorization_scope_protocol_and_semantic_errors_are_distinct() {
        let pki = TestPki::new();
        let server = start_server(&pki).await;
        let mut trusted = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("client");
        let (cross_scope, payload, _) = signed_envelope("tenant-b", true);
        assert_eq!(
            trusted
                .publish_evidence(PublishEvidenceRequest {
                    protocol_version: version(),
                    envelope: Some(wire_envelope(&cross_scope)),
                    payload,
                })
                .await
                .expect_err("cross namespace denied")
                .code(),
            Code::PermissionDenied
        );
        let (invalid, payload, _) = signed_envelope("tenant-a", false);
        let response = trusted
            .publish_evidence(PublishEvidenceRequest {
                protocol_version: version(),
                envelope: Some(wire_envelope(&invalid)),
                payload,
            })
            .await
            .expect("semantic response")
            .into_inner();
        assert_eq!(response.status, PublicationStatus::InvalidSignature as i32);
        assert_eq!(
            trusted
                .query_observer_projection(QueryObserverProjectionRequest {
                    protocol_version: Some(proto::ProtocolVersion { major: 9, minor: 0 }),
                    ..query()
                })
                .await
                .expect_err("version")
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            trusted
                .query_observer_projection(QueryObserverProjectionRequest {
                    projection_kind: 99,
                    ..query()
                })
                .await
                .expect_err("unknown critical enum")
                .code(),
            Code::InvalidArgument
        );
        let (oversized, _, _) = signed_envelope("tenant-a", true);
        assert_eq!(
            trusted
                .publish_evidence(PublishEvidenceRequest {
                    protocol_version: version(),
                    envelope: Some(wire_envelope(&oversized)),
                    payload: vec![0; 4 * 1024],
                })
                .await
                .expect_err("transport-sized request")
                .code(),
            // tonic maps a protobuf message exceeding the decode limit to
            // `OutOfRange`; the request never reaches C1 or EvidenceRuntime.
            Code::OutOfRange
        );
        server.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn valid_certificate_without_publish_or_observer_permission_is_denied_and_shutdown_is_clean()
     {
        let pki = TestPki::new();
        let server = start_server(&pki).await;
        let mut limited = client(&server, &pki, Some(&pki.restricted))
            .await
            .expect("client");
        let (envelope, payload, _) = signed_envelope("tenant-a", true);
        assert_eq!(
            limited
                .publish_evidence(PublishEvidenceRequest {
                    protocol_version: version(),
                    envelope: Some(wire_envelope(&envelope)),
                    payload,
                })
                .await
                .expect_err("publish denied")
                .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            limited
                .query_observer_projection(query())
                .await
                .expect_err("observer denied")
                .code(),
            Code::PermissionDenied
        );
        server.stop().await;
    }

    fn small_admission_limits() -> RpcAdmissionLimits {
        RpcAdmissionLimits {
            max_active_per_principal: 1,
            max_waiting_global: 2,
            max_waiting_per_principal: 1,
            max_tracked_principals: 2,
            global_refill_per_second: 1_000,
            global_burst: 16,
            principal_refill_per_second: 1_000,
            principal_burst: 16,
        }
    }

    async fn wait_for_admission_queue(controller: &AdmissionController, expected: usize) {
        for _ in 0..8 {
            let changed = controller.changed.notified();
            if controller.diagnostics().waiting == expected {
                return;
            }
            tokio::time::timeout(Duration::from_secs(1), changed)
                .await
                .expect("admission queue state changed");
        }
        panic!("admission queue did not reach expected depth {expected}");
    }

    #[test]
    fn token_bucket_refill_is_monotonic_and_bounded() {
        let base = Instant::now();
        let mut bucket = TokenBucket {
            tokens: 0,
            last_refill: base,
        };
        bucket.refill(base + Duration::from_millis(500), 4, 3);
        assert_eq!(bucket.tokens, 2);
        bucket.refill(base + Duration::from_secs(2), 4, 3);
        assert_eq!(bucket.tokens, 3);
        assert_eq!(
            bucket.wait_for_token(base + Duration::from_secs(2), 4),
            Duration::ZERO
        );
    }

    #[test]
    fn invalid_admission_configuration_is_rejected() {
        let mut invalid = small_admission_limits();
        invalid.max_active_per_principal = 0;
        assert_eq!(
            AdmissionController::new(1, invalid).expect_err("zero bound"),
            RpcAdmissionConfigError::ZeroBound
        );
        let mut invalid = small_admission_limits();
        invalid.max_active_per_principal = 2;
        assert_eq!(
            AdmissionController::new(1, invalid).expect_err("per-principal active"),
            RpcAdmissionConfigError::PerPrincipalActiveExceedsGlobal
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bounded_admission_is_fair_and_releases_cancelled_waiters() {
        let controller = AdmissionController::new(1, small_admission_limits()).expect("limits");
        let noisy = ConsumerIdentity("noisy".into());
        let quiet = ConsumerIdentity("quiet".into());
        let first = controller
            .acquire(noisy.clone(), Instant::now() + Duration::from_secs(2))
            .await
            .expect("first admission");

        let noisy_wait = {
            let controller = controller.clone();
            let noisy = noisy.clone();
            tokio::spawn(async move {
                controller
                    .acquire(noisy, Instant::now() + Duration::from_secs(2))
                    .await
            })
        };
        wait_for_admission_queue(&controller, 1).await;
        let quiet_wait = {
            let controller = controller.clone();
            let quiet = quiet.clone();
            tokio::spawn(async move {
                controller
                    .acquire(quiet, Instant::now() + Duration::from_secs(2))
                    .await
            })
        };
        wait_for_admission_queue(&controller, 2).await;
        drop(first);
        let quiet_permit = tokio::time::timeout(Duration::from_millis(250), quiet_wait)
            .await
            .expect("quiet principal makes progress")
            .expect("quiet join")
            .expect("quiet permit");
        assert_eq!(controller.diagnostics().active, 1);
        drop(quiet_permit);
        let noisy_permit = tokio::time::timeout(Duration::from_millis(250), noisy_wait)
            .await
            .expect("noisy principal resumes")
            .expect("noisy join")
            .expect("noisy permit");
        drop(noisy_permit);
        assert_eq!(controller.diagnostics().waiting, 0);
        assert!(controller.diagnostics().peak_active <= 1);

        let held = controller
            .acquire(noisy.clone(), Instant::now() + Duration::from_secs(2))
            .await
            .expect("held permit");
        let cancelled = {
            let controller = controller.clone();
            tokio::spawn(async move {
                controller
                    .acquire(noisy, Instant::now() + Duration::from_secs(2))
                    .await
            })
        };
        wait_for_admission_queue(&controller, 1).await;
        cancelled.abort();
        let _ = cancelled.await;
        wait_for_admission_queue(&controller, 0).await;
        assert_eq!(controller.diagnostics().waiting, 0);
        assert!(controller.diagnostics().cancelled_before_admission >= 1);
        drop(held);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn three_eligible_principals_make_bounded_fifo_progress() {
        // This is intentionally an admission test, rather than a completion
        // latency claim.  A is the most recently granted principal, so B must
        // be preferred first; afterwards the older A ticket is eligible, and
        // C remains ahead of every subsequently enqueued ticket.  Thus C
        // cannot be indefinitely bypassed by an A/B alternation.
        let limits = RpcAdmissionLimits {
            max_active_per_principal: 1,
            max_waiting_global: 6,
            max_waiting_per_principal: 2,
            max_tracked_principals: 3,
            global_refill_per_second: 1_000,
            global_burst: 16,
            principal_refill_per_second: 1_000,
            principal_burst: 16,
        };
        let controller = AdmissionController::new(1, limits).expect("limits");
        let principal_a = ConsumerIdentity("fair-a".into());
        let principal_b = ConsumerIdentity("fair-b".into());
        let principal_c = ConsumerIdentity("fair-c".into());
        let held_a = controller
            .acquire(principal_a.clone(), Instant::now() + Duration::from_secs(2))
            .await
            .expect("initial A admission");

        let (grants, mut observed) = mpsc::channel(3);
        for (index, principal) in [
            principal_a.clone(),
            principal_b.clone(),
            principal_c.clone(),
        ]
        .into_iter()
        .enumerate()
        {
            let task_controller = controller.clone();
            let grants = grants.clone();
            tokio::spawn(async move {
                let permit = task_controller
                    .acquire(principal.clone(), Instant::now() + Duration::from_secs(2))
                    .await
                    .expect("queued admission");
                // Send before releasing.  The next grant cannot occur until
                // this message has established the observed order.
                grants.send(principal).await.expect("grant observation");
                drop(permit);
            });
            // Make ticket order deterministic; fairness is defined over the
            // controller's FIFO tickets, not Tokio task scheduling.
            wait_for_admission_queue(&controller, index + 1).await;
        }
        drop(grants);
        drop(held_a);

        let mut order = Vec::new();
        while let Some(principal) = tokio::time::timeout(Duration::from_secs(1), observed.recv())
            .await
            .expect("bounded fair progress")
        {
            order.push(principal.0);
        }
        assert_eq!(order, ["fair-b", "fair-a", "fair-c"]);
        let diagnostics = controller.diagnostics();
        assert_eq!(diagnostics.active, 0);
        assert_eq!(diagnostics.waiting, 0);
        assert!(diagnostics.peak_waiting >= 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admission_queue_and_deadline_are_bounded_before_execution() {
        let controller = AdmissionController::new(1, small_admission_limits()).expect("limits");
        let principal = ConsumerIdentity("consumer-a".into());
        let held = controller
            .acquire(principal.clone(), Instant::now() + Duration::from_secs(2))
            .await
            .expect("held permit");
        let waiting = {
            let controller = controller.clone();
            let principal = principal.clone();
            tokio::spawn(async move {
                controller
                    .acquire(principal, Instant::now() + Duration::from_secs(2))
                    .await
            })
        };
        wait_for_admission_queue(&controller, 1).await;
        assert_eq!(
            controller
                .acquire(principal.clone(), Instant::now() + Duration::from_secs(1))
                .await
                .expect_err("per-principal queue full")
                .code(),
            Code::ResourceExhausted
        );
        let expired = controller
            .acquire(
                ConsumerIdentity("other-principal".into()),
                Instant::now() + Duration::from_millis(1),
            )
            .await
            .expect_err("deadline while waiting");
        assert_eq!(expired.code(), Code::DeadlineExceeded);
        assert!(controller.diagnostics().deadline_before_admission >= 1);
        // Releasing the admitted work drains the original waiter
        // deterministically; the expired ticket has already been removed.
        drop(held);
        drop(
            tokio::time::timeout(Duration::from_millis(250), waiting)
                .await
                .expect("waiting admission completes")
                .expect("waiting join")
                .expect("waiting permit"),
        );
        assert_eq!(controller.diagnostics().waiting, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mtls_connections_share_principal_admission_and_overload_is_precommit() {
        let pki = TestPki::new();
        let database = temp_path("admission-mtls");
        let gate = Arc::new(crate::durable_effect::DurableCommitGate::new());
        let server = start_server_at_with_controls(
            &pki,
            database.clone(),
            false,
            Some(gate.clone()),
            None,
            RpcLifecycleLimits {
                max_deadline: Duration::from_secs(2),
                max_in_flight_operations: 1,
            },
            RpcAdmissionLimits {
                max_active_per_principal: 1,
                max_waiting_global: 1,
                max_waiting_per_principal: 1,
                max_tracked_principals: 2,
                global_refill_per_second: 1_000,
                global_burst: 16,
                principal_refill_per_second: 1_000,
                principal_burst: 16,
            },
        )
        .await;
        let mut first = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("first TLS connection");
        let mut second = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("second TLS connection");
        let first_prepared = first
            .prepare_effect_attempt(effect_prepare("admission-r1"))
            .await
            .expect("first prepare")
            .into_inner()
            .prepared
            .expect("first handle");
        let second_prepared = second
            .prepare_effect_attempt(effect_prepare("admission-r2"))
            .await
            .expect("second prepare")
            .into_inner()
            .prepared
            .expect("second handle");
        let first_attempt = tokio::spawn(async move {
            first
                .attempt_guarded_effect(effect_attempt(first_prepared))
                .await
        });
        let entered = gate.clone();
        tokio::task::spawn_blocking(move || entered.wait_until_entered())
            .await
            .expect("first commit entered");
        let second_attempt = tokio::spawn(async move {
            second
                .attempt_guarded_effect(effect_attempt(second_prepared))
                .await
        });
        wait_for_admission_queue(server.admission.as_ref(), 1).await;
        let mut third = client(&server, &pki, Some(&pki.trusted))
            .await
            .expect("third TLS connection");
        assert_eq!(
            third
                .query_observer_projection(query())
                .await
                .expect_err("queue capacity applies across TLS connections")
                .code(),
            Code::ResourceExhausted
        );
        let before_release = server.admission.diagnostics();
        assert_eq!(before_release.active, 1);
        assert_eq!(before_release.waiting, 1);
        assert!(before_release.peak_active <= 1);
        gate.release();
        for attempt in [first_attempt, second_attempt] {
            assert_eq!(
                attempt
                    .await
                    .expect("attempt task")
                    .expect("durable commit")
                    .into_inner()
                    .outcome,
                EffectOutcomeKind::ConfirmedDurableCommit as i32
            );
        }
        let diagnostics = server.admission.diagnostics();
        assert_eq!(diagnostics.active, 0);
        assert_eq!(diagnostics.waiting, 0);
        assert!(diagnostics.rejected_queue_full >= 1);
        server.stop().await;
        let recovered = DurableTransactionalReferenceSink::open(
            database.clone(),
            "grpc-sink".into(),
            DurableSinkLimits {
                max_retained_requests: 4,
            },
        )
        .expect("reopen durable sink");
        assert_eq!(
            recovered
                .value(&ResourceId("grpc-counter".into()))
                .expect("counter"),
            Some(2_i64.to_be_bytes().to_vec())
        );
        drop(recovered);
        let _ = std::fs::remove_file(database);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bounded_scheduler_load_characterization_is_reproducible() {
        let limits = RpcAdmissionLimits {
            max_active_per_principal: 1,
            max_waiting_global: 8,
            max_waiting_per_principal: 4,
            max_tracked_principals: 2,
            global_refill_per_second: 1_000,
            global_burst: 16,
            principal_refill_per_second: 1_000,
            principal_burst: 16,
        };
        let controller = AdmissionController::new(2, limits).expect("limits");
        let principal_a = ConsumerIdentity("load-a".into());
        let principal_b = ConsumerIdentity("load-b".into());
        let held_a = controller
            .acquire(principal_a.clone(), Instant::now() + Duration::from_secs(2))
            .await
            .expect("seed a");
        let held_b = controller
            .acquire(principal_b.clone(), Instant::now() + Duration::from_secs(2))
            .await
            .expect("seed b");
        let (observed, mut waits) = mpsc::channel(6);
        let mut tasks = Vec::new();
        for index in 0..6 {
            let controller = controller.clone();
            let principal = if index % 2 == 0 {
                principal_a.clone()
            } else {
                principal_b.clone()
            };
            let observed = observed.clone();
            tasks.push(tokio::spawn(async move {
                let started = Instant::now();
                let permit = controller
                    .acquire(principal, Instant::now() + Duration::from_secs(2))
                    .await
                    .expect("load admission");
                observed
                    .send(started.elapsed())
                    .await
                    .expect("load observation");
                drop(permit);
            }));
        }
        drop(observed);
        wait_for_admission_queue(&controller, 6).await;
        drop(held_a);
        drop(held_b);
        let mut samples = Vec::new();
        while let Some(wait) = waits.recv().await {
            samples.push(wait);
        }
        for task in tasks {
            task.await.expect("load task");
        }
        samples.sort_unstable();
        assert_eq!(samples.len(), 6);
        let percentile = |numerator: usize| samples[(samples.len() * numerator).div_ceil(100) - 1];
        let diagnostics = controller.diagnostics();
        println!(
            "C3b scheduler load: attempts=8 admitted={} rejected=0 peak_active={} peak_waiting={} p50_us={} p95_us={} p99_us={}",
            diagnostics.admitted,
            diagnostics.peak_active,
            diagnostics.peak_waiting,
            percentile(50).as_micros(),
            percentile(95).as_micros(),
            percentile(99).as_micros(),
        );
        assert_eq!(diagnostics.admitted, 8);
        assert!(diagnostics.peak_active <= 2);
        assert!(diagnostics.peak_waiting >= 6);
        assert_eq!(diagnostics.waiting, 0);
        assert_eq!(diagnostics.active, 0);
    }
}
