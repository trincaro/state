//! Redb-backed B3 durable guarded sink and B3b outcome reconciliation.
//!
//! This is deliberately a sink-local durable transaction domain. It does not
//! claim atomicity with R4I-A Evidence storage or with any external device,
//! database, HTTP service, or transport.

use crate::guarded_effect::{
    AuthorityEvidence, AuthorityHolderId, AuthorityProvider, FenceEvidence, FenceInstallOutcome,
    FenceToken, GuardEvidence, LeaseContext, RequestIdentity, SinkCommitContext,
    TransactionalReferenceSink,
};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(test)]
use std::sync::Condvar;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use trincaro_state_kernel::{
    AtCommitRequirement, AuthorityRequirement, CandidateId, DependencyId, EffectOperation,
    PreparedEffectAttempt, ResourceId, VersionedIdentity,
};

const EFFECT_METADATA: TableDefinition<&str, &[u8]> = TableDefinition::new("b3-effect-metadata");
const EFFECT_RESOURCES: TableDefinition<&str, &[u8]> = TableDefinition::new("b3-effect-resources");
const EFFECT_AUTHORITIES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("b3-effect-authorities");
const EFFECT_FENCES: TableDefinition<&str, &[u8]> = TableDefinition::new("b3-effect-fences");
const EFFECT_PREDICATES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("b3-effect-predicates");
const EFFECT_REQUESTS: TableDefinition<&str, &[u8]> = TableDefinition::new("b3-effect-requests");
const EFFECT_RECEIPTS: TableDefinition<&str, &[u8]> = TableDefinition::new("b3-effect-receipts");

const EFFECT_STORAGE_VERSION: &[u8] = b"TRINCARO-STATE-R4IB3A-EFFECT-1";
const EFFECT_LAYOUT: &[u8] = b"resources+authorities+fences+predicates+requests+receipts";
const VERSION_KEY: &str = "storage-version";
const LAYOUT_KEY: &str = "layout";
const DOMAIN_KEY: &str = "sink-domain";
const REQUEST_CAPACITY_KEY: &str = "request-capacity";
const REQUEST_COUNT_KEY: &str = "request-count";
const COMMIT_SEQUENCE_KEY: &str = "commit-sequence";

/// Deterministic test-only pause immediately before a guarded transaction
/// mutates its protected resource. It makes the transport cancellation tests
/// exercise a real in-flight redb transaction rather than timing sleeps.
#[cfg(test)]
pub(crate) struct DurableCommitGate {
    state: Mutex<DurableCommitGateState>,
    changed: Condvar,
}

#[cfg(test)]
struct DurableCommitGateState {
    entered: bool,
    released: bool,
}

#[cfg(test)]
impl DurableCommitGate {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(DurableCommitGateState {
                entered: false,
                released: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn wait(&self) {
        let mut state = self.state.lock().expect("durable commit gate mutex");
        state.entered = true;
        self.changed.notify_all();
        while !state.released {
            state = self.changed.wait(state).expect("durable commit gate wait");
        }
    }

    pub(crate) fn wait_until_entered(&self) {
        let state = self.state.lock().expect("durable commit gate mutex");
        let (state, _) = self
            .changed
            .wait_timeout_while(state, std::time::Duration::from_secs(5), |state| {
                !state.entered
            })
            .expect("durable commit gate wait");
        assert!(
            state.entered,
            "operation did not reach the durable commit gate"
        );
    }

    pub(crate) fn release(&self) {
        let mut state = self.state.lock().expect("durable commit gate mutex");
        state.released = true;
        self.changed.notify_all();
    }
}

/// Test-only teardown accounting for durable sink owners.  `SinkDropRelease`
/// is deliberately the last field of the sink: Rust drops fields in
/// declaration order, so its counter changes only after that sink's
/// `Arc<Database>` has been dropped and redb has had the opportunity to
/// release its exclusive file lock.
#[cfg(test)]
pub(crate) struct DurableSinkDropTracker {
    owners: AtomicUsize,
}

#[cfg(test)]
impl DurableSinkDropTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            owners: AtomicUsize::new(1),
        })
    }

    pub(crate) fn owners(&self) -> usize {
        self.owners.load(Ordering::Acquire)
    }
}

#[cfg(test)]
struct SinkDropRelease {
    tracker: Arc<DurableSinkDropTracker>,
}

#[cfg(test)]
impl SinkDropRelease {
    fn new() -> Self {
        Self {
            tracker: DurableSinkDropTracker::new(),
        }
    }

    fn tracker(&self) -> Arc<DurableSinkDropTracker> {
        self.tracker.clone()
    }
}

#[cfg(test)]
impl Clone for SinkDropRelease {
    fn clone(&self) -> Self {
        self.tracker.owners.fetch_add(1, Ordering::AcqRel);
        Self {
            tracker: self.tracker.clone(),
        }
    }
}

#[cfg(test)]
impl Drop for SinkDropRelease {
    fn drop(&mut self) {
        let previous = self.tracker.owners.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "durable sink teardown accounting underflow");
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DurableRequestIdentity {
    scope: String,
    request: RequestIdentity,
}

impl DurableRequestIdentity {
    pub fn new(scope: String, request: RequestIdentity) -> Option<Self> {
        (!scope.is_empty() && !request.0.is_empty()).then_some(Self { scope, request })
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    pub fn request(&self) -> &RequestIdentity {
        &self.request
    }
}

/// B3a's durable path requires an explicit, persistently scoped request
/// identity. Its resource/value must still exactly match the kernel attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableSinkCommitContext {
    pub attempt_id: crate::guarded_effect::EffectAttemptId,
    pub resource: ResourceId,
    pub value: Vec<u8>,
    pub request: DurableRequestIdentity,
}

impl DurableSinkCommitContext {
    fn volatile_context(&self) -> SinkCommitContext {
        SinkCommitContext {
            attempt_id: self.attempt_id.clone(),
            resource: self.resource.clone(),
            value: self.value.clone(),
            request_identity: Some(self.request.request.clone()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiptGuardContext {
    NoAuthority,
    CurrentAuthority {
        holder: AuthorityHolderId,
        generation: crate::guarded_effect::AuthorityGeneration,
    },
    MonotonicFence(FenceToken),
}

/// A receipt is evidence of a committed mutation in this redb sink domain.
/// It is neither an observation of an external effect nor a generic
/// cross-system exactly-once guarantee.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableEffectReceipt {
    request: DurableRequestIdentity,
    effect_spec: VersionedIdentity,
    candidate: CandidateId,
    resource: ResourceId,
    operation: EffectOperation,
    commit_sequence: u64,
    guard: ReceiptGuardContext,
    storage_version: String,
}

/// Opaque, caller-held proof of the semantic operation a caller is permitted
/// to reconcile. It is constructed from a kernel-prepared attempt and never
/// from a raw request identifier alone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedDurableOperationBinding {
    request: DurableRequestIdentity,
    binding: Vec<u8>,
    effect_spec: VersionedIdentity,
    candidate: CandidateId,
    resource: ResourceId,
    operation: EffectOperation,
    guard: ReceiptGuardContext,
}

/// Stable, read-only reconciliation material. It is created from a prepared
/// semantic attempt before submission, retained by the caller, and is never an
/// authority capability or an effect-execution API. The sink still verifies
/// this material against its durable request ledger and receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableReconciliationReference {
    request: DurableRequestIdentity,
    binding: Vec<u8>,
    effect_spec: VersionedIdentity,
    candidate: CandidateId,
    resource: ResourceId,
    operation: EffectOperation,
    guard: ReceiptGuardContext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconciliationInputError {
    RejectedBinding,
    UnsupportedGuardContract,
}

/// A reconciliation result is observational only: it never applies a
/// protected mutation, changes authority/fence state, or treats absence as
/// proof that a request never committed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableOutcomeReconciliation {
    HistoricalCommittedReceipt(Box<DurableEffectReceipt>),
    RequestBindingConflict,
    NotFoundInConsistentSnapshot,
    ReconciliationUnavailable,
    CorruptOrInconsistentDurableState,
}

impl DurableEffectReceipt {
    pub fn request(&self) -> &DurableRequestIdentity {
        &self.request
    }
    pub fn effect_spec(&self) -> &VersionedIdentity {
        &self.effect_spec
    }
    pub fn candidate(&self) -> &CandidateId {
        &self.candidate
    }
    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }
    pub fn operation(&self) -> &EffectOperation {
        &self.operation
    }
    pub fn commit_sequence(&self) -> u64 {
        self.commit_sequence
    }
    pub fn guard(&self) -> &ReceiptGuardContext {
        &self.guard
    }
    pub fn storage_version(&self) -> &str {
        &self.storage_version
    }
}

impl ReceiptGuardContext {
    pub fn current_authority(
        holder: AuthorityHolderId,
        generation: crate::guarded_effect::AuthorityGeneration,
    ) -> Self {
        Self::CurrentAuthority { holder, generation }
    }

    pub fn monotonic_fence(token: FenceToken) -> Self {
        Self::MonotonicFence(token)
    }
}

impl DurableReconciliationReference {
    pub fn request(&self) -> &DurableRequestIdentity {
        &self.request
    }

    pub fn binding(&self) -> &[u8] {
        &self.binding
    }

    pub fn effect_spec(&self) -> &VersionedIdentity {
        &self.effect_spec
    }

    pub fn candidate(&self) -> &CandidateId {
        &self.candidate
    }

    pub fn resource(&self) -> &ResourceId {
        &self.resource
    }

    pub fn operation(&self) -> &EffectOperation {
        &self.operation
    }

    pub fn guard(&self) -> &ReceiptGuardContext {
        &self.guard
    }

    /// Rehydrates only read-only expected-binding material. The public
    /// constructor does not confer permission: C1 authorizes the caller and
    /// the durable sink compares this exact binding with retained records.
    pub fn from_parts(
        request: DurableRequestIdentity,
        binding: Vec<u8>,
        effect_spec: VersionedIdentity,
        candidate: CandidateId,
        resource: ResourceId,
        operation: EffectOperation,
        guard: ReceiptGuardContext,
    ) -> Option<Self> {
        (!binding.is_empty()
            && !effect_spec.identity.is_empty()
            && !candidate.0.is_empty()
            && !resource.0.is_empty()
            && !operation.identity.is_empty())
        .then_some(Self {
            request,
            binding,
            effect_spec,
            candidate,
            resource,
            operation,
            guard,
        })
    }
}

impl ExpectedDurableOperationBinding {
    pub fn reconciliation_reference(&self) -> DurableReconciliationReference {
        DurableReconciliationReference {
            request: self.request.clone(),
            binding: self.binding.clone(),
            effect_spec: self.effect_spec.clone(),
            candidate: self.candidate.clone(),
            resource: self.resource.clone(),
            operation: self.operation.clone(),
            guard: self.guard.clone(),
        }
    }

    pub fn from_reconciliation_reference(value: DurableReconciliationReference) -> Self {
        Self {
            request: value.request,
            binding: value.binding,
            effect_spec: value.effect_spec,
            candidate: value.candidate,
            resource: value.resource,
            operation: value.operation,
            guard: value.guard,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableGuardedCommitOutcome {
    Committed(DurableEffectReceipt),
    HistoricalReceipt(DurableEffectReceipt),
    RejectedBinding,
    RejectedRequestConflict,
    RejectedObligation(DependencyId),
    RejectedAuthority,
    RejectedFence,
    RejectedCapacity,
    UnsupportedGuardContract,
    DefinitivePreCommitFailure,
    /// The adapter could not establish whether its transaction committed.
    /// Callers must reconcile by reading/retrying the same request identity.
    UnknownCommitOutcome,
}

/// B3a's durable counterpart to the B2 `EffectSink`. It intentionally has a
/// distinct result type so a durable receipt cannot be confused with B2's
/// volatile `CommittedNonDurable` result.
pub trait DurableEffectSink {
    fn guarded_commit_durable(
        &self,
        attempt: &PreparedEffectAttempt,
        authority: GuardEvidence,
        context: DurableSinkCommitContext,
    ) -> DurableGuardedCommitOutcome;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurableSinkError {
    Unavailable,
    Corrupt,
    UnsupportedVersion,
    ConfigurationMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableSinkLimits {
    pub max_retained_requests: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableSinkRecovery {
    pub resources: u64,
    pub authorities: u64,
    pub fences: u64,
    pub requests: u64,
    pub receipts: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredAuthority {
    resource: String,
    holder: String,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredFence {
    resource: String,
    token: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredRequest {
    binding: Vec<u8>,
    receipt_key: String,
}

#[derive(Serialize, Deserialize)]
enum StoredGuard {
    NoAuthority,
    CurrentAuthority { holder: String, generation: u64 },
    MonotonicFence { token: u64 },
}

#[derive(Serialize, Deserialize)]
struct StoredReceipt {
    scope: String,
    request: String,
    effect_spec_identity: String,
    effect_spec_version: u64,
    candidate: String,
    resource: String,
    operation_identity: String,
    operation_parameters: Vec<u8>,
    commit_sequence: u64,
    guard: StoredGuard,
    storage_version: String,
}

/// A real durable reference sink. redb's single write transaction is the
/// serialization boundary for sink state, request ledger, receipt, and
/// protected mutation. `fail_before_commit` is deterministic test injection;
/// it represents a known pre-commit failure only.
pub struct DurableTransactionalReferenceSink {
    database: Arc<Database>,
    domain: String,
    limits: DurableSinkLimits,
    fail_before_commit: Mutex<bool>,
    response_lost_after_commit: Mutex<bool>,
    reconciliation_unavailable: Mutex<bool>,
    #[cfg(test)]
    precommit_gate: Mutex<Option<Arc<DurableCommitGate>>>,
    // Must remain last: see `SinkDropRelease`.
    #[cfg(test)]
    drop_release: SinkDropRelease,
}

impl Clone for DurableTransactionalReferenceSink {
    fn clone(&self) -> Self {
        Self {
            database: self.database.clone(),
            domain: self.domain.clone(),
            limits: self.limits,
            fail_before_commit: Mutex::new(false),
            response_lost_after_commit: Mutex::new(false),
            reconciliation_unavailable: Mutex::new(false),
            #[cfg(test)]
            precommit_gate: Mutex::new(None),
            #[cfg(test)]
            drop_release: self.drop_release.clone(),
        }
    }
}

impl DurableTransactionalReferenceSink {
    /// Test-only teardown tracker for a fixture that must reopen this sink's
    /// redb file exclusively after transport teardown. It accounts for sink
    /// drops only after each `Arc<Database>` field has itself been dropped.
    #[cfg(test)]
    pub(crate) fn drop_tracker(&self) -> Arc<DurableSinkDropTracker> {
        self.drop_release.tracker()
    }

    /// The durable transaction domain. Consumer adapters must authorize this
    /// separately from a caller-provided request identity.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn open(
        path: impl AsRef<Path>,
        domain: String,
        limits: DurableSinkLimits,
    ) -> Result<Self, DurableSinkError> {
        if domain.is_empty() || limits.max_retained_requests == 0 {
            return Err(DurableSinkError::ConfigurationMismatch);
        }
        let existed = path.as_ref().exists();
        let database = Arc::new(Database::create(path).map_err(|_| DurableSinkError::Unavailable)?);
        let write = database
            .begin_write()
            .map_err(|_| DurableSinkError::Unavailable)?;
        let result = (|| {
            let mut metadata = write
                .open_table(EFFECT_METADATA)
                .map_err(|_| DurableSinkError::Unavailable)?;
            let version = get_bytes(&metadata, VERSION_KEY)?;
            match version.as_deref() {
                Some(EFFECT_STORAGE_VERSION) => validate_metadata(&metadata, &domain, limits)?,
                Some(_) => return Err(DurableSinkError::UnsupportedVersion),
                None if existed => return Err(DurableSinkError::Corrupt),
                None => {
                    metadata
                        .insert(VERSION_KEY, EFFECT_STORAGE_VERSION)
                        .map_err(|_| DurableSinkError::Unavailable)?;
                    metadata
                        .insert(LAYOUT_KEY, EFFECT_LAYOUT)
                        .map_err(|_| DurableSinkError::Unavailable)?;
                    metadata
                        .insert(DOMAIN_KEY, domain.as_bytes())
                        .map_err(|_| DurableSinkError::Unavailable)?;
                    put_u64(
                        &mut metadata,
                        REQUEST_CAPACITY_KEY,
                        limits.max_retained_requests,
                    )?;
                    put_u64(&mut metadata, REQUEST_COUNT_KEY, 0)?;
                    put_u64(&mut metadata, COMMIT_SEQUENCE_KEY, 0)?;
                }
            }
            write
                .open_table(EFFECT_RESOURCES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            write
                .open_table(EFFECT_AUTHORITIES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            write
                .open_table(EFFECT_FENCES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            write
                .open_table(EFFECT_PREDICATES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            write
                .open_table(EFFECT_REQUESTS)
                .map_err(|_| DurableSinkError::Unavailable)?;
            write
                .open_table(EFFECT_RECEIPTS)
                .map_err(|_| DurableSinkError::Unavailable)?;
            Ok(())
        })();
        match result {
            Ok(()) => write.commit().map_err(|_| DurableSinkError::Unavailable)?,
            Err(error) => return Err(error),
        }
        Ok(Self {
            database,
            domain,
            limits,
            fail_before_commit: Mutex::new(false),
            response_lost_after_commit: Mutex::new(false),
            reconciliation_unavailable: Mutex::new(false),
            #[cfg(test)]
            precommit_gate: Mutex::new(None),
            #[cfg(test)]
            drop_release: SinkDropRelease::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn install_precommit_gate(&self, gate: Arc<DurableCommitGate>) {
        *self.precommit_gate.lock().expect("precommit-gate mutex") = Some(gate);
    }

    #[cfg(test)]
    fn wait_precommit_gate(&self) {
        if let Some(gate) = self
            .precommit_gate
            .lock()
            .expect("precommit-gate mutex")
            .clone()
        {
            gate.wait();
        }
    }

    #[cfg(test)]
    fn inject_precommit_failure(&self) {
        *self
            .fail_before_commit
            .lock()
            .expect("failure-injection mutex") = true;
    }

    /// Test-only response-loss injection. The redb transaction has already
    /// committed when this makes `guarded_commit` return `UnknownCommitOutcome`.
    #[cfg(test)]
    pub(crate) fn inject_response_loss_after_commit(&self) {
        *self
            .response_lost_after_commit
            .lock()
            .expect("response-loss mutex") = true;
    }

    #[cfg(test)]
    fn inject_reconciliation_unavailable(&self) {
        *self
            .reconciliation_unavailable
            .lock()
            .expect("reconciliation-unavailable mutex") = true;
    }

    pub fn replace_current_authority(
        &self,
        next: AuthorityEvidence,
    ) -> Result<(), DurableSinkError> {
        let write = self
            .database
            .begin_write()
            .map_err(|_| DurableSinkError::Unavailable)?;
        let result = (|| {
            let metadata = write
                .open_table(EFFECT_METADATA)
                .map_err(|_| DurableSinkError::Unavailable)?;
            validate_metadata(&metadata, &self.domain, self.limits)?;
            let stored = StoredAuthority {
                resource: next.resource().0.clone(),
                holder: next.holder().0.clone(),
                generation: next.generation().value(),
            };
            let mut table = write
                .open_table(EFFECT_AUTHORITIES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            let key = resource_key(next.resource());
            let encoded = json(&stored)?;
            table
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|_| DurableSinkError::Unavailable)?;
            Ok(())
        })();
        match result {
            Ok(()) => write.commit().map_err(|_| DurableSinkError::Unavailable),
            Err(error) => Err(error),
        }
    }

    pub fn install_fence(
        &self,
        presented: FenceEvidence,
    ) -> Result<FenceInstallOutcome, DurableSinkError> {
        let write = self
            .database
            .begin_write()
            .map_err(|_| DurableSinkError::Unavailable)?;
        let result = (|| {
            let metadata = write
                .open_table(EFFECT_METADATA)
                .map_err(|_| DurableSinkError::Unavailable)?;
            validate_metadata(&metadata, &self.domain, self.limits)?;
            let key = resource_key(presented.resource());
            let mut fences = write
                .open_table(EFFECT_FENCES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            if let Some(value) = fences
                .get(key.as_str())
                .map_err(|_| DurableSinkError::Unavailable)?
            {
                let current: StoredFence = decode(value.value())?;
                validate_fence(&current)?;
                if presented.token().value() < current.token {
                    return Ok(FenceInstallOutcome::RejectedStale);
                }
            }
            let next = StoredFence {
                resource: presented.resource().0.clone(),
                token: presented.token().value(),
            };
            let encoded = json(&next)?;
            fences
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|_| DurableSinkError::Unavailable)?;
            Ok(FenceInstallOutcome::Installed)
        })();
        match result {
            Ok(outcome) => {
                write.commit().map_err(|_| DurableSinkError::Unavailable)?;
                Ok(outcome)
            }
            Err(error) => Err(error),
        }
    }

    pub fn set_at_commit_predicate(
        &self,
        resource: ResourceId,
        dependency: DependencyId,
        value: bool,
    ) -> Result<(), DurableSinkError> {
        let write = self
            .database
            .begin_write()
            .map_err(|_| DurableSinkError::Unavailable)?;
        let result = (|| {
            let metadata = write
                .open_table(EFFECT_METADATA)
                .map_err(|_| DurableSinkError::Unavailable)?;
            validate_metadata(&metadata, &self.domain, self.limits)?;
            let key = predicate_key(&resource, &dependency);
            let mut table = write
                .open_table(EFFECT_PREDICATES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            table
                .insert(key.as_str(), &[u8::from(value)][..])
                .map_err(|_| DurableSinkError::Unavailable)?;
            Ok(())
        })();
        match result {
            Ok(()) => write.commit().map_err(|_| DurableSinkError::Unavailable),
            Err(error) => Err(error),
        }
    }

    pub fn value(&self, resource: &ResourceId) -> Result<Option<Vec<u8>>, DurableSinkError> {
        let read = self
            .database
            .begin_read()
            .map_err(|_| DurableSinkError::Unavailable)?;
        let metadata = read
            .open_table(EFFECT_METADATA)
            .map_err(|_| DurableSinkError::Corrupt)?;
        validate_metadata(&metadata, &self.domain, self.limits)?;
        let table = read
            .open_table(EFFECT_RESOURCES)
            .map_err(|_| DurableSinkError::Corrupt)?;
        table
            .get(resource_key(resource).as_str())
            .map_err(|_| DurableSinkError::Corrupt)
            .map(|value| value.map(|entry| entry.value().to_vec()))
    }

    /// Derives the opaque expected binding required for a read-only outcome
    /// reconciliation. This checks only the immutable prepared-attempt/context
    /// relation; current authority is intentionally not consulted because a
    /// historical receipt does not authorize a new effect.
    pub fn expected_binding(
        &self,
        attempt: &PreparedEffectAttempt,
        authority: &GuardEvidence,
        context: &DurableSinkCommitContext,
    ) -> Result<ExpectedDurableOperationBinding, ReconciliationInputError> {
        if !TransactionalReferenceSink::validate_attempt_binding(
            attempt,
            &context.volatile_context(),
        ) || context.request.scope != self.domain
        {
            return Err(ReconciliationInputError::RejectedBinding);
        }
        let guard = guard_context(authority)
            .map_err(|_| ReconciliationInputError::UnsupportedGuardContract)?;
        Ok(ExpectedDurableOperationBinding {
            request: context.request.clone(),
            binding: operation_binding(attempt, authority),
            effect_spec: attempt.effect_spec().clone(),
            candidate: attempt.candidate().id().clone(),
            resource: context.resource.clone(),
            operation: attempt.operation().clone(),
            guard,
        })
    }

    /// Reads one retained request/receipt pair in a consistent redb read
    /// snapshot. It is deliberately not a new effect execution API: it does
    /// not validate present authority, apply a mutation, install a fence, or
    /// turn an absent record into a permission to submit a new request.
    pub fn reconcile_outcome(
        &self,
        request: &DurableRequestIdentity,
        expected: &ExpectedDurableOperationBinding,
    ) -> DurableOutcomeReconciliation {
        if request != &expected.request || request.scope != self.domain {
            return DurableOutcomeReconciliation::RequestBindingConflict;
        }
        if take_flag(&self.reconciliation_unavailable) {
            return DurableOutcomeReconciliation::ReconciliationUnavailable;
        }
        let read = match self.database.begin_read() {
            Ok(read) => read,
            Err(_) => return DurableOutcomeReconciliation::ReconciliationUnavailable,
        };
        let metadata = match read.open_table(EFFECT_METADATA) {
            Ok(table) => table,
            Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
        };
        match validate_metadata(&metadata, &self.domain, self.limits) {
            Ok(()) => {}
            Err(DurableSinkError::Unavailable) => {
                return DurableOutcomeReconciliation::ReconciliationUnavailable;
            }
            Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
        }
        let requests = match read.open_table(EFFECT_REQUESTS) {
            Ok(table) => table,
            Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
        };
        let stored_request = match requests.get(request_key(request).as_str()) {
            Ok(None) => return DurableOutcomeReconciliation::NotFoundInConsistentSnapshot,
            Ok(Some(value)) => match decode::<StoredRequest>(value.value()) {
                Ok(record) => record,
                Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
            },
            Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
        };
        if stored_request.binding != expected.binding {
            return DurableOutcomeReconciliation::RequestBindingConflict;
        }
        let receipts = match read.open_table(EFFECT_RECEIPTS) {
            Ok(table) => table,
            Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
        };
        let stored_receipt = match receipts.get(stored_request.receipt_key.as_str()) {
            Ok(Some(value)) => match decode::<StoredReceipt>(value.value()) {
                Ok(receipt) => receipt,
                Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
            },
            Ok(None) | Err(_) => {
                return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState;
            }
        };
        let receipt = match receipt_from_stored(&stored_receipt) {
            Ok(receipt) => receipt,
            Err(_) => return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState,
        };
        if receipt.request != *request
            || receipt.effect_spec != expected.effect_spec
            || receipt.candidate != expected.candidate
            || receipt.resource != expected.resource
            || receipt.operation != expected.operation
            || receipt.guard != expected.guard
            || stored_request.receipt_key != receipt_key(receipt.commit_sequence)
        {
            return DurableOutcomeReconciliation::CorruptOrInconsistentDurableState;
        }
        DurableOutcomeReconciliation::HistoricalCommittedReceipt(Box::new(receipt))
    }

    #[cfg(test)]
    fn receipt_unchecked_for_test(
        &self,
        request: &DurableRequestIdentity,
    ) -> Result<Option<DurableEffectReceipt>, DurableSinkError> {
        let read = self
            .database
            .begin_read()
            .map_err(|_| DurableSinkError::Unavailable)?;
        let metadata = read
            .open_table(EFFECT_METADATA)
            .map_err(|_| DurableSinkError::Corrupt)?;
        validate_metadata(&metadata, &self.domain, self.limits)?;
        let requests = read
            .open_table(EFFECT_REQUESTS)
            .map_err(|_| DurableSinkError::Corrupt)?;
        let Some(record) = requests
            .get(request_key(request).as_str())
            .map_err(|_| DurableSinkError::Corrupt)?
        else {
            return Ok(None);
        };
        let record: StoredRequest = decode(record.value())?;
        let receipts = read
            .open_table(EFFECT_RECEIPTS)
            .map_err(|_| DurableSinkError::Corrupt)?;
        let receipt = receipts
            .get(record.receipt_key.as_str())
            .map_err(|_| DurableSinkError::Corrupt)?
            .ok_or(DurableSinkError::Corrupt)?;
        Ok(Some(receipt_from_stored(&decode(receipt.value())?)?))
    }

    pub fn recover(&self) -> Result<DurableSinkRecovery, DurableSinkError> {
        let read = self
            .database
            .begin_read()
            .map_err(|_| DurableSinkError::Unavailable)?;
        let metadata = read
            .open_table(EFFECT_METADATA)
            .map_err(|_| DurableSinkError::Corrupt)?;
        validate_metadata(&metadata, &self.domain, self.limits)?;
        let resources = validate_values(
            &read
                .open_table(EFFECT_RESOURCES)
                .map_err(|_| DurableSinkError::Corrupt)?,
            |_| Ok(()),
        )?;
        let authorities = validate_values(
            &read
                .open_table(EFFECT_AUTHORITIES)
                .map_err(|_| DurableSinkError::Corrupt)?,
            |bytes| validate_authority(&decode::<StoredAuthority>(bytes)?),
        )?;
        let fences = validate_values(
            &read
                .open_table(EFFECT_FENCES)
                .map_err(|_| DurableSinkError::Corrupt)?,
            |bytes| validate_fence(&decode::<StoredFence>(bytes)?),
        )?;
        let _predicates = validate_values(
            &read
                .open_table(EFFECT_PREDICATES)
                .map_err(|_| DurableSinkError::Corrupt)?,
            |bytes| {
                if bytes.len() == 1 && (bytes[0] == 0 || bytes[0] == 1) {
                    Ok(())
                } else {
                    Err(DurableSinkError::Corrupt)
                }
            },
        )?;
        let requests = read
            .open_table(EFFECT_REQUESTS)
            .map_err(|_| DurableSinkError::Corrupt)?;
        let receipts = read
            .open_table(EFFECT_RECEIPTS)
            .map_err(|_| DurableSinkError::Corrupt)?;
        let mut request_count = 0;
        for item in requests.iter().map_err(|_| DurableSinkError::Corrupt)? {
            let (key, value) = item.map_err(|_| DurableSinkError::Corrupt)?;
            let request: StoredRequest = decode(value.value())?;
            if request.binding.is_empty() {
                return Err(DurableSinkError::Corrupt);
            }
            let stored_receipt = receipts
                .get(request.receipt_key.as_str())
                .map_err(|_| DurableSinkError::Corrupt)?
                .ok_or(DurableSinkError::Corrupt)?;
            let receipt = receipt_from_stored(&decode::<StoredReceipt>(stored_receipt.value())?)?;
            if key.value() != request_key(receipt.request()).as_str()
                || request.receipt_key != receipt_key(receipt.commit_sequence())
            {
                return Err(DurableSinkError::Corrupt);
            }
            request_count += 1;
        }
        let receipt_count = validate_values(&receipts, |bytes| {
            receipt_from_stored(&decode::<StoredReceipt>(bytes)?)?;
            Ok(())
        })?;
        if request_count != read_u64(&metadata, REQUEST_COUNT_KEY)?
            || request_count != receipt_count
        {
            return Err(DurableSinkError::Corrupt);
        }
        Ok(DurableSinkRecovery {
            resources,
            authorities,
            fences,
            requests: request_count,
            receipts: receipt_count,
        })
    }

    pub fn guarded_commit(
        &self,
        attempt: &PreparedEffectAttempt,
        authority: GuardEvidence,
        context: DurableSinkCommitContext,
    ) -> DurableGuardedCommitOutcome {
        if !TransactionalReferenceSink::validate_attempt_binding(
            attempt,
            &context.volatile_context(),
        ) {
            return DurableGuardedCommitOutcome::RejectedBinding;
        }
        if context.request.scope != self.domain {
            return DurableGuardedCommitOutcome::RejectedBinding;
        }
        let required_authority = match TransactionalReferenceSink::authority_requirement(attempt) {
            Ok(requirement) => requirement,
            Err(_) => return DurableGuardedCommitOutcome::RejectedBinding,
        };
        let binding = operation_binding(attempt, &authority);
        let request_key = request_key(&context.request);
        let write = match self.database.begin_write() {
            Ok(write) => write,
            Err(_) => return DurableGuardedCommitOutcome::UnknownCommitOutcome,
        };
        let result: Result<DurableGuardedCommitOutcome, DurableSinkError> = (|| {
            let mut metadata = write
                .open_table(EFFECT_METADATA)
                .map_err(|_| DurableSinkError::Unavailable)?;
            validate_metadata(&metadata, &self.domain, self.limits)?;
            let mut requests = write
                .open_table(EFFECT_REQUESTS)
                .map_err(|_| DurableSinkError::Unavailable)?;
            if let Some(existing) = requests
                .get(request_key.as_str())
                .map_err(|_| DurableSinkError::Unavailable)?
            {
                let existing: StoredRequest = decode(existing.value())?;
                if existing.binding != binding {
                    return Ok(DurableGuardedCommitOutcome::RejectedRequestConflict);
                }
                let receipts = write
                    .open_table(EFFECT_RECEIPTS)
                    .map_err(|_| DurableSinkError::Unavailable)?;
                let receipt = receipts
                    .get(existing.receipt_key.as_str())
                    .map_err(|_| DurableSinkError::Unavailable)?
                    .ok_or(DurableSinkError::Corrupt)?;
                return Ok(DurableGuardedCommitOutcome::HistoricalReceipt(
                    receipt_from_stored(&decode(receipt.value())?)?,
                ));
            }
            if read_u64(&metadata, REQUEST_COUNT_KEY)? >= self.limits.max_retained_requests {
                return Ok(DurableGuardedCommitOutcome::RejectedCapacity);
            }
            let predicates = write
                .open_table(EFFECT_PREDICATES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            for item in attempt.at_commit_requirements() {
                if let AtCommitRequirement::Dependency(dependency) = item {
                    let value = predicates
                        .get(predicate_key(&context.resource, dependency).as_str())
                        .map_err(|_| DurableSinkError::Unavailable)?;
                    if value.as_ref().map(|entry| entry.value()) != Some(&[1][..]) {
                        return Ok(DurableGuardedCommitOutcome::RejectedObligation(
                            dependency.clone(),
                        ));
                    }
                }
            }
            let guard = validate_guard_in_transaction(
                &write,
                required_authority,
                authority.clone(),
                &context.resource,
            )?;
            if let Some(outcome) = guard {
                return Ok(outcome);
            }
            if take_precommit_failure(&self.fail_before_commit) {
                return Ok(DurableGuardedCommitOutcome::DefinitivePreCommitFailure);
            }
            #[cfg(test)]
            self.wait_precommit_gate();
            let mut resources = write
                .open_table(EFFECT_RESOURCES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            let resource_key = resource_key(&context.resource);
            let old = resources
                .get(resource_key.as_str())
                .map_err(|_| DurableSinkError::Unavailable)?
                .map(|entry| entry.value().to_vec());
            let next = apply_operation(attempt.operation(), old.as_deref())
                .ok_or(DurableSinkError::Corrupt)?;
            resources
                .insert(resource_key.as_str(), next.as_slice())
                .map_err(|_| DurableSinkError::Unavailable)?;
            let sequence = read_u64(&metadata, COMMIT_SEQUENCE_KEY)?
                .checked_add(1)
                .ok_or(DurableSinkError::Corrupt)?;
            put_u64(&mut metadata, COMMIT_SEQUENCE_KEY, sequence)?;
            let count = read_u64(&metadata, REQUEST_COUNT_KEY)?
                .checked_add(1)
                .ok_or(DurableSinkError::Corrupt)?;
            put_u64(&mut metadata, REQUEST_COUNT_KEY, count)?;
            let receipt_key = receipt_key(sequence);
            let receipt = receipt_from_attempt(
                &context.request,
                attempt,
                sequence,
                guard_context(&authority)?,
            )?;
            let stored = stored_receipt(&receipt)?;
            let mut receipts = write
                .open_table(EFFECT_RECEIPTS)
                .map_err(|_| DurableSinkError::Unavailable)?;
            let encoded_receipt = json(&stored)?;
            receipts
                .insert(receipt_key.as_str(), encoded_receipt.as_slice())
                .map_err(|_| DurableSinkError::Unavailable)?;
            let encoded_request = json(&StoredRequest {
                binding,
                receipt_key,
            })?;
            requests
                .insert(request_key.as_str(), encoded_request.as_slice())
                .map_err(|_| DurableSinkError::Unavailable)?;
            Ok(DurableGuardedCommitOutcome::Committed(receipt))
        })();
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(_) => return DurableGuardedCommitOutcome::UnknownCommitOutcome,
        };
        match outcome {
            DurableGuardedCommitOutcome::Committed(receipt) => match write.commit() {
                Ok(()) if take_flag(&self.response_lost_after_commit) => {
                    // The durable transaction is known to have committed, but
                    // the simulated caller did not receive that confirmation.
                    DurableGuardedCommitOutcome::UnknownCommitOutcome
                }
                Ok(()) => DurableGuardedCommitOutcome::Committed(receipt),
                Err(_) => DurableGuardedCommitOutcome::UnknownCommitOutcome,
            },
            _ => outcome,
        }
    }
}

impl DurableEffectSink for DurableTransactionalReferenceSink {
    fn guarded_commit_durable(
        &self,
        attempt: &PreparedEffectAttempt,
        authority: GuardEvidence,
        context: DurableSinkCommitContext,
    ) -> DurableGuardedCommitOutcome {
        self.guarded_commit(attempt, authority, context)
    }
}

impl AuthorityProvider for DurableTransactionalReferenceSink {
    fn observe_current_authority(&self, resource: &ResourceId) -> Option<AuthorityEvidence> {
        let read = self.database.begin_read().ok()?;
        let metadata = read.open_table(EFFECT_METADATA).ok()?;
        validate_metadata(&metadata, &self.domain, self.limits).ok()?;
        let table = read.open_table(EFFECT_AUTHORITIES).ok()?;
        let value = table.get(resource_key(resource).as_str()).ok()??;
        let stored: StoredAuthority = decode(value.value()).ok()?;
        authority_from_stored(&stored).ok()
    }
}

fn validate_guard_in_transaction(
    write: &redb::WriteTransaction,
    required: &AuthorityRequirement,
    presented: GuardEvidence,
    resource: &ResourceId,
) -> Result<Option<DurableGuardedCommitOutcome>, DurableSinkError> {
    match (required, presented) {
        (AuthorityRequirement::NoAuthority, GuardEvidence::NoAuthority) => Ok(None),
        (AuthorityRequirement::CurrentAuthorityGuard, GuardEvidence::CurrentAuthority(value)) => {
            if value.resource() != resource {
                return Ok(Some(DurableGuardedCommitOutcome::RejectedAuthority));
            }
            let table = write
                .open_table(EFFECT_AUTHORITIES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            let Some(current) = table
                .get(resource_key(resource).as_str())
                .map_err(|_| DurableSinkError::Unavailable)?
            else {
                return Ok(Some(DurableGuardedCommitOutcome::RejectedAuthority));
            };
            let current: StoredAuthority = decode(current.value())?;
            if authority_from_stored(&current)? == value {
                Ok(None)
            } else {
                Ok(Some(DurableGuardedCommitOutcome::RejectedAuthority))
            }
        }
        (AuthorityRequirement::MonotonicFenceGuard, GuardEvidence::MonotonicFence(value)) => {
            if value.resource() != resource {
                return Ok(Some(DurableGuardedCommitOutcome::RejectedFence));
            }
            let key = resource_key(resource);
            let mut fences = write
                .open_table(EFFECT_FENCES)
                .map_err(|_| DurableSinkError::Unavailable)?;
            if let Some(current) = fences
                .get(key.as_str())
                .map_err(|_| DurableSinkError::Unavailable)?
            {
                let current: StoredFence = decode(current.value())?;
                validate_fence(&current)?;
                if value.token().value() < current.token {
                    return Ok(Some(DurableGuardedCommitOutcome::RejectedFence));
                }
            }
            let encoded = json(&StoredFence {
                resource: resource.0.clone(),
                token: value.token().value(),
            })?;
            fences
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|_| DurableSinkError::Unavailable)?;
            Ok(None)
        }
        (AuthorityRequirement::LeaseGuard, GuardEvidence::Lease(_))
        | (AuthorityRequirement::ConsumerDefinedGuard { .. }, GuardEvidence::ConsumerDefined(_)) => {
            Ok(Some(DurableGuardedCommitOutcome::UnsupportedGuardContract))
        }
        _ => Ok(Some(DurableGuardedCommitOutcome::RejectedAuthority)),
    }
}

fn apply_operation(operation: &EffectOperation, old: Option<&[u8]>) -> Option<Vec<u8>> {
    match operation.identity.as_str() {
        "update" => Some(operation.parameters.clone()),
        "increment-i64-be" => {
            let delta: [u8; 8] = operation.parameters.clone().try_into().ok()?;
            let delta = i64::from_be_bytes(delta);
            let current = match old {
                Some(value) => i64::from_be_bytes(value.try_into().ok()?),
                None => 0,
            };
            current
                .checked_add(delta)
                .map(|value| value.to_be_bytes().to_vec())
        }
        _ => None,
    }
}

fn guard_context(value: &GuardEvidence) -> Result<ReceiptGuardContext, DurableSinkError> {
    match value {
        GuardEvidence::NoAuthority => Ok(ReceiptGuardContext::NoAuthority),
        GuardEvidence::CurrentAuthority(value) => Ok(ReceiptGuardContext::CurrentAuthority {
            holder: value.holder().clone(),
            generation: value.generation(),
        }),
        GuardEvidence::MonotonicFence(value) => {
            Ok(ReceiptGuardContext::MonotonicFence(value.token()))
        }
        GuardEvidence::Lease(_) | GuardEvidence::ConsumerDefined(_) => {
            Err(DurableSinkError::Corrupt)
        }
    }
}

fn receipt_from_attempt(
    request: &DurableRequestIdentity,
    attempt: &PreparedEffectAttempt,
    sequence: u64,
    guard: ReceiptGuardContext,
) -> Result<DurableEffectReceipt, DurableSinkError> {
    if sequence == 0 {
        return Err(DurableSinkError::Corrupt);
    }
    Ok(DurableEffectReceipt {
        request: request.clone(),
        effect_spec: attempt.effect_spec().clone(),
        candidate: attempt.candidate().id().clone(),
        resource: attempt.resource().clone(),
        operation: attempt.operation().clone(),
        commit_sequence: sequence,
        guard,
        storage_version: String::from_utf8(EFFECT_STORAGE_VERSION.to_vec())
            .map_err(|_| DurableSinkError::Corrupt)?,
    })
}

fn stored_receipt(receipt: &DurableEffectReceipt) -> Result<StoredReceipt, DurableSinkError> {
    let guard = match &receipt.guard {
        ReceiptGuardContext::NoAuthority => StoredGuard::NoAuthority,
        ReceiptGuardContext::CurrentAuthority { holder, generation } => {
            StoredGuard::CurrentAuthority {
                holder: holder.0.clone(),
                generation: generation.value(),
            }
        }
        ReceiptGuardContext::MonotonicFence(token) => StoredGuard::MonotonicFence {
            token: token.value(),
        },
    };
    Ok(StoredReceipt {
        scope: receipt.request.scope.clone(),
        request: receipt.request.request.0.clone(),
        effect_spec_identity: receipt.effect_spec.identity.clone(),
        effect_spec_version: receipt.effect_spec.version,
        candidate: receipt.candidate.0.clone(),
        resource: receipt.resource.0.clone(),
        operation_identity: receipt.operation.identity.clone(),
        operation_parameters: receipt.operation.parameters.clone(),
        commit_sequence: receipt.commit_sequence,
        guard,
        storage_version: receipt.storage_version.clone(),
    })
}

fn receipt_from_stored(stored: &StoredReceipt) -> Result<DurableEffectReceipt, DurableSinkError> {
    let request = DurableRequestIdentity::new(
        stored.scope.clone(),
        RequestIdentity(stored.request.clone()),
    )
    .ok_or(DurableSinkError::Corrupt)?;
    if stored.effect_spec_identity.is_empty()
        || stored.candidate.is_empty()
        || stored.resource.is_empty()
        || stored.operation_identity.is_empty()
        || stored.commit_sequence == 0
        || stored.storage_version.as_bytes() != EFFECT_STORAGE_VERSION
    {
        return Err(DurableSinkError::Corrupt);
    }
    let guard = match &stored.guard {
        StoredGuard::NoAuthority => ReceiptGuardContext::NoAuthority,
        StoredGuard::CurrentAuthority { holder, generation } => {
            ReceiptGuardContext::CurrentAuthority {
                holder: AuthorityHolderId(holder.clone()),
                generation: crate::guarded_effect::AuthorityGeneration::new(*generation)
                    .ok_or(DurableSinkError::Corrupt)?,
            }
        }
        StoredGuard::MonotonicFence { token } => ReceiptGuardContext::MonotonicFence(
            FenceToken::new(*token).ok_or(DurableSinkError::Corrupt)?,
        ),
    };
    Ok(DurableEffectReceipt {
        request,
        effect_spec: VersionedIdentity {
            identity: stored.effect_spec_identity.clone(),
            version: stored.effect_spec_version,
        },
        candidate: CandidateId(stored.candidate.clone()),
        resource: ResourceId(stored.resource.clone()),
        operation: EffectOperation {
            identity: stored.operation_identity.clone(),
            parameters: stored.operation_parameters.clone(),
        },
        commit_sequence: stored.commit_sequence,
        guard,
        storage_version: stored.storage_version.clone(),
    })
}

fn authority_from_stored(stored: &StoredAuthority) -> Result<AuthorityEvidence, DurableSinkError> {
    validate_authority(stored)?;
    AuthorityEvidence::new(
        ResourceId(stored.resource.clone()),
        AuthorityHolderId(stored.holder.clone()),
        crate::guarded_effect::AuthorityGeneration::new(stored.generation)
            .ok_or(DurableSinkError::Corrupt)?,
    )
    .ok_or(DurableSinkError::Corrupt)
}

fn validate_authority(stored: &StoredAuthority) -> Result<(), DurableSinkError> {
    if stored.resource.is_empty() || stored.holder.is_empty() || stored.generation == 0 {
        Err(DurableSinkError::Corrupt)
    } else {
        Ok(())
    }
}
fn validate_fence(stored: &StoredFence) -> Result<(), DurableSinkError> {
    if stored.resource.is_empty() || stored.token == 0 {
        Err(DurableSinkError::Corrupt)
    } else {
        Ok(())
    }
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>, DurableSinkError> {
    serde_json::to_vec(value).map_err(|_| DurableSinkError::Corrupt)
}
fn decode<T: for<'a> Deserialize<'a>>(bytes: &[u8]) -> Result<T, DurableSinkError> {
    serde_json::from_slice(bytes).map_err(|_| DurableSinkError::Corrupt)
}

fn resource_key(resource: &ResourceId) -> String {
    framed_key(&[b"resource", resource.0.as_bytes()])
}
fn predicate_key(resource: &ResourceId, dependency: &DependencyId) -> String {
    framed_key(&[b"predicate", resource.0.as_bytes(), dependency.0.as_bytes()])
}
fn request_key(request: &DurableRequestIdentity) -> String {
    framed_key(&[
        b"request",
        request.scope.as_bytes(),
        request.request.0.as_bytes(),
    ])
}
fn receipt_key(sequence: u64) -> String {
    format!("receipt-{sequence:020}")
}
/// Length-framed hexadecimal rendering is deterministic and collision-safe for
/// distinct component sequences; it contains no transport-local identity.
fn framed_key(parts: &[&[u8]]) -> String {
    let mut output = String::new();
    for part in parts {
        output.push_str(&format!("{:016x}", part.len()));
        for byte in *part {
            output.push_str(&format!("{byte:02x}"));
        }
    }
    output
}

fn operation_binding(attempt: &PreparedEffectAttempt, guard: &GuardEvidence) -> Vec<u8> {
    let binding = attempt.candidate().binding();
    let mut output = Vec::new();
    for value in [
        attempt.effect_spec().identity.as_bytes(),
        &attempt.effect_spec().version.to_be_bytes(),
        attempt.candidate().id().0.as_bytes(),
        binding.policy.identity.as_bytes(),
        &binding.policy.version.to_be_bytes(),
        binding.derivation.identity.as_bytes(),
        &binding.derivation.version.to_be_bytes(),
        binding.configuration.identity.as_bytes(),
        &binding.configuration.version.to_be_bytes(),
        binding.observer.identity.as_bytes(),
        binding.projection.identity.as_bytes(),
        &binding.projection.version.to_be_bytes(),
        attempt.resource().0.as_bytes(),
        attempt.operation().identity.as_bytes(),
        attempt.operation().parameters.as_slice(),
    ] {
        append_framed(&mut output, value);
    }
    for evidence in &binding.evidence {
        append_framed(&mut output, evidence.stream.producer.node.0.as_bytes());
        append_framed(
            &mut output,
            evidence.stream.producer.incarnation.0.as_bytes(),
        );
        append_framed(&mut output, evidence.stream.domain.as_bytes());
        append_framed(&mut output, evidence.stream.namespace.as_bytes());
        append_framed(&mut output, &evidence.revision.0.to_be_bytes());
        append_framed(&mut output, &evidence.fingerprint.0);
    }
    for completeness in &binding.completeness {
        append_framed(&mut output, completeness.dependency.0.as_bytes());
        append_framed(&mut output, completeness.proof_reference.as_bytes());
        append_framed(&mut output, &[u8::from(completeness.complete)]);
        append_framed(&mut output, &[u8::from(completeness.fresh)]);
    }
    match guard {
        GuardEvidence::NoAuthority => append_framed(&mut output, b"no-authority"),
        GuardEvidence::CurrentAuthority(value) => {
            append_framed(&mut output, b"current-authority");
            append_framed(&mut output, value.resource().0.as_bytes());
            append_framed(&mut output, value.holder().0.as_bytes());
            append_framed(&mut output, &value.generation().value().to_be_bytes());
        }
        GuardEvidence::MonotonicFence(value) => {
            append_framed(&mut output, b"monotonic-fence");
            append_framed(&mut output, value.resource().0.as_bytes());
            append_framed(&mut output, &value.token().value().to_be_bytes());
        }
        GuardEvidence::Lease(LeaseContext {
            resource,
            holder,
            expires_at,
            clock_contract,
        }) => {
            append_framed(&mut output, b"lease");
            append_framed(&mut output, resource.0.as_bytes());
            append_framed(&mut output, holder.0.as_bytes());
            append_framed(&mut output, &expires_at.to_be_bytes());
            append_framed(&mut output, clock_contract.as_bytes());
        }
        GuardEvidence::ConsumerDefined(value) => {
            append_framed(&mut output, b"consumer-defined");
            append_framed(&mut output, value.identity.as_bytes());
            append_framed(&mut output, &value.version.to_be_bytes());
        }
    }
    output
}
fn append_framed(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_be_bytes());
    output.extend_from_slice(value);
}

fn get_bytes(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<Option<Vec<u8>>, DurableSinkError> {
    table
        .get(key)
        .map_err(|_| DurableSinkError::Corrupt)
        .map(|value| value.map(|entry| entry.value().to_vec()))
}
fn put_u64(
    table: &mut redb::Table<&str, &[u8]>,
    key: &str,
    value: u64,
) -> Result<(), DurableSinkError> {
    table
        .insert(key, value.to_be_bytes().as_slice())
        .map_err(|_| DurableSinkError::Unavailable)?;
    Ok(())
}
fn read_u64(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<u64, DurableSinkError> {
    let value = get_bytes(table, key)?.ok_or(DurableSinkError::Corrupt)?;
    value
        .as_slice()
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| DurableSinkError::Corrupt)
}
fn validate_metadata(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    domain: &str,
    limits: DurableSinkLimits,
) -> Result<(), DurableSinkError> {
    if get_bytes(table, VERSION_KEY)?.as_deref() != Some(EFFECT_STORAGE_VERSION)
        || get_bytes(table, LAYOUT_KEY)?.as_deref() != Some(EFFECT_LAYOUT)
        || get_bytes(table, DOMAIN_KEY)?.as_deref() != Some(domain.as_bytes())
        || read_u64(table, REQUEST_CAPACITY_KEY)? != limits.max_retained_requests
    {
        return Err(DurableSinkError::Corrupt);
    }
    let _ = read_u64(table, REQUEST_COUNT_KEY)?;
    let _ = read_u64(table, COMMIT_SEQUENCE_KEY)?;
    Ok(())
}
fn validate_values<F>(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    mut validate: F,
) -> Result<u64, DurableSinkError>
where
    F: FnMut(&[u8]) -> Result<(), DurableSinkError>,
{
    let mut count = 0;
    for item in table.iter().map_err(|_| DurableSinkError::Corrupt)? {
        let (_, value) = item.map_err(|_| DurableSinkError::Corrupt)?;
        validate(value.value())?;
        count += 1;
    }
    Ok(count)
}
fn take_precommit_failure(flag: &Mutex<bool>) -> bool {
    take_flag(flag)
}
fn take_flag(flag: &Mutex<bool>) -> bool {
    let mut flag = flag.lock().expect("failure-injection mutex");
    let value = *flag;
    *flag = false;
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DurableEvidenceTransition, DurableStore, EvidenceRuntime, Failpoint,
        GranularEvidenceDurableStore, KeyStatus, LocalTrustPolicy, PublishStatus,
        RecoveredEvidenceState, ResourceLimits, StoreError,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Barrier};
    use std::time::{SystemTime, UNIX_EPOCH};
    use trincaro_state_kernel::{
        AuthenticatedEnvelope, CandidateBinding, CandidateDerivationInput, CompletenessRequirement,
        DependencyPolarity, DependencySpec, EffectSpec, EffectSpecId, EvidenceSelector,
        FreshnessRequirement, NodeIdentity, NodeIncarnation, ObligationId, ObligationKind,
        ObligationPhase, ObserverContext, PeerRef, ProjectionReference, Revision,
        SemanticFingerprint, SemanticObligation, SigningKeyGeneration, TrustRequirement,
    };

    const DOMAIN: &str = "durable-test-sink";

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

    fn path(label: &str) -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!("trincaro-b3a-{label}-{stamp}.redb"))
    }

    fn limits() -> DurableSinkLimits {
        DurableSinkLimits {
            max_retained_requests: 32,
        }
    }

    fn evidence_limits() -> ResourceLimits {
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
        let signing_key = SigningKey::from_bytes(&[51; 32]);
        let payload = b"durable-sink-capability".to_vec();
        let producer = PeerRef {
            node: NodeIdentity("durable-b3-capability".into()),
            incarnation: NodeIncarnation("incarnation-1".into()),
        };
        let mut envelope = AuthenticatedEnvelope {
            format_version: 1,
            producer: producer.clone(),
            key_generation: SigningKeyGeneration("b3-key".into()),
            domain: "b3-capability".into(),
            namespace: "default".into(),
            revision: Revision(1),
            schema: "trincaro.test/b3-capability-v1".into(),
            fingerprint: SemanticFingerprint::from_semantic_text("durable-capability"),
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
            SigningKeyGeneration("b3-key".into()),
            signing_key.verifying_key().to_bytes(),
            KeyStatus::Active,
        );
        (envelope, payload, policy)
    }

    fn request(value: &str) -> DurableRequestIdentity {
        DurableRequestIdentity::new(DOMAIN.into(), RequestIdentity(value.into())).expect("request")
    }

    fn authority(resource: &ResourceId, holder: &str, generation: u64) -> AuthorityEvidence {
        AuthorityEvidence::new(
            resource.clone(),
            AuthorityHolderId(holder.into()),
            crate::guarded_effect::AuthorityGeneration::new(generation).expect("generation"),
        )
        .expect("authority")
    }

    fn fence(resource: &ResourceId, token: u64) -> FenceEvidence {
        FenceEvidence::new(resource.clone(), FenceToken::new(token).expect("token")).expect("fence")
    }

    fn capability() -> DependencySpec {
        DependencySpec {
            id: DependencyId("capability".into()),
            selector: EvidenceSelector {
                domain: "b3-capability".into(),
                namespace: "default".into(),
                producer: None,
            },
            polarity: DependencyPolarity::Positive,
            freshness: FreshnessRequirement::NotRequired,
            completeness: CompletenessRequirement::NotRequired,
            trust: TrustRequirement::Influential,
            fault_assumptions: vec![],
        }
    }

    fn prepared(
        resource: &str,
        operation: &str,
        parameters: Vec<u8>,
        authority: AuthorityRequirement,
        sink_predicate: bool,
    ) -> (PreparedEffectAttempt, EffectSpec) {
        let (envelope, payload, policy) = signed_evidence();
        let mut runtime = EvidenceRuntime::new(EvidenceStore, policy, evidence_limits());
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        let observer = ObserverContext {
            identity: "durable-effect-observer".into(),
        };
        let projection_ref = ProjectionReference {
            identity: "durable-effect-projection".into(),
            version: 1,
        };
        let projection = runtime.observer_projection(observer.clone(), projection_ref.clone());
        let context = trincaro_state_kernel::EffectPreparationContext {
            policy: VersionedIdentity {
                identity: "durable-policy".into(),
                version: 1,
            },
            derivation: VersionedIdentity {
                identity: "durable-derivation".into(),
                version: 1,
            },
            configuration: VersionedIdentity {
                identity: "durable-configuration".into(),
                version: 1,
            },
        };
        let mut dependencies = vec![capability()];
        let mut obligations = vec![
            SemanticObligation {
                id: ObligationId("candidate".into()),
                phase: ObligationPhase::Derivation,
                kind: ObligationKind::CandidateBinding,
            },
            SemanticObligation {
                id: ObligationId("capability".into()),
                phase: ObligationPhase::PreCommit,
                kind: ObligationKind::Dependency(DependencyId("capability".into())),
            },
        ];
        if sink_predicate {
            dependencies.push(DependencySpec {
                id: DependencyId("sink-ready".into()),
                ..capability()
            });
            obligations.push(SemanticObligation {
                id: ObligationId("sink-ready".into()),
                phase: ObligationPhase::AtCommit,
                kind: ObligationKind::Dependency(DependencyId("sink-ready".into())),
            });
        }
        obligations.push(SemanticObligation {
            id: ObligationId("authority".into()),
            phase: ObligationPhase::AtCommit,
            kind: ObligationKind::AuthorityAtCommit,
        });
        let spec = EffectSpec {
            id: EffectSpecId(format!("{operation}-spec")),
            version: 1,
            resource: ResourceId(resource.into()),
            operation: EffectOperation {
                identity: operation.into(),
                parameters,
            },
            dependencies,
            obligations,
            authority,
        };
        let candidate = runtime
            .derive_candidate(
                &spec,
                CandidateDerivationInput {
                    id: CandidateId(format!("{operation}-candidate")),
                    binding: CandidateBinding {
                        effect_spec: VersionedIdentity {
                            identity: spec.id.0.clone(),
                            version: spec.version,
                        },
                        policy: context.policy.clone(),
                        derivation: context.derivation.clone(),
                        configuration: context.configuration.clone(),
                        observer,
                        projection: projection_ref,
                        evidence: projection.evidence_references().cloned().collect(),
                        completeness: vec![],
                    },
                },
                &projection,
            )
            .expect("candidate");
        let attempt = runtime
            .prepare_effect_attempt(&spec, &candidate, &projection, &context)
            .expect("attempt");
        (attempt, spec)
    }

    fn increment(
        resource: &str,
        delta: i64,
        authority: AuthorityRequirement,
    ) -> (PreparedEffectAttempt, EffectSpec) {
        prepared(
            resource,
            "increment-i64-be",
            delta.to_be_bytes().to_vec(),
            authority,
            false,
        )
    }

    fn context(attempt: &PreparedEffectAttempt, request_id: &str) -> DurableSinkCommitContext {
        DurableSinkCommitContext {
            attempt_id: crate::guarded_effect::EffectAttemptId(format!("attempt-{request_id}")),
            resource: attempt.resource().clone(),
            value: attempt.operation().parameters.clone(),
            request: request(request_id),
        }
    }

    fn expected(
        sink: &DurableTransactionalReferenceSink,
        attempt: &PreparedEffectAttempt,
        authority: &GuardEvidence,
        context: &DurableSinkCommitContext,
    ) -> ExpectedDurableOperationBinding {
        sink.expected_binding(attempt, authority, context)
            .expect("expected binding")
    }

    fn counter(value: Option<Vec<u8>>) -> i64 {
        i64::from_be_bytes(value.expect("counter value").try_into().expect("i64 value"))
    }

    /// Small B4 conformance oracle. It deliberately does not invoke the
    /// production guard evaluator: only declared sink-local authority,
    /// fencing, predicate, ledger, and receipt rules are represented.
    #[derive(Clone, Debug, Eq, PartialEq)]
    enum OracleGuard {
        NoAuthority,
        CurrentAuthority { holder: String, generation: u64 },
        MonotonicFence(u64),
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct OracleRequest {
        delta: i64,
        guard: OracleGuard,
        requires_predicate: bool,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum OracleOutcome {
        Committed,
        Historical,
        RequestConflict,
        RejectedObligation,
        RejectedAuthority,
        RejectedFence,
        RejectedCapacity,
        Reconciled,
        Missing,
        ReconciliationConflict,
    }

    #[derive(Clone, Debug)]
    struct EffectConformanceOracle {
        value: i64,
        authority: Option<(String, u64)>,
        highest_fence: u64,
        predicate: bool,
        capacity: usize,
        requests: BTreeMap<String, OracleRequest>,
    }

    impl EffectConformanceOracle {
        fn new(capacity: usize) -> Self {
            Self {
                value: 0,
                authority: None,
                highest_fence: 0,
                predicate: false,
                capacity,
                requests: BTreeMap::new(),
            }
        }

        fn replace_authority(&mut self, holder: String, generation: u64) {
            self.authority = Some((holder, generation));
        }

        fn install_fence(&mut self, token: u64) {
            self.highest_fence = self.highest_fence.max(token);
        }

        fn commit(&mut self, request: String, proposed: OracleRequest) -> OracleOutcome {
            if let Some(existing) = self.requests.get(&request) {
                return if existing == &proposed {
                    OracleOutcome::Historical
                } else {
                    OracleOutcome::RequestConflict
                };
            }
            if self.requests.len() >= self.capacity {
                return OracleOutcome::RejectedCapacity;
            }
            if proposed.requires_predicate && !self.predicate {
                return OracleOutcome::RejectedObligation;
            }
            match &proposed.guard {
                OracleGuard::NoAuthority => {}
                OracleGuard::CurrentAuthority { holder, generation } => {
                    if self.authority.as_ref() != Some(&(holder.clone(), *generation)) {
                        return OracleOutcome::RejectedAuthority;
                    }
                }
                OracleGuard::MonotonicFence(token) => {
                    if *token < self.highest_fence {
                        return OracleOutcome::RejectedFence;
                    }
                    self.highest_fence = *token;
                }
            }
            self.value += proposed.delta;
            self.requests.insert(request, proposed);
            OracleOutcome::Committed
        }

        fn reconcile(&self, request: &str, proposed: &OracleRequest) -> OracleOutcome {
            match self.requests.get(request) {
                Some(existing) if existing == proposed => OracleOutcome::Reconciled,
                Some(_) => OracleOutcome::ReconciliationConflict,
                None => OracleOutcome::Missing,
            }
        }
    }

    #[derive(Clone, Debug)]
    enum GeneratedTraceOperation {
        ReplaceAuthority {
            holder: String,
            generation: u64,
        },
        InstallFence {
            token: u64,
        },
        SetPredicate {
            value: bool,
        },
        Commit {
            request: String,
            delta: i64,
            guard: OracleGuard,
            requires_predicate: bool,
        },
        Reconcile {
            request: String,
            delta: i64,
            guard: OracleGuard,
            requires_predicate: bool,
        },
        Recover,
        EvidenceSupersession,
    }

    fn next_random(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state
    }

    fn oracle_guard_evidence(resource: &ResourceId, guard: &OracleGuard) -> GuardEvidence {
        match guard {
            OracleGuard::NoAuthority => GuardEvidence::NoAuthority,
            OracleGuard::CurrentAuthority { holder, generation } => {
                GuardEvidence::CurrentAuthority(authority(resource, holder, *generation))
            }
            OracleGuard::MonotonicFence(token) => {
                GuardEvidence::MonotonicFence(fence(resource, *token))
            }
        }
    }

    fn observe_durable_outcome(outcome: DurableGuardedCommitOutcome) -> OracleOutcome {
        match outcome {
            DurableGuardedCommitOutcome::Committed(_) => OracleOutcome::Committed,
            DurableGuardedCommitOutcome::HistoricalReceipt(_) => OracleOutcome::Historical,
            DurableGuardedCommitOutcome::RejectedRequestConflict => OracleOutcome::RequestConflict,
            DurableGuardedCommitOutcome::RejectedObligation(_) => OracleOutcome::RejectedObligation,
            DurableGuardedCommitOutcome::RejectedAuthority => OracleOutcome::RejectedAuthority,
            DurableGuardedCommitOutcome::RejectedFence => OracleOutcome::RejectedFence,
            DurableGuardedCommitOutcome::RejectedCapacity => OracleOutcome::RejectedCapacity,
            other => panic!("unexpected generated durable outcome: {other:?}"),
        }
    }

    fn verify_generated_evidence_supersession() {
        let (envelope, payload, policy) = signed_evidence();
        let peer = envelope.producer.clone();
        let mut runtime = EvidenceRuntime::new(EvidenceStore, policy, evidence_limits());
        assert_eq!(
            runtime.publish(envelope.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        runtime.supersede(peer).expect("generated supersession");
        assert_eq!(
            runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::RejectedSuperseded
        );
    }

    #[test]
    fn non_idempotent_increment_retries_from_receipt_without_reexecution() {
        let path = path("increment");
        let sink =
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open");
        let (attempt, spec) = increment("counter", 1, AuthorityRequirement::NoAuthority);
        let first = sink.guarded_commit(
            &attempt,
            GuardEvidence::NoAuthority,
            context(&attempt, "r1"),
        );
        let DurableGuardedCommitOutcome::Committed(receipt) = first else {
            panic!("first durable commit");
        };
        assert_eq!(receipt.commit_sequence(), 1);
        assert_eq!(counter(sink.value(&spec.resource).expect("read")), 1);
        let retry = sink.guarded_commit(
            &attempt,
            GuardEvidence::NoAuthority,
            context(&attempt, "r1"),
        );
        assert_eq!(
            retry,
            DurableGuardedCommitOutcome::HistoricalReceipt(receipt)
        );
        assert_eq!(counter(sink.value(&spec.resource).expect("read")), 1);
        assert!(matches!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::NoAuthority,
                context(&attempt, "r2")
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        assert_eq!(counter(sink.value(&spec.resource).expect("read")), 2);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn request_conflict_failure_and_capacity_do_not_create_partial_state() {
        let path = path("failure");
        let sink = DurableTransactionalReferenceSink::open(
            &path,
            DOMAIN.into(),
            DurableSinkLimits {
                max_retained_requests: 1,
            },
        )
        .expect("open");
        let (one, spec) = increment("counter", 1, AuthorityRequirement::NoAuthority);
        sink.inject_precommit_failure();
        assert_eq!(
            sink.guarded_commit(&one, GuardEvidence::NoAuthority, context(&one, "r1")),
            DurableGuardedCommitOutcome::DefinitivePreCommitFailure
        );
        assert_eq!(sink.value(&spec.resource).expect("read"), None);
        assert_eq!(
            sink.receipt_unchecked_for_test(&request("r1"))
                .expect("receipt"),
            None
        );
        let committed = sink.guarded_commit(&one, GuardEvidence::NoAuthority, context(&one, "r1"));
        assert!(matches!(
            committed,
            DurableGuardedCommitOutcome::Committed(_)
        ));
        let (two, _) = increment("counter", 2, AuthorityRequirement::NoAuthority);
        assert_eq!(
            sink.guarded_commit(&two, GuardEvidence::NoAuthority, context(&two, "r1")),
            DurableGuardedCommitOutcome::RejectedRequestConflict
        );
        assert_eq!(counter(sink.value(&spec.resource).expect("read")), 1);
        assert_eq!(
            sink.guarded_commit(&one, GuardEvidence::NoAuthority, context(&one, "r2")),
            DurableGuardedCommitOutcome::RejectedCapacity
        );
        assert!(matches!(
            sink.guarded_commit(&one, GuardEvidence::NoAuthority, context(&one, "r1")),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        let retained_context = context(&one, "r1");
        let retained_expected =
            expected(&sink, &one, &GuardEvidence::NoAuthority, &retained_context);
        assert!(matches!(
            sink.reconcile_outcome(&retained_context.request, &retained_expected),
            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_)
        ));
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn failed_precommit_drops_fence_resource_ledger_and_receipt_together() {
        let path = path("fence-precommit-failure");
        let sink =
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open");
        let (attempt, spec) = increment(
            "fence-failure",
            1,
            AuthorityRequirement::MonotonicFenceGuard,
        );
        sink.inject_precommit_failure();
        assert_eq!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::MonotonicFence(fence(&spec.resource, 7)),
                context(&attempt, "failed-fence"),
            ),
            DurableGuardedCommitOutcome::DefinitivePreCommitFailure
        );
        assert_eq!(sink.value(&spec.resource).expect("value"), None);
        assert_eq!(
            sink.receipt_unchecked_for_test(&request("failed-fence"))
                .expect("receipt"),
            None
        );
        // If the failed transaction had installed F7, F6 would be rejected.
        assert!(matches!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::MonotonicFence(fence(&spec.resource, 6)),
                context(&attempt, "after-failure"),
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn authority_and_fence_survive_reopen_while_historical_retry_stays_historical() {
        let path = path("guards");
        let (authority_attempt, authority_spec) = increment(
            "authority-counter",
            1,
            AuthorityRequirement::CurrentAuthorityGuard,
        );
        let a7 = authority(&authority_spec.resource, "a7", 7);
        let a8 = authority(&authority_spec.resource, "a8", 8);
        {
            let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
                .expect("open");
            sink.replace_current_authority(a7.clone()).expect("A7");
            assert!(matches!(
                sink.guarded_commit(
                    &authority_attempt,
                    GuardEvidence::CurrentAuthority(a7.clone()),
                    context(&authority_attempt, "r1")
                ),
                DurableGuardedCommitOutcome::Committed(_)
            ));
            sink.replace_current_authority(a8.clone()).expect("A8");
        }
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("reopen");
        assert!(matches!(
            sink.guarded_commit(
                &authority_attempt,
                GuardEvidence::CurrentAuthority(a7.clone()),
                context(&authority_attempt, "r1")
            ),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        assert_eq!(
            sink.guarded_commit(
                &authority_attempt,
                GuardEvidence::CurrentAuthority(a7),
                context(&authority_attempt, "r2")
            ),
            DurableGuardedCommitOutcome::RejectedAuthority
        );
        assert!(matches!(
            sink.guarded_commit(
                &authority_attempt,
                GuardEvidence::CurrentAuthority(a8),
                context(&authority_attempt, "r3")
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));

        let (fence_attempt, fence_spec) = increment(
            "fence-counter",
            1,
            AuthorityRequirement::MonotonicFenceGuard,
        );
        let f7 = fence(&fence_spec.resource, 7);
        let f8 = fence(&fence_spec.resource, 8);
        assert!(matches!(
            sink.guarded_commit(
                &fence_attempt,
                GuardEvidence::MonotonicFence(f7.clone()),
                context(&fence_attempt, "f1")
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        sink.install_fence(f8.clone()).expect("F8 install");
        drop(sink);
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("reopen fence");
        assert_eq!(
            sink.guarded_commit(
                &fence_attempt,
                GuardEvidence::MonotonicFence(f7),
                context(&fence_attempt, "f2")
            ),
            DurableGuardedCommitOutcome::RejectedFence
        );
        assert!(matches!(
            sink.guarded_commit(
                &fence_attempt,
                GuardEvidence::MonotonicFence(f8),
                context(&fence_attempt, "f3")
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        assert_eq!(sink.recover().expect("recover").requests, 4);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn sink_local_at_commit_and_unsupported_guards_fail_closed() {
        let path = path("obligations");
        let sink =
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open");
        let (attempt, spec) = prepared(
            "predicate",
            "update",
            b"value".to_vec(),
            AuthorityRequirement::NoAuthority,
            true,
        );
        sink.set_at_commit_predicate(
            spec.resource.clone(),
            DependencyId("sink-ready".into()),
            true,
        )
        .expect("predicate");
        sink.set_at_commit_predicate(
            spec.resource.clone(),
            DependencyId("sink-ready".into()),
            false,
        )
        .expect("predicate false");
        assert_eq!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::NoAuthority,
                context(&attempt, "p1")
            ),
            DurableGuardedCommitOutcome::RejectedObligation(DependencyId("sink-ready".into()))
        );
        assert_eq!(sink.value(&spec.resource).expect("read"), None);
        let (lease, lease_spec) = increment("lease", 1, AuthorityRequirement::LeaseGuard);
        assert_eq!(
            sink.guarded_commit(
                &lease,
                GuardEvidence::Lease(LeaseContext {
                    resource: lease_spec.resource,
                    holder: AuthorityHolderId("holder".into()),
                    expires_at: u64::MAX,
                    clock_contract: "unsupported".into()
                }),
                context(&lease, "lease")
            ),
            DurableGuardedCommitOutcome::UnsupportedGuardContract
        );
        let (consumer, consumer_spec) = increment(
            "consumer",
            1,
            AuthorityRequirement::ConsumerDefinedGuard {
                identity: "consumer-contract".into(),
                version: 1,
            },
        );
        assert_eq!(
            sink.guarded_commit(
                &consumer,
                GuardEvidence::ConsumerDefined(
                    crate::guarded_effect::ConsumerDefinedGuardContext {
                        identity: "consumer-contract".into(),
                        version: 1,
                    }
                ),
                context(&consumer, "consumer"),
            ),
            DurableGuardedCommitOutcome::UnsupportedGuardContract
        );
        assert_eq!(
            sink.value(&consumer_spec.resource).expect("consumer value"),
            None
        );
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn concurrent_duplicate_request_executes_increment_once() {
        let path = path("duplicate");
        let sink = Arc::new(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open"),
        );
        let (attempt, spec) = increment("counter", 1, AuthorityRequirement::NoAuthority);
        let barrier = Arc::new(Barrier::new(3));
        let first_sink = sink.clone();
        let first_attempt = attempt.clone();
        let first_barrier = barrier.clone();
        let first = std::thread::spawn(move || {
            first_barrier.wait();
            first_sink.guarded_commit(
                &first_attempt,
                GuardEvidence::NoAuthority,
                context(&first_attempt, "same"),
            )
        });
        let second_sink = sink.clone();
        let second_attempt = attempt.clone();
        let second_barrier = barrier.clone();
        let second = std::thread::spawn(move || {
            second_barrier.wait();
            second_sink.guarded_commit(
                &second_attempt,
                GuardEvidence::NoAuthority,
                context(&second_attempt, "same"),
            )
        });
        barrier.wait();
        let outcomes = [first.join().expect("first"), second.join().expect("second")];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, DurableGuardedCommitOutcome::Committed(_)))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(
                    outcome,
                    DurableGuardedCommitOutcome::HistoricalReceipt(_)
                ))
                .count(),
            1
        );
        assert_eq!(counter(sink.value(&spec.resource).expect("read")), 1);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn concurrent_same_request_with_different_bindings_commits_once_and_rejects_collision() {
        let path = path("concurrent-request-conflict");
        let sink = Arc::new(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open"),
        );
        let (first_attempt, spec) =
            increment("conflict-counter", 1, AuthorityRequirement::NoAuthority);
        let (second_attempt, _) =
            increment("conflict-counter", 2, AuthorityRequirement::NoAuthority);
        let barrier = Arc::new(Barrier::new(3));
        let first_sink = sink.clone();
        let first_barrier = barrier.clone();
        let first = std::thread::spawn(move || {
            first_barrier.wait();
            first_sink.guarded_commit(
                &first_attempt,
                GuardEvidence::NoAuthority,
                context(&first_attempt, "same-request"),
            )
        });
        let second_sink = sink.clone();
        let second_barrier = barrier.clone();
        let second = std::thread::spawn(move || {
            second_barrier.wait();
            second_sink.guarded_commit(
                &second_attempt,
                GuardEvidence::NoAuthority,
                context(&second_attempt, "same-request"),
            )
        });
        barrier.wait();
        let outcomes = [first.join().expect("first"), second.join().expect("second")];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, DurableGuardedCommitOutcome::Committed(_)))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(
                    outcome,
                    DurableGuardedCommitOutcome::RejectedRequestConflict
                ))
                .count(),
            1
        );
        assert!(matches!(
            counter(sink.value(&spec.resource).expect("value")),
            1 | 2
        ));
        assert_eq!(sink.recover().expect("recover").requests, 1);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn durable_guard_races_have_a_valid_transaction_order() {
        let path = path("races");
        let sink = Arc::new(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open"),
        );
        let (authority_attempt, authority_spec) = increment(
            "authority-race",
            1,
            AuthorityRequirement::CurrentAuthorityGuard,
        );
        let a7 = authority(&authority_spec.resource, "a7", 7);
        let a8 = authority(&authority_spec.resource, "a8", 8);
        sink.replace_current_authority(a7.clone()).expect("A7");
        let barrier = Arc::new(Barrier::new(3));
        let effect_sink = sink.clone();
        let effect_attempt = authority_attempt.clone();
        let effect_barrier = barrier.clone();
        let effect = std::thread::spawn(move || {
            effect_barrier.wait();
            effect_sink.guarded_commit(
                &effect_attempt,
                GuardEvidence::CurrentAuthority(a7),
                context(&effect_attempt, "authority-race-r1"),
            )
        });
        let replacement_sink = sink.clone();
        let replacement_barrier = barrier.clone();
        let replacement = std::thread::spawn(move || {
            replacement_barrier.wait();
            replacement_sink.replace_current_authority(a8).expect("A8")
        });
        barrier.wait();
        assert!(matches!(
            effect.join().expect("effect"),
            DurableGuardedCommitOutcome::Committed(_)
                | DurableGuardedCommitOutcome::RejectedAuthority
        ));
        replacement.join().expect("replacement");
        assert_eq!(
            sink.guarded_commit(
                &authority_attempt,
                GuardEvidence::CurrentAuthority(authority(&authority_spec.resource, "a7", 7)),
                context(&authority_attempt, "authority-race-r2"),
            ),
            DurableGuardedCommitOutcome::RejectedAuthority
        );

        let (fence_attempt, fence_spec) =
            increment("fence-race", 1, AuthorityRequirement::MonotonicFenceGuard);
        let f7 = fence(&fence_spec.resource, 7);
        let f8 = fence(&fence_spec.resource, 8);
        let barrier = Arc::new(Barrier::new(3));
        let effect_sink = sink.clone();
        let effect_attempt = fence_attempt.clone();
        let effect_barrier = barrier.clone();
        let effect = std::thread::spawn(move || {
            effect_barrier.wait();
            effect_sink.guarded_commit(
                &effect_attempt,
                GuardEvidence::MonotonicFence(f7),
                context(&effect_attempt, "fence-race-r1"),
            )
        });
        let install_sink = sink.clone();
        let install_barrier = barrier.clone();
        let install = std::thread::spawn(move || {
            install_barrier.wait();
            install_sink.install_fence(f8).expect("F8")
        });
        barrier.wait();
        assert!(matches!(
            effect.join().expect("fence effect"),
            DurableGuardedCommitOutcome::Committed(_) | DurableGuardedCommitOutcome::RejectedFence
        ));
        assert_eq!(
            install.join().expect("install"),
            FenceInstallOutcome::Installed
        );
        assert_eq!(
            sink.guarded_commit(
                &fence_attempt,
                GuardEvidence::MonotonicFence(fence(&fence_spec.resource, 7)),
                context(&fence_attempt, "fence-race-r2"),
            ),
            DurableGuardedCommitOutcome::RejectedFence
        );
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn concurrent_distinct_non_idempotent_requests_commit_once_each() {
        let path = path("distinct");
        let sink = Arc::new(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open"),
        );
        let (first_attempt, spec) =
            increment("distinct-counter", 1, AuthorityRequirement::NoAuthority);
        let (second_attempt, _) =
            increment("distinct-counter", 1, AuthorityRequirement::NoAuthority);
        let barrier = Arc::new(Barrier::new(3));
        let first_sink = sink.clone();
        let first_barrier = barrier.clone();
        let first = std::thread::spawn(move || {
            first_barrier.wait();
            first_sink.guarded_commit(
                &first_attempt,
                GuardEvidence::NoAuthority,
                context(&first_attempt, "distinct-1"),
            )
        });
        let second_sink = sink.clone();
        let second_barrier = barrier.clone();
        let second = std::thread::spawn(move || {
            second_barrier.wait();
            second_sink.guarded_commit(
                &second_attempt,
                GuardEvidence::NoAuthority,
                context(&second_attempt, "distinct-2"),
            )
        });
        barrier.wait();
        assert!(matches!(
            first.join().expect("first"),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        assert!(matches!(
            second.join().expect("second"),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        assert_eq!(counter(sink.value(&spec.resource).expect("read")), 2);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn post_commit_response_loss_reconciles_a_real_durable_receipt_once() {
        let path = path("response-loss");
        let sink =
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open");
        let (attempt, spec) = increment(
            "response-loss-counter",
            1,
            AuthorityRequirement::NoAuthority,
        );
        let context = context(&attempt, "lost-response");
        let authority = GuardEvidence::NoAuthority;
        let expected = expected(&sink, &attempt, &authority, &context);
        sink.inject_response_loss_after_commit();
        assert_eq!(
            sink.guarded_commit(&attempt, authority.clone(), context.clone()),
            DurableGuardedCommitOutcome::UnknownCommitOutcome
        );
        assert_eq!(counter(sink.value(&spec.resource).expect("value")), 1);
        let DurableOutcomeReconciliation::HistoricalCommittedReceipt(receipt) =
            sink.reconcile_outcome(&context.request, &expected)
        else {
            panic!("committed receipt must be reconciled after response loss");
        };
        assert_eq!(receipt.request(), &context.request);
        assert_eq!(counter(sink.value(&spec.resource).expect("value")), 1);
        assert!(matches!(
            sink.guarded_commit(&attempt, authority, context),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        assert_eq!(counter(sink.value(&spec.resource).expect("value")), 1);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn reconciliation_distinguishes_binding_conflict_absence_and_unavailability() {
        let path = path("reconciliation-results");
        let sink =
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open");
        let (one, _) = increment(
            "reconciliation-counter",
            1,
            AuthorityRequirement::NoAuthority,
        );
        let one_context = context(&one, "r1");
        let no_authority = GuardEvidence::NoAuthority;
        let one_expected = expected(&sink, &one, &no_authority, &one_context);
        assert!(matches!(
            sink.guarded_commit(&one, no_authority.clone(), one_context.clone()),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        let (different, _) = increment(
            "reconciliation-counter",
            2,
            AuthorityRequirement::NoAuthority,
        );
        let different_context = context(&different, "r1");
        let different_expected = expected(&sink, &different, &no_authority, &different_context);
        assert_eq!(
            sink.reconcile_outcome(&one_context.request, &different_expected),
            DurableOutcomeReconciliation::RequestBindingConflict
        );
        let missing_context = context(&one, "missing");
        let missing_expected = expected(&sink, &one, &no_authority, &missing_context);
        assert_eq!(
            sink.reconcile_outcome(&missing_context.request, &missing_expected),
            DurableOutcomeReconciliation::NotFoundInConsistentSnapshot
        );
        sink.inject_reconciliation_unavailable();
        assert_eq!(
            sink.reconcile_outcome(&one_context.request, &one_expected),
            DurableOutcomeReconciliation::ReconciliationUnavailable
        );
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn concurrent_retry_and_reconciliation_do_not_reexecute_a_lost_response() {
        let path = path("concurrent-reconciliation");
        let sink = Arc::new(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open"),
        );
        let (attempt, spec) = increment(
            "concurrent-reconcile-counter",
            1,
            AuthorityRequirement::NoAuthority,
        );
        let context = context(&attempt, "concurrent-r1");
        let authority = GuardEvidence::NoAuthority;
        let expected = expected(&sink, &attempt, &authority, &context);
        sink.inject_response_loss_after_commit();
        assert_eq!(
            sink.guarded_commit(&attempt, authority.clone(), context.clone()),
            DurableGuardedCommitOutcome::UnknownCommitOutcome
        );
        let barrier = Arc::new(Barrier::new(3));
        let retry_sink = sink.clone();
        let retry_attempt = attempt.clone();
        let retry_context = context.clone();
        let retry_authority = authority.clone();
        let retry_barrier = barrier.clone();
        let retry = std::thread::spawn(move || {
            retry_barrier.wait();
            retry_sink.guarded_commit(&retry_attempt, retry_authority, retry_context)
        });
        let reconcile_sink = sink.clone();
        let reconcile_request = context.request.clone();
        let reconcile_expected = expected.clone();
        let reconcile_barrier = barrier.clone();
        let reconcile = std::thread::spawn(move || {
            reconcile_barrier.wait();
            reconcile_sink.reconcile_outcome(&reconcile_request, &reconcile_expected)
        });
        barrier.wait();
        assert!(matches!(
            retry.join().expect("retry"),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        assert!(matches!(
            reconcile.join().expect("reconcile"),
            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_)
        ));
        assert_eq!(counter(sink.value(&spec.resource).expect("value")), 1);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn reconciliation_absence_during_an_inflight_submission_never_authorizes_a_second_effect() {
        let path = path("inflight-reconciliation");
        let sink = Arc::new(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open"),
        );
        let (attempt, spec) = increment(
            "inflight-reconcile-counter",
            1,
            AuthorityRequirement::NoAuthority,
        );
        let context = context(&attempt, "inflight-r1");
        let authority = GuardEvidence::NoAuthority;
        let expected = expected(&sink, &attempt, &authority, &context);
        let started = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let submit_sink = sink.clone();
        let submit_attempt = attempt.clone();
        let submit_context = context.clone();
        let submit_authority = authority.clone();
        let submit_started = started.clone();
        let submit_release = release.clone();
        let submit = std::thread::spawn(move || {
            submit_started.wait();
            submit_release.wait();
            submit_sink.guarded_commit(&submit_attempt, submit_authority, submit_context)
        });
        started.wait();
        assert_eq!(
            sink.reconcile_outcome(&context.request, &expected),
            DurableOutcomeReconciliation::NotFoundInConsistentSnapshot
        );
        // Absence is observational only: only the original submission may
        // create the mutation when it is subsequently released.
        release.wait();
        assert!(matches!(
            submit.join().expect("submission"),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        assert!(matches!(
            sink.reconcile_outcome(&context.request, &expected),
            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_)
        ));
        assert_eq!(counter(sink.value(&spec.resource).expect("value")), 1);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn historical_reconciliation_survives_authority_and_fence_replacement_without_authorizing_new_work()
     {
        let path = path("historical-guards");
        let sink =
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open");
        let (authority_attempt, authority_spec) = increment(
            "historical-authority-counter",
            1,
            AuthorityRequirement::CurrentAuthorityGuard,
        );
        let a7 = authority(&authority_spec.resource, "a7", 7);
        let authority_guard = GuardEvidence::CurrentAuthority(a7.clone());
        sink.replace_current_authority(a7.clone()).expect("A7");
        let authority_context = context(&authority_attempt, "authority-r1");
        let authority_expected = expected(
            &sink,
            &authority_attempt,
            &authority_guard,
            &authority_context,
        );
        assert!(matches!(
            sink.guarded_commit(
                &authority_attempt,
                authority_guard.clone(),
                authority_context.clone()
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        sink.replace_current_authority(authority(&authority_spec.resource, "a8", 8))
            .expect("A8");
        drop(sink);
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("reopen after authority replacement");
        assert!(matches!(
            sink.reconcile_outcome(&authority_context.request, &authority_expected),
            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_)
        ));
        assert!(matches!(
            sink.guarded_commit(
                &authority_attempt,
                authority_guard.clone(),
                authority_context.clone(),
            ),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        assert_eq!(
            sink.guarded_commit(
                &authority_attempt,
                authority_guard,
                context(&authority_attempt, "authority-r2"),
            ),
            DurableGuardedCommitOutcome::RejectedAuthority
        );

        let (fence_attempt, fence_spec) = increment(
            "historical-fence-counter",
            1,
            AuthorityRequirement::MonotonicFenceGuard,
        );
        let f7 = fence(&fence_spec.resource, 7);
        let fence_guard = GuardEvidence::MonotonicFence(f7.clone());
        let fence_context = context(&fence_attempt, "fence-r1");
        let fence_expected = expected(&sink, &fence_attempt, &fence_guard, &fence_context);
        assert!(matches!(
            sink.guarded_commit(&fence_attempt, fence_guard.clone(), fence_context.clone()),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        sink.install_fence(fence(&fence_spec.resource, 8))
            .expect("F8");
        drop(sink);
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("reopen after fence installation");
        assert!(matches!(
            sink.reconcile_outcome(&fence_context.request, &fence_expected),
            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_)
        ));
        assert!(matches!(
            sink.guarded_commit(&fence_attempt, fence_guard.clone(), fence_context.clone()),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        assert_eq!(
            sink.guarded_commit(
                &fence_attempt,
                fence_guard,
                context(&fence_attempt, "fence-r2"),
            ),
            DurableGuardedCommitOutcome::RejectedFence
        );
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    fn run_generated_effect_conformance_campaign(worker: usize, trace_count: usize) {
        const SEED: u64 = 0xB4C0_4F0D_u64;
        // Bounded traces are deliberately short so real redb transactions
        // remain suitable for normal CI limits.
        const STEPS_PER_TRACE: usize = 3;
        let path = path(&format!("b4-generated-conformance-{worker}"));
        let mut sink = DurableTransactionalReferenceSink::open(
            &path,
            DOMAIN.into(),
            DurableSinkLimits {
                max_retained_requests: 4096,
            },
        )
        .expect("open generated sink");
        let mut random = SEED ^ (worker as u64).wrapping_mul(0x9E37_79B9);

        for local_trace in 0..trace_count {
            let trace_index = worker * trace_count + local_trace;
            let resource = ResourceId(format!("b4-model-resource-{trace_index}"));
            let mut oracle = EffectConformanceOracle::new(4096);
            let mut trace = Vec::new();
            for _ in 0..STEPS_PER_TRACE {
                let selector = next_random(&mut random) % 7;
                let operation = match selector {
                    0 => GeneratedTraceOperation::ReplaceAuthority {
                        holder: format!("holder-{}", next_random(&mut random) % 3),
                        generation: (next_random(&mut random) % 4) + 1,
                    },
                    1 => GeneratedTraceOperation::InstallFence {
                        token: (next_random(&mut random) % 5) + 1,
                    },
                    2 => GeneratedTraceOperation::SetPredicate {
                        value: next_random(&mut random) & 1 == 1,
                    },
                    3 => GeneratedTraceOperation::Commit {
                        request: format!("b4-{trace_index}-r{}", next_random(&mut random) % 5),
                        delta: ((next_random(&mut random) % 3) + 1) as i64,
                        guard: match next_random(&mut random) % 3 {
                            0 => OracleGuard::NoAuthority,
                            1 => OracleGuard::CurrentAuthority {
                                holder: format!("holder-{}", next_random(&mut random) % 3),
                                generation: (next_random(&mut random) % 4) + 1,
                            },
                            _ => OracleGuard::MonotonicFence((next_random(&mut random) % 5) + 1),
                        },
                        requires_predicate: next_random(&mut random) & 1 == 1,
                    },
                    4 => GeneratedTraceOperation::Reconcile {
                        request: format!("b4-{trace_index}-r{}", next_random(&mut random) % 5),
                        delta: ((next_random(&mut random) % 3) + 1) as i64,
                        guard: match next_random(&mut random) % 3 {
                            0 => OracleGuard::NoAuthority,
                            1 => OracleGuard::CurrentAuthority {
                                holder: format!("holder-{}", next_random(&mut random) % 3),
                                generation: (next_random(&mut random) % 4) + 1,
                            },
                            _ => OracleGuard::MonotonicFence((next_random(&mut random) % 5) + 1),
                        },
                        requires_predicate: next_random(&mut random) & 1 == 1,
                    },
                    5 => GeneratedTraceOperation::Recover,
                    _ => GeneratedTraceOperation::EvidenceSupersession,
                };
                trace.push(operation.clone());

                match operation {
                    GeneratedTraceOperation::ReplaceAuthority { holder, generation } => {
                        let evidence = authority(&resource, &holder, generation);
                        sink.replace_current_authority(evidence)
                            .expect("replace generated authority");
                        oracle.replace_authority(holder, generation);
                    }
                    GeneratedTraceOperation::InstallFence { token } => {
                        let _ = sink
                            .install_fence(fence(&resource, token))
                            .expect("install generated fence");
                        oracle.install_fence(token);
                    }
                    GeneratedTraceOperation::SetPredicate { value } => {
                        sink.set_at_commit_predicate(
                            resource.clone(),
                            DependencyId("sink-ready".into()),
                            value,
                        )
                        .expect("set generated predicate");
                        oracle.predicate = value;
                    }
                    GeneratedTraceOperation::Commit {
                        request,
                        delta,
                        guard,
                        requires_predicate,
                    } => {
                        let requirement = match guard {
                            OracleGuard::NoAuthority => AuthorityRequirement::NoAuthority,
                            OracleGuard::CurrentAuthority { .. } => {
                                AuthorityRequirement::CurrentAuthorityGuard
                            }
                            OracleGuard::MonotonicFence(_) => {
                                AuthorityRequirement::MonotonicFenceGuard
                            }
                        };
                        let (attempt, _) = prepared(
                            &resource.0,
                            "increment-i64-be",
                            delta.to_be_bytes().to_vec(),
                            requirement,
                            requires_predicate,
                        );
                        let context = context(&attempt, &request);
                        let evidence = oracle_guard_evidence(&resource, &guard);
                        let expected = oracle.commit(
                            request,
                            OracleRequest {
                                delta,
                                guard,
                                requires_predicate,
                            },
                        );
                        let actual = observe_durable_outcome(
                            sink.guarded_commit(&attempt, evidence, context),
                        );
                        assert_eq!(
                            actual, expected,
                            "seed={SEED:#x} trace={trace_index} prefix={trace:?}"
                        );
                    }
                    GeneratedTraceOperation::Reconcile {
                        request,
                        delta,
                        guard,
                        requires_predicate,
                    } => {
                        let requirement = match guard {
                            OracleGuard::NoAuthority => AuthorityRequirement::NoAuthority,
                            OracleGuard::CurrentAuthority { .. } => {
                                AuthorityRequirement::CurrentAuthorityGuard
                            }
                            OracleGuard::MonotonicFence(_) => {
                                AuthorityRequirement::MonotonicFenceGuard
                            }
                        };
                        let (attempt, _) = prepared(
                            &resource.0,
                            "increment-i64-be",
                            delta.to_be_bytes().to_vec(),
                            requirement,
                            requires_predicate,
                        );
                        let context = context(&attempt, &request);
                        let evidence = oracle_guard_evidence(&resource, &guard);
                        let binding = expected(&sink, &attempt, &evidence, &context);
                        let expected = oracle.reconcile(
                            &request,
                            &OracleRequest {
                                delta,
                                guard,
                                requires_predicate,
                            },
                        );
                        let actual = match sink.reconcile_outcome(&context.request, &binding) {
                            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_) => {
                                OracleOutcome::Reconciled
                            }
                            DurableOutcomeReconciliation::RequestBindingConflict => {
                                OracleOutcome::ReconciliationConflict
                            }
                            DurableOutcomeReconciliation::NotFoundInConsistentSnapshot => {
                                OracleOutcome::Missing
                            }
                            other => panic!("unexpected generated reconciliation: {other:?}"),
                        };
                        assert_eq!(
                            actual, expected,
                            "seed={SEED:#x} trace={trace_index} prefix={trace:?}"
                        );
                    }
                    GeneratedTraceOperation::Recover => {
                        sink.recover().expect("generated recovery");
                        drop(sink);
                        sink = DurableTransactionalReferenceSink::open(
                            &path,
                            DOMAIN.into(),
                            DurableSinkLimits {
                                max_retained_requests: 4096,
                            },
                        )
                        .expect("reopen generated sink");
                    }
                    GeneratedTraceOperation::EvidenceSupersession => {
                        verify_generated_evidence_supersession();
                    }
                }
                assert_eq!(
                    sink.value(&resource)
                        .expect("generated value")
                        .map(|value| counter(Some(value)))
                        .unwrap_or(0),
                    oracle.value,
                    "seed={SEED:#x} trace={trace_index} prefix={trace:?}"
                );
            }
        }
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_0() {
        run_generated_effect_conformance_campaign(0, 25);
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_1() {
        run_generated_effect_conformance_campaign(1, 25);
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_2() {
        run_generated_effect_conformance_campaign(2, 25);
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_3() {
        run_generated_effect_conformance_campaign(3, 25);
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_4() {
        run_generated_effect_conformance_campaign(4, 25);
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_5() {
        run_generated_effect_conformance_campaign(5, 25);
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_6() {
        run_generated_effect_conformance_campaign(6, 25);
    }

    #[test]
    fn generated_effect_conformance_seed_b4c04f0d_worker_7() {
        run_generated_effect_conformance_campaign(7, 25);
    }

    #[test]
    fn fixed_signed_evidence_to_durable_effect_fault_trace() {
        let path = path("b4-fixed-pipeline");
        let sink =
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).expect("open");

        // The helper performs real canonical signing, authentication,
        // admission, observer projection, candidate binding, and preparation.
        let (valid, valid_spec) =
            increment("b4-valid-counter", 1, AuthorityRequirement::NoAuthority);
        assert!(matches!(
            sink.guarded_commit(
                &valid,
                GuardEvidence::NoAuthority,
                context(&valid, "b4-valid"),
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        assert_eq!(counter(sink.value(&valid_spec.resource).expect("value")), 1);

        // An invalid signature yields no accepted Evidence in the observer
        // projection, so it cannot become a dependency for a prepared attempt.
        let (mut invalid, payload, policy) = signed_evidence();
        invalid.namespace = "tampered".into();
        let mut invalid_runtime = EvidenceRuntime::new(EvidenceStore, policy, evidence_limits());
        assert_eq!(
            invalid_runtime.publish(invalid, &payload, Failpoint::None),
            PublishStatus::InvalidSignature
        );
        assert_eq!(
            invalid_runtime
                .observer_projection(
                    ObserverContext {
                        identity: "b4-invalid-observer".into(),
                    },
                    ProjectionReference {
                        identity: "b4-invalid-projection".into(),
                        version: 1,
                    },
                )
                .evidence_references()
                .count(),
            0
        );

        // Authenticated Evidence superseded by explicit incarnation policy is
        // no longer influential in a new observer projection.
        let (envelope, payload, policy) = signed_evidence();
        let peer = envelope.producer.clone();
        let mut evidence_runtime = EvidenceRuntime::new(EvidenceStore, policy, evidence_limits());
        assert_eq!(
            evidence_runtime.publish(envelope.clone(), &payload, Failpoint::None),
            PublishStatus::Accepted
        );
        evidence_runtime.supersede(peer).expect("supersede");
        assert_eq!(
            evidence_runtime.publish(envelope, &payload, Failpoint::None),
            PublishStatus::RejectedSuperseded
        );

        let (predicate_attempt, predicate_spec) = prepared(
            "b4-predicate-counter",
            "increment-i64-be",
            1_i64.to_be_bytes().to_vec(),
            AuthorityRequirement::NoAuthority,
            true,
        );
        sink.set_at_commit_predicate(
            predicate_spec.resource.clone(),
            DependencyId("sink-ready".into()),
            false,
        )
        .expect("predicate false");
        assert_eq!(
            sink.guarded_commit(
                &predicate_attempt,
                GuardEvidence::NoAuthority,
                context(&predicate_attempt, "b4-predicate"),
            ),
            DurableGuardedCommitOutcome::RejectedObligation(DependencyId("sink-ready".into()))
        );
        assert_eq!(sink.value(&predicate_spec.resource).expect("value"), None);

        let (authority_attempt, authority_spec) = increment(
            "b4-authority-counter",
            1,
            AuthorityRequirement::CurrentAuthorityGuard,
        );
        let a7 = authority(&authority_spec.resource, "A7", 7);
        let a8 = authority(&authority_spec.resource, "A8", 8);
        sink.replace_current_authority(a7.clone()).expect("A7");
        sink.replace_current_authority(a8.clone()).expect("A8");
        assert_eq!(
            sink.guarded_commit(
                &authority_attempt,
                GuardEvidence::CurrentAuthority(a7),
                context(&authority_attempt, "b4-stale-authority"),
            ),
            DurableGuardedCommitOutcome::RejectedAuthority
        );
        assert!(matches!(
            sink.guarded_commit(
                &authority_attempt,
                GuardEvidence::CurrentAuthority(a8),
                context(&authority_attempt, "b4-current-authority"),
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));

        let (fence_attempt, fence_spec) = increment(
            "b4-fence-counter",
            1,
            AuthorityRequirement::MonotonicFenceGuard,
        );
        let f7 = fence(&fence_spec.resource, 7);
        sink.install_fence(fence(&fence_spec.resource, 8))
            .expect("F8");
        assert_eq!(
            sink.guarded_commit(
                &fence_attempt,
                GuardEvidence::MonotonicFence(f7),
                context(&fence_attempt, "b4-stale-fence"),
            ),
            DurableGuardedCommitOutcome::RejectedFence
        );

        let (lost_attempt, lost_spec) = increment(
            "b4-lost-response-counter",
            1,
            AuthorityRequirement::NoAuthority,
        );
        let lost_context = context(&lost_attempt, "b4-lost-response");
        let lost_guard = GuardEvidence::NoAuthority;
        let lost_binding = expected(&sink, &lost_attempt, &lost_guard, &lost_context);
        sink.inject_response_loss_after_commit();
        assert_eq!(
            sink.guarded_commit(&lost_attempt, lost_guard.clone(), lost_context.clone()),
            DurableGuardedCommitOutcome::UnknownCommitOutcome
        );
        assert!(matches!(
            sink.reconcile_outcome(&lost_context.request, &lost_binding),
            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_)
        ));
        assert!(matches!(
            sink.guarded_commit(&lost_attempt, lost_guard, lost_context),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        assert_eq!(counter(sink.value(&lost_spec.resource).expect("value")), 1);

        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn separate_durable_sink_handles_are_rejected_by_the_current_adapter_contract() {
        let path = path("b4-multi-handle");
        let first = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("first handle");
        assert_eq!(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).err(),
            Some(DurableSinkError::Unavailable)
        );
        drop(first);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn process_child_precommit_failure_then_exit() {
        let Ok(path) = std::env::var("TRINCARO_B4_PRECOMMIT_CHILD_STORE") else {
            return;
        };
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("child open");
        let (attempt, _) = increment("b4-precommit-counter", 1, AuthorityRequirement::NoAuthority);
        sink.inject_precommit_failure();
        assert_eq!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::NoAuthority,
                context(&attempt, "b4-precommit-r1"),
            ),
            DurableGuardedCommitOutcome::DefinitivePreCommitFailure
        );
        println!("B4_PRECOMMIT_FAILURE_CONFIRMED");
        std::process::exit(0);
    }

    #[test]
    fn separate_process_precommit_failure_has_no_durable_effect_or_receipt() {
        let path = path("b4-process-precommit");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "durable_effect::tests::process_child_precommit_failure_then_exit",
                "--nocapture",
            ])
            .env("TRINCARO_B4_PRECOMMIT_CHILD_STORE", &path)
            .output()
            .expect("child");
        assert!(
            output.status.success(),
            "child stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("B4_PRECOMMIT_FAILURE_CONFIRMED"));
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("parent open");
        let resource = ResourceId("b4-precommit-counter".into());
        assert_eq!(sink.value(&resource).expect("value"), None);
        let recovery = sink.recover().expect("recover");
        assert_eq!(recovery.requests, 0);
        assert_eq!(recovery.receipts, 0);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn malformed_or_incompatible_effect_storage_fails_closed() {
        let path = path("malformed");
        drop(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
                .expect("initialize"),
        );
        {
            let database = Database::create(&path).expect("raw database");
            let write = database.begin_write().expect("write");
            {
                let mut metadata = write.open_table(EFFECT_METADATA).expect("metadata");
                metadata
                    .insert(VERSION_KEY, b"unknown-effect-format".as_slice())
                    .expect("version");
            }
            write.commit().expect("commit");
        }
        assert_eq!(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits()).err(),
            Some(DurableSinkError::UnsupportedVersion)
        );
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn malformed_required_effect_records_fail_recovery_closed() {
        let path = path("malformed-record");
        drop(
            DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
                .expect("initialize"),
        );
        {
            let database = Database::create(&path).expect("raw database");
            let write = database.begin_write().expect("write");
            {
                let mut authorities = write.open_table(EFFECT_AUTHORITIES).expect("authorities");
                authorities
                    .insert(
                        resource_key(&ResourceId("bad".into())).as_str(),
                        b"not-json".as_slice(),
                    )
                    .expect("malformed authority");
            }
            write.commit().expect("commit");
        }
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("metadata remains readable");
        assert_eq!(sink.recover(), Err(DurableSinkError::Corrupt));
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn mismatched_ledger_and_receipt_fail_closed_on_recovery_and_reconciliation() {
        let path = path("mismatched-ledger-receipt");
        let (attempt, _) = increment("receipt-consistency", 1, AuthorityRequirement::NoAuthority);
        let context = context(&attempt, "receipt-r1");
        {
            let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
                .expect("open");
            assert!(matches!(
                sink.guarded_commit(&attempt, GuardEvidence::NoAuthority, context.clone(),),
                DurableGuardedCommitOutcome::Committed(_)
            ));
        }
        {
            let database = Database::create(&path).expect("raw database");
            let write = database.begin_write().expect("write");
            {
                let mut receipts = write.open_table(EFFECT_RECEIPTS).expect("receipts");
                let corrupted = StoredReceipt {
                    scope: DOMAIN.into(),
                    request: "different-request".into(),
                    effect_spec_identity: attempt.effect_spec().identity.clone(),
                    effect_spec_version: attempt.effect_spec().version,
                    candidate: attempt.candidate().id().0.clone(),
                    resource: attempt.resource().0.clone(),
                    operation_identity: attempt.operation().identity.clone(),
                    operation_parameters: attempt.operation().parameters.clone(),
                    commit_sequence: 1,
                    guard: StoredGuard::NoAuthority,
                    storage_version: String::from_utf8(EFFECT_STORAGE_VERSION.to_vec())
                        .expect("version utf8"),
                };
                let encoded = json(&corrupted).expect("encode");
                receipts
                    .insert(receipt_key(1).as_str(), encoded.as_slice())
                    .expect("corrupt receipt");
            }
            write.commit().expect("commit");
        }
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("open metadata");
        let expected = expected(&sink, &attempt, &GuardEvidence::NoAuthority, &context);
        assert_eq!(sink.recover(), Err(DurableSinkError::Corrupt));
        assert_eq!(
            sink.reconcile_outcome(&context.request, &expected),
            DurableOutcomeReconciliation::CorruptOrInconsistentDurableState
        );
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }

    #[test]
    fn process_child_durable_increment_then_exit_before_response() {
        let Ok(path) = std::env::var("TRINCARO_B3A_CHILD_STORE") else {
            return;
        };
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("child open");
        let (attempt, spec) = increment(
            "process-counter",
            1,
            AuthorityRequirement::CurrentAuthorityGuard,
        );
        let a7 = authority(&spec.resource, "process-a7", 7);
        sink.replace_current_authority(a7.clone())
            .expect("authority");
        assert!(matches!(
            sink.guarded_commit(
                &attempt,
                GuardEvidence::CurrentAuthority(a7),
                context(&attempt, "process-r1")
            ),
            DurableGuardedCommitOutcome::Committed(_)
        ));
        println!("B3A_DURABLE_COMMIT_CONFIRMED");
        std::process::exit(0);
    }

    #[test]
    fn separate_process_lost_response_retries_historical_receipt_once() {
        let path = path("process");
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "durable_effect::tests::process_child_durable_increment_then_exit_before_response",
                "--nocapture",
            ])
            .env("TRINCARO_B3A_CHILD_STORE", &path)
            .output()
            .expect("child");
        assert!(
            output.status.success(),
            "child stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("B3A_DURABLE_COMMIT_CONFIRMED"));
        let sink = DurableTransactionalReferenceSink::open(&path, DOMAIN.into(), limits())
            .expect("parent open");
        let (attempt, spec) = increment(
            "process-counter",
            1,
            AuthorityRequirement::CurrentAuthorityGuard,
        );
        let a7 = authority(&spec.resource, "process-a7", 7);
        let context = context(&attempt, "process-r1");
        let expected = expected(
            &sink,
            &attempt,
            &GuardEvidence::CurrentAuthority(a7.clone()),
            &context,
        );
        assert!(matches!(
            sink.reconcile_outcome(&context.request, &expected),
            DurableOutcomeReconciliation::HistoricalCommittedReceipt(_)
        ));
        assert!(matches!(
            sink.guarded_commit(&attempt, GuardEvidence::CurrentAuthority(a7), context),
            DurableGuardedCommitOutcome::HistoricalReceipt(_)
        ));
        assert_eq!(counter(sink.value(&spec.resource).expect("value")), 1);
        assert_eq!(sink.recover().expect("recover").requests, 1);
        drop(sink);
        std::fs::remove_file(path).expect("cleanup");
    }
}
