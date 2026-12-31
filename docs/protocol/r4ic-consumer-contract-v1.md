# R4I-C1 Consumer Contract v1

`ConsumerDispatcher` is a transport-independent, in-process adapter over the
canonical Rust Evidence runtime and the B3 durable reference Effect sink.  It
is deliberately **not** an RPC server, wire codec, TLS endpoint, JWT verifier,
or caller-authentication implementation.

## Version and operations

The only accepted protocol value is `ConsumerProtocolVersion { major: 1,
minor: 0 }`.  A version mismatch and an unknown safety-critical operation are
rejected before an Evidence publication, Candidate preparation, or sink call.

The typed operations are:

- `PublishEvidence { envelope, payload }`
- `QueryObserverProjection { observer, projection }`
- `PrepareEffectAttempt { scope, effect_spec, observer, projection, candidate, context }`
- `AttemptGuardedEffect { handle, authority, attempt_id, request_identity }`
- `ReconcileEffectOutcome { handle }`

The dispatcher delegates Evidence publication to `EvidenceRuntime::publish`,
Candidate derivation and preparation to the kernel through `EvidenceRuntime`,
and durable effects/reconciliation to `DurableTransactionalReferenceSink`.
It never constructs accepted Evidence, a `PreparedEffectAttempt`, a receipt,
or an unguarded resource mutation.

## Caller identity and authorization

`TrustedCallerContext` has no public constructor.  C1 test code creates it
only through a test-only credential boundary; C2 must construct it only after
verified transport credentials establish the caller identity.  A request has
no caller-id field, and the authenticated RPC caller is distinct from the
signed Evidence producer.

`ConsumerAuthorizationPolicy` is trusted runtime configuration and is
deny-by-default.  It checks every operation against the caller's allowed:

- operation kind;
- semantic domain/namespace scope;
- observer identity;
- resource identity;
- sink domain.

The current B3 ledger scopes `RequestIdentity` to its durable sink domain.
Therefore C1 permits exactly one consumer identity per sink domain.  A
multi-tenant shared durable sink is unsupported and fails closed until a
versioned tenant-aware ledger contract is accepted.  A matching operation
binding is not caller authentication or authorization.

## Projections and prepared attempts

Projection responses contain only Evidence references whose domain/namespace
is permitted for the caller.  They are observer-relative retained projections,
not global truth and not an authority grant.  Completeness declarations are
intentionally omitted when filtering a projection: a caller without the whole
closure basis must not reuse a declaration to satisfy a negative dependency.

Preparation uses a registered, trusted `EffectSpec` whose dependencies are
restricted to its declared scope.  The kernel still validates Candidate
identity/version, policy, derivation, configuration, observer, projection,
Evidence references, and semantic obligations.  Handles are process-local,
owned by one authorized caller, bounded, and not durable bearer capabilities.
They do not survive restart; a future caller must derive a fresh preparation
and use the B3 exact-request retry/reconciliation contract.

## Effects, receipts, and outcomes

An effect operation derives its durable request scope from the registered sink
domain rather than caller-controlled request input.  The durable sink retains
the B3 atomic boundary for guard validation, protected mutation, request
ledger entry, and receipt.  C1 does not weaken CurrentAuthority, monotonic
fencing, AT_COMMIT dependencies, or `NoAuthority` obligations.

Responses retain the existing semantic types rather than mapping all failures
to a transport status.  In particular the dispatcher preserves candidate and
obligation preparation errors, `RejectedAuthority`, `RejectedFence`,
`UnsupportedGuardContract`, `Committed`, `HistoricalReceipt`,
`RejectedRequestConflict`, `UnknownCommitOutcome`, and all B3 reconciliation
outcomes including `NotFoundInConsistentSnapshot` and
`ReconciliationUnavailable`.

Reconciliation is authorized by both the caller-owned attempt handle and the
policy's resource/sink-domain checks before the sink validates its expected
operation binding.  It is read-only: it cannot reapply a resource mutation,
restore an old authority, lower a fence, or authorize a new request.

## Bounds and unsupported behavior

`ConsumerProtocolLimits` bounds payload size, Candidate Evidence/completeness
references, projection response entries, and outstanding process-local
handles.  These structural checks occur before expensive consumer work where
applicable; R3C admission remains enforced by `EvidenceRuntime`.

C1 does not support a network transport, mTLS/JWT validation, pagination,
streaming watches, multi-tenant shared durable Effect domains, durable attempt
handles, lease enforcement, ConsumerDefined guard enforcement, transport rate
limiting, or automatic retries.  A timeout in C2/C3 must never be interpreted
as proof that no durable effect committed.

## C2 transport obligations

A C2 adapter must verify caller credentials before creating
`TrustedCallerContext`; treat headers, peer names, and request fields as
untrusted until verified; propagate the authenticated identity without
privilege escalation; and re-run this dispatcher authorization on every
operation.  It must not conflate caller authentication with signed Evidence
producer verification or with sink authority.  Transport/schema compatibility
should use an explicitly versioned schema (recommended: protobuf/gRPC with
unknown safety-critical enums rejected) while retaining this contract as the
semantic authority.

## C2a authenticated gRPC binding

C2a implements the two non-Effect operations in the protobuf package
`trincaro.state.consumer.v1`:

- `ConsumerService/PublishEvidence`
- `ConsumerService/QueryObserverProjection`

The generated service and its schema live under
`crates/state-runtime/proto/trincaro/state/consumer/v1/consumer.proto`.  The
only accepted wire protocol version remains `{ major: 1, minor: 0 }`.
Unsupported versions receive `FAILED_PRECONDITION`; malformed structural
values and unknown numeric `ProjectionKind` values receive
`INVALID_ARGUMENT`. Standard protobuf unknown *fields* retain protobuf's usual
forward-compatible decoder behavior, so this implementation does not claim
that they are generally detectable or rejected.

The server has no plaintext production listener. `GrpcConsumerService` is
started with an explicit TCP listener, or with
`bind_and_serve_with_shutdown(SocketAddr, ...)`, and `MtlsServerConfig`, which
supplies a server certificate/key and a client trust anchor to tonic/rustls.
The client trust anchor makes verified client certificates mandatory before
either RPC reaches the dispatcher. Certificate chain, validity period, and
client-auth usage are validated by rustls; C2a does not implement CRL, OCSP,
or other revocation checking.

After TLS verification, the service derives a caller solely from the leaf
certificate's DNS SAN using the server-configured exact
`CertificatePrincipalMap`. CN fallback, wildcards, request metadata, headers,
socket addresses, and client-supplied principal strings are not identity
sources. An unmapped certificate, including one carrying forged
`x-trincaro-principal` metadata, is denied. A certificate can map to at most
one configured principal; ambiguous multiple mappings fail closed. The map
then uses the restricted C1 transport-authentication constructor for
`TrustedCallerContext`; wire DTOs cannot construct it.

The resulting caller passes through the existing C1
`ConsumerAuthorizationPolicy` for every operation. Thus a verified consumer
may forward Evidence signed by a different producer, but does not impersonate
that producer, and projection domain/namespace/observer filtering remains
enforced. Application-level semantic publication classifications are returned
in `PublishEvidenceResponse`; authentication/authorization and malformed
transport requests remain gRPC status failures rather than synthetic Evidence
classifications.

`GrpcTransportLimits` applies tonic decode and encode limits before C1 work.
The production default is 64 KiB in each direction; deployments choose the
actual values when constructing the service. C1's independent structural and
R3C admission limits remain in force. C2a implements neither pagination nor
streaming watches. Future C2b adds the three Effect-related RPC operations;
until then a network timeout cannot concern a C2a Effect because C2a submits
no effects. Future C2/C3 transport work must retain the distinction between a
transport failure and an unknown durable Effect outcome.

The integration tests create ephemeral test-only CA and leaf credentials at
runtime. No private credential is stored in the repository. They exercise a
trusted mapped caller, missing/untrusted/expired certificates, an unmapped
certificate with forged metadata, operation and scope denial, a producer
distinct from the RPC caller, protocol/enum rejection, message-size limits,
and graceful listener shutdown.

## C2b guarded Effect RPC binding

C2b extends the same v1 service with:

- `PrepareEffectAttempt`
- `AttemptGuardedEffect`
- `ReconcileEffectOutcome`

These methods are adapters over the existing C1 dispatcher, B1 kernel
preparation, and B3 durable reference sink; they do not contain another
Candidate evaluator, authority evaluator, or Effect implementation. Each RPC
derives its caller from the verified mTLS connection and independently applies
the C1 deny-by-default operation, scope, resource, and sink-domain policy.
That consumer authorization is distinct from the CurrentAuthority or fence
validation performed inside the durable sink transaction.

Preparation includes a client-selected nonempty `RequestIdentity`, attempt
identity, and proposed guard. Before any guarded submission, C1 derives a
`DurableReconciliationReference` from its kernel-owned prepared attempt and
returns it with the opaque, caller-bound process-local handle. The client
therefore knows and retains its request identity and expected semantic binding
before sending `AttemptGuardedEffect`. The attempt RPC must present the same
reference, request identity, and guard; C1 compares it with the binding it
derives from the handle before it delegates to the B3 sink.

The prepared handle is bounded, owner-bound, dispatcher-local, and lost on
server restart. It is not serialized as authority and is never sufficient to
commit by itself. The reconciliation reference is different: it contains the
durable sink domain, request identity, canonical expected binding, EffectSpec
and Candidate identifiers, resource, operation, and historical guard context.
It is usable only for read-only reconciliation. On a new process the server
uses the registered trusted EffectSpec to validate the reference's scope,
resource, and sink domain, applies caller authorization, then asks the B3
sink to compare the binding with its request ledger and receipt. Knowing this
reference is not caller authorization and never creates a new mutation.

Application outcomes remain protobuf response values: confirmed durable
commit, historical receipt, binding conflict, obligation/authority/fence/
capacity rejection, unsupported guard, definitive pre-commit failure, unknown
commit outcome, consistent-snapshot absence, reconciliation unavailability,
and inconsistent durable records. mTLS, malformed wire values, unsupported
protocol/guard values, and C1 authorization failures remain gRPC status
errors. A transport deadline, cancellation, or unavailable connection is not
evidence that a durable Effect did not commit; C2b does not automatically
retry a non-idempotent request.

Only `NoAuthority`, `CurrentAuthority`, and `MonotonicFence` may occur in a
durable historical receipt. Lease and consumer-defined contracts remain
unsupported and fail closed. The durable atomicity claim remains limited to
one B3 redb sink domain: guarded resource mutation, request ledger entry, and
receipt are one transaction. It does not span Evidence storage, another
database, a device, or an external service.

The C2b integration suite uses real mTLS connections for preparation, durable
commit, exact concurrent duplicate submission, cross-caller denial, stale
sink-authority rejection, unsupported-guard rejection, and response-loss
reconciliation. Its process-recovery case starts a server in a separate test
process, commits an increment in the shared sink domain, terminates that
process before it emits the RPC response, starts a fresh server/dispatcher,
rejects the old handle, reconciles from the retained reference, and verifies
the counter remains exactly one. This is test evidence scoped to the declared
redb reference-sink contract, not a generic external-effect guarantee.

## C3a RPC deadline, cancellation, and recovery lifecycle

C3a adds a transport-local `RpcLifecycleLimits` contract. The server accepts
the standard gRPC `grpc-timeout` budget only up to its configured maximum; an
absent timeout uses that maximum, malformed values fail as malformed transport
input, and an excessive value is rejected before State work. This budget is a
monotonic transport execution budget. It is not Evidence freshness, a lease
expiry, authority evidence, or a durable sink deadline.

Synchronous State and redb work runs in a bounded, server-owned blocking
execution domain rather than directly on tonic's async worker. Before an
operation is admitted to that domain, expiration can prevent new work. An
admitted task retains its execution permit and runs to its durable sink result
even if the client cancels, the stream is reset, or the response deadline
expires. A server-owned completion supervisor retains the blocking task's
join handle after response loss; the same bounded execution permit limits the
number of such in-flight operations. The adapter therefore never rolls back a
protected mutation, deletes a request record, or fabricates a rejection solely
because response delivery ended.

The relevant ephemeral stages are: received; authenticated/authorized;
waiting for execution; execution admitted; durable commit in progress;
definitive rejection, confirmed durable result, or ambiguous sink result; and
response delivered or lost. They are diagnostic execution stages only. The
B3 request ledger and durable receipt remain the sole historical source for a
commit outcome.

Clients must retain the pre-submission `RequestIdentity` and durable
reconciliation reference. After `DEADLINE_EXCEEDED`, `CANCELLED`,
`UNAVAILABLE`, a reset connection, or an application-level
`UnknownCommitOutcome`, they must not automatically submit a new non-idempotent
request. Instead they authenticate again and call `ReconcileEffectOutcome`:

1. A historical receipt establishes the retained sink-domain commit.
2. Reconciliation unavailability preserves uncertainty.
3. Absence in a consistent snapshot is not a universal proof of
   non-execution; only an explicit exact resubmission under the same atomic
   request-ledger contract can safely perform the retained request check.
4. A changed operation using the same request identity is a binding conflict.
   A new request identity is a distinct Effect, not recovery of the old one.

Prepared handles remain caller-bound, process-local, and non-durable. A
timeout during preparation creates no successful handle; a server restart can
invalidate an old handle but cannot invalidate a committed durable receipt.
Every reconciliation after reconnect remains subject to mTLS-derived caller
identity and C1 scope/resource/sink-domain authorization.

C3a's mTLS integration tests deterministically pause a real redb guarded
commit before mutation, then exercise client cancellation and deadline expiry.
After release, the retained receipt is reconciled and the non-idempotent
counter is observed exactly once. An already-expired request performs no
protected mutation. These tests do not claim distributed cancellation,
cross-database abort, automatic retries, rate limiting, fairness scheduling,
or request-identity garbage collection; those resource-control concerns remain
C3b work.

## Assurance boundary

## C3b bounded admission, fairness, and backpressure

C3b applies a single transport-local admission controller to all five
ConsumerService operations. `RpcLifecycleLimits::max_in_flight_operations` is
the sole global active-work limit; `RpcAdmissionLimits` adds positive,
validated per-principal active and waiting bounds, global waiting bounds,
bounded tracked-principal state, and global/principal monotonic token buckets.
The mapped mTLS consumer identity—not a request field or TLS connection—is the
principal key. Inactive principal state is removed.

The admission linearization point removes a FIFO ticket while holding the
controller lock, increments global/principal active counts, and consumes the
two rate tokens. Before that point a cancellation, deadline, or overload
rejection has created no protected mutation, request ledger, or receipt. The
admitted permit remains owned by the blocking task through completion even if
the RPC response is cancelled or times out.

The bounded scheduler rotates to an eligible principal different from the last
grant when one is available. Thus an eligible quiet principal makes progress
when execution capacity and its rate tokens become available despite queued
noisy-principal work. This is not strict latency or completion-order fairness:
running work is not preempted. C1's one-consumer-per-durable-sink-domain rule
remains unchanged; scheduler principals are not multi-tenant sink sharing.

Full queues, exhausted principal bookkeeping, and capacity admission failures
return `RESOURCE_EXHAUSTED`, never a semantic authority/obligation rejection.
The dispatcher repeats authorization and structural checks immediately before
semantic execution; a nonblocking preflight is used when its mutex is free so
transport workers never block behind synchronous redb work. Clients still use
the C3a/B3 reconciliation procedure—C3b adds no automatic non-idempotent
retry.

`RpcAdmissionDiagnostics` has bounded aggregate counters only: admissions,
rejection reasons, active/waiting and peaks, completion, and total/max
admission wait. It includes no sensitive or principal-labelled values. Server
shutdown rejects new supervision registrations and drains admitted work before
dropping dispatcher/database ownership.

The C3b suite covers configuration/token buckets, queue/cancellation/deadline
cleanup, round-robin progress, and real mTLS connections sharing one principal
quota. With global active=1 and waiting=1, two durable increments are held at a
real pre-commit gate and then complete once; a third RPC receives
`RESOURCE_EXHAUSTED` before execution. This is bounded single-process test
evidence, not a scalability or distributed scheduling claim.

The reproducible scheduler-only test
`bounded_scheduler_load_characterization_is_reproducible` uses two held slots
and six alternating queued tickets. On the integrated C3b development run it
reported 8/8 admissions, 0 rejections, peak active 2, peak waiting 6, p50
admission wait 357 microseconds, and p95/p99 411 microseconds. Those values
exclude TLS, dispatcher, and redb work; they characterize only this small
single-process admission test and are not a production throughput claim.

C1 is executable integration-test evidence, not a formal refinement proof.
Evidence and durable Effect records remain separate transaction domains, and
no generic external-effect exactly-once, cross-system atomicity, or caller
credential authentication guarantee is claimed.
