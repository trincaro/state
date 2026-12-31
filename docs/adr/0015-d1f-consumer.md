# ADR-0015 — D1f guarded-effect consumer v1 (8-QC binding freeze)
AUTHORITY_STORAGE_STAGE8QH_HOSTING_AND_QUALITY_ACCEPTED_WITHIN_VERIFIED_SCOPE
AUTHORITY_STORAGE_D1F_CONSUMER_BINDING_DESIGN_AUTHORIZED

The minimum consumer portion of 7B-R is one ordered guarded effect and exact
receipt reads before/after recovery (ops.rs:184–210,324). That establishes
population, not permissions. D1f0 sections identity, authorization and ordered
transitions, D1f1-B, C1/C2/C3 and ADR-0014 govern. No D1e transfer submission,
ACK, seal, retire, advance, status, admin, arbitrary order, local read, peer
admission, Evidence or ECA method. Not a complete D4 client. Eight retained
slots can fill; stop then, never reset, relabel or automatically reclaim.
No implicit extension to JSON or change to its API. Opt-in redb host only.

## Trusted deployment
One dedicated listener per original voter, server-owned tonic mTLS, existing
C2 exact DNS SAN map (no CN, metadata, caller or ambiguous identity), one
consumer CA DER pinned by SHA-256 in Voter.consumer_roots and distinct from
peer root. Use independently custodied CA/keys and no cross-issuance. Scope
each service to exact D2 descriptor digest and immutable static Registration
(serde strict V1 object, provisioned separately, never derived from calls or
copied from live state as authorization). Refuse config mismatch to current
validated registration. Install only via configure_lifecycle_grant. No new
grant. Same trusted caller checks on every RPC. Not a general C2 extension.

## Wire
Unary gRPC /trincaro.state.d1f.v1.Effects/{Submit,Reconcile}, independent of
the existing five methods. Single uncompressed canonical compact JSON message
per call, UTF-8 bytes, 64 KiB receive/send, no protobuf wrapper. Exact serde_json
struct encoding in declaration order; reject duplicate, unknown, noncanonical,
missing or trailing data by strict decoding and byte round trip. Envelope in
order: version (1), group (32 decimal octets: D2 descriptor digest), key
{version:1,domain,generation,sequence}, intent {"Effect":GuardedEffectCommand}
using lifecycle::Intent strict_effect, all fields incl explicit null option.
No caller field. u64 exact integers, nonzero generation/sequence. No string
conversion or binding rewrite. Both calls carry identical bytes. Existing
canonical 8192-byte intent, semantic 10240 and encoded 40960 command caps;
use existing validators including on reconciliation. No operation-only key,
ID-only lookup or invented principal. Persist allocation and exact bytes
before submit. Scope includes registered namespace, group, configuration,
resource and derived generation-sequence request_id. Reuse typed result
ResultKind JSON including original owner, exact intent, value/authority/fence,
receipt sequence and applied full LogId for Committed/Historical.

## Enforcement
Submit -> order_lifecycle(Submit) requires ISSUE|EFFECT; Reconcile ->
reconcile_lifecycle requires DISCLOSE_EFFECT and authoritative barrier.
C1 checks exact committed principal/grant, including resource and domain;
use command.matches / matches_intent for scope. No lookup before authorization.
Current ownership and applicable disclosure for exact receipt; BOTH disclosure
permissions for definitive negatives across shared effect/transfer slots.
Preserve Opaque, no attempt attribution from Historical. OpenAbsent may still
commit; SealedUnapplied proves nonexecution only above retired prefix;
Retired/ClosedGeneration prove exclusion only. Ordered refusals unchanged.
Invalid framing/context -> INVALID_ARGUMENT, bad trust/auth -> TLS refusal,
UNAUTHENTICATED or PERMISSION_DENIED. No internal details. Preserve unavailable
as UNAVAILABLE, never absence. Deadline, cancellation, lost reply, internal
error or unknown after admission require exact reconciliation. Never retry
automatically. Never convert cancellation into evidence of rollback.

Use default C3 maximum deadline, bounded admission and supervised completion
(including after client loss); keep mutation/lifecycle resources independent
and existing nonwaiting authority permits, no Raft timing changes. No
application submission while waiting. Stop accepting and drain before
cooperative voter shutdown. No durable new state. No bypass to qualify.
