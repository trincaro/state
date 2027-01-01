# Trincaro State 0.1.0-rc.2 | installation and operator guide

For evaluators of the pinned source kit. This replaces historical private call names in the storage notes for host authors; it does not change any contract. No public admin protocol, turnkey daemon or production authorization.

Read ADR-0014's client blocker as historical: ADR-0015 adds only the guarded-effect pair, ADR-0016 adds only local observation and explicit recovery. The C1 contract is included in docs/protocol. Historical cross-references denote design context, not additional kit contents. The D1f build generates a server, not a client. A consumer needs its own raw-byte codec and exact canonical encoder; the ordinary ConsumerService protobuf stubs cannot be used for D1f.

## Install into an application build

1. Follow VERIFY.md before extraction. Require the exact authorized workflow identity, release commit, signature bundle and matching checksums. Stop on missing or contradictory evidence.
2. Use x86_64-unknown-linux-gnu, Rust/Cargo 1.99.0, native compiler/linker, C development headers and an approved local dependency cache matching Cargo.lock. Keep the tree intact including workspace members, build.rs, proto, test vectors and notices. No separate system protoc required by build.rs. With an empty offline cache obtain verified dependencies first through your approved supply process; this kit is not vendored.
3. From the source root, example commands for a private build, not a deployment script:

```sh
umask 077
cargo build --frozen --release -p trincaro-state-kernel -p trincaro-state-runtime --lib
cargo build --frozen --release -p trincaro-state-runtime --features authority-redb --lib --bin authority-inspect
```

Keep distinct target directories per variant when retaining outputs. Link from source, not a copied rlib. Example downstream Cargo entries relative to an application beside the kit:

```toml
[dependencies]
trincaro-state-kernel = { path = "../state/crates/state-kernel" }
trincaro-state-runtime = { path = "../state/crates/state-runtime" }
[features]
fresh-d2 = ["trincaro-state-runtime/authority-redb"]
```

An embedding application resolves its **own** lockfile and additive features. Pin and compare its effective dependencies, tooling and trust boundary before claiming evidence transfer. Do not copy test credentials, prefixes or qualification drivers. JSON remains the reference. See RELEASE.md for the fresh-only product default. AP storage and the durable reference sink can themselves use redb; that does not select the CP backend. Keep existing JSON groups and supported hosts unchanged. Use absolute storage paths with existing synchronized parents; no discovery by opening unknown stores.

## Fresh redb D2 operator checklist

- Host supplies Tokio, listener sockets, shutdown signals, storage isolation and operator decisions. Before provisioning require a documented empty group with no inherited obligations. One fenced custodian controls a fixed private local Unix working directory (0700, umask 077), three original absolute sibling homes, sibling sid-assignments, exclusive ownership, atomic filesystem operations and file/directory sync. Keep AP separate. Never change cwd while hosting. Keep peer root and consumer root separate; protect credentials outside distribution and archives.
- Trusted static inputs: fixed three-voter descriptor with peer identities, routes, configuration and compatible policy; each Voter takes RaftNodeIdentity (stable_node_identity, node_incarnation, raft_node_id), home, descriptor bytes, peer DER root, certificate chain, private key, complete consumer root SHA-256 inventory and nonzero policy_revision. Verify dates, intended identities, endpoints and independent pins. Do not substitute voter identity for consumer authorization.
- Founding only: configure EvidenceRuntime<RedbV2Store> with independently trusted keys and limits. BootstrapPins binds producer, key generation, trust policy version, revision, semantic fingerprint, payload digest, configured candidates, proposer grant JSON, lifecycle domain/grant/version and permission bits. Supply matching static grant, signed envelope and payload to raft_authority::host::Foundation::qualify. Compare compatibility against the provisioned descriptor; descriptor_digest supplies the group pin. Never derive expected trust from an RPC or suspect store.
- Reserve a unique nonzero prefix outside replaceable homes, call Foundation::provision_registry once, then Voter::create_d2(&foundation, None) and require Hosted::Redb for each original voter. Never reuse an ambiguous reservation. RedbHost::initialize_group only on the designated pristine initializer. Require converged membership and actual authoritative confirmation, not sleep or leader hint.
- Admission: current leader obtains generation; bind the matching candidate, obtain offer and verify exact voter, generation and boot nonce plus operator custody. Only then approve with an empty Option<AdmissionRecord>. Retain the staged record across cancellation and use RedbHost::reconcile for exact status. No blind replay or inference from active(). Do not use crate-private start_d2/provision_d2_registry. Participation is not voting membership change.
- Restart: same paths, trusted identity, descriptor, credentials, policy and current registry; use Voter::reopen_redb(), never initialize or supply AP as substitute bootstrap. Refusal, missing assignment, pending-v1, quarantine or uncertain ownership means stop and isolate. No automatic fallback or reallocation.

## Consumer examples and lifecycle

ConsumerService v1: use generated tonic client/server from crates/state-runtime/proto/trincaro/state/consumer/v1/consumer.proto. On the host construct ConsumerDispatcher with explicit authorization and registered effect specs, MtlsServerConfig, CertificatePrincipalMap (exact DNS SAN) and transport limits; GrpcConsumerService::new then bind_and_serve_with_shutdown. Example logical flow: PublishEvidence → QueryObserverProjection → PrepareEffectAttempt → AttemptGuardedEffect → ReconcileEffectOutcome using the original binding when uncertain. Producer signatures, authenticated caller and sink guard checks have different purposes. A projection or prepared attempt never grants authority. See docs/protocol/r4ic-consumer-contract-v1.md in this kit.

Fresh redb D2 only: consumer_grpc::d1f::serve takes Arc<RedbHost>, ListenerConfig, bound Tokio listener and shutdown future. One listener per host. Bind exact group digest, static registration_json, principals, pinned consumer_ca_der and server_identity. Registration fields: version, domain, grant_id, grant_version, principal, consumer_domain, namespace, group, configuration, resource, permissions. Match committed registration; do not grant additional rights. Use one canonical compact UTF-8 JSON message (no protobuf wrapper or compression, 64 KiB transport limit; stricter ADR-0015 intent and command limits apply). No caller field. Example pseudocode, not authority to execute:

```text
bytes = canonical_v1(version=1, group=descriptor_digest_as_32_octets,
                     key={version:1,domain:registered_domain,generation:1,sequence:1},
                     intent={Effect:exact_registered_command_with_request_id_"1-1"})
persist_allocation_and_exact_bytes_before_submit(bytes)
result = authenticated_unary("/trincaro.state.d1f.v1.Effects/Submit", bytes)
if outcome_unknown: authenticated_unary("/trincaro.state.d1f.v1.Effects/Reconcile", bytes)
```

Example assumes the first unused slot. Preserve declaration order, explicit nulls and exact u64 integers. Use ADR-0015 and GuardedEffectCommand, not a generic sorted JSON map. Submit requires ISSUE and EFFECT; reconciliation requires DISCLOSE_EFFECT and a barrier; definitive shared-slot negatives require both disclosure permissions. Match complete receipt, intent, owner and applied LogId. Historical is not evidence that a different attempt committed. OpenAbsent is not final; Opaque is not absence. Unavailable, deadline or cancellation never proves rollback. Do not resubmit automatically. Eight retained slots can fill. Stop if the host cannot safely release capacity. No transfer or reset method is exposed.

### Optional receipt management

Use [Lifecycle v1](docs/D1F-LIFECYCLE.md) on the trusted redb host only.
Keep `serve` for the two original methods or explicitly choose `serve_with_lifecycle`.
Coordinate producers before closing a prefix. Preserve each exact request
and durable application outcome before ACK. Confirm the returned retirement
watermark before allocating beyond the old window. Never erase a journal to
recover capacity. Follow the worker guide for inputs, example commands and recovery.

Build the examples with `cargo build --frozen -p trincaro-state-runtime --features authority-redb --examples`.
Run `observe` in a fresh private directory. Run `receipt_lifecycle` only with
the documented fresh group and TLS configuration.

## Observe, stop, back up and restore

Use operational_status for local watch data; observe_storage infrequently from a blocking context for validated live state. Neither is a barrier nor a single atomic composite. Restrict even digests. Check vote/leader, exact committed/applied identities, retained suffix, snapshot coverage, purge lag, registry continuity, free blocks and memory. Keep the 5,000/1,000 policy, 12,471 conservative log slots (512 MiB logical budget, batch 20) distinct from physical bytes and the eight receipt slots. On unavailable confirmation fail closed. On ambiguous storage outcomes quarantine all handles; preserve pending identities and evidence; require exclusive validation.

1. Fence writers, allocations and administrative access, reconcile outstanding identities, require convergence. Stop accepting requests, signal and await listener drain, release shared references (Arc::try_unwrap), then RedbHost::shutdown followers before leader. Verify stopped processes and released ownership.
2. Maintain an uninterrupted external fence over all paths. Acquire coordinated exclusion and pin all three metadata.redb files and sid-assignments/assignments-v1 together. Preserve separately trusted configuration and hashes, assignments and currentness records. Sync archive files and directories and verify readback. AP is a separate recovery obligation. The CLI acquires pair locks itself: do not self-contend with already held locks, and never rely on independent pair checks for group exclusion.
3. From the fenced working directory, example CLI forms: authority-inspect inventory voter1; authority-inspect check voter1 /trusted/current-pin.json; authority-inspect validate-isolated voter1 /trusted/current-pin.json /trusted/binding.json. HOME is a sibling basename. PIN is an independent current inventory; BINDING includes voter, peer, complete canonical genesis, capacity and batch. Only validate isolated fenced paths; opening can change bytes. Nonzero exit means preserve and investigate. Hash match is not recovery.
4. Only same-version, same-path coordinated restoration with intact current originals under continuous custody. Verify originals and archive before restoring absent destinations; retain originals sealed and inactive. Sync, reread and compare every file before opening. Protect replacement paths too. No concurrent copy, stale restore or inferred latestness. Any interruption stops recovery. No cross-directory atomicity claim.
5. Voter::validate_recovery is explicit offline recovery, not read-only file inspection. Opening ends prior closed-file authorization. Compare each incarnation, exact prefix, snapshot/suffix and complete semantic state; normalize only last_applied when separately checked. Reopen original voters; require consistent applied state and fresh authenticated confirmation. Same committed tip is legitimate; verify any election extension by actual contiguous blank LogIds. Never infer identity by index alone. Do not release the fence on doubt.
