# D1f lifecycle v1 — consumer contract and worker guide

This is an additive binding of the existing replicated receipt model, not an amendment to [Effects v1](adr/0015-d1f-consumer.md). New in RC2; the original listener remains unchanged. The domain spans all participating producers and both mutation kinds. Only enable management for a trusted consumer coordinating that entire domain. Sealing a gap can exclude someone else's pending submission forever.

## Host and wire

With `authority-redb`, choose `trincaro_state_runtime::consumer_grpc::d1f::serve_with_lifecycle(host, config, listener, shutdown)` **instead of** `serve`. Same original redb D2 host, one listener, same parameters, supervision and cooperative drain. Old entry point has no lifecycle routes even with all grants. No new JSON listener, admin channel, transfer operation, voter RPC or data migration. Use the consumer CA pinned independently of peer trust, exact certificate DNS SAN mapping, descriptor digest and immutable registration matched against the validated store. A request cannot choose its principal or permissions. Configure only authorized grants at provisioning. Neither group membership nor listener activation confers rights.

Client streaming gRPC, exactly one message then EOF, one response. Prefix `/trincaro.state.d1f.lifecycle.v1.Lifecycle/` plus the case-sensitive method. Same raw canonical compact serde_json bytes as Effects, not protobuf or JSON maps with arbitrary ordering. 64 KiB each direction, existing intent and command checks; 10 s default RPC maximum, shorter client deadline honored. Separate bounded control pool (2); Status shares read admission (2), Submit still 8. No guaranteed progress. Message field order: `{"version":1,"group":G,"operation":OP}`, G the descriptor digest array of 32 byte integers, OP below. No whitespace, aliases, extra or duplicate fields. Positive u64 generation g, absolute inclusive sequence n. Response is serialized canonical ResultKind.

| Method | OP in wire order | Exact required bits | Canonical route and observation |
|---|---|---|---|
| Status | `"Status"` | STATUS 32 | lifecycle_status → confirmed read; e.g. `{"Status":{"generation":1,"sealed":0,"retired":0}}` |
| AcknowledgeEffect | `{"AcknowledgeEffect":{"reference":R,"intent":I}}` | ACK 64 + DISCLOSE_EFFECT 8 | order_lifecycle → Ack; exact retained match returns `"Acknowledged"` including repeat |
| SealThrough | `{"SealThrough":{"generation":g,"through":n}}` | SEAL 128 | Seal: increase S up to saturating R+8; exclude missing keys through S |
| RetireThrough | `{"RetireThrough":{"generation":g,"through":n}}` | RETIRE 256 | Retire: R < n ≤ S; **every** retained pair through n must have ACK, including transfers; remove only eligible prefix and advance R |
| AdvanceGeneration | `{"AdvanceGeneration":{"generation":g}}` | ADVANCE 512 | Advance: expected current generation, S=R, empty set, no overflow; increment generation, reset S/R only |

Here S/R denote sealed/retired watermarks. In ACK, R means the original receipt reference object in order **key, sequence, applied**, not the retirement watermark. Key is version, domain, generation, sequence. Outer sequence is lifetime receipt number; applied is complete LogId (leader_id with term and node_id, then index). I is the exact original Effects intent including binding, explicit nulls and derived request ID. Never derive reference from a numerical index. See [canonical example encoder](../crates/state-runtime/examples/receipt_lifecycle/flow.rs).

[Binding](../crates/state-runtime/src/consumer_grpc/d1f.rs) checks method, permission and shape; [canonical implementation](../crates/state-runtime/src/raft_authority/lifecycle.rs) checks committed grant in order_lifecycle / lifecycle_read_observed, validates command in apply, checks exact owner, intent and reference. No mutation by Status. Prefix and advance commands return resulting Status with STATUS or Opaque without it, **including no-op**. Compare actual generation and watermarks. Status does not enumerate receipts or ACK flags. Wrong reference may be Opaque; different intent may yield Conflict. Shared-slot negatives require both disclosure bits (8 and 16); preserve Opaque. No effect ACK can consume a transfer. Arrange a separate authorized existing transfer owner path or stop before a blocked prefix.

## Consumer responsibility

Keep a durable allocator per registered domain. Record the full key and exact request before Submit (ISSUE + EFFECT). Never recycle a key, including after retirement. Reconcile (DISCLOSE_EFFECT) uses identical bytes at `/trincaro.state.d1f.v1.Effects/Reconcile`. Preserve Committed or matching Historical receipt and application consumption durably **before ACK**. Delivery alone is insufficient. A Historical result proves a retained outcome, not which attempt committed. Neither ACK nor seal frees a slot. The eight-position window follows R, not the number of receipts in memory. Coordinate all outstanding work before closing a prefix or generation.

Transport trust failures, permission denial, invalid frames and admission refusal remain distinct from unknown outcomes. After deadline, cancellation, lost response, internal failure or UNAVAILABLE following possible admission, retain the journal. Recover from durable local state, confirm Status, reconcile exact effects; OpenAbsent may still commit. SealedUnapplied proves exclusion without application above R; Retired and ClosedGeneration do not reconstruct results. Resolve ambiguous ACK only against the exact durable receipt (same ACK is idempotent while retained); verify lost prefix/advance replies via Status. Do not retry blindly, seal as a polling shortcut or infer progress from Opaque.

## Examples (Linux, isolated private directories)

From workspace root build with `cargo build --locked -p trincaro-state-runtime --features authority-redb --examples`. Run the resulting binaries from separate empty private working directories (usually under the configured target's debug/examples).

* `observe`: local only. Expect “Accepted one signed observation; recovered same view; exact replay recognized.” Generates temporary identity material and leaves worker-evidence.redb. No CP authority.
* `receipt_lifecycle 127.0.0.1:PORT` (replace PORT with the current leader's consumer port): pre-provision fresh, isolated authenticated three-voter reference group. Install consumer-ca.pem, client.pem, client.key and group.json (G above) in the private working directory. TLS server SAN localhost; map the client SAN to reference-proposer. Use the reference group-v1/config-v1, resource-1 initially zero, reference/internal-control, registered-lifecycle, lifecycle-grant v1. Example needs ISSUE, EFFECT, DISCLOSE_EFFECT, DISCLOSE_TRANSFER (definitive negatives), STATUS, ACK, SEAL, RETIRE, ADVANCE, no transfer submission needed. Exclusive producer, new generation 1. Never point at a shared deployment.

Expected flow:

~~~text
verified effects 1..=8; 8 retained
retired through 8
verified effects 9..=9; 1 retained
retired through 9
generation 2; old generation closed
~~~

Reference increment with NoAuthority guard, not a fencing demonstration or independent database commit. The journal files themselves are the worker's consumed output. The example fails fast, refuses an existing journal and never automatically retries. Retain the directory after any interruption; it is not a restartable allocator or disaster-recovery tool. A fresh Status alone does not establish an unused domain. No production availability claim.
