# ADR-0016 — local redb D2 recovery evidence
AUTHORITY_STORAGE_STAGE8QC_LOCAL_CONSUMER_BINDING_ACCEPTED_WITHIN_VERIFIED_SCOPE

ADR-0014's trusted application owns the original voter. Only that holder can
sample metrics and validated live storage. No RPC, raw node, new permissions,
key, payload, receipt or customer resource output. Not a read barrier or an
authorization input. Operator must protect even hashes as sensitive metadata.
Observe infrequently from a blocking context: full validation replays retained
history under existing serialization. Fail closed on unavailable/invalid
storage. No storage writes or identity allocation by observation; preserve
existing read-error quarantine. Metrics are independent watch samples, not an
atomic cut with storage. Require common running membership, leader, vote,
term, applied and tail; recheck around independent confirmation.

Separate explicit fenced recovery (not read-only file access): ordinary redb
reopen may modify physical metadata. Validate registry, descriptor and store
via existing bootstrap-independent recovery; no service, create or new grant.
Compare only pinned present-generation same-path coordinated sets. Never
restore or operate a concurrent copy.

Operational v1 JSON: full validated image SHA-256, store incarnation, identity,
vote, committed, purged, applied, snapshot ID/boundary/digest and local serial,
ordered retained full IDs plus Blank indication and exact entry digest.
Hash complete machine and separately normalize ONLY last_applied to null.
Include digest of complete resource map and genesis for independent checks.
Digests over compact serde_json Value, existing locked graph. Retain identity
and compare every field across same-store recovery, separating permitted new
votes, tip and appended election blanks. No inference about purged entries.
See Stage 7B-R REQUALIFICATION.md, ops.rs and readiness.rs: exact preserved
tip or contiguous new election blanks only, no application writes on rejoin.
Those scenario-specific decisions belong to external custody and verification,
not to this interface.
