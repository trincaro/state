# 0.1.0-rc.2 — Open Source Developer Preview

Application-embedded Rust distributed state and authority coordination engine.
Linux x86_64 source kit for trusted host authors. Neither a turnkey server nor
a production-qualified service. Verify the release before use (VERIFY.md).
The package versions change; existing storage, protocol, consensus and
authority decisions do not. Use [OPERATIONS.md](OPERATIONS.md) for builds,
configuration, signed bootstrap, consumer examples, backup and recovery.
No crates.io upload, stable ABI, universal upgrade path or binary installer.

## Functional changes

This is a functional preview, not a security maintenance release.
The [new authenticated D1f lifecycle](docs/D1F-LIFECYCLE.md) is off by default.
An opted-in host supports repeated explicit receipt reclamation and generation
closure. New examples cover signed observation and a worker completing nine
effects in two cycles. Existing Submit and Reconcile clients need no changes.
Third-party versions are unchanged; see THIRD_PARTY_NOTICES.md for maintenance notices.

## Product selection contract (supersedes only earlier fresh-default wording)

| Application input | Result |
|---|---|
| Profile::D1Only.fresh(None) or explicit Json | JSON reference; existing AuthorityNode::start remains the D1b reference, not a secure D2 host |
| D1-only Redb | configuration error |
| Voter::create_d2(&foundation, None) or Some(Backend::Redb) | redb; missing authority-redb is an error |
| Voter::create_d2(&foundation, Some(Backend::Json)) | JSON D2; no SID registry or redb-only services |
| Voter::reopen_d2(backend) | mandatory original Backend, never fresh selection |

Use raft_authority::host types. Ship with authority-redb; Cargo defaults
stay unchanged. JSON-only means CP, not AP dependencies. Existing explicit
constructors and internal legacy configurations keep their meaning.
Resolve Profile::D2.fresh(requested) before reserving any redb prefix.
Reject unknown input, don't translate it to None. Match Hosted::Redb or
Hosted::Json; stop on mismatch. The consumer listener accepts only RedbHost.

Require the same trusted backend for all three voters: the descriptor
alone does not enforce this. Persist this choice in immutable operator
configuration. Never probe for it with create. For explicit JSON follow
the same static foundation, peer trust, initialization, offer, reconciliation
and cooperative shutdown procedure, omitting redb registry steps. Use
a dedicated fenced parent per voter, absolute file path, clear sibling
.tmp (extension replacement) and dedicated .d2-lock (extension append);
protect these against aliases or replacement throughout. Quarantine
ambiguous files. Reopen with Backend::Json, never initialize on recovery.
Keep existing JSON installations and their backup procedures on JSON.
The coordinated redb restore recipe is not a JSON restore recipe.

## Scope and limits

- Include kernel Evidence and projections, AP granular V2, local reference
  effects, authenticated ConsumerService v1, reference D1 and fixed authenticated
  three-voter D2. Observation is not authority. No generic application persistence.
- Only fresh D2 redb groups and their original validated restarts get the
  registry-backed profile. No mixed backend guarantee. PAIR-01 open;
  native redb D1-only and JSON migration deferred. JSON-PATH-01 and legacy
  JSON SID-01 remain. No automatic conversion, unsupported rollback, cloned
  voter, replacement reintegration, power-loss, disk-full or disaster recovery claim.
- D1f: **eight retained request slots**. Explicit ACK after durable
  consumption, seal and eligible retirement; no sustained mutation
  availability claim. RISK-D2-READ-BARRIER-LIVENESS-01 remains open;
  unavailable is not a negative answer. WSL2_CLOCK_REQUALIFICATION_PARTIAL.
- Experimental ECA, MQTT external authority/writer and D3 activation are
  outside scope. Six successful descriptive installations are not formal
  I5, 99.9% availability, MQTT HA or production evidence.
- Workspace spike and test-only sources are not supported runtime surfaces.
  Historical ADRs describe earlier checkpoints. No operational authority
  flows from examples.

## After preview (not prerequisites)

1. Operational tooling, failure containment and supported upgrade pairs.
2. Define provider capabilities and improve developer diagnostics before implementing adapters.
3. Consider standalone hosting, binary delivery and support policy.
4. Evaluate canonical ECA integration independently.
5. Separately qualify any ECA redb option.
6. Assess native D1-only and migration if concrete deployments need them.
7. Keep MQTT production integration and availability qualification separate.
