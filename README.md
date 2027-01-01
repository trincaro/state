# Trincaro-State

Trincaro-State is a general-purpose semantic-first distributed control plane engine for distributed applications.

It gives applications explicit contracts for four questions: What have we
observed? What action can we propose? Who has authority? What must still be
true when a change commits?

**v0.1.0-rc.2 · Open Source Developer Preview**
— an application-embedded Rust library distributed as source for Linux x86_64.
Your application hosts it. It is neither a turnkey server nor a general-purpose
application database. There is no production SLA.

[Architecture](docs/architecture.md) · [Get started](#getting-started) · [Roadmap](#roadmap) · [Release limits](RELEASE.md#scope-and-limits) · [Security](SECURITY.md)

## Why separate observation from authority?

Suppose a controller stops receiving heartbeats from a worker. Can it safely
assign that worker's resources to a successor? The original worker might still
be running. Its last write might have committed even if the reply was lost.

Membership can tell the controller that a worker appears unreachable. It
cannot, by itself, prevent that worker from writing again. A safe handoff
requires rules for transferring authority, rejecting stale writes and
reconciling operations whose outcomes are unknown.

The goal is to express those decisions as contracts that survive a change of
infrastructure, without pretending that different consistency guarantees are
interchangeable.

```mermaid
flowchart TD
    A["Applications: controllers, services and workers"] --> B["Semantic contracts"]
    B --> C["Trincaro-State control plane"]
    C --> D["RC2 implementations"]
    D --> E["Evidence and projections"]
    D --> F["OpenRaft authority and guarded effects"]
    C -.-> G["Future provider adapters"]
```

**Evidence** records authenticated observations. An **observer-relative
projection** describes what one observer can derive from them. A **candidate**
is a proposed action, not permission to act. An `EffectSpec` describes the
**obligations** that must hold, including any **authority** check at commit.
A **guarded effect** checks the applicable conditions at the sink. A **durable
receipt** lets a caller reconcile the result after a lost response.

An authority decision inside State does not enforce a write in your own
database. [See the commit boundary and a worked example](docs/architecture.md).

## Available today

| Capability | RC2 scope |
| --- | --- |
| Evidence and decisions | Authenticated Evidence publication, semantic validation, replay classification, observer-relative projections, candidate derivation and `EffectSpec` evaluation. |
| Reference effects | Guarded execution at the reference sink and durable outcome reconciliation, not generic exactly-once execution. |
| Consumer API | Authenticated gRPC [ConsumerService v1](crates/state-runtime/proto/trincaro/state/consumer/v1/consumer.proto) for Evidence, projections and reference effects. See the [consumer contract](docs/protocol/r4ic-consumer-contract-v1.md). |
| Authority | Reference D1 and [fixed, authenticated three-voter D2 groups](docs/adr/0014-d2-host.md) using OpenRaft. The redb D2 host has a separate [D1f consumer interface](docs/adr/0015-d1f-consumer.md). |
| Storage | JSON for D1-only, explicit D2 JSON and compatible existing JSON stores. Fresh supported D2 provisioning defaults to redb with `authority-redb` compiled. No implicit migration or fallback. |
| Operations | Automatic snapshots and compaction, validated original-store recovery within the documented custody model, local [operational observation](docs/adr/0016-operational-observation.md) and `authority-inspect`. |

**D1f still has eight retained slots.** `Submit` and `Reconcile` are unchanged.
A trusted host can opt into [Lifecycle v1](docs/D1F-LIFECYCLE.md) with
`serve_with_lifecycle`. Workers can then record durable consumption,
acknowledge exact effects and explicitly retire eligible sealed prefixes.
This lets them continue with new keys. Neither delivery nor ACK frees a slot.
The original listener leaves management disabled.
A lost reply is not proof of failure; reconcile the exact request. An
unavailable authoritative read is not a negative answer.

## Getting started

1. Use the v0.1.0-rc.2 source kit and accompanying files from the [release page](https://github.com/trincaro/state/releases). Follow [verification instructions](VERIFY.md) before extraction. GitHub's automatic archives are not the signed distribution kit.
2. Follow the [installation and linking guide](OPERATIONS.md) for the Rust toolchain, native prerequisites and locked dependency cache. The kit is not vendored.
3. From the extracted workspace, run the [storage selection example](crates/state-runtime/examples/storage.rs) in both configurations:

```sh
cargo run --frozen -p trincaro-state-runtime --example storage
cargo run --frozen -p trincaro-state-runtime --features authority-redb --example storage
```

The example checks selection rules without creating a group. In the JSON-only
build, requesting the fresh D2 default returns a configuration error. The
second build makes redb available. Reopening always requires the original
backend. Read the [operator checklist](OPERATIONS.md#fresh-redb-d2-operator-checklist)
before provisioning, backing up or recovering a group.

Try [signed local observation](crates/state-runtime/examples/observe.rs)
in a fresh private directory. For an already provisioned three-voter group,
see the [worker receipt walkthrough](docs/D1F-LIFECYCLE.md#examples-linux-isolated-private-directories).

## Where this could help

- **Worker coordination:** when a job moves to a successor, which worker may publish the result?
- **Controller reconciliation:** after a lost reply, did the requested change already commit?
- **Service lifecycle:** which controller may retire a resource while observers disagree about its state?

These are design examples, not ready-to-deploy integrations. Experience
building distributed MQTT infrastructure inspired the project; the engine
does not depend on MQTT.

## Roadmap

### In development

Next: make provider guarantees explicit and easier to inspect from application code.
Define requirements and unsupported combinations first. Implementing adapters
and composing independently qualified providers are separate future steps.

### Future architectural direction

Model membership, discovery, observational state, authority, storage and
transport as [distinct provider capabilities](docs/architecture.md#provider-direction).
Explore adapters and composition only where the required guarantees can be
demonstrated. Standalone hosting and canonical integration of experimental
external authority work (ECA) are separate future goals. ECA, MQTT writer
activation and D3 dissemination are outside this preview.

## Security, licensing and contributions

Report vulnerabilities through [GitHub Private Vulnerability Reporting](https://github.com/trincaro/state/security/advisories/new).
Read [SECURITY.md](SECURITY.md) before sharing sensitive details.

Trincaro-State has one maintainer. Technical feedback, reproducible
[issue reports](https://github.com/trincaro/state/issues/new/choose) and
constructive discussion are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
Support is best effort; a proposal does not guarantee acceptance.

First-party code is licensed under [Apache-2.0](LICENSE).
See [NOTICE](NOTICE), [third-party notices](THIRD_PARTY_NOTICES.md) and
[dependency terms](DEPENDENCIES.tsv).
