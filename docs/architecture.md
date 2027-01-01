# From an observation to a guarded effect

[Overview](../README.md) · [Release boundaries](../RELEASE.md) · [Operations](../OPERATIONS.md)

Trincaro-State separates the coordination rules of a distributed application
from the infrastructure that enforces them. A semantic contract describes
what evidence a decision depends on, which authority must be current and
how to determine the outcome of a change if the caller loses its reply.

## Worked example: handing off a resource

Worker A manages a resource. A controller stops receiving A's heartbeats and
considers assigning the resource to worker B. The application needs to prevent
stale writes from A without losing track of work A already committed.
This illustrates the contracts; RC2 does not ship a failover controller.

1. **Record evidence.** An authenticated producer publishes an observation about A.
   The runtime checks trust and replay history. An exact replay is different
   from a conflicting publication. Authentication does not establish that A
   has stopped, or that the producer may change ownership.
2. **Project and propose.** Two observers can see different evidence. One may
   propose B while another still sees A. The candidate binds the proposal to
   its context; neither observer has granted B authority.
3. **Check obligations.** An effect specification can require a matching
   candidate, dependencies, current authority at commit and a receipt. A stale
   decision cannot be made safe by having been valid at preparation time.
4. **Enforce at the write boundary.** If the protected state is in an application
   database, a preceding State read and a later database write leave a gap.
   Ownership may change in between. The database needs an applicable guard
   enforced with its mutation. RC2's reference sink is not that integration.
5. **Resolve a lost reply.** Keep the original operation identity. Reconcile
   the same request against its durable outcome. A historical receipt describes
   that operation, not proof that a later submission committed. Do not retry
   blindly or interpret missing confirmation as nonexecution.

## Two different consumer boundaries

| Public surface | What the application can do | What it cannot infer |
| --- | --- | --- |
| [ConsumerService v1](protocol/r4ic-consumer-contract-v1.md) | Publish signed Evidence over authenticated gRPC, query projections, prepare and attempt reference effects, reconcile outcomes. | The authenticated caller need not be the Evidence producer. Neither identity alone grants permission to mutate a resource. |
| [D1f on the redb D2 host](adr/0015-d1f-consumer.md) | Submit a guarded effect or reconcile the exact canonical request bytes on a dedicated authenticated listener. | This is not a ConsumerService method or voter administration API. Eight retained slots shared across the domain. |
| [Lifecycle v1](D1F-LIFECYCLE.md) | Explicitly enable Status, AcknowledgeEffect, SealThrough, RetireThrough and AdvanceGeneration on the trusted host. | ACK records durable consumption. Only eligible prefix retirement reclaims slots; transfer obligations cannot be bypassed. |

These interfaces are not consecutive steps in an automatic pipeline. The host
supplies trusted configuration, transport identities and permissions. Voter
membership does not grant consumer authorization. Local [inspection](adr/0016-operational-observation.md)
is separate from authoritative confirmation. See the [hosting decision](adr/0014-d2-host.md)
together with the later consumer and observation decisions.

## Provider direction

The design question for a provider is **which obligations can it enforce, and
under what failure conditions?** A common method name is not enough.

| Capability class | Contract question | Preview boundary |
| --- | --- | --- |
| Discovery | Where might a peer be reached? | Host-supplied routes, not a discovery integration. |
| Membership | Who may participate? | Fixed authenticated D2 voter identities and admission, not arbitrary dynamic membership. |
| Observational state (AP) | What does this observer know? | Evidence and projections, not proof of exclusive ownership. |
| Coordinated authority (CP) | What can be ordered and authoritatively confirmed? | OpenRaft-backed coordination; confirmation can be unavailable. |
| Storage | What survives restart and how is identity validated? | Explicit JSON compatibility and fresh D2 redb profiles. Recovery depends on original identities and custody. |
| Transport | Which peer or consumer sent the request? | Authenticated channels with separate authorization checks. |

A future adapter could use an external product, an embedded library or a native
implementation. It would have to preserve the required consistency, failure
and recovery semantics. Trincaro-State is not a replacement for etcd,
Memberlist, Olric or Redis. RC2 offers no adapters for those systems.

**Outside RC2:** a scheduler, service controller or messaging system could
consume these contracts. Trincaro-MQTT is one experimental consumer, not a
dependency. Experimental external authority integrations (ECA) are not
supported product interfaces. Provider composition and standalone hosting
are future directions, not selectable runtime modes. See the
[roadmap](../README.md#roadmap).
