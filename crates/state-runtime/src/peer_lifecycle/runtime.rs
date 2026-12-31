//! Process-local startup and admission input boundary for the D2 reference.

use super::{ordered, *};
use crate::raft_authority::peer_trust::{AuthenticatedHello, PeerTrustV1};
use openraft::LogId;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

pub(crate) struct Process {
    registry: Registry,
    local: PeerBinding,
    boot: Mutex<BootState>,
    capability: Arc<LocalCapability>,
}

enum BootState {
    Unbound(Startup),
    Bound(AdmissionOffer),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HelloContext {
    peer: String,
    node: u64,
    nonce: [u8; 16],
    expected: Option<u64>,
    admitted: Option<u64>,
    basis: Option<LogId<u64>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hello {
    profile: u32,
    digest: [u8; 32],
    destination: u64,
    challenge: [u8; 16],
    kind: HelloKind,
    context: HelloContext,
}

#[cfg(test)]
impl Hello {
    pub(crate) fn change_challenge(&mut self) {
        self.challenge[0] ^= 0x80;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum HelloKind {
    Request,
    Response,
}

// Provisioning creates this token once, locally. It never crosses the wire.
pub(crate) struct Operator {
    capability: Arc<LocalCapability>,
}

// The originating capability binds exact retry to this process lifetime.
pub(crate) struct ApprovedCommand {
    command: ordered::Command,
    capability: Arc<LocalCapability>,
}

impl ApprovedCommand {
    pub(crate) fn command(&self) -> &ordered::Command {
        &self.command
    }
}

struct LocalCapability {
    revision: NonZeroU64,
}

pub(crate) struct DirectHello {
    offer: AdmissionOffer,
    observed: tokio::time::Instant,
}

impl DirectHello {
    pub(crate) fn offer_identity(&self) -> (u64, u64, [u8; 16]) {
        (
            self.offer.incarnation.peer.node.0.get(),
            self.offer.expected.0,
            self.offer.incarnation.nonce.0,
        )
    }
}

impl Process {
    pub(crate) fn bound_identity(&self) -> Option<(u64, u64, [u8; 16])> {
        let boot = self.boot.lock().expect("boot mutex");
        let BootState::Bound(offer) = &*boot else {
            return None;
        };
        Some((
            offer.incarnation.peer.node.0.get(),
            offer.expected.0,
            offer.incarnation.nonce.0,
        ))
    }

    pub(crate) fn new(
        trust: &PeerTrustV1,
        node: u64,
        revision: NonZeroU64,
    ) -> io::Result<(Self, Operator)> {
        let registry = ordered::Table::registry(trust);
        let local = registry
            .peers
            .iter()
            .find(|peer| peer.node.0.get() == node)
            .cloned()
            .ok_or_else(|| io::Error::other("unregistered local voter"))?;
        let nonce =
            BootNonce128::from_csprng(rustls::crypto::ring::default_provider().secure_random)?;
        let boot = BootState::Unbound(Startup(NodeIncarnation {
            group: registry.group,
            peer: local.clone(),
            nonce,
        }));
        let capability = Arc::new(LocalCapability { revision });
        let operator = Operator {
            capability: capability.clone(),
        };
        Ok((
            Self {
                registry,
                local,
                boot: Mutex::new(boot),
                capability,
            },
            operator,
        ))
    }

    pub(super) fn registry(&self) -> &Registry {
        &self.registry
    }

    pub(crate) fn authorizes(&self, operator: &Operator) -> bool {
        Arc::ptr_eq(&self.capability, &operator.capability)
    }

    pub(crate) fn authorizes_retry(&self, operator: &Operator, approval: &ApprovedCommand) -> bool {
        self.authorizes(operator) && Arc::ptr_eq(&self.capability, &approval.capability)
    }

    // The local management caller establishes the expected value at an
    // authoritative barrier. This is a one-time process-local operation.
    pub(crate) fn bind(&self, operator: &Operator, expected: u64) -> bool {
        if !self.authorizes(operator) {
            return false;
        }
        let mut boot = self.boot.lock().expect("boot mutex");
        match &*boot {
            BootState::Bound(offer) => offer.expected.0 == expected,
            BootState::Unbound(startup) => {
                let incarnation = startup.0.clone();
                *boot = BootState::Bound(Startup(incarnation).bind(ExpectedGeneration(expected)));
                true
            }
        }
    }

    fn context(&self, view: &ordered::Table, basis: Option<LogId<u64>>) -> HelloContext {
        let boot = self.boot.lock().expect("boot mutex");
        let (incarnation, expected) = match &*boot {
            BootState::Unbound(startup) => (&startup.0, None),
            BootState::Bound(offer) => (&offer.incarnation, Some(offer.expected.0)),
        };
        let row = view.row(&self.registry, self.local.node.0.get());
        let admitted = row
            .filter(|r| {
                r.incarnation.incarnation == *incarnation
                    && expected == Some(r.binding.offer.expected.0)
            })
            .map(|r| r.incarnation.generation.0.get());
        HelloContext {
            peer: self.local.stable.0.clone(),
            node: self.local.node.0.get(),
            nonce: incarnation.nonce.0,
            expected,
            admitted,
            basis,
        }
    }

    pub(crate) fn request(
        &self,
        target: u64,
        view: &ordered::Table,
        basis: Option<LogId<u64>>,
    ) -> io::Result<Hello> {
        Ok(Hello {
            profile: PROFILE,
            digest: self.registry.group.0,
            destination: target,
            challenge: BootNonce128::from_csprng(
                rustls::crypto::ring::default_provider().secure_random,
            )?
            .0,
            kind: HelloKind::Request,
            context: self.context(view, basis),
        })
    }

    #[cfg(test)]
    pub(crate) fn max_width_fixture() -> Hello {
        let at = LogId::new(openraft::LeaderId::new(u64::MAX, u64::MAX), u64::MAX);
        Hello {
            profile: PROFILE,
            digest: [u8::MAX; 32],
            destination: u64::MAX,
            challenge: [u8::MAX; 16],
            kind: HelloKind::Response,
            context: HelloContext {
                peer: "a".repeat(32),
                node: u64::MAX,
                nonce: [u8::MAX; 16],
                expected: Some(u64::MAX - 1),
                admitted: Some(u64::MAX),
                basis: Some(at),
            },
        }
    }

    fn verify(&self, hello: &Hello, source: u64, kind: HelloKind, view: &ordered::Table) -> bool {
        let context = &hello.context;
        if hello.profile != PROFILE
            || hello.digest != self.registry.group.0
            || hello.destination != self.local.node.0.get()
            || hello.kind != kind
            || context.node != source
            || BootNonce128::checked(hello.challenge).is_none()
            || BootNonce128::checked(context.nonce).is_none()
            || !self
                .registry
                .peers
                .iter()
                .any(|peer| peer.node.0.get() == source && peer.stable.0 == context.peer)
        {
            return false;
        }
        let row = view.row(&self.registry, source);
        let current = row
            .as_ref()
            .map_or(0, |row| row.incarnation.generation.0.get());
        match context.expected {
            None => context.admitted.is_none(),
            Some(expected) if expected == current => {
                context.admitted.is_none()
                    && row.is_none_or(|row| row.incarnation.incarnation.nonce.0 != context.nonce)
            }
            Some(expected) => {
                expected.checked_add(1) == Some(current)
                    && row.is_some_and(|row| row.incarnation.incarnation.nonce.0 == context.nonce)
                    && context
                        .admitted
                        .is_none_or(|generation| generation == current)
            }
        }
    }

    pub(crate) fn respond(
        &self,
        hello: Hello,
        source: u64,
        view: &ordered::Table,
        basis: Option<LogId<u64>>,
    ) -> Option<Hello> {
        self.verify(&hello, source, HelloKind::Request, view)
            .then(|| Hello {
                profile: PROFILE,
                digest: self.registry.group.0,
                destination: source,
                challenge: hello.challenge,
                kind: HelloKind::Response,
                context: self.context(view, basis),
            })
    }

    pub(crate) fn remote_offer(
        &self,
        request: &Hello,
        authenticated: AuthenticatedHello,
        view: &ordered::Table,
    ) -> Option<DirectHello> {
        let (reply, observed) = authenticated.into_reply();
        if request.challenge != reply.challenge
            || !self.verify(&reply, request.destination, HelloKind::Response, view)
        {
            return None;
        }
        let remote = reply.context;
        let peer = self
            .registry
            .peers
            .iter()
            .find(|peer| peer.node.0.get() == remote.node)?
            .clone();
        Some(DirectHello {
            observed,
            offer: AdmissionOffer {
                incarnation: NodeIncarnation {
                    group: self.registry.group,
                    peer,
                    nonce: BootNonce128::checked(remote.nonce)?,
                },
                expected: ExpectedGeneration(remote.expected?),
            },
        })
    }

    pub(crate) fn approve(
        &self,
        token: &Operator,
        remote: Option<DirectHello>,
    ) -> Option<ApprovedCommand> {
        if !self.authorizes(token) {
            return None;
        }
        let (offer, origin) = match remote {
            Some(remote) => {
                if remote.observed.elapsed() >= std::time::Duration::from_millis(250) {
                    return None;
                }
                (remote.offer, AdmissionOrigin::Remote)
            }
            None => {
                let boot = self.boot.lock().expect("boot mutex");
                let BootState::Bound(offer) = &*boot else {
                    return None;
                };
                (offer.clone(), AdmissionOrigin::Local)
            }
        };
        let binding = AdmissionBindingV1 {
            offer,
            origin,
            approver: self.local.clone(),
            policy: token.capability.revision,
        };
        self.registry.index(&binding)?;
        Some(ApprovedCommand {
            command: ordered::Command::from_binding(&binding),
            capability: self.capability.clone(),
        })
    }

    pub(crate) fn active(&self, view: &ordered::Table, applied: Option<LogId<u64>>) -> bool {
        let Some(row) = view.row(&self.registry, self.local.node.0.get()) else {
            return false;
        };
        let boot = self.boot.lock().expect("boot mutex");
        matches!(&*boot, BootState::Bound(offer) if *offer == row.binding.offer)
            && applied.is_some_and(|at| ordered::position(at).covers(row.applied))
    }
}

mod maintenance;
pub(crate) use maintenance::{
    ControlRequest, ControlResponse, Indirect, Maintenance, Pending, Request,
};

#[cfg(test)]
pub(crate) use super::reconciliation::{ImportSlot, Record as TestObservationRecord};
#[cfg(test)]
pub(crate) use maintenance::Snapshot;
