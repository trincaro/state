//! D2-A deterministic admission domain. The production runtime does not call it.

use std::{io, num::NonZeroU64};

const DOMAIN: &[u8] = b"trincaro-d2-admission-v1\0";
const PROFILE: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq)]
struct StablePeerId(String);

impl StablePeerId {
    fn parse(label: &str) -> Option<Self> {
        (label.len() <= 32
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
        .then(|| Self(label.to_owned()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RaftNodeId(NonZeroU64);

#[derive(Clone, Debug, Eq, PartialEq)]
struct PeerBinding {
    stable: StablePeerId,
    node: RaftNodeId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BootNonce128([u8; 16]);

impl BootNonce128 {
    fn checked(bytes: [u8; 16]) -> Option<Self> {
        (bytes != [0; 16]).then_some(Self(bytes))
    }

    fn from_csprng(random: &dyn rustls::crypto::SecureRandom) -> io::Result<Self> {
        let mut bytes = [0; 16];
        random
            .fill(&mut bytes)
            .map_err(|_| io::Error::other("boot entropy unavailable"))?;
        Self::checked(bytes).ok_or_else(|| io::Error::other("zero boot nonce"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExpectedGeneration(u64);

impl ExpectedGeneration {
    fn next(self) -> Option<AdmissionGeneration> {
        self.0
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .map(AdmissionGeneration)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AdmissionGeneration(NonZeroU64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Group([u8; 32]);

#[derive(Clone, Debug, Eq, PartialEq)]
struct NodeIncarnation {
    group: Group,
    peer: PeerBinding,
    nonce: BootNonce128,
}

// Consuming the unbound startup record makes binding a one-time pure action.
// The caller owns CSPRNG acquisition once per process, outside persistence.
struct Startup(NodeIncarnation);

impl Startup {
    fn bind(self, expected: ExpectedGeneration) -> AdmissionOffer {
        AdmissionOffer {
            incarnation: self.0,
            expected,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AdmissionOffer {
    incarnation: NodeIncarnation,
    expected: ExpectedGeneration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmissionOrigin {
    Local,
    Remote,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AdmissionBindingV1 {
    offer: AdmissionOffer,
    origin: AdmissionOrigin,
    approver: PeerBinding,
    policy: NonZeroU64,
}

impl AdmissionBindingV1 {
    fn well_formed(&self) -> bool {
        let candidate = &self.offer.incarnation.peer;
        match self.origin {
            AdmissionOrigin::Local => candidate == &self.approver,
            AdmissionOrigin::Remote => {
                candidate.stable != self.approver.stable && candidate.node != self.approver.node
            }
        }
    }

    fn encode(&self) -> Vec<u8> {
        fn peer(bytes: &mut Vec<u8>, id: &PeerBinding) {
            bytes.push(id.stable.0.len() as u8);
            bytes.extend(id.stable.0.as_bytes());
            bytes.extend(id.node.0.get().to_be_bytes());
        }
        let mut bytes = DOMAIN.to_vec();
        let candidate = &self.offer.incarnation;
        bytes.extend(candidate.group.0);
        bytes.extend(PROFILE.to_be_bytes());
        peer(&mut bytes, &candidate.peer);
        bytes.extend(self.offer.expected.0.to_be_bytes());
        bytes.extend(candidate.nonce.0);
        bytes.push(match self.origin {
            AdmissionOrigin::Local => 1,
            AdmissionOrigin::Remote => 2,
        });
        peer(&mut bytes, &self.approver);
        bytes.extend(self.policy.get().to_be_bytes());
        bytes
    }

    fn decode(mut bytes: &[u8]) -> Option<Self> {
        fn array<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
            bytes.split_off(..N)?.try_into().ok()
        }
        fn peer(bytes: &mut &[u8]) -> Option<PeerBinding> {
            let len = bytes.split_off_first().copied()? as usize;
            let name = std::str::from_utf8(bytes.split_off(..len)?).ok()?;
            Some(PeerBinding {
                stable: StablePeerId::parse(name)?,
                node: RaftNodeId(NonZeroU64::new(u64::from_be_bytes(array(bytes)?))?),
            })
        }
        bytes = bytes.strip_prefix(DOMAIN)?;
        let group = Group(array(&mut bytes)?);
        if u32::from_be_bytes(array(&mut bytes)?) != PROFILE {
            return None;
        }
        let candidate = peer(&mut bytes)?;
        let expected = ExpectedGeneration(u64::from_be_bytes(array(&mut bytes)?));
        let nonce = BootNonce128::checked(array(&mut bytes)?)?;
        let origin = match bytes.split_off_first().copied()? {
            1 => AdmissionOrigin::Local,
            2 => AdmissionOrigin::Remote,
            _ => return None,
        };
        let approver = peer(&mut bytes)?;
        let policy = NonZeroU64::new(u64::from_be_bytes(array(&mut bytes)?))?;
        let binding = Self {
            offer: AdmissionOffer {
                incarnation: NodeIncarnation {
                    group,
                    peer: candidate,
                    nonce,
                },
                expected,
            },
            origin,
            approver,
            policy,
        };
        (bytes.is_empty() && binding.well_formed()).then_some(binding)
    }
}

mod witness {
    use super::*;

    // Neither decoding nor the pure registry can mint these capabilities.
    // The test fixtures are the only producers until the D2-B adapter exists.
    pub(super) struct LocalApprovalWitness {
        offer: AdmissionOffer,
    }

    pub(super) struct RemoteHelloWitness {
        offer: AdmissionOffer,
        destination: PeerBinding,
        challenge: BootNonce128,
    }

    pub(super) struct LocalOperator {
        group: Group,
        approver: PeerBinding,
        policy: NonZeroU64,
    }

    pub(super) struct Approved(AdmissionBindingV1);

    pub(super) enum Witness {
        Local(LocalApprovalWitness),
        Remote(RemoteHelloWitness),
    }

    impl LocalOperator {
        pub(super) fn approve(&self, witness: Witness) -> Option<Approved> {
            let (origin, offer) = match witness {
                Witness::Local(local) => (AdmissionOrigin::Local, local.offer),
                Witness::Remote(remote) => {
                    if remote.destination != self.approver {
                        return None;
                    }
                    // Freshness and exact challenge association are established
                    // by the future authenticated adapter, outside the binding.
                    let RemoteHelloWitness {
                        offer,
                        challenge: _challenge,
                        ..
                    } = remote;
                    (AdmissionOrigin::Remote, offer)
                }
            };
            if offer.incarnation.group != self.group {
                return None;
            }
            let binding = AdmissionBindingV1 {
                offer,
                origin,
                approver: self.approver.clone(),
                policy: self.policy,
            };
            binding.well_formed().then_some(Approved(binding))
        }
    }

    impl Approved {
        pub(super) fn binding(&self) -> &AdmissionBindingV1 {
            &self.0
        }

        // A newly authorized operator may retransmit the original token without
        // changing its recorded approval context or creating another witness.
        pub(super) fn replay(&self, operator: &LocalOperator) -> Option<&Self> {
            (operator.group == self.0.offer.incarnation.group).then_some(self)
        }
    }

    #[cfg(test)]
    pub(super) mod fixture {
        use super::*;

        pub(in crate::peer_lifecycle) fn operator(
            group: Group,
            approver: PeerBinding,
            policy: u64,
        ) -> LocalOperator {
            LocalOperator {
                group,
                approver,
                policy: NonZeroU64::new(policy).unwrap(),
            }
        }

        pub(in crate::peer_lifecycle) fn local(offer: AdmissionOffer) -> Witness {
            Witness::Local(LocalApprovalWitness { offer })
        }

        pub(in crate::peer_lifecycle) fn remote(
            offer: AdmissionOffer,
            destination: PeerBinding,
        ) -> Witness {
            Witness::Remote(RemoteHelloWitness {
                offer,
                destination,
                challenge: BootNonce128::checked([0xa5; 16]).unwrap(),
            })
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AppliedPosition {
    term: u64,
    leader: u64,
    index: u64,
}

impl AppliedPosition {
    fn covers(self, prior: Self) -> bool {
        self == prior || self.index > prior.index
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AdmittedIncarnation {
    incarnation: NodeIncarnation,
    generation: AdmissionGeneration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AdmissionRow {
    binding: AdmissionBindingV1,
    incarnation: AdmittedIncarnation,
    applied: AppliedPosition,
}

struct Registry {
    group: Group,
    peers: [PeerBinding; 3],
}

impl Registry {
    fn new(group: Group, peers: [PeerBinding; 3]) -> Option<Self> {
        for (i, peer) in peers.iter().enumerate() {
            if peers[..i]
                .iter()
                .any(|other| other.stable == peer.stable || other.node == peer.node)
            {
                return None;
            }
        }
        Some(Self { group, peers })
    }

    fn index(&self, binding: &AdmissionBindingV1) -> Option<usize> {
        let offer = &binding.offer.incarnation;
        if offer.group != self.group
            || !binding.well_formed()
            || !self.peers.contains(&binding.approver)
        {
            return None;
        }
        self.peers.iter().position(|peer| *peer == offer.peer)
    }
}

struct Admissions {
    registry: Registry,
    rows: [Option<AdmissionRow>; 3],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    InvalidBinding,
    Ahead,
    Stale,
    Conflict,
    NonceReuse,
    Exhausted,
    RegressivePosition,
}

#[derive(Debug, Eq, PartialEq)]
enum SupersessionResult<'a> {
    Advanced(&'a AdmissionRow),
    ExactRetry(&'a AdmissionRow),
    Refused(Refusal),
}

#[derive(Debug, Eq, PartialEq)]
enum Reconciliation<'a> {
    ExactCurrent(&'a AdmissionRow),
    ExactHistorical(AppliedPosition),
    NonCommitThrough(AppliedPosition),
    SupersededUnknown,
    Unavailable,
    Refused(Refusal),
}

// Values from the validated barrier/independent evidence boundaries. No
// constructors are exposed to decoded data.
struct ReadBoundary(AppliedPosition);
struct AppliedWitness {
    binding: AdmissionBindingV1,
    position: AppliedPosition,
}

#[derive(Eq, PartialEq)]
enum Comparison {
    Advance(AdmissionGeneration),
    Exact,
    Historical,
    Refuse(Refusal),
}

fn compare(row: Option<&AdmissionRow>, binding: &AdmissionBindingV1) -> Comparison {
    let Some(next) = binding.offer.expected.next() else {
        return Comparison::Refuse(Refusal::Exhausted);
    };
    let current = row.map_or(0, |row| row.incarnation.generation.0.get());
    if current < binding.offer.expected.0 {
        return Comparison::Refuse(Refusal::Ahead);
    }
    if current > next.0.get() {
        return Comparison::Historical;
    }
    if let Some(row) = row {
        if current == next.0.get() {
            return if row.binding == *binding {
                Comparison::Exact
            } else {
                Comparison::Refuse(Refusal::Conflict)
            };
        }
        if row.incarnation.incarnation.nonce == binding.offer.incarnation.nonce {
            return Comparison::Refuse(Refusal::NonceReuse);
        }
    }
    Comparison::Advance(next)
}

impl Admissions {
    fn new(registry: Registry) -> Self {
        Self {
            registry,
            rows: [None, None, None],
        }
    }

    fn apply(
        &mut self,
        approval: &witness::Approved,
        applied: AppliedPosition,
    ) -> SupersessionResult<'_> {
        let binding = approval.binding();
        let Some(slot) = self.registry.index(binding) else {
            return SupersessionResult::Refused(Refusal::InvalidBinding);
        };
        match compare(self.rows[slot].as_ref(), binding) {
            Comparison::Exact => SupersessionResult::ExactRetry(self.rows[slot].as_ref().unwrap()),
            Comparison::Historical => SupersessionResult::Refused(Refusal::Stale),
            Comparison::Refuse(reason) => SupersessionResult::Refused(reason),
            Comparison::Advance(generation) => {
                if self.rows[slot]
                    .as_ref()
                    .is_some_and(|row| row.applied.index >= applied.index)
                {
                    return SupersessionResult::Refused(Refusal::RegressivePosition);
                }
                let row = self.rows[slot].insert(AdmissionRow {
                    binding: binding.clone(),
                    incarnation: AdmittedIncarnation {
                        incarnation: binding.offer.incarnation.clone(),
                        generation,
                    },
                    applied,
                });
                SupersessionResult::Advanced(row)
            }
        }
    }

    fn reconcile(
        &self,
        binding: &AdmissionBindingV1,
        boundary: Option<&ReadBoundary>,
        historical: Option<&AppliedWitness>,
    ) -> Reconciliation<'_> {
        let Some(boundary) = boundary else {
            return Reconciliation::Unavailable;
        };
        let Some(slot) = self.registry.index(binding) else {
            return Reconciliation::Refused(Refusal::InvalidBinding);
        };
        let row = self.rows[slot].as_ref();
        if row.is_some_and(|row| !boundary.0.covers(row.applied)) {
            return Reconciliation::Unavailable;
        }
        match compare(row, binding) {
            Comparison::Advance(_) | Comparison::Refuse(Refusal::NonceReuse) => {
                Reconciliation::NonCommitThrough(boundary.0)
            }
            Comparison::Exact => Reconciliation::ExactCurrent(row.unwrap()),
            Comparison::Historical => match historical {
                Some(witness)
                    if witness.binding == *binding
                        && witness.position.index < row.unwrap().applied.index
                        && boundary.0.covers(witness.position) =>
                {
                    Reconciliation::ExactHistorical(witness.position)
                }
                _ => Reconciliation::SupersededUnknown,
            },
            Comparison::Refuse(reason) => Reconciliation::Refused(reason),
        }
    }

    fn current(&self, identity: &AdmittedIncarnation) -> Option<&AdmissionRow> {
        self.rows
            .iter()
            .flatten()
            .find(|row| row.incarnation == *identity)
    }

    fn can_rejoin(&self, context: &RejoinContext) -> bool {
        context.validated_image
            && context.exclusive_owner
            && !context.quarantined
            && self
                .current(&context.running)
                .is_some_and(|row| context.applied.covers(row.applied))
    }

    fn accepts_observation(
        &self,
        observation: &PeerObservation,
        previous: Option<&PeerObservation>,
    ) -> bool {
        let valid_context = observation.observer.0 != observation.subject.0
            && self
                .current(&observation.observer.0)
                .is_some_and(|row| observation.basis.covers(row.applied))
            && self
                .current(&observation.subject.0)
                .is_some_and(|row| observation.basis.covers(row.applied));
        valid_context
            && previous.is_none_or(|old| {
                old.observer != observation.observer
                    || old.subject != observation.subject
                    || observation.sequence > old.sequence
            })
    }
}

#[derive(Clone)]
struct RejoinContext {
    running: AdmittedIncarnation,
    applied: AppliedPosition,
    validated_image: bool,
    exclusive_owner: bool,
    quarantined: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct ObservationSequence(NonZeroU64);

impl ObservationSequence {
    fn next(self) -> Option<Self> {
        self.0
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .map(Self)
    }
}

#[derive(Eq, PartialEq)]
struct ObserverContext(AdmittedIncarnation);
#[derive(Eq, PartialEq)]
struct SubjectContext(AdmittedIncarnation);
struct PeerObservation {
    observer: ObserverContext,
    subject: SubjectContext,
    sequence: ObservationSequence,
    basis: AppliedPosition,
}

#[cfg(test)]
mod tests;

pub(crate) mod observation;
pub(crate) mod ordered;
mod reconciliation;
pub(crate) mod runtime;
pub(crate) mod topology;
