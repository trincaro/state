//! Immutable registry and authenticated Raft transport.

#[cfg(test)]
mod accounting;
#[cfg(test)]
mod permit_trace;
#[cfg(test)]
pub(super) fn rpc_phase(phase: u64) {
    accounting::campaign_phase(phase);
}

#[cfg(test)]
pub(super) fn report_interrupted_rpc_campaign() {
    accounting::report_incomplete();
}

#[cfg(test)]
pub(super) fn report_rpc_campaign() {
    accounting::report();
}

#[cfg(test)]
pub(super) fn enable_permit_campaign() {
    permit_trace::enable();
}

#[cfg(test)]
pub(super) fn mark_permit_campaign(profile: usize, round: usize, edge: &str) {
    permit_trace::mark(profile, round, edge);
}

#[cfg(test)]
pub(super) fn report_permit_campaign() {
    permit_trace::report(true);
}

#[cfg(test)]
mod oracle;
#[cfg(test)]
mod producer;
mod runtime;
#[cfg(test)]
pub(crate) mod tests;
pub(super) mod tls;
#[cfg(test)]
pub(super) use runtime::{ListenerWitnesses, RejectionWitness};
pub(super) use runtime::{NetworkFactory, listen};
pub(crate) use tls::AuthenticatedHello;

use super::*;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

const DOMAIN: &[u8] = b"trincaro-peer-trust-v1\0";
const VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Voter {
    node: u64,
    peer: String,
    endpoint: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    version: u32,
    group: String,
    domain: String,
    root: [u8; 32],
    initializer: u64,
    voters: [Voter; 3],
    compatibility: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct PeerTrustV1(Registration);

impl<'de> Deserialize<'de> for PeerTrustV1 {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let registration = Registration::deserialize(input)?;
        if registration
            .voters
            .windows(2)
            .any(|p| p[0].node >= p[1].node)
        {
            return Err(serde::de::Error::custom("unsorted peer registry"));
        }
        Self::new(registration).map_err(|error| serde::de::Error::custom(format!("{error:?}")))
    }
}

pub(super) const IMAGE_VERSION: u32 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Admission {
    Encoding,
    Credential,
    Handshake,
    Profile,
    Registry,
    Target,
    Compatibility,
    Sender,
    Response,
    Busy,
    Deadline,
    Transport,
}

fn label(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn group_bytes(group: &str) -> Option<[u8; 16]> {
    if group.len() != 32
        || !group
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&group[2 * index..2 * index + 2], 16).ok()?;
    }
    (bytes != [0; 16]).then_some(bytes)
}

impl PeerTrustV1 {
    fn new(mut registration: Registration) -> Result<Self, Admission> {
        registration.voters.sort_by_key(|voter| voter.node);
        let config = Self(registration);
        let r = &config.0;
        if r.version != VERSION
            || group_bytes(&r.group).is_none()
            || !r.domain.contains('.')
            || !r.domain.split('.').all(|part| label(part, 63))
            || config.voter(r.initializer).is_none()
        {
            return Err(Admission::Encoding);
        }
        let (mut nodes, mut names, mut addresses) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for v in &r.voters {
            let addr: SocketAddr = v.endpoint.parse().map_err(|_| Admission::Encoding)?;
            if v.node == 0
                || !nodes.insert(v.node)
                || !label(&v.peer, 32)
                || !names.insert(&v.peer)
                || config.san(v).len() > 253
                || v.endpoint.len() > 64
                || addr.port() == 0
                || addr.to_string() != v.endpoint
                || !addresses.insert(addr)
            {
                return Err(Admission::Encoding);
            }
        }
        Ok(config)
    }

    pub(super) fn from_json(bytes: &[u8]) -> Result<Self, Admission> {
        serde_json::from_slice(bytes).map_err(|_| Admission::Encoding)
    }

    fn canonical(&self) -> Vec<u8> {
        fn frame(bytes: &mut Vec<u8>, value: &str) {
            bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
        }
        let r = &self.0;
        let mut bytes = DOMAIN.to_vec();
        bytes.extend_from_slice(&r.version.to_be_bytes());
        bytes.extend_from_slice(&group_bytes(&r.group).expect("validated group"));
        frame(&mut bytes, &r.domain);
        bytes.extend_from_slice(&r.root);
        bytes.extend_from_slice(&r.initializer.to_be_bytes());
        bytes.push(3);
        for voter in &r.voters {
            bytes.extend_from_slice(&voter.node.to_be_bytes());
            frame(&mut bytes, &voter.peer);
            frame(&mut bytes, &voter.endpoint);
        }
        bytes.extend_from_slice(&r.compatibility);
        bytes
    }

    #[cfg(test)]
    fn from_canonical(bytes: &[u8]) -> Result<Self, Admission> {
        fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
            let (field, rest) = input.split_at_checked(len)?;
            *input = rest;
            Some(field)
        }
        fn fixed<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
            take(input, N)?.try_into().ok()
        }
        fn string(input: &mut &[u8]) -> Option<String> {
            let len = u16::from_be_bytes(fixed(input)?) as usize;
            Some(std::str::from_utf8(take(input, len)?).ok()?.into())
        }
        let decode = || {
            use std::fmt::Write as _;
            let mut input = bytes.strip_prefix(DOMAIN)?;
            let version = u32::from_be_bytes(fixed(&mut input)?);
            let mut group = String::new();
            for byte in take(&mut input, 16)? {
                write!(group, "{byte:02x}").ok()?;
            }
            let domain = string(&mut input)?;
            let root = fixed(&mut input)?;
            let initializer = u64::from_be_bytes(fixed(&mut input)?);
            if fixed(&mut input)? != [3] {
                return None;
            }
            let mut voters = Vec::with_capacity(3);
            for _ in 0..3 {
                voters.push(Voter {
                    node: u64::from_be_bytes(fixed(&mut input)?),
                    peer: string(&mut input)?,
                    endpoint: string(&mut input)?,
                });
            }
            let compatibility = fixed(&mut input)?;
            if !input.is_empty() {
                return None;
            }
            let registration = Registration {
                version,
                group,
                domain,
                root,
                initializer,
                voters: voters.try_into().ok()?,
                compatibility,
            };
            let decoded = Self::new(registration).ok()?;
            (decoded.canonical() == bytes).then_some(decoded)
        };
        decode().ok_or(Admission::Encoding)
    }

    pub(crate) fn d2_registry(&self) -> [(u64, String); 3] {
        self.0
            .voters
            .each_ref()
            .map(|voter| (voter.node, voter.peer.clone()))
    }

    pub(crate) fn d2_digest(&self) -> [u8; 32] {
        self.digest()
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.canonical()).into()
    }

    pub(super) fn cluster_name(&self) -> String {
        use std::fmt::Write as _;
        self.digest()
            .iter()
            .fold("trincaro-d1g1-".to_owned(), |mut name, byte| {
                write!(name, "{byte:02x}").expect("writing to String");
                name
            })
    }

    pub(super) fn initializer(&self) -> u64 {
        self.0.initializer
    }

    pub(super) fn compatibility(&self) -> [u8; 32] {
        self.0.compatibility
    }

    pub(super) fn matches_node(&self, id: u64, name: &str) -> bool {
        self.voter(id).is_some_and(|v| v.peer == name)
    }

    pub(super) fn membership(&self) -> BTreeMap<u64, BasicNode> {
        self.0
            .voters
            .iter()
            .map(|v| (v.node, BasicNode::new(&v.endpoint)))
            .collect()
    }

    pub(super) fn accepts_membership(
        &self,
        membership: &openraft::Membership<u64, BasicNode>,
    ) -> bool {
        membership.get_joint_config().as_slice() == [self.0.voters.iter().map(|v| v.node).collect()]
            && membership.nodes().count() == 3
            && membership
                .nodes()
                .all(|(id, node)| self.target(*id, &node.addr).is_ok())
    }

    fn voter(&self, node: u64) -> Option<&Voter> {
        self.0.voters.iter().find(|v| v.node == node)
    }

    fn target(&self, node: u64, endpoint: &str) -> Result<&Voter, Admission> {
        self.voter(node)
            .filter(|v| v.endpoint == endpoint)
            .ok_or(Admission::Target)
    }

    fn san(&self, voter: &Voter) -> String {
        format!("{}.{}.{}", voter.peer, self.0.group, self.0.domain)
    }

    fn authorize_san(&self, san: &str) -> Result<u64, Admission> {
        self.0
            .voters
            .iter()
            .find(|v| self.san(v) == san)
            .map(|v| v.node)
            .ok_or(Admission::Registry)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    digest: [u8; 32],
    destination: u64,
    rpc: WireRequest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    version: u32,
    digest: [u8; 32],
    rpc: WireResponse,
}

fn sender(rpc: &WireRequest, node: u64) -> Result<(), Admission> {
    let (vote, needs_commit) = match rpc {
        WireRequest::Vote(req) => (&req.vote, false),
        WireRequest::Append(req) => (&req.vote, true),
        WireRequest::Snapshot(req) => (&req.vote, true),
    };
    (vote.leader_id.node_id == node && vote.committed == needs_commit)
        .then_some(())
        .ok_or(Admission::Sender)
}

impl Request {
    fn verify(&self, trust: &PeerTrustV1, local: u64, remote: u64) -> Result<(), Admission> {
        if self.version != VERSION || self.digest != trust.digest() {
            return Err(Admission::Compatibility);
        }
        if self.destination != local {
            return Err(Admission::Target);
        }
        sender(&self.rpc, remote)
    }

    fn verify_response(&self, reply: &Response) -> Result<(), Admission> {
        if reply.version != self.version || reply.digest != self.digest {
            return Err(Admission::Compatibility);
        }
        matches!(
            (&self.rpc, &reply.rpc),
            (WireRequest::Vote(_), WireResponse::Vote(_))
                | (WireRequest::Append(_), WireResponse::Append(_))
                | (WireRequest::Snapshot(_), WireResponse::Snapshot(_))
        )
        .then_some(())
        .ok_or(Admission::Response)
    }
}
