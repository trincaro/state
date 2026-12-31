//! Ordered-command and recovered-image boundary for D2. Neither type
//! constructs an authenticated Hello or a local operator capability.

use super::*;
use openraft::LogId;
use serde::{Deserialize, Serialize};

pub(crate) const IMAGE_VERSION: u32 = 6;
pub(crate) const MAX_BINDING_BYTES: usize =
    DOMAIN.len() + 32 + 4 + 2 * (1 + 32 + 8) + 8 + 16 + 1 + 8;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Command(Vec<u8>);

impl<'de> Deserialize<'de> for Command {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        Self::decode(bytes).ok_or_else(|| serde::de::Error::custom("invalid D2 approval binding"))
    }
}

// A successful ordered result supplies the original, exact applied identity.
// Decoding arbitrary bytes or observing a durable append cannot mint it.
pub(crate) struct CommittedApproval {
    command: Command,
    position: LogId<u64>,
}

impl CommittedApproval {
    pub(crate) fn from_ordered_application(
        approval: &super::runtime::ApprovedCommand,
        result: ApplyResult,
    ) -> Option<Self> {
        match result {
            ApplyResult::Admitted(position) | ApplyResult::ExactRetry(position) => Some(Self {
                command: approval.command().clone(),
                position,
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReadResult {
    ExactCurrent(LogId<u64>),
    ExactHistorical(LogId<u64>),
    NonCommitThrough(LogId<u64>),
    Conflict,
    SupersededUnknown,
    Ahead,
    Exhausted,
    Unavailable,
    Invalid,
}

impl Command {
    pub(super) fn from_binding(binding: &AdmissionBindingV1) -> Self {
        Self(binding.encode())
    }

    fn decode(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() <= MAX_BINDING_BYTES && AdmissionBindingV1::decode(&bytes).is_some())
            .then_some(Self(bytes))
    }

    fn binding(&self) -> AdmissionBindingV1 {
        AdmissionBindingV1::decode(&self.0).expect("canonical command")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredRow {
    command: Command,
    position: LogId<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Table {
    profile: u32,
    rows: [Option<StoredRow>; 3],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ApplyResult {
    Admitted(LogId<u64>),
    ExactRetry(LogId<u64>),
    Conflict,
    Stale,
    Ahead,
    Exhausted,
    Invalid,
    Capacity,
}

impl Table {
    pub(crate) fn empty() -> Self {
        Self {
            profile: PROFILE,
            rows: [None, None, None],
        }
    }

    pub(super) fn registry(trust: &crate::raft_authority::peer_trust::PeerTrustV1) -> Registry {
        let peers = trust.d2_registry().map(|(id, name)| PeerBinding {
            stable: StablePeerId::parse(&name).expect("validated D1g label"),
            node: RaftNodeId(NonZeroU64::new(id).expect("validated D1g NodeId")),
        });
        Registry::new(Group(trust.d2_digest()), peers).expect("validated D1g registry")
    }

    pub(super) fn row(&self, registry: &Registry, node: u64) -> Option<AdmissionRow> {
        let idx = registry
            .peers
            .iter()
            .position(|peer| peer.node.0.get() == node)?;
        self.rows[idx].as_ref().map(StoredRow::domain)
    }

    pub(crate) fn generation(&self, node: u64, process: &super::runtime::Process) -> Option<u64> {
        let registry = process.registry();
        registry
            .peers
            .iter()
            .any(|peer| peer.node.0.get() == node)
            .then(|| {
                self.row(registry, node)
                    .map_or(0, |row| row.incarnation.generation.0.get())
            })
    }

    pub(crate) fn read(
        &self,
        applied: Option<LogId<u64>>,
        boundary: Option<LogId<u64>>,
        command: &Command,
        history: Option<&CommittedApproval>,
        process: &super::runtime::Process,
    ) -> ReadResult {
        let Some(applied) = applied else {
            return ReadResult::Unavailable;
        };
        if !boundary.is_none_or(|bound| position(applied).covers(position(bound))) {
            return ReadResult::Unavailable;
        }
        let binding = command.binding();
        let Some(slot) = process.registry().index(&binding) else {
            return ReadResult::Invalid;
        };
        let row = self.rows[slot].as_ref().map(StoredRow::domain);
        match compare(row.as_ref(), &binding) {
            Comparison::Advance(_) | Comparison::Refuse(Refusal::NonceReuse) => {
                ReadResult::NonCommitThrough(applied)
            }
            Comparison::Exact => {
                ReadResult::ExactCurrent(self.rows[slot].as_ref().unwrap().position)
            }
            Comparison::Historical => {
                let current = self.rows[slot]
                    .as_ref()
                    .expect("supersession has a current row");
                match history {
                    Some(witness)
                        if witness.command == *command
                            && witness.position.index < current.position.index
                            && position(applied).covers(position(witness.position)) =>
                    {
                        ReadResult::ExactHistorical(witness.position)
                    }
                    _ => ReadResult::SupersededUnknown,
                }
            }
            Comparison::Refuse(Refusal::Conflict) => ReadResult::Conflict,
            Comparison::Refuse(Refusal::Ahead) => ReadResult::Ahead,
            Comparison::Refuse(Refusal::Exhausted) => ReadResult::Exhausted,
            Comparison::Refuse(_) => ReadResult::Invalid,
        }
    }

    pub(crate) fn valid_command(
        trust: &crate::raft_authority::peer_trust::PeerTrustV1,
        command: &Command,
    ) -> bool {
        Self::registry(trust).index(&command.binding()).is_some()
    }

    pub(crate) fn valid(
        &self,
        trust: &crate::raft_authority::peer_trust::PeerTrustV1,
        applied: Option<LogId<u64>>,
    ) -> bool {
        let registry = Self::registry(trust);
        self.profile == PROFILE
            && self.rows.iter().enumerate().all(|(slot, entry)| {
                entry.as_ref().is_none_or(|row| {
                    let binding = row.command.binding();
                    registry.index(&binding) == Some(slot)
                        && binding.offer.expected.next().is_some()
                        && position(row.position).index > 0
                        && applied.is_some_and(|last| {
                            position(last).covers(position(row.position))
                                && last.leader_id.term >= row.position.leader_id.term
                        })
                })
            })
    }

    pub(crate) fn preserves(&self, next: &Self, previous_applied: Option<LogId<u64>>) -> bool {
        self.profile == next.profile
            && self.rows.iter().zip(&next.rows).all(|(prior, current)| {
                if prior == current {
                    return true;
                }
                let Some(current) = current else { return false };
                if previous_applied.is_some_and(|last| current.position.index <= last.index) {
                    return false;
                }
                prior.as_ref().is_none_or(|prior| {
                    let old = prior.command.binding();
                    let new = current.command.binding();
                    new.offer.expected.0 > old.offer.expected.0
                        && new.offer.incarnation.nonce != old.offer.incarnation.nonce
                        && current.position.index > prior.position.index
                        && current.position.leader_id.term >= prior.position.leader_id.term
                })
            })
    }

    pub(crate) fn apply(
        &mut self,
        trust: &crate::raft_authority::peer_trust::PeerTrustV1,
        command: &Command,
        applied: LogId<u64>,
    ) -> ApplyResult {
        let binding = command.binding();
        let Some(slot) = Self::registry(trust).index(&binding) else {
            return ApplyResult::Invalid;
        };
        let row = self.rows[slot].as_ref().map(StoredRow::domain);
        match compare(row.as_ref(), &binding) {
            Comparison::Exact => {
                ApplyResult::ExactRetry(self.rows[slot].as_ref().unwrap().position)
            }
            Comparison::Historical => ApplyResult::Stale,
            Comparison::Refuse(Refusal::Ahead) => ApplyResult::Ahead,
            Comparison::Refuse(Refusal::Conflict | Refusal::NonceReuse) => ApplyResult::Conflict,
            Comparison::Refuse(Refusal::Exhausted) => ApplyResult::Exhausted,
            Comparison::Refuse(_) => ApplyResult::Invalid,
            Comparison::Advance(_) => {
                if applied.index == 0 || row.is_some_and(|row| row.applied.index >= applied.index) {
                    return ApplyResult::Invalid;
                }
                self.rows[slot] = Some(StoredRow {
                    command: command.clone(),
                    position: applied,
                });
                ApplyResult::Admitted(applied)
            }
        }
    }
}

impl StoredRow {
    fn domain(&self) -> AdmissionRow {
        let binding = self.command.binding();
        AdmissionRow {
            incarnation: AdmittedIncarnation {
                incarnation: binding.offer.incarnation.clone(),
                generation: binding.offer.expected.next().expect("validated generation"),
            },
            binding,
            applied: position(self.position),
        }
    }
}

pub(super) fn position(log: LogId<u64>) -> AppliedPosition {
    AppliedPosition {
        term: log.leader_id.term,
        leader: log.leader_id.node_id,
        index: log.index,
    }
}
