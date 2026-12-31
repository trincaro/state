//! Bounded receiver state for origin-owned observations. The applied registry
//! supplies all keys. No received record enters the local observation stream.

use super::{
    observation::{Attributed, Reason},
    topology::Peer,
};
use openraft::LogId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tokio::time::{Duration, Instant};

const RETENTION: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) origin: Peer,
    pub(crate) subject: Peer,
    pub(crate) sequence: u64,
    pub(crate) basis: LogId<u64>,
    pub(crate) direct: Reason,
    pub(crate) via: Option<Attributed>,
    pub(crate) helper_unavailable: bool,
    pub(crate) qualification: Qualification,
    // This count was valid at the origin's sample. It has no receiver clock.
    pub(crate) qualifying_misses: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Qualification {
    Contact,
    Miss,
    Unknown,
}

impl Record {
    pub(crate) fn valid(self, origin: Peer, peers: &[Peer]) -> bool {
        let eligible = self.via.is_none_or(|via| {
            via.sequence != 0
                && via.helper != origin
                && via.helper != self.subject
                && peers.contains(&via.helper)
                && self.direct.communication_failure()
        });
        let success = self.direct == Reason::Direct
            || self.via.is_some_and(|via| via.reason == Reason::Direct);
        let miss = self.direct.remote_miss()
            && self.via.is_none_or(|via| via.reason.remote_miss())
            && !self.helper_unavailable;
        let qualification_valid = match self.qualification {
            Qualification::Contact => success && self.qualifying_misses == 0,
            Qualification::Miss => miss && (1..=2).contains(&self.qualifying_misses),
            Qualification::Unknown => !success && !miss && self.qualifying_misses <= 2,
        };
        self.origin == origin
            && origin != self.subject
            && peers.contains(&origin)
            && peers.contains(&self.subject)
            && self.sequence != 0
            && eligible
            && !(self.helper_unavailable && self.via.is_some())
            && qualification_valid
    }

    fn digest(self, group: &[u8; 32]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"trincaro-d2-observation-v1\0");
        digest.update(group);
        digest.update(super::PROFILE.to_be_bytes());
        put_peer(&mut digest, self.origin);
        put_peer(&mut digest, self.subject);
        digest.update(self.sequence.to_be_bytes());
        put_log(&mut digest, self.basis);
        digest.update([reason_tag(self.direct)]);
        match self.via {
            Some(via) => {
                digest.update([1]);
                put_peer(&mut digest, via.helper);
                put_log(&mut digest, via.basis);
                digest.update(via.sequence.to_be_bytes());
                digest.update([reason_tag(via.reason)]);
            }
            None => digest.update([0]),
        }
        let qualification = match self.qualification {
            Qualification::Contact => 1,
            Qualification::Miss => 2,
            Qualification::Unknown => 3,
        };
        digest.update([
            u8::from(self.helper_unavailable),
            qualification,
            self.qualifying_misses,
        ]);
        digest.finalize().into()
    }
}

fn put_peer(digest: &mut Sha256, peer: Peer) {
    digest.update(peer.node.to_be_bytes());
    digest.update(peer.generation.to_be_bytes());
    digest.update(peer.nonce);
}

fn put_log(digest: &mut Sha256, basis: LogId<u64>) {
    digest.update(basis.leader_id.term.to_be_bytes());
    digest.update(basis.leader_id.node_id.to_be_bytes());
    digest.update(basis.index.to_be_bytes());
}

fn reason_tag(reason: Reason) -> u8 {
    match reason {
        Reason::Direct => 1,
        Reason::ConnectionRefused => 2,
        Reason::Route => 3,
        Reason::Timeout => 4,
        Reason::Tls => 5,
        Reason::Shutdown => 6,
        Reason::LocalCapacity => 7,
        Reason::LocalSchedule => 8,
        Reason::Unknown => 9,
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Merge {
    Rejected,
    Stale,
    Duplicate,
    Conflict,
    Accepted,
}

#[cfg(test)]
pub(crate) type ImportedSample = (u64, u64, u64, bool, Option<(Reason, Option<u64>)>);

#[cfg(test)]
pub(crate) type ImportSlot = (u64, [u8; 32], Option<(Record, u64)>);

struct Slot {
    sequence: u64,
    digest: [u8; 32],
    conflict: bool,
    // Local receipt time bounds payload retention. Origin freshness is unknown.
    payload: Option<(Record, Instant)>,
}

#[derive(Default)]
pub(crate) struct Imports {
    slots: BTreeMap<(Peer, Peer), Slot>,
}

impl Imports {
    #[cfg(test)]
    pub(crate) fn inspect_slot(
        &self,
        origin: u64,
        subject: u64,
        now: Instant,
    ) -> Option<ImportSlot> {
        let (_, slot) = self
            .slots
            .iter()
            .find(|((o, s), _)| (o.node, s.node) == (origin, subject))?;
        Some((
            slot.sequence,
            slot.digest,
            slot.payload.map(|(record, received)| {
                (
                    record,
                    now.duration_since(received).as_micros().try_into().unwrap(),
                )
            }),
        ))
    }

    #[cfg(test)]
    pub(crate) fn inspect(&self) -> Vec<ImportedSample> {
        self.slots
            .iter()
            .map(|((origin, subject), slot)| {
                (
                    origin.node,
                    subject.node,
                    slot.sequence,
                    slot.conflict,
                    slot.payload
                        .map(|(record, _)| (record.direct, record.via.map(|via| via.helper.node))),
                )
            })
            .collect()
    }

    pub(crate) fn retain(&mut self, local: Peer, peers: &[Peer], now: Instant) {
        self.slots.retain(|(origin, subject), slot| {
            if let Some((record, received)) = slot.payload
                && (now.duration_since(received) >= RETENTION
                    || record.via.is_some_and(|via| !peers.contains(&via.helper)))
            {
                slot.payload = None;
            }
            *origin != local && peers.contains(origin) && peers.contains(subject)
        });
    }

    pub(crate) fn sequence(&self, origin: Peer, subject: Peer) -> Option<u64> {
        self.slots.get(&(origin, subject)).map(|slot| slot.sequence)
    }

    pub(crate) fn merge(
        &mut self,
        group: &[u8; 32],
        origin: Peer,
        peers: &[Peer],
        record: Record,
        now: Instant,
    ) -> Merge {
        if !record.valid(origin, peers) {
            return Merge::Rejected;
        }
        let key = (origin, record.subject);
        let digest = record.digest(group);
        if let Some(slot) = self.slots.get_mut(&key) {
            if record.sequence < slot.sequence {
                return Merge::Stale;
            }
            if record.sequence == slot.sequence {
                if slot.digest == digest {
                    return Merge::Duplicate;
                }
                slot.conflict = true;
                slot.payload = None;
                return Merge::Conflict;
            }
        }
        self.slots.insert(
            key,
            Slot {
                sequence: record.sequence,
                digest,
                conflict: false,
                payload: Some((record, now)),
            },
        );
        Merge::Accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::CommittedLeaderId;

    fn peer(node: u64) -> Peer {
        Peer {
            node,
            generation: 1,
            nonce: [node as u8; 16],
        }
    }

    fn record(origin: Peer, subject: Peer, sequence: u64) -> Record {
        Record {
            origin,
            subject,
            sequence,
            basis: LogId::new(CommittedLeaderId::new(4, 1), 6),
            direct: Reason::Direct,
            via: None,
            helper_unavailable: false,
            qualification: Qualification::Contact,
            qualifying_misses: 0,
        }
    }

    #[test]
    fn canonical_digest_has_independent_fixed_width_vector() {
        // SHA-256 over an independently packed big-endian fixture with
        // origin (1, 1, 0x01 × 16), subject (2, 1, 0x02 × 16), no helper.
        let expected = "0815e454d21a89a0b4a89cc5a70304d8d8668dfb513f156ce3957d128d3a78f0";
        assert_eq!(
            record(peer(1), peer(2), 3)
                .digest(&[7; 32])
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            expected
        );
    }

    #[test]
    fn bounded_versions_match_independent_reference() {
        let [local, origin, subject] = peers();
        let now = Instant::now();
        // Compare every four-delivery sequence over absence, first, lower,
        // conflict and replacement, with or without a receiver retention cut.
        for code in 0..5usize.pow(4) {
            for expire in [false, true] {
                let mut history: Vec<(u64, bool)> = Vec::new();
                let mut imports = Imports::default();
                for step in 0..4 {
                    if expire && step == 2 {
                        imports.retain(local, &peers(), now + RETENTION);
                    }
                    let Some((seq, alternate)) = [
                        None,
                        Some((2, false)),
                        Some((1, false)),
                        Some((2, true)),
                        Some((3, false)),
                    ][code / 5usize.pow(step) % 5] else {
                        continue;
                    };
                    let mut current = record(origin, subject, seq);
                    if alternate {
                        current.direct = Reason::Shutdown;
                        current.qualification = Qualification::Unknown;
                    }
                    let expected = match history.iter().map(|(seq, _)| *seq).max() {
                        None => Merge::Accepted,
                        Some(high) if seq > high => Merge::Accepted,
                        Some(high) if seq < high => Merge::Stale,
                        Some(_)
                            if history.iter().find(|(seen, _)| *seen == seq).unwrap().1
                                == alternate =>
                        {
                            Merge::Duplicate
                        }
                        Some(_) => Merge::Conflict,
                    };
                    let received = now
                        + if expire && step >= 2 {
                            RETENTION
                        } else {
                            Duration::ZERO
                        };
                    assert_eq!(
                        imports.merge(&[7; 32], origin, &peers(), current, received),
                        expected
                    );
                    history.push((seq, alternate));
                    let high = history.iter().map(|(seq, _)| *seq).max().unwrap();
                    let conflict =
                        history.contains(&(high, true)) && history.contains(&(high, false));
                    assert_eq!(imports.inspect()[0].2, high);
                    assert_eq!(imports.inspect()[0].3, conflict);
                }
            }
        }
    }

    fn peers() -> [Peer; 3] {
        [peer(1), peer(2), peer(3)]
    }

    #[test]
    fn expired_duplicate_and_incarnation_changes_preserve_distinct_boundaries() {
        let [local, origin, subject] = peers();
        let now = Instant::now();
        let mut imports = Imports::default();
        let event = record(origin, subject, u64::MAX);
        assert_eq!(
            imports.merge(&[7; 32], origin, &peers(), event, now),
            Merge::Accepted
        );
        assert_eq!(
            imports.merge(&[7; 32], origin, &peers(), event, now + RETENTION / 2),
            Merge::Duplicate
        );
        imports.retain(local, &peers(), now + RETENTION);
        assert_eq!(imports.inspect(), [(2, 3, u64::MAX, false, None)]);
        assert_eq!(
            imports.merge(
                &[7; 32],
                origin,
                &peers(),
                record(origin, subject, 1),
                now + RETENTION
            ),
            Merge::Stale
        );
        let replacement = Peer {
            generation: 2,
            nonce: [8; 16],
            ..origin
        };
        let current = [local, replacement, subject];
        imports.retain(local, &current, now + RETENTION);
        assert!(imports.inspect().is_empty());
        assert_eq!(
            imports.merge(&[7; 32], replacement, &current, event, now + RETENTION),
            Merge::Rejected
        );
        assert_eq!(
            imports.merge(
                &[7; 32],
                replacement,
                &current,
                record(replacement, subject, 1),
                now + RETENTION
            ),
            Merge::Accepted
        );
    }
}
