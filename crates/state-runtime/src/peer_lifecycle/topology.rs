//! Local R1H partial views. The transport must validate applied incarnations
//! and associate responses before calling these transitions.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const ACTIVE_WALK: u8 = 6;
const PASSIVE_WALK: u8 = 3;
pub(crate) const SHUFFLE_WALK: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Peer {
    pub(crate) node: u64,
    pub(crate) generation: u64,
    pub(crate) nonce: [u8; 16],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Message {
    Join,
    ForwardJoin {
        joiner: Peer,
        hops: u8,
    },
    Neighbor {
        high: bool,
    },
    Disconnect,
    Shuffle {
        exchange: [u8; 16],
        origin: Peer,
        hops: u8,
        sample: [Option<Peer>; 2],
    },
    ShuffleReply {
        exchange: [u8; 16],
        sample: [Option<Peer>; 2],
        sent: [Option<Peer>; 2],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Reply {
    Seen,
    Accepted,
    Refused,
    Repair,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Intent {
    pub(crate) target: Peer,
    pub(crate) message: Message,
}

pub(crate) struct View {
    local: u64,
    active_limit: usize,
    passive_limit: usize,
    active: BTreeSet<Peer>,
    passive: BTreeSet<Peer>,
    pending: BTreeSet<Peer>,
    intents: BTreeMap<Peer, Message>,
}

impl View {
    pub(crate) fn new(local: u64, active_limit: usize) -> Self {
        assert!((1..=2).contains(&active_limit));
        Self {
            local,
            active_limit,
            passive_limit: 1,
            active: BTreeSet::new(),
            passive: BTreeSet::new(),
            pending: BTreeSet::new(),
            intents: BTreeMap::new(),
        }
    }

    pub(crate) fn retain(&mut self, current: &[Peer]) {
        self.active.retain(|peer| current.contains(peer));
        self.passive.retain(|peer| current.contains(peer));
        self.pending.retain(|peer| current.contains(peer));
        self.intents.retain(|peer, message| {
            current.contains(peer) && message.subjects().all(|subject| current.contains(&subject))
        });
    }

    pub(crate) fn retain_eligible(&mut self, eligible: impl Fn(Peer) -> bool) {
        self.active.retain(|peer| eligible(*peer));
        self.passive.retain(|peer| eligible(*peer));
        self.pending.retain(|peer| eligible(*peer));
        self.intents.retain(|peer, _| eligible(*peer));
    }

    fn enqueue(&mut self, target: Peer, message: Message) {
        if target.node != self.local {
            // A topology disconnect takes precedence over advisory forwarding.
            if message == Message::Disconnect {
                self.intents.insert(target, message);
            } else {
                self.intents.entry(target).or_insert(message);
            }
        }
    }

    pub(crate) fn is_active(&self, peer: Peer) -> bool {
        self.active.contains(&peer)
    }

    pub(crate) fn forget(&mut self, peer: Peer) {
        self.active.remove(&peer);
        self.passive.remove(&peer);
        self.pending.remove(&peer);
        self.intents.remove(&peer);
    }

    pub(crate) fn learn_direct_contact(&mut self, peer: Peer, choice: usize) {
        self.learn(peer, &[], choice);
    }

    #[cfg(test)]
    pub(crate) fn inspect(&self) -> (Vec<u64>, Vec<u64>, Vec<u64>) {
        let nodes = |set: &BTreeSet<Peer>| set.iter().map(|peer| peer.node).collect();
        (
            nodes(&self.active),
            nodes(&self.passive),
            nodes(&self.pending),
        )
    }

    fn learn(&mut self, peer: Peer, preferred: &[Option<Peer>], choice: usize) {
        if peer.node == self.local || self.active.contains(&peer) || self.passive.contains(&peer) {
            return;
        }
        if self.passive.len() == self.passive_limit {
            let victim = preferred
                .iter()
                .flatten()
                .find(|candidate| self.passive.contains(candidate))
                .copied()
                .or_else(|| select(&self.passive, choice));
            if let Some(victim) = victim {
                self.passive.remove(&victim);
            }
        }
        self.passive.insert(peer);
    }

    fn promote(&mut self, peer: Peer, choice: usize) {
        self.pending.remove(&peer);
        self.passive.remove(&peer);
        if self.active.contains(&peer) {
            return;
        }
        if self.active.len() == self.active_limit {
            let evicted = select(&self.active, choice).expect("positive active capacity");
            self.active.remove(&evicted);
            self.learn(evicted, &[], choice);
            self.enqueue(evicted, Message::Disconnect);
        }
        self.active.insert(peer);
    }

    pub(crate) fn receive(&mut self, source: Peer, message: Message, choice: usize) -> Reply {
        if source.node == self.local {
            return Reply::Refused;
        }
        match message {
            Message::Join => {
                self.promote(source, choice);
                for peer in self
                    .active
                    .clone()
                    .into_iter()
                    .filter(|peer| *peer != source)
                {
                    self.enqueue(
                        peer,
                        Message::ForwardJoin {
                            joiner: source,
                            hops: ACTIVE_WALK,
                        },
                    );
                }
                Reply::Accepted
            }
            Message::Neighbor { high } => {
                if !high && self.active.len() == self.active_limit && !self.active.contains(&source)
                {
                    return Reply::Refused;
                }
                self.promote(source, choice);
                Reply::Accepted
            }
            Message::ForwardJoin { joiner, hops } => {
                if !self.active.contains(&source) || joiner.node == self.local || joiner == source {
                    return Reply::Refused;
                }
                if hops == PASSIVE_WALK {
                    self.learn(joiner, &[], choice);
                }
                if let Some(next) = (hops > 0)
                    .then(|| self.other_active(source, Some(joiner), choice))
                    .flatten()
                {
                    self.enqueue(
                        next,
                        Message::ForwardJoin {
                            joiner,
                            hops: hops - 1,
                        },
                    );
                } else if !self.active.contains(&joiner) {
                    self.enqueue(joiner, Message::Neighbor { high: false });
                }
                Reply::Seen
            }
            Message::Disconnect => {
                self.pending.remove(&source);
                if self.active.remove(&source) {
                    self.learn(source, &[], choice);
                }
                Reply::Seen
            }
            Message::Shuffle {
                exchange,
                origin,
                hops,
                sample,
            } => {
                if origin.node == self.local || !self.active.contains(&source) {
                    return Reply::Refused;
                }
                if let Some(next) = (hops > 0)
                    .then(|| self.other_active(source, Some(origin), choice))
                    .flatten()
                {
                    self.enqueue(
                        next,
                        Message::Shuffle {
                            exchange,
                            origin,
                            hops: hops - 1,
                            sample,
                        },
                    );
                } else {
                    let reply = self.sample(None, choice);
                    self.enqueue(
                        origin,
                        Message::ShuffleReply {
                            exchange,
                            sample: reply,
                            sent: sample,
                        },
                    );
                    for peer in sample.into_iter().flatten() {
                        self.learn(peer, &reply, choice);
                    }
                }
                Reply::Seen
            }
            Message::ShuffleReply { sample, sent, .. } => {
                for peer in sample.into_iter().flatten() {
                    self.learn(peer, &sent, choice);
                }
                Reply::Seen
            }
        }
    }

    fn other_active(&self, source: Peer, subject: Option<Peer>, choice: usize) -> Option<Peer> {
        let mut choices = self
            .active
            .iter()
            .copied()
            .filter(|peer| *peer != source && Some(*peer) != subject);
        let count = choices.clone().count();
        choices.nth(choice % count.max(1))
    }

    fn sample(&self, origin: Option<Peer>, choice: usize) -> [Option<Peer>; 2] {
        let active = select(&self.active, choice);
        let passive = select(&self.passive, choice);
        match origin {
            Some(origin) => [Some(origin), passive.or(active)],
            None => [active, passive],
        }
    }

    pub(crate) fn maintenance(
        &mut self,
        local: Peer,
        contacts: &[Peer],
        choice: usize,
    ) -> Option<Intent> {
        let (target, message) = if let Some(intent) = self.intents.pop_first() {
            intent
        } else if self.active.len() < self.active_limit
            && let Some(candidate) = select(&self.passive, choice)
        {
            (
                candidate,
                Message::Neighbor {
                    high: self.active.is_empty(),
                },
            )
        } else if self.active.is_empty() {
            let target = contacts.get(choice % contacts.len().max(1)).copied()?;
            (target, Message::Join)
        } else {
            let target = select(&self.active, choice)?;
            (
                target,
                Message::Shuffle {
                    exchange: [0; 16],
                    origin: local,
                    hops: SHUFFLE_WALK,
                    sample: self.sample(Some(local), choice),
                },
            )
        };
        if message.establishes_relationship()
            && (self.active.contains(&target)
                || self.pending.len() >= self.active_limit
                || !self.pending.insert(target))
        {
            return None;
        }
        Some(Intent { target, message })
    }

    pub(crate) fn complete(&mut self, intent: &Intent, reply: Option<Reply>, choice: usize) {
        if intent.message.establishes_relationship()
            && self.pending.remove(&intent.target)
            && reply == Some(Reply::Accepted)
        {
            self.promote(intent.target, choice);
        }
    }
}

impl Message {
    pub(crate) fn subjects(&self) -> impl Iterator<Item = Peer> {
        let mut subjects = [None; 4];
        match self {
            Self::ForwardJoin { joiner, .. } => subjects[0] = Some(*joiner),
            Self::Shuffle { origin, sample, .. } => {
                subjects[0] = Some(*origin);
                subjects[1..3].copy_from_slice(sample);
            }
            Self::ShuffleReply { sample, sent, .. } => {
                subjects[..2].copy_from_slice(sample);
                subjects[2..].copy_from_slice(sent);
            }
            _ => {}
        }
        subjects.into_iter().flatten()
    }

    pub(crate) fn bounded(&self) -> bool {
        match self {
            Self::ForwardJoin { hops, .. } => *hops <= ACTIVE_WALK,
            Self::Shuffle { exchange, hops, .. } => *exchange != [0; 16] && *hops <= SHUFFLE_WALK,
            Self::ShuffleReply { exchange, .. } => *exchange != [0; 16],
            _ => true,
        }
    }

    fn establishes_relationship(&self) -> bool {
        matches!(self, Self::Join | Self::Neighbor { .. })
    }
}

fn select(set: &BTreeSet<Peer>, choice: usize) -> Option<Peer> {
    set.iter().nth(choice % set.len().max(1)).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(node: u8) -> Peer {
        Peer {
            node: u64::from(node),
            generation: 1,
            nonce: [node; 16],
        }
    }

    #[test]
    fn d2c_r1h_shared_go_vectors() {
        #[derive(Deserialize)]
        struct Vector {
            capacity: usize,
            steps: Vec<Step>,
        }
        #[derive(Deserialize)]
        struct Step {
            from: u8,
            kind: String,
            subject: Option<u8>,
            active: Vec<u64>,
            passive: Vec<u64>,
        }
        let vectors: Vec<Vector> = serde_json::from_str(include_str!(
            "../../../../reference/topology/testdata/d2c-r1h.json"
        ))
        .unwrap();
        for vector in vectors {
            let mut view = View::new(1, vector.capacity);
            for step in vector.steps {
                let from = peer(step.from);
                let message = match step.kind.as_str() {
                    "join" => Message::Join,
                    "neighbor_low" => Message::Neighbor { high: false },
                    "disconnect" => Message::Disconnect,
                    "forward_join" => Message::ForwardJoin {
                        joiner: peer(step.subject.unwrap()),
                        hops: 3,
                    },
                    "shuffle_empty" => Message::Shuffle {
                        exchange: [1; 16],
                        origin: from,
                        hops: 0,
                        sample: [None, None],
                    },
                    other => panic!("unrecognized vector step {other}"),
                };
                view.receive(from, message, 0);
                let (active, passive, _) = view.inspect();
                assert_eq!(
                    (active, passive),
                    (step.active, step.passive),
                    "{}",
                    step.kind
                );
            }
        }
    }

    #[test]
    fn d2c_r1h_contention_and_repair_match_go_transitions() {
        let [a, b, c] = [peer(1), peer(2), peer(3)];
        let mut view = View::new(a.node, 1);
        assert_eq!(view.receive(b, Message::Join, 0), Reply::Accepted);
        assert_eq!(
            view.receive(c, Message::Neighbor { high: false }, 0),
            Reply::Refused
        );
        assert_eq!(view.receive(c, Message::Join, 0), Reply::Accepted);
        assert_eq!(view.inspect(), (vec![3], vec![2], vec![]));
        assert_eq!(
            view.maintenance(a, &[b, c], 0),
            Some(Intent {
                target: b,
                message: Message::Disconnect
            })
        );
        assert_eq!(view.receive(c, Message::Disconnect, 0), Reply::Seen);
        let repair = view.maintenance(a, &[b, c], 0).unwrap();
        assert_eq!(
            repair,
            Intent {
                target: c,
                message: Message::Neighbor { high: true }
            }
        );
        assert_eq!(view.inspect(), (vec![], vec![3], vec![3]));
        view.complete(&repair, Some(Reply::Accepted), 0);
        assert_eq!(view.inspect(), (vec![3], vec![], vec![]));
    }

    #[test]
    fn d2c_r1h_forward_join_needs_a_direct_accept_and_shuffle_can_be_empty() {
        let [a, b, c] = [peer(1), peer(2), peer(3)];
        let mut view = View::new(a.node, 2);
        assert_eq!(view.receive(b, Message::Join, 0), Reply::Accepted);
        assert_eq!(
            view.receive(b, Message::ForwardJoin { joiner: c, hops: 3 }, 0),
            Reply::Seen
        );
        assert_eq!(view.inspect(), (vec![2], vec![3], vec![]));
        let repair = view.maintenance(a, &[b, c], 0).unwrap();
        assert_eq!(repair.message, Message::Neighbor { high: false });
        view.complete(&repair, None, 0);
        assert_eq!(view.inspect(), (vec![2], vec![3], vec![]));
        assert_eq!(
            view.receive(
                b,
                Message::Shuffle {
                    exchange: [1; 16],
                    origin: b,
                    hops: 0,
                    sample: [None, None]
                },
                0
            ),
            Reply::Seen
        );
        assert_eq!(view.inspect(), (vec![2], vec![3], vec![]));
        let new_c = Peer {
            generation: 2,
            nonce: [4; 16],
            ..c
        };
        view.retain(&[a, b, new_c]);
        assert_eq!(view.inspect(), (vec![2], vec![], vec![]));
    }
}
