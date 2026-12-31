//! Evidence local to one process clock. A helper result remains attributed.

use super::reconciliation::{Qualification, Record as ExportRecord};
use super::{Group, ObservationSequence, PROFILE, topology::Peer};
use openraft::LogId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use tokio::time::{Duration, Instant};

pub(crate) const DIRECT: Duration = Duration::from_millis(100);
pub(crate) const ROUND: Duration = Duration::from_millis(250);
const LIVE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Reason {
    Direct,
    ConnectionRefused,
    Route,
    Timeout,
    Tls,
    Shutdown,
    LocalCapacity,
    LocalSchedule,
    Unknown,
}

impl Reason {
    pub(super) fn remote_miss(self) -> bool {
        self.healthy_miss()
    }

    pub(super) fn communication_failure(self) -> bool {
        self.healthy_miss() || self == Self::Tls
    }

    fn healthy_miss(self) -> bool {
        matches!(self, Self::ConnectionRefused | Self::Route | Self::Timeout)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Attributed {
    pub(crate) helper: Peer,
    pub(crate) basis: LogId<u64>,
    pub(crate) sequence: u64,
    pub(crate) reason: Reason,
}

#[derive(Clone, Copy)]
pub(crate) struct Sample {
    pub(crate) direct: Reason,
    pub(crate) via: Option<Attributed>,
    pub(crate) helper_unavailable: bool,
    pub(crate) issued: Instant,
}

#[derive(Clone, Copy)]
struct Record {
    group: Group,
    profile: u32,
    observer: Peer,
    subject: Peer,
    basis: LogId<u64>,
    sequence: ObservationSequence,
    sample: Sample,
    sampled: Instant,
    last_qualifying: Option<Instant>,
    misses: u8,
    export: Option<ExportRecord>,
}

#[cfg(test)]
pub(crate) type ObservationSample = (u64, Reason, Option<(u64, Reason)>, bool, bool);

#[derive(Default)]
pub(crate) struct Observations {
    records: BTreeMap<Peer, Record>,
}

impl Observations {
    pub(super) fn retain(&mut self, group: Group, local: Peer, peers: &[Peer]) {
        self.records.retain(|subject, record| {
            record.group == group
                && record.profile == PROFILE
                && record.observer == local
                && peers.contains(subject)
        });
        for record in self.records.values_mut() {
            if record
                .sample
                .via
                .is_some_and(|via| !peers.contains(&via.helper))
            {
                record.sample.via = None;
                record.sample.helper_unavailable = true;
                record.last_qualifying = None;
                record.misses = 0;
                record.export = None;
            }
        }
    }

    pub(super) fn record(
        &mut self,
        origin: (Group, Peer),
        subject: Peer,
        basis: LogId<u64>,
        sample: Sample,
        now: Instant,
    ) -> Option<(u64, bool)> {
        let old = self.records.get(&subject);
        let sequence = match old {
            Some(record) if sample.issued > record.sample.issued => record.sequence.next()?,
            Some(_) => return None,
            None => ObservationSequence(NonZeroU64::MIN),
        };
        let success = sample.direct == Reason::Direct
            || sample.via.is_some_and(|via| via.reason == Reason::Direct);
        let miss = !sample.helper_unavailable
            && sample.direct.healthy_miss()
            && sample.via.is_none_or(|via| via.reason.healthy_miss());
        let prior = old.filter(|record| {
            record
                .last_qualifying
                .is_some_and(|at| now.duration_since(at) < LIVE)
        });
        let misses = if success {
            0
        } else if miss {
            prior.map_or(1, |record| record.misses.saturating_add(1).min(2))
        } else {
            prior.map_or(0, |record| record.misses)
        };
        let last_qualifying = if success || miss {
            Some(now)
        } else {
            prior.and_then(|record| record.last_qualifying)
        };
        self.records.insert(
            subject,
            Record {
                group: origin.0,
                profile: PROFILE,
                observer: origin.1,
                subject,
                basis,
                sequence,
                sample,
                sampled: now,
                last_qualifying,
                misses,
                export: Some(ExportRecord {
                    origin: origin.1,
                    subject,
                    basis,
                    sequence: sequence.0.get(),
                    direct: sample.direct,
                    via: sample.via,
                    helper_unavailable: sample.helper_unavailable,
                    qualification: if success {
                        Qualification::Contact
                    } else if miss {
                        Qualification::Miss
                    } else {
                        Qualification::Unknown
                    },
                    qualifying_misses: misses,
                }),
            },
        );
        Some((sequence.0.get(), miss && misses == 2))
    }

    pub(super) fn suspects(&self, subject: Peer, now: Instant) -> bool {
        self.records.get(&subject).is_some_and(|record| {
            record.misses >= 2
                && record
                    .last_qualifying
                    .is_some_and(|at| now.duration_since(at) < LIVE)
        })
    }

    pub(super) fn export(&self, subject: Peer) -> Option<ExportRecord> {
        self.records.get(&subject)?.export
    }

    #[cfg(test)]
    pub(crate) fn inspect(&self, now: Instant) -> Vec<ObservationSample> {
        self.records
            .values()
            .map(|record| {
                (
                    record.subject.node,
                    record.sample.direct,
                    record.sample.via.map(|via| (via.helper.node, via.reason)),
                    self.suspects(record.subject, now),
                    now.duration_since(record.sampled) < LIVE,
                )
            })
            .collect()
    }

    pub(crate) fn attributed(&self, subject: Peer, now: Instant) -> Option<Attributed> {
        let record = self.records.get(&subject)?;
        (record.subject == subject
            && now.duration_since(record.sampled) < LIVE
            && record.sample.via.is_none())
        .then_some(Attributed {
            helper: record.observer,
            basis: record.basis,
            sequence: record.sequence.0.get(),
            reason: record.sample.direct,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d2c_observer_local_pressure_attribution_expiry_and_supersession() {
        let peer = |node| Peer {
            node,
            generation: 1,
            nonce: [node as u8; 16],
        };
        let [a, b, c] = [peer(1), peer(2), peer(3)];
        let start = Instant::now();
        let basis = LogId::new(openraft::LeaderId::new(1, 1), 4);
        let mut observations = Observations::default();
        for (elapsed, reason, helper_unavailable, suspect) in [
            (0, Reason::ConnectionRefused, false, false),
            (1, Reason::LocalCapacity, false, false),
            (2, Reason::Timeout, true, false),
            (3, Reason::Timeout, false, true),
        ] {
            let now = start + Duration::from_secs(elapsed);
            let (_, repaired) = observations
                .record(
                    (Group([1; 32]), a),
                    b,
                    basis,
                    Sample {
                        direct: reason,
                        via: None,
                        helper_unavailable,
                        issued: now,
                    },
                    now,
                )
                .unwrap();
            assert_eq!(repaired, suspect);
        }
        let via = Attributed {
            helper: c,
            basis,
            sequence: 7,
            reason: Reason::Direct,
        };
        let recovered = start + Duration::from_secs(4);
        observations
            .record(
                (Group([1; 32]), a),
                b,
                basis,
                Sample {
                    direct: Reason::Timeout,
                    via: Some(via),
                    helper_unavailable: false,
                    issued: recovered,
                },
                recovered,
            )
            .unwrap();
        assert_eq!(
            observations.inspect(recovered),
            vec![(2, Reason::Timeout, Some((3, Reason::Direct)), false, true)]
        );
        assert!(observations.attributed(b, recovered).is_none());
        assert!(!observations.inspect(recovered + LIVE)[0].4);
        let new_b = Peer {
            generation: 2,
            nonce: [4; 16],
            ..b
        };
        observations.retain(Group([1; 32]), a, &[new_b, c]);
        assert!(observations.inspect(recovered).is_empty());
    }
}

#[cfg(test)]
mod oracle {
    use super::*;

    // Enumerate a small product of observed event histories. The reference
    // counts positive and negative witnesses since the most recent recovery.
    #[test]
    fn d2c_observation_oracle_checks_overlapping_contexts() {
        let start = Instant::now();
        let group = Group([1; 32]);
        let peer = |node| Peer {
            node,
            generation: 1,
            nonce: [node as u8; 16],
        };
        let [a, b, helper] = [peer(1), peer(2), peer(3)];
        let basis = LogId::new(openraft::LeaderId::new(1, 1), 4);
        for mut vector in 0..5usize.pow(4) {
            let mut observed = Observations::default();
            let mut evidence = Vec::new();
            for step in 0..4 {
                let (direct, via, helper_unavailable, outcome) = match vector % 5 {
                    0 => (Reason::Direct, None, false, 1),
                    1 => (
                        Reason::Timeout,
                        Some(Attributed {
                            helper,
                            basis,
                            sequence: 1,
                            reason: Reason::Direct,
                        }),
                        false,
                        1,
                    ),
                    2 => (Reason::ConnectionRefused, None, false, -1),
                    3 => (Reason::LocalSchedule, None, false, 0),
                    _ => (Reason::Timeout, None, true, 0),
                };
                vector /= 5;
                let now = start + Duration::from_millis(step * 10);
                evidence.push(outcome);
                observed
                    .record(
                        (group, a),
                        b,
                        basis,
                        Sample {
                            direct,
                            via,
                            helper_unavailable,
                            issued: now,
                        },
                        now,
                    )
                    .unwrap();
                let expected = evidence
                    .iter()
                    .rev()
                    .take_while(|&&item| item != 1)
                    .filter(|&&item| item == -1)
                    .count()
                    >= 2;
                let view = observed.inspect(now);
                assert_eq!(
                    view[0],
                    (
                        2,
                        direct,
                        via.map(|other| (3, other.reason)),
                        expected,
                        true
                    )
                );
                assert!(!observed.inspect(now + Duration::from_secs(5))[0].4);
                if step != 0 {
                    assert!(
                        observed
                            .record(
                                (group, a),
                                b,
                                basis,
                                Sample {
                                    direct: Reason::Direct,
                                    via: None,
                                    helper_unavailable: false,
                                    issued: start
                                },
                                now
                            )
                            .is_none()
                    );
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn unknown_preserves_only_still_valid_miss_evidence() {
    let peer = |node| Peer {
        node,
        generation: 1,
        nonce: [node as u8; 16],
    };
    let (a, b, helper) = (peer(1), peer(2), peer(3));
    let group = Group([1; 32]);
    let at = LogId::new(openraft::LeaderId::new(1, 1), 4);
    let start = Instant::now();
    for vector in [
        vec![(0, 'm', false), (1, 'u', false), (2, 'm', true)],
        vec![
            (0, 'm', false),
            (1, 'u', false),
            (2, 's', false),
            (3, 'm', false),
        ],
        vec![(0, 'm', false), (4, 'u', false), (5, 'm', false)],
        vec![
            (0, 'm', false),
            (1, 'm', true),
            (4, 'u', true),
            (5, 'u', true),
            (6, 'u', false),
        ],
        vec![
            (0, 'm', false),
            (1, 'm', true),
            (2, 'h', true),
            (3, 'v', false),
            (4, 'm', false),
        ],
    ] {
        let mut state = Observations::default();
        for (elapsed, event, suspect) in vector {
            let now = start + Duration::from_secs(elapsed);
            let direct = match event {
                'u' => Reason::LocalSchedule,
                's' => Reason::Direct,
                _ => Reason::Timeout,
            };
            let via = (event == 'v').then_some(Attributed {
                helper,
                basis: at,
                sequence: 7,
                reason: Reason::Direct,
            });
            assert!(
                state
                    .record(
                        (group, a),
                        b,
                        at,
                        Sample {
                            direct,
                            via,
                            helper_unavailable: event == 'h',
                            issued: now
                        },
                        now
                    )
                    .is_some()
            );
            assert_eq!(state.suspects(b, now), suspect, "{event} at {elapsed}s");
        }
        let replacement = Peer {
            generation: 2,
            nonce: [9; 16],
            ..b
        };
        state.retain(group, a, &[replacement, helper]);
        assert!(state.inspect(start + Duration::from_secs(8)).is_empty());
    }
}
