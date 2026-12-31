//! Pure R4 replay-classification spike.
//!
//! This is not the canonical runtime and does no I/O, storage, networking,
//! cryptography, or async work. It exercises the prospective semantic-kernel
//! transition shape directly against accepted R3B/R3C semantics.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeIdentity(pub String);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct NodeIncarnation(pub String);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StreamId {
    pub node: NodeIdentity,
    pub incarnation: NodeIncarnation,
    pub namespace: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Revision(pub u64);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SemanticFingerprint(pub String);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Publication {
    pub stream: StreamId,
    pub revision: Revision,
    pub fingerprint: SemanticFingerprint,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayClassification {
    NewCurrent,
    ExactReplay,
    Stale,
    Conflict,
    RejectedSuperseded,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RetentionSummary {
    high_water: BTreeMap<StreamId, Revision>,
    fingerprints: BTreeMap<(StreamId, Revision), SemanticFingerprint>,
    conflicts: BTreeSet<(StreamId, Revision)>,
    superseded: BTreeSet<StreamId>,
}

impl RetentionSummary {
    pub fn supersede(&mut self, stream: StreamId) {
        self.superseded.insert(stream);
    }

    /// Explicit pure semantic transition. Endpoint/contact is deliberately
    /// absent: it cannot affect publication identity or classification.
    pub fn classify_and_apply(&mut self, publication: Publication) -> ReplayClassification {
        let key = (publication.stream.clone(), publication.revision);
        if self.superseded.contains(&publication.stream) {
            return ReplayClassification::RejectedSuperseded;
        }
        if self.conflicts.contains(&key) {
            return ReplayClassification::Conflict;
        }
        if let Some(prior) = self.fingerprints.get(&key) {
            if prior == &publication.fingerprint {
                return ReplayClassification::ExactReplay;
            }
            self.conflicts.insert(key);
            return ReplayClassification::Conflict;
        }
        if publication.revision
            <= self
                .high_water
                .get(&publication.stream)
                .copied()
                .unwrap_or(Revision(0))
        {
            return ReplayClassification::Stale;
        }
        self.high_water
            .insert(publication.stream.clone(), publication.revision);
        self.fingerprints.insert(key, publication.fingerprint);
        ReplayClassification::NewCurrent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream() -> StreamId {
        StreamId {
            node: NodeIdentity("node".into()),
            incarnation: NodeIncarnation("i1".into()),
            namespace: "n".into(),
        }
    }
    fn publication(revision: u64, fingerprint: &str) -> Publication {
        Publication {
            stream: stream(),
            revision: Revision(revision),
            fingerprint: SemanticFingerprint(fingerprint.into()),
        }
    }

    #[test]
    fn accepted_r3b_r3c_replay_cases() {
        let mut summary = RetentionSummary::default();
        assert_eq!(
            summary.classify_and_apply(publication(10, "a")),
            ReplayClassification::NewCurrent
        );
        assert_eq!(
            summary.classify_and_apply(publication(10, "a")),
            ReplayClassification::ExactReplay
        );
        assert_eq!(
            summary.classify_and_apply(publication(7, "old")),
            ReplayClassification::Stale
        );
        assert_eq!(
            summary.classify_and_apply(publication(10, "b")),
            ReplayClassification::Conflict
        );
        assert_eq!(
            summary.classify_and_apply(publication(10, "a")),
            ReplayClassification::Conflict
        );
    }

    #[test]
    fn supersession_is_endpoint_independent() {
        let mut summary = RetentionSummary::default();
        summary.supersede(stream());
        assert_eq!(
            summary.classify_and_apply(publication(99, "new")),
            ReplayClassification::RejectedSuperseded
        );
    }

    #[test]
    fn stale_never_becomes_new_current() {
        for old in 0..10 {
            let mut summary = RetentionSummary::default();
            assert_eq!(
                summary.classify_and_apply(publication(10, "head")),
                ReplayClassification::NewCurrent
            );
            assert_ne!(
                summary.classify_and_apply(publication(old, "other")),
                ReplayClassification::NewCurrent
            );
        }
    }
}
