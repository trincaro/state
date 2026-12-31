use super::*;
use witness::fixture;

fn peer(name: &str, id: u64) -> PeerBinding {
    PeerBinding {
        stable: StablePeerId::parse(name).unwrap(),
        node: RaftNodeId(NonZeroU64::new(id).unwrap()),
    }
}

fn table() -> Admissions {
    Admissions::new(
        Registry::new(
            Group([0xa7; 32]),
            [peer("a", 1), peer("b", 2), peer("c", 3)],
        )
        .unwrap(),
    )
}

fn offer(name: &str, id: u64, nonce: u8, expected: u64) -> AdmissionOffer {
    Startup(NodeIncarnation {
        group: Group([0xa7; 32]),
        peer: peer(name, id),
        nonce: BootNonce128::checked([nonce; 16]).unwrap(),
    })
    .bind(ExpectedGeneration(expected))
}

fn approve(offer: AdmissionOffer, origin: AdmissionOrigin, policy: u64) -> witness::Approved {
    let a = peer("a", 1);
    let witness = match origin {
        AdmissionOrigin::Local => fixture::local(offer),
        AdmissionOrigin::Remote => fixture::remote(offer, a.clone()),
    };
    fixture::operator(Group([0xa7; 32]), a, policy)
        .approve(witness)
        .unwrap()
}

fn log(index: u64) -> AppliedPosition {
    AppliedPosition {
        term: index / 4 + 1,
        leader: if index < 4 { 1 } else { 2 },
        index,
    }
}

#[test]
fn canonical_remote_and_local_vectors() {
    // The field boundaries and individual bytes were written from the contract.
    let prefix = concat!(
        "7472696e6361726f2d64322d61646d697373696f6e2d763100",
        "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7",
        "00000001",
    );
    let fields = [
        ("01610000000000000001", "01", AdmissionOrigin::Local, "a", 1),
        (
            "01620000000000000002",
            "02",
            AdmissionOrigin::Remote,
            "b",
            2,
        ),
    ];
    for (candidate, tag, origin, name, id) in fields {
        let hex = format!(
            "{prefix}{candidate}000000000000000303030303030303030303030303030303{tag}016100000000000000010000000000000005"
        );
        let bytes: Vec<_> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let approval = approve(offer(name, id, 3, 3), origin, 5);
        assert_eq!(approval.binding().encode(), bytes);
        assert_eq!(
            AdmissionBindingV1::decode(&bytes).unwrap(),
            *approval.binding()
        );
        for n in 0..bytes.len() {
            assert!(AdmissionBindingV1::decode(&bytes[..n]).is_none());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(AdmissionBindingV1::decode(&trailing).is_none());
        let mut wrong_profile = bytes.clone();
        wrong_profile[DOMAIN.len() + 35] = 2;
        assert!(AdmissionBindingV1::decode(&wrong_profile).is_none());
        let mut upper = bytes.clone();
        upper[DOMAIN.len() + 37] = b'A';
        assert!(AdmissionBindingV1::decode(&upper).is_none());
    }
}

// Independent event ledger. The oracle keeps history for the test but the
// runtime domain's reconciliation receives only the current row and an
// optional exact external witness.
#[derive(Default)]
struct Oracle(Vec<(u64, u8, u64, u64)>);

#[derive(Debug, Eq, PartialEq)]
enum Outcome {
    Applied(u64),
    Replay(u64),
    Conflict,
    Stale,
    Ahead,
    NonceReuse,
}

impl Oracle {
    fn submit(&mut self, expected: u64, nonce: u8, policy: u64, index: u64) -> Outcome {
        let count = self.0.len() as u64;
        if expected > count {
            return Outcome::Ahead;
        }
        if expected == count {
            if self.0.last().is_some_and(|row| row.1 == nonce) {
                return Outcome::NonceReuse;
            }
            self.0.push((count + 1, nonce, policy, index));
            return Outcome::Applied(index);
        }
        if expected + 1 != count {
            return Outcome::Stale;
        }
        let (_, accepted, context, position) = self.0[count as usize - 1];
        if nonce == accepted && policy == context {
            Outcome::Replay(position)
        } else {
            Outcome::Conflict
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Read {
    Current(u64),
    Historical(u64),
    NotYet(u64),
    Unknown,
    Unavailable,
    Conflict,
    Ahead,
}

impl Oracle {
    fn read(
        &self,
        expected: u64,
        nonce: u8,
        policy: u64,
        boundary: Option<u64>,
        proof: Option<u64>,
    ) -> Read {
        let Some(boundary) = boundary else {
            return Read::Unavailable;
        };
        let visible: Vec<_> = self.0.iter().filter(|row| row.3 <= boundary).collect();
        let wanted = expected + 1;
        if visible.len() as u64 == expected {
            return Read::NotYet(boundary);
        }
        match visible.iter().find(|row| row.0 == wanted) {
            Some(row) if visible.len() as u64 == wanted => {
                if (row.1, row.2) == (nonce, policy) {
                    Read::Current(row.3)
                } else {
                    Read::Conflict
                }
            }
            Some(row) if proof == Some(row.3) && (row.1, row.2) == (nonce, policy) => {
                Read::Historical(row.3)
            }
            Some(_) => Read::Unknown,
            None => Read::Ahead,
        }
    }
}

fn observed_read(result: Reconciliation<'_>) -> Read {
    match result {
        Reconciliation::ExactCurrent(row) => Read::Current(row.applied.index),
        Reconciliation::ExactHistorical(at) => Read::Historical(at.index),
        Reconciliation::NonCommitThrough(at) => Read::NotYet(at.index),
        Reconciliation::SupersededUnknown => Read::Unknown,
        Reconciliation::Unavailable => Read::Unavailable,
        Reconciliation::Refused(Refusal::Conflict) => Read::Conflict,
        Reconciliation::Refused(Refusal::Ahead) => Read::Ahead,
        other => panic!("unexpected reconciliation: {other:?}"),
    }
}

fn observed(result: SupersessionResult<'_>) -> Outcome {
    match result {
        SupersessionResult::Advanced(row) => Outcome::Applied(row.applied.index),
        SupersessionResult::ExactRetry(row) => Outcome::Replay(row.applied.index),
        SupersessionResult::Refused(Refusal::Stale) => Outcome::Stale,
        SupersessionResult::Refused(Refusal::Ahead) => Outcome::Ahead,
        SupersessionResult::Refused(Refusal::Conflict) => Outcome::Conflict,
        SupersessionResult::Refused(Refusal::NonceReuse) => Outcome::NonceReuse,
        other => panic!("unexpected admission: {other:?}"),
    }
}

#[test]
fn independent_race_orders_and_changed_bindings() {
    let alphabet = [
        (0, 1, 1),
        (0, 2, 1),
        (0, 1, 2),
        (1, 3, 1),
        (2, 4, 1),
        (1, 1, 1),
    ];
    for a in alphabet {
        for b in alphabet {
            for c in alphabet {
                for d in alphabet {
                    let mut oracle = Oracle::default();
                    let mut domain = table();
                    for (n, (expected, nonce, policy)) in [a, b, c, d].into_iter().enumerate() {
                        let approval = approve(
                            offer("b", 2, nonce, expected),
                            AdmissionOrigin::Remote,
                            policy,
                        );
                        let index = n as u64 + 1;
                        assert_eq!(
                            observed(domain.apply(&approval, log(index))),
                            oracle.submit(expected, nonce, policy, index)
                        );
                        for (generation, attempt, revision) in alphabet {
                            let query = approve(
                                offer("b", 2, attempt, generation),
                                AdmissionOrigin::Remote,
                                revision,
                            );
                            assert_eq!(
                                observed_read(domain.reconcile(
                                    query.binding(),
                                    Some(&ReadBoundary(log(index))),
                                    None
                                )),
                                oracle.read(generation, attempt, revision, Some(index), None),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn approval_loss_and_replacement_preserve_unknown_until_exact_evidence() {
    let mut domain = table();
    let approval = approve(offer("a", 1, 1, 0), AdmissionOrigin::Local, 1);
    let binding = approval.binding();
    assert!(matches!(
        domain.reconcile(binding, None, None),
        Reconciliation::Unavailable
    ));
    assert_eq!(
        domain.reconcile(binding, Some(&ReadBoundary(log(1))), None),
        Reconciliation::NonCommitThrough(log(1))
    );
    assert_eq!(
        observed(domain.apply(&approval, log(2))),
        Outcome::Applied(2)
    );
    let competing = approve(offer("a", 1, 2, 0), AdmissionOrigin::Local, 1);
    assert_eq!(
        observed(domain.apply(&competing, log(3))),
        Outcome::Conflict
    );
    let other_group = fixture::operator(Group([0xc3; 32]), peer("b", 2), 2);
    assert!(approval.replay(&other_group).is_none());
    let replacement_operator = fixture::operator(Group([0xa7; 32]), peer("b", 2), 2);
    assert_eq!(
        observed(domain.apply(approval.replay(&replacement_operator).unwrap(), log(4))),
        Outcome::Replay(2)
    );
    assert!(
        matches!(domain.reconcile(binding,Some(&ReadBoundary(log(4))),None),Reconciliation::ExactCurrent(row) if row.applied == log(2))
    );
    let next_offer = fixture::remote(offer("a", 1, 3, 1), peer("b", 2));
    let next = replacement_operator.approve(next_offer).unwrap();
    assert_eq!(observed(domain.apply(&next, log(5))), Outcome::Applied(5));
    assert_eq!(
        domain.reconcile(binding, Some(&ReadBoundary(log(6))), None),
        Reconciliation::SupersededUnknown
    );
    let proof = AppliedWitness {
        binding: binding.clone(),
        position: log(2),
    };
    assert_eq!(
        domain.reconcile(binding, Some(&ReadBoundary(log(6))), Some(&proof)),
        Reconciliation::ExactHistorical(log(2))
    );
    assert_eq!(
        domain.reconcile(
            competing.binding(),
            Some(&ReadBoundary(log(6))),
            Some(&proof)
        ),
        Reconciliation::SupersededUnknown
    );
    assert_eq!(observed(domain.apply(&approval, log(7))), Outcome::Stale);
}

#[test]
fn witness_identity_and_registry_reject_substitution() {
    let mut domain = table();
    let a = fixture::operator(Group([0xa7; 32]), peer("a", 1), 1);
    assert!(a.approve(fixture::local(offer("b", 2, 1, 0))).is_none());
    assert!(
        a.approve(fixture::remote(offer("b", 2, 1, 0), peer("c", 3)))
            .is_none()
    );
    let outsider = a
        .approve(fixture::remote(offer("d", 4, 1, 0), peer("a", 1)))
        .unwrap();
    assert_eq!(
        domain.apply(&outsider, log(1)),
        SupersessionResult::Refused(Refusal::InvalidBinding)
    );
    let overflow = approve(offer("a", 1, 1, u64::MAX), AdmissionOrigin::Local, 1);
    assert_eq!(
        domain.apply(&overflow, log(1)),
        SupersessionResult::Refused(Refusal::Exhausted)
    );
    assert!(BootNonce128::checked([0; 16]).is_none());
    #[derive(Debug)]
    struct EntropyFailure;
    impl rustls::crypto::SecureRandom for EntropyFailure {
        fn fill(&self, _: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
            Err(rustls::crypto::GetRandomFailed)
        }
    }
    assert!(BootNonce128::from_csprng(&EntropyFailure).is_err());
    let random = rustls::crypto::ring::default_provider().secure_random;
    assert!(BootNonce128::from_csprng(random).is_ok());
    assert!(ObservationSequence(NonZeroU64::MAX).next().is_none());
}

#[test]
fn rejoin_and_observation_are_incarnation_relative() {
    let mut domain = table();
    let a = approve(offer("a", 1, 1, 0), AdmissionOrigin::Local, 1);
    let b = approve(offer("b", 2, 2, 0), AdmissionOrigin::Remote, 1);
    let SupersessionResult::Advanced(a) = domain.apply(&a, log(1)) else {
        panic!()
    };
    let a = a.incarnation.clone();
    let SupersessionResult::Advanced(b) = domain.apply(&b, log(2)) else {
        panic!()
    };
    let b = b.incarnation.clone();
    let mut context = RejoinContext {
        running: b.clone(),
        applied: log(2),
        validated_image: true,
        exclusive_owner: true,
        quarantined: false,
    };
    let restored = RejoinContext {
        running: AdmittedIncarnation {
            incarnation: offer("b", 2, 8, 1).incarnation,
            generation: b.generation,
        },
        ..context.clone()
    };
    assert!(!domain.can_rejoin(&restored));
    assert!(domain.can_rejoin(&context));
    context.applied = AppliedPosition {
        leader: 3,
        ..log(2)
    };
    assert!(!domain.can_rejoin(&context));
    context.applied = log(3);
    context.quarantined = true;
    assert!(!domain.can_rejoin(&context));
    context.quarantined = false;
    let report = PeerObservation {
        observer: ObserverContext(a),
        subject: SubjectContext(b),
        sequence: ObservationSequence(NonZeroU64::MIN),
        basis: log(3),
    };
    assert!(domain.accepts_observation(&report, None));
    assert!(!domain.accepts_observation(&report, Some(&report)));
    assert_eq!(report.sequence.next().unwrap().0.get(), 2);
    let next = approve(offer("b", 2, 9, 1), AdmissionOrigin::Remote, 1);
    assert_eq!(observed(domain.apply(&next, log(4))), Outcome::Applied(4));
    assert!(!domain.accepts_observation(&report, None));
    assert!(!domain.can_rejoin(&context));
}
