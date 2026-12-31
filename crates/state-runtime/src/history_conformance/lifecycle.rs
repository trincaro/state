//! Independent D1f0 executable reference. Never calls replicated runtime code.
use std::collections::{BTreeMap, BTreeSet};

mod histories;
pub(crate) mod live;
#[path = "lifecycle/tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    domain: u8,
    generation: u64,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
struct LogId {
    index: u64,
    term: u64,
    leader: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Guard {
    None,
    Authority { holder: u8, epoch: u64 },
    Fence(u64),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Binding {
    Effect {
        guard: Guard,
        expected: Option<i64>,
        delta: i64,
    },
    Transfer {
        epoch: u64,
        fence: u64,
        context: u8,
        evidence: u8,
        recommended: u8,
    },
}

impl Binding {
    fn kind(&self) -> u8 {
        match self {
            Self::Effect { .. } => 0,
            Self::Transfer { .. } => 1,
        }
    }
}

const ISSUE: u16 = 1;
const EFFECT: u16 = 2;
const TRANSFER: u16 = 4;
const DISCLOSE_EFFECT: u16 = 8;
const DISCLOSE_TRANSFER: u16 = 16;
const STATUS: u16 = 32;
const ACK: u16 = 64;
const SEAL: u16 = 128;
const RETIRE: u16 = 256;
const ADVANCE: u16 = 512;
const DISCLOSE_BOTH: u16 = DISCLOSE_EFFECT | DISCLOSE_TRANSFER;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Scope {
    domain: u8,
    group: u8,
    namespace: u8,
    resource: u8,
    producer: u8,
    grant: u8,
    version: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Caller {
    // Abstract output of authentication and grant selection, never wire claims.
    verified: Option<u8>,
    scope: Scope,
    permissions: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Config {
    scope: Scope,
    grants: u16,
    window: u64,
    capacity: usize,
    max_sequence: u64,
    max_generation: u64,
    max_receipts: u64,
    context: u8,
    evidence: u8,
    eligible: u8,
}

impl Config {
    fn allows(&self, caller: Caller, bits: u16) -> bool {
        caller.scope == self.scope
            && caller.verified == Some(self.scope.producer)
            && caller.permissions & !self.grants == 0
            && caller.permissions & bits == bits
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReceiptRef {
    key: Key,
    success: u64,
    applied: LogId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Receipt {
    reference: ReceiptRef,
    binding: Binding,
    owner: u8,
    value: i64,
    holder: u8,
    epoch: u64,
    fence: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Pair {
    receipt: Receipt,
    acknowledged: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Image {
    config: Config,
    generation: u64,
    sealed: u64,
    retired: u64,
    lifetime: u64,
    retired_successes: u64,
    holder: u8,
    epoch: u64,
    fence: u64,
    value: i64,
    applied: LogId,
    last_change: Option<LogId>,
    live: BTreeMap<Key, Pair>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Mutation {
    Submit(Key, Binding),
    Seal(u64, u64),
    Acknowledge(ReceiptRef, Binding),
    Retire(u64, u64),
    Advance(u64),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Read {
    Reconcile(Key, Binding),
    Status,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Outcome {
    Denied,
    Invalid,
    Unavailable,
    Opaque,
    Committed(Receipt),
    Historical(Receipt),
    Conflict,
    OpenAbsent,
    SealedUnapplied,
    Retired,
    ClosedGeneration,
    OutsideWindow,
    RejectedGuard,
    Capacity,
    Exhausted,
    Acknowledged,
    Status {
        generation: u64,
        sealed: u64,
        retired: u64,
    },
}

#[derive(Clone, Copy)]
enum EnvelopeError {
    Denied,
    Invalid,
}

impl From<EnvelopeError> for Outcome {
    fn from(error: EnvelopeError) -> Self {
        match error {
            EnvelopeError::Denied => Self::Denied,
            EnvelopeError::Invalid => Self::Invalid,
        }
    }
}

impl Image {
    fn initial(config: Config) -> Self {
        Self {
            config,
            generation: 1,
            sealed: 0,
            retired: 0,
            lifetime: 0,
            retired_successes: 0,
            holder: 0,
            epoch: 0,
            fence: 0,
            value: 0,
            applied: LogId::default(),
            last_change: None,
            live: BTreeMap::new(),
        }
    }

    fn max_open(&self) -> u64 {
        self.retired
            .saturating_add(self.config.window)
            .min(self.config.max_sequence)
    }

    fn valid_key(&self, key: Key) -> bool {
        key.domain == self.config.scope.domain
            && (1..=self.config.max_generation).contains(&key.generation)
            && (1..=self.config.max_sequence).contains(&key.sequence)
    }

    fn status(&self) -> Outcome {
        Outcome::Status {
            generation: self.generation,
            sealed: self.sealed,
            retired: self.retired,
        }
    }

    fn absent(&self, key: Key) -> Outcome {
        if key.generation < self.generation {
            Outcome::ClosedGeneration
        } else if key.generation > self.generation {
            Outcome::Invalid
        } else if key.sequence <= self.retired {
            Outcome::Retired
        } else if key.sequence <= self.sealed {
            Outcome::SealedUnapplied
        } else if key.sequence > self.max_open() {
            Outcome::OutsideWindow
        } else {
            Outcome::OpenAbsent
        }
    }

    fn disclose(&self, actor: Caller, result: Outcome) -> Outcome {
        let exact = match &result {
            Outcome::Committed(r) | Outcome::Historical(r) => {
                actor.verified == Some(r.owner)
                    && self
                        .config
                        .allows(actor, DISCLOSE_EFFECT << r.binding.kind())
            }
            _ => self.config.allows(actor, DISCLOSE_BOTH),
        };
        if exact { result } else { Outcome::Opaque }
    }

    fn read(&self, actor: Caller, query: &Read, barrier: bool) -> Outcome {
        let permission = match query {
            Read::Reconcile(_, b) => DISCLOSE_EFFECT << b.kind(),
            Read::Status => STATUS,
        };
        if !self.config.allows(actor, permission) {
            return Outcome::Denied;
        }
        if let Read::Reconcile(key, _) = query
            && !self.valid_key(*key)
        {
            return Outcome::Invalid;
        }
        // The adapter must supply independent evidence for a successful barrier.
        if !barrier {
            return Outcome::Unavailable;
        }
        match query {
            Read::Status => self.status(),
            Read::Reconcile(key, binding) => self.lookup(actor, *key, binding),
        }
    }

    fn lookup(&self, actor: Caller, key: Key, binding: &Binding) -> Outcome {
        let raw = match self.live.get(&key) {
            Some(pair) if actor.verified != Some(pair.receipt.owner) => return Outcome::Opaque,
            Some(pair) if pair.receipt.binding == *binding => {
                Outcome::Historical(pair.receipt.clone())
            }
            Some(_) => Outcome::Conflict,
            None => self.absent(key),
        };
        self.disclose(actor, raw)
    }

    fn check_envelope(&self, actor: Caller, command: &Mutation) -> Result<(), EnvelopeError> {
        let permission = match command {
            Mutation::Submit(_, binding) => {
                ISSUE
                    | if binding.kind() == 0 {
                        EFFECT
                    } else {
                        TRANSFER
                    }
            }
            Mutation::Acknowledge(_, binding) => ACK | (DISCLOSE_EFFECT << binding.kind()),
            Mutation::Seal(..) => SEAL,
            Mutation::Retire(..) => RETIRE,
            Mutation::Advance(..) => ADVANCE,
        };
        if !self.config.allows(actor, permission) {
            return Err(EnvelopeError::Denied);
        }
        let framed = match command {
            Mutation::Submit(key, _) => self.valid_key(*key),
            Mutation::Acknowledge(reference, _) => self.valid_key(reference.key),
            Mutation::Seal(g, t) | Mutation::Retire(g, t) => {
                (1..=self.config.max_generation).contains(g)
                    && (1..=self.config.max_sequence).contains(t)
            }
            Mutation::Advance(g) => (1..=self.config.max_generation).contains(g),
        };
        if !framed {
            return Err(EnvelopeError::Invalid);
        }
        Ok(())
    }

    /// The caller supplies the full identity of a newly ordered entry. Transport
    /// unknowns are modeled outside this pure transition.
    fn apply(&mut self, actor: Caller, command: &Mutation, log: LogId) -> Option<Outcome> {
        if self.check_envelope(actor, command).is_err() {
            return None;
        }
        if log.index <= self.applied.index || log.term < self.applied.term {
            return None;
        }
        self.applied = log;
        match command {
            Mutation::Submit(key, binding) => {
                if self.live.contains_key(key) {
                    return Some(self.lookup(actor, *key, binding));
                }
                let space = self.absent(*key);
                let result = if space == Outcome::OpenAbsent {
                    self.submit(*key, binding, log)
                } else {
                    space
                };
                Some(self.disclose(actor, result))
            }
            Mutation::Acknowledge(reference, binding) => {
                let key = reference.key;
                if let Some(pair) = self.live.get_mut(&key)
                    && actor.verified == Some(pair.receipt.owner)
                    && pair.receipt.reference == *reference
                    && pair.receipt.binding == *binding
                {
                    if !pair.acknowledged {
                        pair.acknowledged = true;
                        self.last_change = Some(log);
                    }
                    return Some(Outcome::Acknowledged);
                }
                Some(self.lookup(actor, key, binding).without_receipt())
            }
            _ => {
                if self.advance_boundary(command) {
                    self.last_change = Some(log);
                }
                Some(if self.config.allows(actor, STATUS) {
                    self.status()
                } else {
                    Outcome::Opaque
                })
            }
        }
    }

    fn submit(&mut self, key: Key, binding: &Binding, log: LogId) -> Outcome {
        let (mut value, mut holder, mut epoch, fence) =
            (self.value, self.holder, self.epoch, self.fence);
        match *binding {
            Binding::Effect {
                guard,
                expected,
                delta,
            } => {
                match guard {
                    Guard::None => {}
                    Guard::Authority { holder, epoch }
                        if self.epoch != 0 && (holder, epoch) == (self.holder, self.epoch) => {}
                    Guard::Fence(token) if token != 0 && token >= fence => {}
                    _ => return Outcome::RejectedGuard,
                }
                if delta == 0 || expected.is_some_and(|expected| expected != value) {
                    return Outcome::RejectedGuard;
                }
                let Some(next) = value.checked_add(delta) else {
                    return Outcome::Exhausted;
                };
                value = next;
            }
            Binding::Transfer {
                epoch: expected,
                fence: prior,
                context,
                evidence,
                recommended,
            } => {
                if (expected, prior, context, evidence, recommended)
                    != (
                        epoch,
                        fence,
                        self.config.context,
                        self.config.evidence,
                        self.config.eligible,
                    )
                {
                    return Outcome::RejectedGuard;
                }
                let Some(next) = epoch.checked_add(1) else {
                    return Outcome::Exhausted;
                };
                epoch = next;
                holder = recommended;
            }
        }
        if self.live.len() >= self.config.capacity {
            return Outcome::Capacity;
        }
        let Some(success) = self
            .lifetime
            .checked_add(1)
            .filter(|n| *n <= self.config.max_receipts)
        else {
            return Outcome::Exhausted;
        };
        let receipt = Receipt {
            reference: ReceiptRef {
                key,
                success,
                applied: log,
            },
            binding: binding.clone(),
            owner: self.config.scope.producer,
            value,
            holder,
            epoch,
            fence,
        };
        self.lifetime = success;
        (self.value, self.holder, self.epoch, self.fence) = (value, holder, epoch, fence);
        self.live.insert(
            key,
            Pair {
                receipt: receipt.clone(),
                acknowledged: false,
            },
        );
        Outcome::Committed(receipt)
    }

    fn advance_boundary(&mut self, command: &Mutation) -> bool {
        match *command {
            Mutation::Seal(g, t)
                if g == self.generation && t > self.sealed && t <= self.max_open() =>
            {
                self.sealed = t;
            }
            Mutation::Retire(g, t)
                if g == self.generation
                    && t > self.retired
                    && t <= self.sealed
                    && self
                        .live
                        .iter()
                        .all(|(k, p)| k.sequence > t || p.acknowledged) =>
            {
                let before = self.live.len();
                self.live.retain(|key, _| key.sequence > t);
                self.retired_successes += (before - self.live.len()) as u64;
                self.retired = t;
            }
            Mutation::Advance(g)
                if g == self.generation
                    && g < self.config.max_generation
                    && self.live.is_empty()
                    && self.retired == self.sealed =>
            {
                self.generation += 1;
                self.sealed = 0;
                self.retired = 0;
            }
            _ => return false,
        }
        true
    }
}

impl Outcome {
    fn without_receipt(self) -> Self {
        match self {
            Self::Historical(_) => Self::Opaque,
            other => other,
        }
    }
}

impl Image {
    fn valid(&self) -> bool {
        let c = &self.config;
        if !(1..=c.max_generation).contains(&self.generation)
            || !(1..=8).contains(&c.capacity)
            || !(1..=8).contains(&c.window)
            || (self.applied.index == 0 && self.applied != LogId::default())
            || self.retired > self.sealed
            || self.sealed > self.max_open()
            || self.lifetime > c.max_receipts
            || self.lifetime.checked_sub(self.retired_successes) != Some(self.live.len() as u64)
            || self.live.len() > c.capacity
        {
            return false;
        }
        let covered = |id: LogId| {
            id.index > 0
                && id.index <= self.applied.index
                && id.term <= self.applied.term
                && (id.index < self.applied.index || id == self.applied)
        };
        if self.last_change.is_some_and(|id| !covered(id))
            || ((self.generation > 1 || self.sealed > 0 || self.retired_successes > 0)
                && self.last_change.is_none())
        {
            return false;
        }
        let mut seqs = BTreeSet::new();
        let mut positions = BTreeMap::new();
        let valid_pairs = self.live.iter().all(|(key, pair)| {
            let r = &pair.receipt;
            self.valid_key(*key)
                && key.generation == self.generation
                && key.sequence > self.retired
                && key.sequence <= self.max_open()
                && r.owner == c.scope.producer
                && r.reference.key == *key
                && r.reference.success > 0
                && r.reference.success <= self.lifetime
                && covered(r.reference.applied)
                && seqs.insert(r.reference.success)
                && positions
                    .insert(r.reference.applied.index, r.reference)
                    .is_none()
                && (!pair.acknowledged
                    || self
                        .last_change
                        .is_some_and(|id| id.index > r.reference.applied.index))
        });
        valid_pairs
            && positions
                .values()
                .zip(positions.values().skip(1))
                .all(|(a, b)| a.success < b.success && a.applied.term <= b.applied.term)
    }

    /// Structural relation only. The caller separately attests to a
    /// trusted committed snapshot or validates the independent suffix.
    fn advances_to(&self, next: &Self) -> bool {
        if self.config != next.config || !self.valid() || !next.valid() {
            return false;
        }
        if next.applied.index == self.applied.index {
            return self == next;
        }
        let same_generation = self.generation == next.generation;
        if next.applied.index < self.applied.index
            || next.applied.term < self.applied.term
            || next.generation < self.generation
            || next.lifetime < self.lifetime
            || next.retired_successes < self.retired_successes
            || next.fence < self.fence
            || next.epoch < self.epoch
            || (next.epoch == self.epoch && next.holder != self.holder)
            || next.last_change < self.last_change
            || matches!((self.last_change, next.last_change), (Some(old), Some(new))
                if old.index == new.index && old != new)
            || (same_generation && (next.sealed < self.sealed || next.retired < self.retired))
        {
            return false;
        }
        let older = |key: &Key| {
            key.generation < next.generation
                || (key.generation == next.generation && key.sequence <= next.retired)
        };
        let mut changed = (self.generation, self.sealed, self.retired)
            != (next.generation, next.sealed, next.retired);
        let mut removed = 0;
        for (key, pair) in &self.live {
            if let Some(new) = next.live.get(key) {
                if new.receipt != pair.receipt || (pair.acknowledged && !new.acknowledged) {
                    return false;
                }
                changed |= new.acknowledged != pair.acknowledged;
            } else if older(key) {
                changed = true;
                removed += 1;
            } else {
                return false;
            }
        }
        let retired = next.retired_successes - self.retired_successes;
        if retired < removed
            || retired > self.live.len() as u64 + (next.lifetime - self.lifetime)
            || (same_generation && retired > next.retired - self.retired)
            || ((changed || retired > 0)
                && next
                    .last_change
                    .is_none_or(|id| id.index <= self.applied.index))
        {
            return false;
        }
        next.live.iter().all(|(key, pair)| {
            self.live.contains_key(key)
                || ((!same_generation || key.sequence > self.sealed)
                    && pair.receipt.reference.success > self.lifetime
                    && pair.receipt.reference.applied.index > self.applied.index)
        })
    }
}

/// A complete copy-on-write image at either fault boundary. No receipt is
/// delivered by a crash, and the old actor remains unavailable after failure.
struct Durable {
    visible: Image,
    persisted: Image,
    snapshot: Option<Image>,
    available: bool,
}

enum Fault {
    BeforeReplace,
    AfterReplace,
    None,
}

impl Durable {
    fn new(image: Image) -> Self {
        Self {
            visible: image.clone(),
            persisted: image,
            snapshot: None,
            available: true,
        }
    }

    fn execute(
        &mut self,
        actor: Caller,
        command: &Mutation,
        log: LogId,
        fault: Fault,
    ) -> Option<Outcome> {
        if !self.available {
            return Some(Outcome::Unavailable);
        }
        let mut candidate = self.visible.clone();
        let outcome = candidate.apply(actor, command, log)?;
        if !matches!(fault, Fault::BeforeReplace) {
            self.persisted = candidate;
        }
        if !matches!(fault, Fault::None) {
            self.available = false;
            return None;
        }
        self.visible = self.persisted.clone();
        Some(outcome)
    }

    fn reopen(&mut self) -> bool {
        if !self.visible.advances_to(&self.persisted) {
            return false;
        }
        self.visible = self.persisted.clone();
        self.available = true;
        true
    }

    fn install(&mut self, snapshot: Image, trusted_committed: bool) -> bool {
        if !self.available || !trusted_committed || !self.visible.advances_to(&snapshot) {
            return false;
        }
        self.persisted = snapshot.clone();
        self.visible = snapshot.clone();
        self.snapshot = Some(snapshot);
        true
    }

    fn can_purge(&self, through: LogId) -> bool {
        self.snapshot.as_ref().is_some_and(|snap| {
            snap.applied.index >= through.index
                && (snap.applied.index > through.index || snap.applied == through)
        })
    }
}

/// Test adapter for the fixed positive-evidence runtime fixture. Its input
/// consists of observed log positions and a projection of actual receipts and
/// machine state. Expected state is calculated using the independent fixture.
pub(crate) mod runtime_fixture {
    use super::*;

    pub(crate) struct Model(Image, Caller);

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) struct ObservedReceipt {
        pub(crate) generation: u64,
        pub(crate) slot: u64,
        pub(crate) lifetime: u64,
        pub(crate) term: u64,
        pub(crate) leader: u64,
        pub(crate) index: u64,
        pub(crate) value: Option<i64>,
        pub(crate) epoch: Option<u64>,
    }

    impl Model {
        pub(crate) fn new() -> Self {
            let (image, caller) = tests::fixture();
            Self(image, caller)
        }

        pub(crate) fn submit(&mut self, transfer: bool, observed: &ObservedReceipt) {
            let key = Key {
                domain: 1,
                generation: observed.generation,
                sequence: observed.slot,
            };
            let log = LogId {
                index: observed.index,
                term: observed.term,
                leader: observed.leader.try_into().unwrap(),
            };
            let binding = if transfer {
                tests::transfer(self.0.epoch)
            } else {
                tests::effect(1)
            };
            let result = self.0.apply(self.1, &Mutation::Submit(key, binding), log);
            let Some(Outcome::Committed(receipt)) = result else {
                panic!("independent submit: {result:?}");
            };
            assert_eq!(observed.lifetime, receipt.reference.success);
            assert_eq!(observed.value, (!transfer).then_some(receipt.value));
            assert_eq!(observed.epoch, transfer.then_some(receipt.epoch));
        }

        pub(crate) fn drain(
            &mut self,
            generation: u64,
            through: u64,
            observations: &[(u64, u64, u64)],
        ) {
            let seal = Mutation::Seal(generation, through);
            let mut work = vec![seal];
            work.extend(
                self.0
                    .live
                    .values()
                    .map(|p| Mutation::Acknowledge(p.receipt.reference, p.receipt.binding.clone())),
            );
            work.push(Mutation::Retire(generation, through));
            assert_eq!(work.len(), observations.len());
            for (action, (term, leader, index)) in work.iter().zip(observations.iter().copied()) {
                let actor = self.1;
                assert!(
                    self.0
                        .apply(
                            actor,
                            action,
                            LogId {
                                index,
                                term,
                                leader: leader.try_into().unwrap()
                            }
                        )
                        .is_some()
                );
            }
        }

        pub(crate) fn advance(&mut self, generation: u64, position: (u64, u64, u64)) {
            let (term, leader, index) = position;
            assert!(
                matches!(self.0.apply(self.1, &Mutation::Advance(generation),
                LogId { index, term, leader: leader.try_into().unwrap() }), Some(Outcome::Status { generation: next, .. }) if next == generation + 1)
            );
        }

        pub(crate) fn reconcile_effect(
            &self,
            generation: u64,
            sequence: u64,
            delta: i64,
            classification: &str,
        ) {
            let key = Key {
                domain: 1,
                generation,
                sequence,
            };
            let query = Read::Reconcile(key, tests::effect(delta));
            let observed = self.0.read(self.1, &query, true);
            match classification {
                "conflict" => assert_eq!(observed, Outcome::Conflict),
                "historical" => assert!(matches!(observed, Outcome::Historical(_))),
                "retired" => assert_eq!(observed, Outcome::Retired),
                other => panic!("unexpected classification: {other}"),
            }
        }

        pub(crate) fn seal_and_acknowledge(
            &mut self,
            generation: u64,
            sequence: u64,
            sealed: u64,
            seal_position: (u64, u64, u64),
            ack_position: (u64, u64, u64),
        ) {
            let log = |(term, leader, index): (u64, u64, u64)| LogId {
                term,
                leader: leader.try_into().unwrap(),
                index,
            };
            assert!(
                matches!(self.0.apply(self.1, &Mutation::Seal(generation, sealed), log(seal_position)),
                Some(Outcome::Status { sealed: bound, .. }) if bound == sealed)
            );
            let key = Key {
                domain: 1,
                generation,
                sequence,
            };
            let receipt = &self.0.live[&key].receipt;
            let ack = Mutation::Acknowledge(receipt.reference, receipt.binding.clone());
            assert_eq!(
                self.0.apply(self.1, &ack, log(ack_position)),
                Some(Outcome::Acknowledged)
            );
        }

        pub(crate) fn assert_state(
            &self,
            value: i64,
            epoch: u64,
            counters: [u64; 5],
            retained: &[(u64, u64)],
        ) {
            assert_eq!((value, epoch), (self.0.value, self.0.epoch));
            assert_eq!(
                counters,
                [
                    self.0.generation,
                    self.0.sealed,
                    self.0.retired,
                    self.0.lifetime,
                    self.0.retired_successes
                ]
            );
            assert_eq!(
                retained,
                self.0
                    .live
                    .keys()
                    .map(|key| (key.generation, key.sequence))
                    .collect::<Vec<_>>()
            );
        }
    }
}
