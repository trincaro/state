//! Test-only bounded accounting for network futures that are actually polled.
use super::*;
use std::sync::OnceLock;
use std::time::Instant;

const CAPACITY: usize = 8192;
static PHASE: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(0);
static ORIGIN: OnceLock<Instant> = OnceLock::new();
static RECORDS: OnceLock<Box<[Slot]>> = OnceLock::new();

#[derive(Default)]
struct Slot {
    start: OnceLock<Start>,
    end: OnceLock<End>,
}

struct Start {
    campaign_phase: u64,
    local: u64,
    peer: u64,
    transport: &'static str,
    kind: &'static str,
    vote: Vote<u64>,
    entries: usize,
    snapshot_bytes: usize,
    at: u128,
    budget: Duration,
}

struct End {
    outcome: &'static str,
    at: u128,
    timing: super::tls::RpcTiming,
}

#[derive(Default)]
pub(super) struct Attempt {
    slot: Option<&'static Slot>,
    pub(super) timing: super::tls::RpcTiming,
}

fn now() -> u128 {
    ORIGIN.get_or_init(Instant::now).elapsed().as_micros()
}

pub(super) fn campaign_phase(phase: u64) {
    PHASE.store(phase, Ordering::Relaxed);
}

impl Attempt {
    pub(super) fn begin(
        local: u64,
        peer: u64,
        secure: bool,
        kind: &'static str,
        request: &WireRequest,
        budget: Duration,
    ) -> Self {
        if !read_barrier_trace::enabled() {
            return Self::default();
        }
        let (vote, entries, snapshot_bytes) = match request {
            WireRequest::Vote(req) => (req.vote, 0, 0),
            WireRequest::Append(req) => (req.vote, req.entries.len(), 0),
            WireRequest::Snapshot(req) => (req.vote, 0, req.data.len()),
        };
        Self::register(Start {
            campaign_phase: PHASE.load(Ordering::Relaxed),
            local,
            peer,
            transport: if secure { "tls" } else { "legacy" },
            kind,
            vote,
            entries,
            snapshot_bytes,
            at: now(),
            budget,
        })
    }

    pub(super) fn hello(local: u64, peer: u64, budget: Duration) -> Self {
        Self::control(local, peer, "hello", budget)
    }

    pub(super) fn control(local: u64, peer: u64, kind: &'static str, budget: Duration) -> Self {
        Self::register(Start {
            campaign_phase: PHASE.load(Ordering::Relaxed),
            local,
            peer,
            transport: "tls",
            kind,
            vote: Vote::default(),
            entries: 0,
            snapshot_bytes: 0,
            at: now(),
            budget,
        })
    }

    fn register(start: Start) -> Self {
        if !read_barrier_trace::enabled() {
            return Self::default();
        }
        let slots = RECORDS.get_or_init(|| (0..CAPACITY).map(|_| Slot::default()).collect());
        let index = NEXT.fetch_add(1, Ordering::Relaxed) as usize;
        let slot = slots.get(index);
        if let Some(slot) = slot {
            assert!(slot.start.set(start).is_ok());
        }
        Self {
            slot,
            timing: Default::default(),
        }
    }

    pub(super) fn finish(&mut self, outcome: &'static str) {
        if let Some(slot) = self.slot.take() {
            assert!(
                slot.end
                    .set(End {
                        outcome,
                        at: now(),
                        timing: std::mem::take(&mut self.timing),
                    })
                    .is_ok()
            );
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.finish("caller_cancelled_unresolved");
    }
}

#[test]
fn registered_attempt_gets_one_terminal_observation() {
    fn attempt() -> (&'static Slot, Attempt) {
        let slot = Box::leak(Box::new(Slot::default()));
        (
            slot,
            Attempt {
                slot: Some(slot),
                timing: Default::default(),
            },
        )
    }
    let (slot, mut complete) = attempt();
    complete.timing.phase = "authorize";
    complete.finish("explicit_deadline");
    drop(complete);
    let end = slot.end.get().unwrap();
    assert_eq!(
        (end.outcome, end.timing.phase),
        ("explicit_deadline", "authorize")
    );

    for phase in ["connect", "response"] {
        let (slot, mut cancelled) = attempt();
        cancelled.timing.phase = phase;
        drop(cancelled);
        let end = slot.end.get().unwrap();
        assert_eq!(
            (end.outcome, end.timing.phase),
            ("caller_cancelled_unresolved", phase)
        );
    }
}

/// Call after the test has shut down all actors. An overflow or any
/// outstanding guard invalidates the run instead of silently dropping rows.
pub(super) fn report() {
    emit(true);
}

pub(super) fn report_incomplete() {
    emit(false);
}

fn emit(drained: bool) {
    let Some(slots) = RECORDS.get() else { return };
    let count = NEXT.load(Ordering::Acquire) as usize;
    let pid = std::process::id();
    let mut outstanding = 0;
    for (id, slot) in slots.iter().take(count).enumerate() {
        let Some(start) = slot.start.get() else {
            outstanding += 1;
            eprintln!("rpc_account pid={pid} id={id} outcome=registration_in_progress");
            continue;
        };
        let Some(end) = slot.end.get() else {
            outstanding += 1;
            eprintln!("rpc_account pid={pid} id={id} outcome=outstanding");
            continue;
        };
        let time = &end.timing;
        eprintln!(
            "rpc_account pid={pid} id={id} campaign_phase={} mode={} kind={} local={} target={} term={} candidate={} committed={} entries={} snapshot_bytes={} frame_bytes={} response_bytes={} start_us={} deadline_us={} end_us={} elapsed_us={} phase={} outcome={} connect_us={} handshake_us={} authorize_us={} request_encode_us={} request_write_us={} response_read_us={} response_decode_us={}",
            start.campaign_phase,
            start.transport,
            start.kind,
            start.local,
            start.peer,
            start.vote.leader_id.term,
            start.vote.leader_id.node_id,
            start.vote.committed,
            start.entries,
            start.snapshot_bytes,
            time.send.bytes,
            time.receive.bytes,
            start.at,
            start.at + start.budget.as_micros(),
            end.at,
            end.at - start.at,
            time.phase,
            end.outcome,
            time.connect.as_micros(),
            time.handshake.as_micros(),
            time.authorize.as_micros(),
            time.send.codec.as_micros(),
            time.send.io.as_micros(),
            time.receive.io.as_micros(),
            time.receive.codec.as_micros(),
        );
    }
    let overflow = count.saturating_sub(CAPACITY);
    eprintln!(
        "rpc_account_end starts={count} outstanding={outstanding} overflow={overflow} pid={pid} drained={drained}"
    );
    if drained {
        assert_eq!((outstanding, overflow), (0, 0));
    }
}

pub(super) fn rejection(error: &Admission) -> &'static str {
    match error {
        Admission::Deadline => "explicit_deadline",
        Admission::Busy => "resource_refused",
        Admission::Handshake => "handshake_failure",
        Admission::Credential | Admission::Profile | Admission::Registry => {
            "authentication_or_enrollment"
        }
        Admission::Target | Admission::Compatibility | Admission::Sender => "authorization",
        Admission::Response | Admission::Encoding => "protocol_rejected",
        Admission::Transport => "transport_failure",
    }
}
