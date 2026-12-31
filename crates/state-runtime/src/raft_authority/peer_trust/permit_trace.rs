//! Test-only, nonblocking lease accounting. Each acquired lease owns its slot.
use super::*;

use std::sync::OnceLock;
use std::time::Instant;

const CAPACITY: usize = 32_768;
static START: OnceLock<Instant> = OnceLock::new();
static RECORDS: OnceLock<Box<[Slot]>> = OnceLock::new();
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct Slot {
    start: OnceLock<Start>,
    end: OnceLock<u128>,
}

struct Start {
    at: u128,
    local: u64,
    peer: u64,
    class: &'static str,
}

fn now() -> u128 {
    START.get_or_init(Instant::now).elapsed().as_micros()
}

#[derive(Debug)]
pub(super) struct Lease(usize);

impl Lease {
    pub(super) fn acquire(local: u64, peer: u64, class: &'static str) -> Option<Self> {
        let records = RECORDS.get()?;
        let id = NEXT.fetch_add(1, Ordering::Relaxed) as usize;
        let slot = records.get(id)?;
        assert!(
            slot.start
                .set(Start {
                    at: now(),
                    local,
                    peer,
                    class
                })
                .is_ok()
        );
        Some(Self(id))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        assert!(RECORDS.get().unwrap()[self.0].end.set(now()).is_ok());
    }
}

pub(super) fn enable() {
    assert!(
        RECORDS
            .set((0..CAPACITY).map(|_| Slot::default()).collect())
            .is_ok()
    );
}

pub(super) fn mark(trial: usize, wave: usize, edge: &str) {
    if RECORDS.get().is_some() {
        eprintln!(
            "permit_marker trial={trial} wave={wave} edge={edge} pid={} at_us={}",
            std::process::id(),
            now()
        );
    }
}

pub(super) fn report(require_drained: bool) {
    let Some(records) = RECORDS.get() else { return };
    let count = NEXT.load(Ordering::Acquire) as usize;
    let pid = std::process::id();
    let overflow = count.saturating_sub(CAPACITY);
    let mut outstanding = 0;
    for (id, slot) in records.iter().take(count).enumerate() {
        if let Some(start) = slot.start.get() {
            if let Some(end) = slot.end.get() {
                eprintln!(
                    "permit_interval lease={id} local={} peer={} class={} start_us={} end_us={end} pid={pid}",
                    start.local, start.peer, start.class, start.at
                );
            } else {
                outstanding += 1;
            }
        } else {
            outstanding += 1;
        }
    }
    eprintln!(
        "permit_account_end starts={count} outstanding={outstanding} overflow={overflow} pid={pid}"
    );
    if require_drained {
        assert_eq!((outstanding, overflow), (0, 0));
    }
}
