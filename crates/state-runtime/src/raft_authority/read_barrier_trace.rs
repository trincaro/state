//! Opt-in unit-test trace for the pinned OpenRaft read-heartbeat path.

use super::{AuthorityRaft, ReadBarrierError, WireRequest, WireResponse};
use openraft::LogId;
use std::collections::VecDeque;
use std::fmt::{Arguments, Debug, Write};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use tokio::net::TcpStream;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

const MAX_EVENTS: usize = 2048;
static ENABLED: OnceLock<bool> = OnceLock::new();
static ORIGIN: OnceLock<Instant> = OnceLock::new();
static TRACE_IDS: AtomicU64 = AtomicU64::new(1);
static EVENTS: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

pub(super) fn enabled() -> bool {
    *ENABLED.get_or_init(|| std::env::var_os("TRINCARO_TEST_READ_TRACE").is_some())
}

pub(super) fn install() {
    static INSTALL: OnceLock<()> = OnceLock::new();
    if enabled() {
        INSTALL.get_or_init(|| {
            tracing::subscriber::set_global_default(ReadHeartbeats)
                .expect("install read-heartbeat test subscriber");
        });
    }
}

pub(super) fn event(stage: &str, detail: Arguments<'_>) {
    if enabled() {
        let micros = ORIGIN.get_or_init(Instant::now).elapsed().as_micros();
        // A busy diagnostics buffer can drop a sample. Peer tasks never wait on it.
        if let Ok(mut events) = EVENTS.try_lock() {
            if events.len() == MAX_EVENTS {
                events.pop_front();
            }
            events.push_back(format!("t_us={micros} stage={stage} {detail}"));
        }
    }
}

pub(super) async fn barrier(
    raft: &AuthorityRaft,
) -> Result<Option<LogId<u64>>, Box<ReadBarrierError>> {
    if !enabled() {
        return raft.ensure_linearizable().await.map_err(Box::new);
    }
    let node = raft.metrics().borrow().id;
    let id = TRACE_IDS.fetch_add(1, Ordering::Relaxed);
    let metrics = raft.metrics().borrow().clone();
    event(
        "barrier_start",
        format_args!(
            "barrier={id} node={node} heartbeat_ttl_ms={} before={metrics}",
            raft.config().heartbeat_interval
        ),
    );
    let start = Instant::now();
    let result = raft.ensure_linearizable().await;
    let metrics = raft.metrics().borrow().clone();
    event(
        "barrier_end",
        format_args!(
            "barrier={id} node={node} elapsed_us={} after={metrics} result={result:?}",
            start.elapsed().as_micros()
        ),
    );
    flush(&format!("barrier={id}"));
    result.map_err(Box::new)
}

pub(super) fn flush(label: &str) {
    if !enabled() {
        return;
    }
    let lines = if let Ok(mut events) = EVENTS.lock() {
        events.drain(..).collect::<Vec<_>>().join("\n")
    } else {
        String::from("trace buffer poisoned")
    };
    eprintln!("read-trace pid={} {label}\n{lines}", std::process::id());
}

pub(super) struct PeerTrace(Option<(Id, &'static str)>);

impl PeerTrace {
    pub(super) fn new(request: &WireRequest, target: &str) -> Self {
        if let Some(id) = heartbeat_span()
            && let WireRequest::Append(request) = request
        {
            event(
                "peer_dispatch",
                format_args!(
                    "rpc={id} to={target} vote={} previous={:?} commit={:?}",
                    request.vote, request.prev_log_id, request.leader_commit
                ),
            );
            return Self(Some((Id::from_u64(id), "connect")));
        }
        Self(None)
    }

    pub(super) fn connected(&mut self, stream: &TcpStream) {
        if let Some((id, phase)) = &mut self.0 {
            event(
                "peer_connected",
                format_args!(
                    "rpc={} from={:?} to={:?}",
                    id.into_u64(),
                    stream.local_addr(),
                    stream.peer_addr()
                ),
            );
            *phase = "write_request";
        }
    }

    pub(super) fn mark(&mut self, mark: &'static str) {
        if let Some((id, phase)) = &mut self.0 {
            event(mark, format_args!("rpc={}", id.into_u64()));
            *phase = "read_response";
        }
    }

    pub(super) fn received(&mut self, response: &io::Result<WireResponse>) {
        if let Some((id, _)) = self.0.take() {
            event(
                "peer_received",
                format_args!("rpc={} response={response:?}", id.into_u64()),
            );
        }
    }
}

impl Drop for PeerTrace {
    fn drop(&mut self) {
        if let Some((id, phase)) = &self.0 {
            event(
                "peer_incomplete",
                format_args!("rpc={} phase={phase}", id.into_u64()),
            );
        }
    }
}

struct ReadHeartbeats;

thread_local! {
    static ENTERED: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub(super) fn heartbeat_span() -> Option<u64> {
    if !enabled() {
        return None;
    }
    ENTERED.with(|spans| spans.borrow().last().copied().filter(|id| id & 1 == 1))
}

pub(super) fn budget(ttl: std::time::Duration) {
    if let Some(id) = heartbeat_span() {
        event(
            "append_budget",
            format_args!("rpc={id} ttl_ms={}", ttl.as_millis()),
        );
    }
}

impl Subscriber for ReadHeartbeats {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        if meta.is_span() {
            matches!(
                meta.name(),
                "RaftCore"
                    | "handle_check_is_leader_request"
                    | "spawn_is_leader"
                    | "spawn_is_leader_waiting"
            ) && meta.target().starts_with("openraft::")
        } else {
            meta.target().starts_with("openraft::core::raft_core")
                && *meta.level() <= tracing::Level::ERROR
        }
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        // Encode the heartbeat kind in the ID to avoid a shared span registry.
        let sequence = TRACE_IDS.fetch_add(1, Ordering::Relaxed);
        let id = (sequence << 1) | u64::from(attrs.metadata().name() == "spawn_is_leader");
        let parent = attrs
            .parent()
            .map(Id::into_u64)
            .or_else(|| ENTERED.with(|spans| spans.borrow().last().copied()));
        let mut fields = Fields::default();
        attrs.record(&mut fields);
        event(
            "span_create",
            format_args!(
                "span={id} parent={parent:?} name={} {}",
                attrs.metadata().name(),
                fields.0
            ),
        );
        Id::from_u64(id)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, record: &Event<'_>) {
        let mut fields = Fields::default();
        record.record(&mut fields);
        if fields
            .0
            .contains("while confirming leadership for read request")
            || fields.0.contains("fail to join task")
        {
            let span = ENTERED.with(|spans| spans.borrow().last().copied());
            event(
                "openraft_peer_error",
                format_args!("span={span:?} {}", fields.0),
            );
        }
    }

    fn enter(&self, id: &Id) {
        ENTERED.with(|spans| spans.borrow_mut().push(id.into_u64()));
    }

    fn exit(&self, _: &Id) {
        ENTERED.with(|spans| {
            spans.borrow_mut().pop();
        });
    }
}

#[derive(Default)]
struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn Debug) {
        let _ = write!(&mut self.0, "{}={value:?} ", field.name());
    }
}

/// Nonempty AppendEntries spans are opt-in and contain no bindings.
pub(super) struct Replication(Option<(u64, &'static str)>);

impl Replication {
    pub(super) fn new(request: &WireRequest, target: &str) -> Self {
        if enabled()
            && let WireRequest::Append(request) = request
            && let (Some(first), Some(last)) = (request.entries.first(), request.entries.last())
        {
            let id = TRACE_IDS.fetch_add(1, Ordering::Relaxed);
            event(
                "append_dispatch",
                format_args!(
                    "append={id} target={target} first={} last={}",
                    first.log_id, last.log_id
                ),
            );
            Self(Some((id, "append_dispatch")))
        } else {
            Self(None)
        }
    }

    pub(super) fn mark(&mut self, phase: &'static str, detail: Arguments<'_>) {
        if let Some((id, last)) = &mut self.0 {
            event(phase, format_args!("append={id} {detail}"));
            *last = phase;
        }
    }

    pub(super) fn finish(&mut self, result: &io::Result<WireResponse>) {
        if let Some((id, _)) = self.0.take() {
            event(
                "append_completed",
                format_args!("append={id} result={result:?}"),
            );
        }
    }
}

impl Drop for Replication {
    fn drop(&mut self) {
        if let Some((id, phase)) = self.0 {
            event(
                "append_incomplete",
                format_args!("append={id} phase={phase}"),
            );
        }
    }
}
