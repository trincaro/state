//! Direct OpenRaft 0.9.25 adapters. No transport or AuthorityNode.
use super::*;
use crate::raft_authority::{BoundedSnapshot, ReplicatedApplyResult};
use openraft::{
    BasicNode, ErrorSubject as Subject, ErrorVerb as Verb, LogState, OptionalSend, RaftLogReader,
    RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StoredMembership,
    storage::{LogFlushed, RaftLogStorage, RaftStateMachine},
};
use std::{
    fmt::Debug,
    ops::{Bound, RangeBounds},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::watch;
type C = AuthorityRaftTypes;
type S<T> = std::result::Result<T, StorageError<u64>>;
// Keep large OpenRaft errors out of synchronous helper returns. Preserve
// the original typed error at every storage trait boundary.
type Local<T> = std::result::Result<T, Box<StorageError<u64>>>;
type Meta = SnapshotMeta<u64, BasicNode>;
struct Owner {
    store: Store,
    closed: bool,
}
#[derive(Clone)]
pub struct Adapter {
    inner: Arc<Mutex<Owner>>,
    changed: watch::Sender<()>,
}
fn err(subject: Subject<u64>, verb: Verb, e: impl std::fmt::Display) -> StorageError<u64> {
    StorageError::from_io_error(subject, verb, io::Error::other(e.to_string()))
}
impl Adapter {
    pub(crate) fn owners(&self) -> usize {
        Arc::strong_count(&self.inner)
    }
    #[cfg(test)]
    pub(crate) fn incarnation(&self) -> Local<u128> {
        self.access(Subject::Store, Verb::Read, |s| Ok(s.incarnation))
    }
    pub(crate) fn available(&self) -> bool {
        self.inner
            .lock()
            .is_ok_and(|g| !g.closed && g.store.pending().is_none())
    }
    pub(crate) fn machine_view(&self) -> Local<MachineView<'_>> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| err(Subject::Store, Verb::Read, "poisoned"))?;
        if guard.closed || guard.store.pending().is_some() {
            return Err(err(Subject::Store, Verb::Read, "unavailable").into());
        }
        let read = || -> Result<_> {
            let r = guard.store.read()?;
            let m = assemble(&read_sm(&r)?)?;
            require(
                digest(&m)? == get::<String>(&r.open_table(TABLE)?, "root")?,
                "machine inventory",
            )?;
            Ok(serde_json::from_value(m)?)
        };
        match read() {
            Ok(machine) => Ok(MachineView {
                machine,
                _owner: guard,
            }),
            Err(e) => {
                guard.closed = true;
                self.changed.send_replace(());
                Err(err(Subject::StateMachine, Verb::Read, e).into())
            }
        }
    }
    pub fn open(path: &Path, b: Binding, create: bool) -> Local<Self> {
        let store = if create {
            Store::initialize(path, b)
        } else {
            Store::reopen(path, b)
        }
        .map_err(|e| {
            err(
                Subject::Store,
                if create { Verb::Write } else { Verb::Read },
                e,
            )
        })?;
        Ok(Self::from_validated(store))
    }
    pub(crate) fn from_validated(store: Store) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Owner {
                store,
                closed: false,
            })),
            changed: watch::channel(()).0,
        }
    }
    fn access<T>(
        &self,
        subject: Subject<u64>,
        verb: Verb,
        f: impl FnOnce(&mut Store) -> Result<T>,
    ) -> Local<T> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| err(Subject::Store, Verb::Read, "poisoned"))?;
        if guard.closed || guard.store.pending().is_some() {
            return Err(err(subject, verb, "closed or quarantined").into());
        }
        let out = f(&mut guard.store).map_err(|e| err(subject, verb, e));
        if out.is_err() {
            guard.closed = true;
            self.changed.send_replace(());
        }
        out.map_err(Box::new)
    }
    pub(crate) fn validated_cut(&self) -> Local<(u128, Value, Value)> {
        self.access(Subject::Store, Verb::Read, |s| {
            Ok((s.incarnation, s.b.header()?, s.validate()?))
        })
    }

    pub fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
        }
        self.changed.send_replace(());
    }
    #[cfg(test)]
    pub fn inspect(&self) -> Local<Value> {
        self.access(Subject::Store, Verb::Read, |s| s.validate())
    }
}
pub(crate) struct MachineView<'a> {
    pub(crate) machine: crate::raft_authority::PersistedAuthorityMachine,
    _owner: std::sync::MutexGuard<'a, Owner>,
}
impl RaftLogReader<C> for Adapter {
    async fn try_get_log_entries<R: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: R,
    ) -> S<Vec<E>> {
        let lo = match range.start_bound() {
            Bound::Included(i) => *i,
            Bound::Excluded(i) => i.saturating_add(1),
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(i) => i.saturating_add(1),
            Bound::Excluded(i) => *i,
            Bound::Unbounded => u64::MAX,
        };
        self.access(Subject::Logs, Verb::Read, |s| {
            let r = s.read()?;
            let l = r.open_table(LOG)?;
            let mut result = Vec::new();
            if lo < end {
                for row in l.range(lo..end)? {
                    require(result.len() < s.b.capacity as usize, "retention overflow")?;
                    result.push(entry(&l, row?.0.value())?);
                }
            }
            Ok(result)
        })
        .map_err(|e| *e)
    }
}
impl RaftLogStorage<C> for Adapter {
    type LogReader = Self;
    async fn get_log_reader(&mut self) -> Self {
        self.clone()
    }
    async fn get_log_state(&mut self) -> S<LogState<C>> {
        self.access(Subject::Logs, Verb::Read, |s| {
            let (_, last_log_id, last_purged_log_id) = s.positions()?;
            Ok(LogState {
                last_log_id,
                last_purged_log_id,
            })
        })
        .map_err(|e| *e)
    }
    async fn save_vote(&mut self, v: &V) -> S<()> {
        self.access(Subject::Vote, Verb::Write, |s| {
            s.save_vote(*v)?;

            Ok(())
        })
        .map_err(|e| *e)
    }
    async fn read_vote(&mut self) -> S<Option<V>> {
        self.access(Subject::Vote, Verb::Read, |s| s.vote())
            .map_err(|e| *e)
    }
    async fn read_committed(&mut self) -> S<Option<Id>> {
        self.access(Subject::Logs, Verb::Read, |s| s.committed())
            .map_err(|e| *e)
    }
    async fn save_committed(&mut self, c: Option<Id>) -> S<()> {
        self.access(Subject::Logs, Verb::Write, |s| match c {
            Some(x) => {
                s.commit(x)?;

                Ok(())
            }
            None => require(s.committed()?.is_none(), "commit reset"),
        })
        .map_err(|e| *e)
    }
    async fn append<I>(&mut self, entries: I, callback: LogFlushed<C>) -> S<()>
    where
        I: IntoIterator<Item = E> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let out = self
            .access(Subject::Logs, Verb::Write, |s| {
                let es = entries.into_iter().take(s.b.batch + 1).collect::<Vec<_>>();
                if !es.is_empty() {
                    s.append(&es)?;
                }

                Ok(())
            })
            .map_err(|e| *e);
        callback.log_io_completed(
            out.as_ref()
                .map(|_| ())
                .map_err(|e| io::Error::other(e.to_string())),
        );

        out
    }
    async fn truncate(&mut self, x: Id) -> S<()> {
        self.access(Subject::Log(x), Verb::Delete, |s| s.truncate(x))
            .map_err(|e| *e)?;

        Ok(())
    }
    async fn purge(&mut self, x: Id) -> S<()> {
        // Installation is dispatched to the SM worker before the core requests purge.
        let mut changed = self.changed.subscribe();
        let until = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if self
                .access(Subject::Log(x), Verb::Delete, |s| {
                    let ok = s.purge(x)?;
                    Ok(ok)
                })
                .map_err(|e| *e)?
            {
                return Ok(());
            }

            if !matches!(
                tokio::time::timeout_at(until, changed.changed()).await,
                Ok(Ok(()))
            ) {
                self.close();
                return Err(err(
                    Subject::Log(x),
                    Verb::Delete,
                    "no durable recovery basis",
                ));
            }
        }
    }
}
fn snapshot(packet: Packet) -> Result<Snapshot<C>> {
    let data = bridge::buffer(serde_json::to_vec(&packet.image)?)?;
    Ok(Snapshot {
        meta: serde_json::from_value(packet.meta)?,
        snapshot: Box::new(data),
    })
}
impl RaftSnapshotBuilder<C> for Adapter {
    async fn build_snapshot(&mut self) -> S<Snapshot<C>> {
        let snap = self
            .access(Subject::Snapshot(None), Verb::Write, |s| {
                let packet = s.publish()?;
                snapshot(packet)
            })
            .map_err(|e| *e)?;
        self.changed.send_replace(());

        Ok(snap)
    }
}
impl RaftStateMachine<C> for Adapter {
    type SnapshotBuilder = Self;
    async fn applied_state(&mut self) -> S<(Option<Id>, StoredMembership<u64, BasicNode>)> {
        self.access(Subject::StateMachine, Verb::Read, |s| {
            let r = s.read()?;
            let t = r.open_table(SM)?;
            // patch() persists Value rows. Verify those exact envelopes before
            // decoding structs, whose serialization order can differ.
            let position: Value = get(&t, "s/last_applied")?;
            let membership: Value = get(&t, "s/membership")?;
            let last: Option<Id> = serde_json::from_value(position.clone())?;
            let members: StoredMembership<u64, BasicNode> =
                serde_json::from_value(membership.clone())?;
            require(
                json!(last) == position && json!(members) == membership,
                "metadata shape",
            )?;
            if let Some(x) = last {
                let committed: Option<Id> = get(&r.open_table(TABLE)?, "commit")?;
                require(
                    valid(x) && covered(&r, x)? && committed.is_some_and(|c| compatible(x, c)),
                    "applied coverage",
                )?;
                let initial = members.log_id().ok_or("membership position")?;
                check_entry(
                    &s.b,
                    None,
                    &E {
                        log_id: initial,
                        payload: EntryPayload::Membership(members.membership().clone()),
                    },
                )?;
            } else {
                require(
                    members == StoredMembership::default(),
                    "membership before apply",
                )?;
            }
            Ok((last, members))
        })
        .map_err(|e| *e)
    }
    async fn apply<I>(&mut self, entries: I) -> S<Vec<ReplicatedApplyResult>>
    where
        I: IntoIterator<Item = E> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| err(Subject::Store, Verb::Read, "poisoned"))?;
        if guard.closed || guard.store.pending().is_some() {
            return Err(err(Subject::StateMachine, Verb::Write, "unavailable"));
        }
        let mut results = Vec::new();
        for e in entries {
            let out = guard
                .store
                .apply(&e)
                .and_then(|v| Ok(serde_json::from_value(v)?));
            match out {
                Ok(v) => results.push(v),
                Err(cause) => {
                    guard.closed = true;
                    self.changed.send_replace(());
                    return Err(err(Subject::Apply(e.log_id), Verb::Write, cause));
                }
            }
        }
        self.changed.send_replace(());

        Ok(results)
    }
    async fn get_snapshot_builder(&mut self) -> Self {
        self.clone()
    }
    async fn begin_receiving_snapshot(&mut self) -> S<Box<BoundedSnapshot>> {
        self.access(Subject::Snapshot(None), Verb::Write, |_| Ok(Box::default()))
            .map_err(|e| *e)
    }
    async fn install_snapshot(&mut self, meta: &Meta, data: Box<BoundedSnapshot>) -> S<()> {
        self.access(
            Subject::Snapshot(Some(meta.signature())),
            Verb::Write,
            |s| {
                let image: Value = serde_json::from_slice(bridge::bytes(&data))?;
                require(
                    serde_json::to_vec(&image)? == bridge::bytes(&data),
                    "noncanonical snapshot",
                )?;
                let packet = Packet {
                    checksum: digest(&image)?,
                    image,
                    meta: json!(meta),
                };
                s.install(&packet)?;
                Ok(())
            },
        )
        .map_err(|e| *e)?;
        self.changed.send_replace(());

        Ok(())
    }
    async fn get_current_snapshot(&mut self) -> S<Option<Snapshot<C>>> {
        self.access(Subject::Snapshot(None), Verb::Read, |s| {
            s.current()?.map(snapshot).transpose()
        })
        .map_err(|e| *e)
    }
}
