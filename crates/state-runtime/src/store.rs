use crate::raft_authority::{AuthorityRaftTypes, bridge};
mod identity;
pub(crate) mod inspect;
pub(crate) mod provision;
use openraft::{Entry, EntryPayload, LogId, Vote};
use redb::{Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::Path,
};
type Rows = BTreeMap<String, Value>;
type Id = LogId<u64>;
type V = Vote<u64>;
type E = Entry<AuthorityRaftTypes>;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("authority-f1-v1");
fn require(ok: bool, reason: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(reason.into()) }
}

const LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("log-f1");
const SM: TableDefinition<&str, &[u8]> = TableDefinition::new("state-f1");
fn pack(k: &str, v: &impl Serialize) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v)?;
    require(b.len() <= limit(k), "capacity")?;
    let mut data = Sha256::new()
        .chain_update(k)
        .chain_update([0])
        .chain_update(&b)
        .finalize()
        .to_vec();
    data.extend(b);
    Ok(data)
}
fn parse<T: DeserializeOwned + Serialize>(k: &str, data: &[u8]) -> Result<T> {
    require((33..=32 + limit(k)).contains(&data.len()), "length")?;
    let v: T = serde_json::from_slice(&data[32..])?;
    require(data == pack(k, &v)?, "integrity")?;
    Ok(v)
}
fn get<T: DeserializeOwned + Serialize>(
    tab: &impl ReadableTable<&'static str, &'static [u8]>,
    k: &str,
) -> Result<T> {
    parse(k, tab.get(k)?.ok_or("missing")?.value())
}

fn key(i: u64) -> String {
    format!("log/{i}")
}
fn entry(t: &impl ReadableTable<u64, &'static [u8]>, i: u64) -> Result<E> {
    let e: E = parse(&key(i), t.get(i)?.ok_or("missing entry")?.value())?;
    require(e.log_id.index == i, "displaced entry")?;
    Ok(e)
}

fn tx(db: &Database) -> Result<redb::WriteTransaction> {
    let mut t = db.begin_write()?;
    t.set_durability(Durability::Immediate);
    t.set_two_phase_commit(true);
    Ok(t)
}

#[derive(Debug)]
struct Boundary {
    operation: &'static str,
    stage: &'static str,
    home: std::path::PathBuf,
    cause: Box<dyn std::error::Error>,
}
impl std::fmt::Display for Boundary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} home/lock={:?} file=metadata.redb parent={:?}: {}",
            self.operation,
            self.stage,
            self.home,
            self.home.parent(),
            self.cause
        )
    }
}
impl std::error::Error for Boundary {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}
struct Home {
    op: &'static str,
    path: std::path::PathBuf,
}
impl Home {
    fn resolve(op: &'static str, p: &Path) -> Result<Self> {
        // Only a normal final component denotes a store. Anchor once, without
        // canonicalizing a missing target or resolving '..' through aliases.
        let mut home = Self {
            op,
            path: p.to_owned(),
        };
        home.at(
            "target",
            require(
                p.file_name().is_some()
                    && !p.ends_with("..")
                    && !p.as_os_str().as_encoded_bytes().ends_with(b"/.")
                    && !p.components().any(|c| c == std::path::Component::ParentDir),
                "invalid target",
            ),
        )?;
        home.path = home
            .at("current directory", std::env::current_dir())?
            .join(p);
        Ok(home)
    }
    fn at<T, E: Into<Box<dyn std::error::Error>>>(
        &self,
        stage: &'static str,
        r: std::result::Result<T, E>,
    ) -> Result<T> {
        r.map_err(|e| {
            Box::new(Boundary {
                operation: self.op,
                stage,
                home: self.path.clone(),
                cause: e.into(),
            }) as _
        })
    }
    fn owner(&self) -> Result<File> {
        let dir = self.at("home metadata", self.path.symlink_metadata())?;
        self.at("home type", require(dir.is_dir(), "unsafe directory"))?;
        let f = self.at("open owner", File::open(&self.path))?;
        self.at("exclusive lock", f.try_lock())?;
        Ok(f)
    }
    fn sync(&self, lock: &File) -> Result<()> {
        let file = self.at("open for sync", File::open(self.path.join("metadata.redb")))?;
        self.at("file sync", file.sync_all())?;
        self.at("home sync", lock.sync_all())?;
        let parent = self.at(
            "open parent",
            File::open(self.path.parent().ok_or("no parent")?),
        )?;
        self.at("parent sync", parent.sync_all())
    }
}

const MAPS: [&str; 5] = ["authorities", "resources", "fences", "requests", "receipts"];
fn split(m: &Value) -> Result<Rows> {
    let mut out = Rows::new();
    for (name, v) in m.as_object().ok_or("machine")? {
        match name.as_str() {
            "lifecycle_pairs" => {
                for pair in v.as_array().ok_or("pairs")? {
                    let id = &pair["receipt"]["reference"]["key"];
                    let k = format!("s/p/{}/{}", id["generation"], id["sequence"]);
                    require(out.insert(k, pair.clone()).is_none(), "duplicate")?;
                }
            }
            "peer_admissions" => {
                out.insert("s/profile".into(), v["profile"].clone());
                for (i, row) in v["rows"].as_array().ok_or("slots")?.iter().enumerate() {
                    out.insert(format!("s/a/{i}"), row.clone());
                }
            }
            k if MAPS.contains(&k) => {
                for (id, value) in v.as_object().ok_or("map")? {
                    out.insert(format!("s/{name}/{id}"), value.clone());
                }
            }
            _ => {
                out.insert(format!("s/{name}"), v.clone());
            }
        }
    }
    require(
        out.len() <= MAX_ROWS && out.keys().all(|k| k.len() <= 512),
        "capacity",
    )?;
    Ok(out)
}
fn assemble(rows: &Rows) -> Result<Value> {
    let mut m = json!({});
    for k in MAPS {
        m[k] = json!({});
    }
    let mut pairs = Vec::new();
    if let Some(profile) = rows.get("s/profile") {
        m["peer_admissions"] = json!({"profile":profile,"rows":[null,null,null]});
    }
    for (k, v) in rows {
        let key = k.strip_prefix("s/").ok_or("prefix")?;
        match key.split_once('/') {
            Some(("p", _)) => pairs.push(v),
            Some(("a", n)) => {
                let i = n.parse::<usize>()?;
                require(i < 3 && rows.contains_key("s/profile"), "slot")?;
                m["peer_admissions"]["rows"][i] = v.clone();
            }
            Some((map, id)) if MAPS.contains(&map) => m[map][id] = v.clone(),
            Some(_) => return Err("unknown".into()),
            None if key != "profile" => m[key] = v.clone(),
            _ => (),
        }
    }
    require(
        pairs.len() <= crate::raft_authority::D1C_REQUEST_CAPACITY,
        "pair bound",
    )?;
    pairs.sort_by_key(|v| v["receipt"]["reference"]["key"]["sequence"].as_u64());
    if !pairs.is_empty() {
        m["lifecycle_pairs"] = json!(pairs);
    }
    require(split(&m)? == *rows, "canonical")?;
    Ok(m)
}
fn read_sm(r: &redb::ReadTransaction) -> Result<Rows> {
    let t = r.open_table(SM)?;
    require(t.len()? <= MAX_ROWS as u64, "row bound")?;
    let mut out = Rows::new();
    for item in t.iter()? {
        let (k, v) = item?;
        require(k.value().len() <= 512, "key bound")?;
        out.insert(k.value().to_owned(), parse(k.value(), v.value())?);
    }
    Ok(out)
}
fn patch(w: &redb::WriteTransaction, old: &Rows, new: &Rows) -> Result<Rows> {
    let mut t = w.open_table(SM)?;
    let mut writes = Rows::new();
    for k in old.keys().filter(|k| !new.contains_key(*k)) {
        t.remove(k.as_str())?;
        writes.insert(k.clone(), json!("delete"));
    }
    for (k, v) in new {
        if old.get(k) != Some(v) {
            let bytes = pack(k, v)?;
            t.insert(k.as_str(), bytes.as_slice())?;
            writes.insert(k.clone(), json!(bytes.len()));
        }
    }
    Ok(writes)
}

const MAX_ROWS: usize = 512;
const LOG_PAYLOAD: usize = 42 * 1024;
// Worst-case logical reservation, NOT a filesystem or heap guarantee.
const LOG_SLOT: u64 = size_of::<u64>() as u64 + 32 + LOG_PAYLOAD as u64;
pub const MAX_LOG_BUDGET: u64 = 512 * 1024 * 1024;
fn limit(k: &str) -> usize {
    match k {
        "snapshot" => 1048576,
        "header" => 4096,
        _ if k.starts_with("log/") => LOG_PAYLOAD,
        _ => 65536,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Binding {
    pub voter: u64,
    pub peer: String,
    pub genesis: Value,
    pub capacity: u64,
    pub batch: usize,
}
impl Binding {
    /// For new homes only. The existing header always records slots, never bytes.
    pub fn with_log_budget(mut self, bytes: u64) -> Result<Self> {
        require((LOG_SLOT..=MAX_LOG_BUDGET).contains(&bytes), "log budget")?;
        self.capacity = bytes / LOG_SLOT;
        Ok(self)
    }

    fn header(&self) -> Result<Value> {
        require(
            (1..=MAX_LOG_BUDGET / LOG_SLOT).contains(&self.capacity)
                && (1..=20).contains(&self.batch),
            "limits",
        )?;
        let group = bridge::context(&self.genesis, self.voter, &self.peer)?;
        Ok(
            json!({"schema":"redb-f1/2","group":group,"node":self.voter,"peer":self.peer,"profile":digest(&self.genesis)?,"capacity":self.capacity,"batch":self.batch}),
        )
    }
}
fn digest(v: &Value) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(v)?)))
}
fn id(v: &Value) -> Result<Id> {
    Ok(serde_json::from_value(v.clone())?)
}
fn applied(m: &Value) -> Result<Option<Id>> {
    Ok(serde_json::from_value(m["last_applied"].clone())?)
}
fn next(x: Option<Id>) -> Result<u64> {
    Ok(match x {
        None => 0,
        Some(i) => i.index.checked_add(1).ok_or("end")?,
    })
}
fn valid(i: Id) -> bool {
    if i.index == 0 {
        i == Id::default()
    } else {
        i.index < u64::MAX && i.leader_id.term > 0 && (1..=3).contains(&i.leader_id.node_id)
    }
}
fn compatible(x: Id, y: Id) -> bool {
    x.index <= y.index
        && (if x.index == y.index {
            x == y
        } else {
            x.leader_id == y.leader_id || x.leader_id.term < y.leader_id.term
        })
}
fn validate_vote(v: V) -> Result<()> {
    require((1..=3).contains(&v.leader_id.node_id), "vote identity")
}
fn check_entry(b: &Binding, prev: Option<Id>, e: &E) -> Result<()> {
    require(
        valid(e.log_id)
            && next(prev)? == e.log_id.index
            && prev.is_none_or(|x| compatible(x, e.log_id)),
        "log order",
    )?;
    require(
        e.log_id.index != 0 || matches!(e.payload, EntryPayload::Membership(_)),
        "initial membership",
    )?;
    bridge::admissible(&b.genesis, e)
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub meta: Value,
    pub image: Value,
    pub checksum: String,
}
impl Packet {
    fn verify(&self, b: &Binding, prior: &Value) -> Result<Id> {
        let m = &self.image["machine"];
        let last = id(&self.meta["last_log_id"])?;
        require(
            self.meta == self.image["meta"]
                && valid(last)
                && self.image["format_version"] == 6
                && self.meta["snapshot_id"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 128)
                && pack("snapshot", &self.image)?.len() <= 1048576 + 32
                && digest(&self.image)? == self.checksum,
            "snapshot identity",
        )?;
        bridge::validate_snapshot(b.genesis.clone(), m.clone(), self.image.clone())?;
        bridge::validate_snapshot(prior.clone(), m.clone(), self.image.clone())?;
        Ok(last)
    }
}
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Publication {
    serial: u64,
    active: Option<String>,
}
pub struct Store {
    incarnation: u128,
    db: Database,
    _lock: File,
    b: Binding,
    pending: Option<Value>,
}
fn put(w: &redb::WriteTransaction, k: &str, v: &impl Serialize) -> Result<()> {
    w.open_table(TABLE)?.insert(k, pack(k, v)?.as_slice())?;
    Ok(())
}
fn machine(w: &redb::WriteTransaction, old: &Rows, m: &Value) -> Result<()> {
    let rows = split(m)?;
    require(assemble(&rows)? == *m, "machine encoding")?;
    patch(w, old, &rows)?;
    put(w, "root", &digest(m)?)
}
fn lookup(r: &redb::ReadTransaction, i: u64) -> Result<Option<E>> {
    let tab = r.open_table(LOG)?;
    if tab.get(i)?.is_none() {
        return Ok(None);
    }
    Ok(Some(entry(&tab, i)?))
}
fn covered(r: &redb::ReadTransaction, x: Id) -> Result<bool> {
    Ok(
        get::<Option<Id>>(&r.open_table(TABLE)?, "purged")? == Some(x)
            || lookup(r, x.index)?.is_some_and(|e| e.log_id == x),
    )
}
impl Store {
    pub(crate) fn recover_context(
        p: &Path,
        derive: impl FnOnce(Value) -> Result<Binding>,
    ) -> Result<Self> {
        let h = Home::resolve("reopen", p)?;
        let lock = h.owner()?;
        let path = h.path.join("metadata.redb");
        let m = h.at("metadata", path.symlink_metadata())?;
        require(m.is_file() && m.nlink() == 1 && m.len() > 0, "unsafe file")?;
        let db = h.at("open", Database::open(path))?;
        // Decoding is not trust. Compare the reconstructed genesis to the
        // external assignment before validating any state for service.
        let b = derive(assemble(&read_sm(&db.begin_read()?)?)?)?;
        let incarnation = h.at("incarnation", provision::resolve(&h.path, &b, false))?;
        let store = Self {
            incarnation,
            db,
            _lock: lock,
            b,
            pending: None,
        };
        h.at("recover", store.validate())?;
        h.sync(&store._lock)?;
        Ok(store)
    }

    pub fn initialize(p: &Path, b: Binding) -> Result<Self> {
        Self::access(p, b, true)
    }
    pub fn reopen(p: &Path, b: Binding) -> Result<Self> {
        Self::access(p, b, false)
    }
    fn access(p: &Path, b: Binding, new: bool) -> Result<Self> {
        let mut header = b.header()?;
        let h = Home::resolve(if new { "initialize" } else { "reopen" }, p)?;
        if new {
            h.at("create directory", fs::create_dir(&h.path))?
        }
        let lock = h.owner()?;
        let incarnation = h.at("incarnation", provision::resolve(&h.path, &b, new))?;
        header["incarnation"] = json!(format!("{incarnation:032x}"));
        let path = h.path.join("metadata.redb");
        if !new {
            let m = h.at("metadata", path.symlink_metadata())?;
            require(m.is_file() && m.nlink() == 1 && m.len() > 0, "unsafe file")?;
        }
        let db = if new {
            let f = h.at(
                "exclusive create",
                File::options()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .open(&path),
            )?;
            let backend = redb::backends::FileBackend::new(f)?;
            let db = h.at("create", Database::builder().create_with_backend(backend))?;
            let w = h.at("begin", tx(&db))?;
            w.open_table(LOG)?;
            put(&w, "header", &header)?;
            for k in ["vote", "commit", "tail", "purged", "snapshot"] {
                put(&w, k, &Value::Null)?
            }
            put(&w, "publication", &Publication::default())?;
            machine(&w, &Rows::new(), &b.genesis)?;
            h.at("initial commit", w.commit())?;
            db
        } else {
            h.at("open", Database::open(path))?
        };
        let store = Self {
            incarnation,
            db,
            _lock: lock,
            b,
            pending: None,
        };
        h.at("recover", store.validate())?;
        h.sync(&store._lock)?;
        Ok(store)
    }
    fn read(&self) -> Result<redb::ReadTransaction> {
        require(self.pending.is_none(), "quarantined")?;
        Ok(self.db.begin_read()?)
    }
    pub fn pending(&self) -> Option<&Value> {
        self.pending.as_ref()
    }
    fn write(
        &mut self,
        op: Value,
        work: impl FnOnce(&redb::WriteTransaction) -> Result<()>,
    ) -> Result<()> {
        require(self.pending.is_none(), "quarantined")?;
        let w = tx(&self.db)?;
        if let Err(e) = work(&w) {
            w.abort()?;
            return Err(e);
        }
        self.pending = Some(op);
        w.commit()?;
        self.pending = None;
        Ok(())
    }
    pub fn vote(&self) -> Result<Option<V>> {
        get(&self.read()?.open_table(TABLE)?, "vote")
    }
    pub fn save_vote(&mut self, v: V) -> Result<()> {
        validate_vote(v)?;
        require(self.vote()?.is_none_or(|old| v >= old), "vote regression")?;
        self.write(json!({"vote":v}), |w| put(w, "vote", &v))
    }
    pub fn committed(&self) -> Result<Option<Id>> {
        get(&self.read()?.open_table(TABLE)?, "commit")
    }
    pub fn commit(&mut self, x: Id) -> Result<()> {
        require(
            covered(&self.read()?, x)? && self.committed()?.is_none_or(|c| compatible(c, x)),
            "commit coverage",
        )?;
        self.write(json!({"commit":x}), |w| put(w, "commit", &x))
    }

    pub fn positions(&self) -> Result<(Option<Id>, Option<Id>, Option<Id>)> {
        let r = self.read()?;
        let t = r.open_table(TABLE)?;
        let p = get(&t, "purged")?;
        Ok((lookup(&r, next(p)?)?.map(|e| e.log_id), get(&t, "tail")?, p))
    }

    pub fn append(&mut self, es: &[E]) -> Result<()> {
        let r = self.read()?;
        require(!es.is_empty() && es.len() <= self.b.batch, "batch")?;
        let t = r.open_table(TABLE)?;
        let log = r.open_table(LOG)?;
        let mut tail: Option<Id> = get(&t, "tail")?;
        let mut count = log.len()?;
        let mut change = vec![];
        for (n, e) in es.iter().enumerate() {
            let i = e.log_id.index;
            if n > 0 {
                require(
                    es[n - 1].log_id.index.checked_add(1) == Some(i),
                    "batch order",
                )?
            }
            if let Some(old) = lookup(&r, i)? {
                require(json!(old) == json!(e), "conflict requires truncate")?;
                continue;
            }
            check_entry(&self.b, tail, e)?;
            count = count.checked_add(1).ok_or("log count overflow")?;
            require(count <= self.b.capacity, "log capacity")?;
            change.push((i, pack(&key(i), e)?));
            tail = Some(e.log_id)
        }
        self.write(json!({"append":es}), |w| {
            let mut l = w.open_table(LOG)?;
            for (i, b) in change {
                l.insert(i, b.as_slice())?;
            }
            put(w, "tail", &tail)
        })
    }
    pub fn truncate(&mut self, x: Id) -> Result<()> {
        let r = self.read()?;
        let t = r.open_table(TABLE)?;
        require(
            self.committed()?.is_none_or(|c| c.index < x.index),
            "committed suffix",
        )?;
        let p: Option<Id> = get(&t, "purged")?;
        let tail: Option<Id> = get(&t, "tail")?;
        if next(tail)? == x.index && valid(x) && tail.is_none_or(|i| compatible(i, x)) {
            return Ok(());
        }
        require(
            lookup(&r, x.index)?.is_some_and(|e| e.log_id == x),
            "truncation identity",
        )?;
        let prior = if next(p)? == x.index {
            p
        } else {
            Some(entry(&r.open_table(LOG)?, x.index.checked_sub(1).ok_or("index")?)?.log_id)
        };
        let last = tail.ok_or("tail")?;
        self.write(json!({"truncate":x}), |w| {
            let mut l = w.open_table(LOG)?;
            for i in x.index..=last.index {
                require(l.remove(i)?.is_some(), "missing suffix")?
            }
            put(w, "tail", &prior)
        })
    }
    pub fn apply(&mut self, e: &E) -> Result<Value> {
        let r = self.read()?;
        let old = read_sm(&r)?;
        let m = assemble(&old)?;
        require(
            next(applied(&m)?)? == e.log_id.index
                && self.committed()?.is_some_and(|x| compatible(e.log_id, x))
                && json!(lookup(&r, e.log_id.index)?) == json!(e),
            "uncommitted, repeated or incompatible apply",
        )?;
        let (m, out) = bridge::transition(m, e)?;
        self.write(json!({"apply":e}), |w| machine(w, &old, &m))?;
        Ok(out)
    }

    pub fn current(&self) -> Result<Option<Packet>> {
        let r = self.read()?;
        let t = r.open_table(TABLE)?;
        let publication: Publication = get(&t, "publication")?;
        let image: Value = get(&t, "snapshot")?;
        match publication.active {
            None => {
                require(
                    image.is_null() && publication.serial == 0,
                    "missing publication",
                )?;
                Ok(None)
            }
            Some(checksum) => {
                let p = Packet {
                    meta: image["meta"].clone(),
                    image,
                    checksum,
                };
                p.verify(&self.b, &self.b.genesis)?;
                identity::verify(self, &p, publication.serial)?;
                Ok(Some(p))
            }
        }
    }
    pub fn publish(&mut self) -> Result<Packet> {
        let r = self.read()?;
        let m = assemble(&read_sm(&r)?)?;
        let mut publication: Publication = get(&r.open_table(TABLE)?, "publication")?;
        publication.serial = publication.serial.checked_add(1).ok_or("serial")?;
        let mut image = json!({"format_version":6,"meta":{"last_log_id":m["last_applied"],"last_membership":m["membership"]},"machine":m});
        let sid = identity::encode(
            &self.b,
            self.b.voter,
            self.incarnation,
            publication.serial,
            &image,
        )?;
        image["meta"]["snapshot_id"] = json!(sid);
        let meta = image["meta"].clone();
        let packet = Packet {
            meta,
            checksum: digest(&image)?,
            image,
        };
        packet.verify(&self.b, &m)?;
        identity::verify(self, &packet, publication.serial)?;
        publication.active = Some(packet.checksum.clone());
        self.write(json!({"publish":publication}), |w| {
            put(w, "publication", &publication)?;
            put(w, "snapshot", &packet.image)
        })?;
        Ok(packet)
    }
    pub fn install(&mut self, p: &Packet) -> Result<()> {
        let r = self.read()?;
        let t = r.open_table(TABLE)?;
        let old = read_sm(&r)?;
        let m = assemble(&old)?;
        let x = p.verify(&self.b, &m)?;
        require(applied(&m)?.is_none_or(|a| compatible(a, x)), "regression")?;
        let mut publication: Publication = get(&t, "publication")?;
        identity::verify(self, p, publication.serial)?;
        if let Some(local) = applied(&m)? {
            require(compatible(local, x), "install order")?
        }
        publication.active = Some(p.checksum.clone());
        let tail: Option<Id> = get(&t, "tail")?;
        let purge: Option<Id> = get(&t, "purged")?;
        let c = self.committed()?;
        if tail.is_some_and(|last| last.index >= x.index) {
            require(covered(&r, x)?, "unsupported local conflict")?;
        }
        if tail.is_some_and(|last| last.index >= x.index) {
            let mut check = m.clone();
            for n in next(applied(&m)?)?..=x.index {
                check = bridge::transition(check, &entry(&r.open_table(LOG)?, n)?)?.0;
            }
            require(check == p.image["machine"], "retained prefix conflict")?;
        }
        if let Some(y) = c {
            require(compatible(y, x) || compatible(x, y), "commit conflict")?
        }
        let end = next(tail)?.min(next(Some(x))?);
        self.write(json!({"install":p.meta,"digest":p.checksum}), |w| {
            let mut l = w.open_table(LOG)?;
            for i in next(purge)?..end {
                require(l.remove(i)?.is_some(), "prefix gap")?
            }
            machine(w, &old, &p.image["machine"])?;
            put(w, "publication", &publication)?;
            put(w, "snapshot", &p.image)?;
            put(w, "purged", &x)?;
            if c.is_none_or(|i| i.index < x.index) {
                put(w, "commit", &x)?
            }
            if tail.is_none_or(|i| i.index < x.index) {
                put(w, "tail", &x)?
            }
            Ok(())
        })
    }
    pub fn purge(&mut self, x: Id) -> Result<bool> {
        let r = self.read()?;
        let t = r.open_table(TABLE)?;
        let old = get::<Option<Id>>(&t, "purged")?;
        if old == Some(x) {
            return Ok(true);
        }
        let basis = match self.current()? {
            Some(p) => Some(id(&p.meta["last_log_id"])?),
            None => applied(&assemble(&read_sm(&r)?)?)?,
        };
        if basis.is_none_or(|a| a.index < x.index) {
            return Ok(false);
        }
        require(
            lookup(&r, x.index)?.is_some_and(|e| e.log_id == x),
            "purge identity",
        )?;
        self.write(json!({"purge":x}), |w| {
            let mut l = w.open_table(LOG)?;
            for i in next(old)?..=x.index {
                require(l.remove(i)?.is_some(), "missing prefix")?
            }
            put(w, "purged", &x)
        })?;
        Ok(true)
    }
    pub fn validate(&self) -> Result<Value> {
        let r = self.read()?;
        let t = r.open_table(TABLE)?;
        let l = r.open_table(LOG)?;
        let mut expected = self.b.header()?;
        expected["incarnation"] = json!(format!("{:032x}", self.incarnation));
        let header = get::<Value>(&t, "header")?;
        require(
            header["schema"] != "redb-f1/1",
            "legacy store: migration unavailable",
        )?;
        require(
            r.list_tables()?.count() == 3
                && r.list_multimap_tables()?.count() == 0
                && t.len()? == 8
                && l.len()? <= self.b.capacity
                && header == expected,
            "schema or binding",
        )?;
        let vote = self.vote()?;
        if let Some(v) = vote {
            validate_vote(v)?
        }
        let m = assemble(&read_sm(&r)?)?;
        let a = applied(&m)?;
        require(
            digest(&m)? == get::<String>(&t, "root")?,
            "machine inventory",
        )?;
        let p: Option<Id> = get(&t, "purged")?;
        let c = self.committed()?;
        let publication: Publication = get(&t, "publication")?;
        let snap = self.current()?.map(|s| s.image);
        let s = snap
            .as_ref()
            .map(|x| id(&x["meta"]["last_log_id"]))
            .transpose()?;
        for pos in [a, c, s].into_iter().flatten() {
            require(valid(pos) && covered(&r, pos)?, "coverage")?
        }
        if let Some(x) = s {
            require(
                a.is_some_and(|y| compatible(x, y)),
                "snapshot beyond applied",
            )?
        }
        if let Some(x) = p {
            require(
                valid(x) && s.or(a).is_some_and(|y| compatible(x, y)),
                "unsafe purge",
            )?
        }
        let mut prev = p;
        let mut logs = BTreeMap::new();
        if p.is_some() && s.is_none() {
            bridge::consistent(&self.b.genesis, &m)?
        }
        let mut replay = match &snap {
            Some(x) => Some(x["machine"].clone()),
            None if p.is_none() => Some(self.b.genesis.clone()),
            _ => None,
        };
        for row in l.iter()? {
            let i = row?.0.value();
            let e = entry(&l, i)?;
            check_entry(&self.b, prev, &e)?;
            if i >= next(s)?
                && a.is_some_and(|x| i <= x.index)
                && let Some(v) = replay.take()
            {
                replay = Some(bridge::transition(v, &e)?.0)
            }
            prev = Some(e.log_id);
            logs.insert(i, e);
        }
        require(
            prev == get::<Option<Id>>(&t, "tail")? && replay.is_none_or(|value| value == m),
            "tail or applied state",
        )?;
        let input = json!({"format_version":6,"node_identity":{"cluster_name":self.b.header()?["group"],"stable_node_identity":self.b.peer,"raft_node_id":self.b.voter},"vote":vote,"committed":c,"purged":p,"logs":logs,"machine":m,"snapshot":snap,"snapshot_index":publication.serial});
        bridge::recovered(input.clone())?;
        Ok(input)
    }
}

pub mod adapter;
