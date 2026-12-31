//! Offline experimental inspection only. No listener, initialization or import path.
use super::{Binding, MAX_LOG_BUDGET, Store};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const LEDGER: &str = "sid-assignments/assignments-v1";
const SLOT: u64 = 43048;

fn require(ok: bool, reason: &'static str) -> Result<()> {
    if !ok {
        return Err(reason.into());
    }
    Ok(())
}
fn regular(p: &Path) -> Result<fs::Metadata> {
    let m = p.symlink_metadata()?;
    require(
        m.is_file() && m.nlink() == 1 && m.len() > 0,
        "not a private nonempty file",
    )?;
    Ok(m)
}
fn fingerprint(p: &Path) -> Result<Value> {
    let m = regular(p)?;
    let mut file = File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    require(m.len() == total, "size changed")?;
    Ok(json!({"bytes":total,"sha256":format!("{:x}",h.finalize())}))
}

fn layout(home: &Path) -> Result<()> {
    require(
        home.file_name() == Some(home.as_os_str()) && home != Path::new("sid-assignments"),
        "expected sibling basename",
    )?;
    require(home.symlink_metadata()?.is_dir(), "not a CP home")?;
    require(
        Path::new("sid-assignments").symlink_metadata()?.is_dir(),
        "not a registry",
    )?;
    match fs::symlink_metadata("sid-assignments/pending-v1") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err("unresolved registry".into()),
    }
    require(regular(Path::new(LEDGER))?.len() <= 65568, "ledger length")?;
    regular(&home.join("metadata.redb"))?;
    Ok(())
}

// The caller must fence ALL writers and provide a separately trusted current inventory.
// File hashing is distinct from recovery: redb open can itself modify the file.
fn inventory(home: &Path) -> Result<Value> {
    layout(home)?;
    let owner = File::open(home)?;
    owner.try_lock()?;
    let registry = File::open("sid-assignments")?;
    registry.try_lock()?;
    layout(home)?;
    Ok(
        json!({"format":"stage7-pair-v1","canonical_home":home.canonicalize()?,
        "registry":fingerprint(Path::new(LEDGER))?,
        "database":fingerprint(&home.join("metadata.redb"))?}),
    )
}

fn check(home: &Path, pin: &Value) -> Result<Value> {
    let actual = inventory(home)?;
    require(&actual == pin, "inventory mismatch")?;
    Ok(json!({"bytes_match":true,"validated_reopen":false}))
}

fn validate(home: &Path, b: Binding, pin: &Value) -> Result<Value> {
    require(
        b.batch == 20 && b.capacity == MAX_LOG_BUDGET / SLOT,
        "unsupported profile",
    )?;
    check(home, pin)?;
    let voter = b.voter;
    let capacity = b.capacity;
    let store = Store::reopen(home, b)?;
    let image = store.validate()?;
    require(
        fingerprint(Path::new(LEDGER))? == pin["registry"],
        "registry changed",
    )?;
    let logs = image["logs"].as_object().ok_or("missing log projection")?;
    let retained = logs.len() as u64;
    let (first, tail, purged) = store.positions()?;
    let file = regular(&home.join("metadata.redb"))?;
    Ok(json!({
        "schema":"redb-f1/2","validated_reopen":true,"service_ready":false,
        "voter":voter,"registry":pin["registry"],"first":first,"tail":tail,
        "committed":image["committed"],"applied":image["machine"]["last_applied"],
        "purged":purged,"snapshot":image["snapshot"]["meta"]["snapshot_id"],
        "capacity_entries":capacity,"retained":retained,"free_slots":capacity.checked_sub(retained).ok_or("capacity")?,
        "logical_reserved_bytes":retained*SLOT,"projection_sha256":format!("{:x}",Sha256::digest(serde_json::to_vec(&image)?)),
        "open_file_bytes":file.len(),"open_allocated_bytes":file.blocks()*512
    }))
}
fn input<T: serde::de::DeserializeOwned>(p: &str) -> Result<T> {
    require(regular(Path::new(p))?.len() <= 1048576, "tool input limit")?;
    Ok(serde_json::from_slice(&fs::read(p)?)?)
}
/// Inspect a fenced store. Validation opens the database and may write;
/// operate only on an isolated copy with a separately trusted pin.
pub fn inspect_authority_store(args: &[String]) -> Result<Value> {
    match args {
        [op, h] if op == "inventory" => inventory(Path::new(h)),
        [op, h, p] if op == "check" => check(Path::new(h), &input(p)?),
        [op, h, p, b] if op == "validate-isolated" => validate(Path::new(h), input(b)?, &input(p)?),
        _ => Err(
            "expected inventory HOME | check HOME PIN | validate-isolated HOME PIN BINDING".into(),
        ),
    }
}
