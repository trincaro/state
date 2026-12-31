//! Trusted local registry for the isolated provisioner. No automatic bootstrap.
use super::*;
use std::io::Write;
use std::path::PathBuf;
const ROOT: &str = "sid-assignments";
const FILE: &str = "assignments-v1";
const TEMP: &str = "pending-v1";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    home: PathBuf,
    group: String,
    voter: u64,
    peer: String,
    profile: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    prefix: u64,
    group: String,
    profile: String,
    rows: Vec<Assignment>,
}
fn directory() -> Result<PathBuf> {
    let dir = std::env::current_dir()?.join(ROOT);
    require(dir.symlink_metadata()?.is_dir(), "provisioner directory")?;
    Ok(dir)
}
fn save(dir: &Path, ledger: &Registry) -> Result<()> {
    let data = pack(FILE, ledger)?;
    let temp = dir.join(TEMP);
    let mut f = File::options().create_new(true).write(true).open(&temp)?;
    f.write_all(&data)?;
    f.sync_all()?;
    fs::rename(temp, dir.join(FILE))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}
pub(crate) fn bootstrap(prefix: u64, group: &str, genesis: &Value) -> Result<()> {
    require(prefix != 0, "reserved prefix")?;
    fs::create_dir(ROOT)?;
    let dir = directory()?;
    let lock = File::open(&dir)?;
    lock.try_lock()?;
    save(
        &dir,
        &Registry {
            prefix,
            group: group.to_owned(),
            profile: digest(genesis)?,
            rows: Vec::new(),
        },
    )?;
    File::open(dir.parent().ok_or("provisioner parent")?)?.sync_all()?;
    Ok(())
}
fn load(dir: &Path) -> Result<Registry> {
    require(!dir.join(TEMP).try_exists()?, "unresolved provisioning")?;
    let p = dir.join(FILE);
    let m = p.symlink_metadata()?;
    require(
        m.is_file() && m.nlink() == 1 && m.len() <= 65568,
        "assignment file",
    )?;
    let ledger: Registry = parse(FILE, &fs::read(p)?)?;
    require(
        ledger.prefix != 0
            && ledger
                .rows
                .iter()
                .all(|r| r.group == ledger.group && r.profile == ledger.profile),
        "provisioner context",
    )?;
    Ok(ledger)
}
fn number(prefix: u64, n: usize) -> Result<u128> {
    let low = u64::try_from(n)?
        .checked_add(1)
        .ok_or("incarnation exhausted")?;
    Ok((u128::from(prefix) << 64) | u128::from(low))
}
fn matches(row: &Assignment, h: &Value, voter: u64) -> bool {
    row.voter == voter && h["group"] == row.group && h["profile"] == row.profile
}
pub(super) fn resolve(home: &Path, b: &Binding, new: bool) -> Result<u128> {
    let h = b.header()?;
    let dir = directory()?;
    let path = home.canonicalize()?;
    require(
        path.parent() == dir.parent() && path != dir,
        "not a sibling home",
    )?;
    let lock = File::open(&dir)?;
    lock.try_lock()?;
    let mut ledger = load(&dir)?;
    require(
        h["group"] == ledger.group && h["profile"] == ledger.profile,
        "provisioner binding",
    )?;
    if new {
        let id = number(ledger.prefix, ledger.rows.len())?;
        ledger.rows.push(Assignment {
            home: path,
            voter: b.voter,
            peer: b.peer.clone(),
            group: h["group"].as_str().ok_or("group")?.into(),
            profile: h["profile"].as_str().ok_or("profile")?.into(),
        });
        save(&dir, &ledger)?;
        return Ok(id);
    }
    let (n, row) = ledger
        .rows
        .iter()
        .enumerate()
        .rev()
        .find(|(_, r)| r.home == path)
        .ok_or("unassigned store")?;
    require(
        matches(row, &h, b.voter) && row.peer == b.peer,
        "assignment binding",
    )?;
    number(ledger.prefix, n)
}
pub(super) fn origin(b: &Binding, voter: u64, id: u128) -> Result<()> {
    let ledger = load(&directory()?)?;
    let n = usize::try_from((id as u64).checked_sub(1).ok_or("ordinal")?)?;
    let row = ledger.rows.get(n).ok_or("unknown origin")?;
    let h = b.header()?;
    require(
        number(ledger.prefix, n)? == id
            && matches(row, &h, voter)
            && bridge::context(&b.genesis, voter, &row.peer)? == row.group,
        "creator binding",
    )
}
