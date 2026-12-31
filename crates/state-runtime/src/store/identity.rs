use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};

fn canonical(v: &Value) -> bool {
    match v {
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::Object(o) => {
            o.keys().zip(o.keys().skip(1)).all(|(a, b)| a < b) && o.values().all(canonical)
        }
        Value::Array(a) => a.iter().all(canonical),
        _ => true,
    }
}
pub(super) fn encode(
    b: &Binding,
    voter: u64,
    inc: u128,
    seq: u64,
    unsigned: &Value,
) -> Result<String> {
    require(
        voter != 0
            && inc != 0
            && seq != 0
            && unsigned["meta"].get("snapshot_id").is_none()
            && canonical(unsigned)
            && canonical(&b.genesis),
        "identity inputs",
    )?;
    let group = bridge::context(&b.genesis, b.voter, &b.peer)?;
    let mut hash = Sha256::new();
    hash.update(b"trincaro/snapshot/s1\0");
    let profile = Sha256::digest(serde_json::to_vec(&b.genesis)?);
    let image = serde_json::to_vec(unsigned)?;
    for field in [
        voter.to_be_bytes().as_slice(),
        &inc.to_be_bytes(),
        &seq.to_be_bytes(),
        group.as_bytes(),
        &profile[..],
        &image,
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    Ok(format!(
        "s1:{voter:016x}:{inc:032x}:{seq:016x}:{}",
        URL.encode(hash.finalize())
    ))
}

pub(super) fn parse_id(s: &str) -> Result<(u64, u128, u64)> {
    if let Some(t) = s.strip_prefix("authority-")
        && t.parse::<u64>().is_ok_and(|n| n > 0 && n.to_string() == t)
    {
        return Err("legacy snapshot".into());
    }
    require(s.len() == 113 && s.is_ascii(), "identity length")?;
    let mut fields = s.split(':');
    require(fields.next() == Some("s1"), "identity version")?;
    let mut next = |width| -> Result<&str> {
        let v = fields.next().ok_or("identity field")?;
        require(
            v.len() == width
                && v.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "identity hex",
        )?;
        Ok(v)
    };
    let v = u64::from_str_radix(next(16)?, 16)?;
    let i = u128::from_str_radix(next(32)?, 16)?;
    let n = u64::from_str_radix(next(16)?, 16)?;
    let d = fields.next().ok_or("identity digest")?;
    require(
        (1..=3).contains(&v)
            && i != 0
            && n != 0
            && fields.next().is_none()
            && d.len() == 43
            && URL.encode(URL.decode(d)?) == d,
        "identity syntax",
    )?;
    Ok((v, i, n))
}
pub(super) fn verify(store: &Store, p: &Packet, high: u64) -> Result<()> {
    let s = p.meta["snapshot_id"].as_str().ok_or("identity")?;
    let (v, i, n) = parse_id(s)?;
    provision::origin(&store.b, v, i)?;
    require(i != store.incarnation || n <= high, "future local identity")?;
    let mut unsigned = p.image.clone();
    unsigned["meta"]
        .as_object_mut()
        .ok_or("metadata")?
        .remove("snapshot_id");
    require(
        encode(&store.b, v, i, n, &unsigned)? == s,
        "snapshot commitment",
    )
}
