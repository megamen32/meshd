use anyhow::{bail, ensure, Result};
use mesh_core::roster::{public_key, read_signing_key, SignedRoster};
use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
};
use tempfile::NamedTempFile;

fn write_once(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    match tmp.persist_noclobber(path) {
        Ok(_) => (),
        Err(e) if e.error.kind() == ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn ensure_key(path: &Path) -> Result<String> {
    if !path.try_exists()? {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("OS randomness: {e}"))?;
        write_once(path, &seed)?;
    }
    let pubhex = data_encoding::HEXLOWER.encode(read_signing_key(path)?.verifying_key().as_bytes());
    let mut name = path.as_os_str().to_owned();
    name.push(".pub");
    let public = Path::new(&name);
    write_once(public, format!("{pubhex}\n").as_bytes())?;
    ensure!(
        fs::read_to_string(public)?.trim() == pubhex,
        "existing .pub file differs"
    );
    Ok(pubhex)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Invitation {
    domain_pubkey: String,
    envelope: SignedRoster,
}

fn publish(dir: &Path, domain: &str, members: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let key = dir.join("domain.key");
    let pin = ensure_key(&key)?;
    let path = dir.join("roster.json");
    let cache = mesh_core::roster::Cache {
        path: path.clone(),
        key: public_key(&pin)?,
    };
    let mut nodes: Vec<serde_json::Value> = serde_json::from_reader(fs::File::open(members)?)?;
    ensure!(!nodes.is_empty(), "ordered node list is empty");
    for (priority, node) in nodes.iter_mut().enumerate() {
        let row = node
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("expected node object"))?;
        row.insert("priority".into(), priority.into());
        row.insert("roles".into(), serde_json::json!(["candidate"]));
    }
    let previous = if path.try_exists()? {
        Some(cache.load()?)
    } else {
        None
    };
    if let Some(old) = &previous {
        ensure!(old.domain_id == domain, "different domain");
    }
    let version = previous.map_or(1, |r| r.version + 1);
    let payload = serde_json::json!({"domain_id":domain,"version":version,"issued_at_hlc":{"physical_ms":0,"logical":0},"nodes":nodes});
    let envelope = SignedRoster::sign(payload, &read_signing_key(&key)?)?;
    ensure!(
        cache.accept(&envelope)?.1,
        "concurrent roster update; retry"
    );
    let invite = Invitation {
        domain_pubkey: pin,
        envelope,
    };
    serde_json::to_writer(std::io::stdout().lock(), &invite)?;
    Ok(())
}

fn join(dir: &Path) -> Result<()> {
    let invite: Invitation = serde_json::from_reader(std::io::stdin().lock())?;
    let key = public_key(&invite.domain_pubkey)?;
    invite.envelope.verify(&key)?;
    fs::create_dir_all(dir)?;
    let pin = dir.join("domain.key.pub");
    write_once(&pin, format!("{}\n", invite.domain_pubkey).as_bytes())?;
    ensure!(
        public_key(&fs::read_to_string(pin)?)? == key,
        "different domain pin"
    );
    mesh_core::roster::Cache {
        path: dir.join("roster.json"),
        key,
    }
    .accept(&invite.envelope)?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["publish", dir, domain, nodes] => publish(Path::new(dir), domain, Path::new(nodes))?,
        ["join", dir] => join(Path::new(dir))?,
        ["template", mode] => {
            let draft = match *mode {
                "peer" => include_str!("../../examples/rosters/peer.json"),
                "central" => include_str!("../../examples/rosters/central.json"),
                "nested" => include_str!("../../examples/rosters/nested.json"),
                _ => bail!("expected peer, central or nested"),
            };
            print!("{draft}");
        }
        ["keygen", "--key", path] => {
            let pubhex = ensure_key(Path::new(path))?;
            println!("{pubhex}");
        }
        ["sign", path, "--key", key] => {
            let payload = serde_json::from_reader(fs::File::open(path)?)?;
            let key = read_signing_key(Path::new(key))?;
            println!("{}", serde_json::to_string(&SignedRoster::sign(payload, &key)?)?);
        }
        ["verify", path, "--pubkey", key] => {
            let roster = SignedRoster::read(Path::new(path))?.verify(&public_key(key)?)?;
            println!("verified domain={} version={}", roster.domain_id, roster.version);
        }
        _ => bail!("usage: mesh-roster template peer|central|nested | keygen --key FILE | sign ROSTER --key FILE | verify SIGNED --pubkey HEX"),
    }
    Ok(())
}
