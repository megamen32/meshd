//! Owner-signed domain roster and monotonic, crash-safe local cache.
use anyhow::{anyhow, ensure, Context, Result};
use data_encoding::HEXLOWER_PERMISSIVE;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Hlc {
    pub physical_ms: u64,
    pub logical: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Candidate,
    Relay,
    Leaf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_domain_id: Option<String>,
    pub node_id: String,
    pub name: String,
    pub priority: u32,
    pub roles: Vec<Role>,
    pub relay_url: Option<String>,
    #[serde(default)]
    pub addrs_hint: Vec<SocketAddr>,
    pub limits: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayClass {
    Own,
    Volunteer,
    Public,
}

impl Default for RelayClass {
    fn default() -> Self {
        Self::Own
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RelayLimits {
    pub max_connections: Option<u64>,
    pub max_bytes_per_day: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Relay {
    pub url: String,
    pub node_id: Option<String>,
    #[serde(default)]
    pub class: RelayClass,
    pub weight: Option<u32>,
    pub limits: Option<RelayLimits>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Parent {
    pub domain_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Roster {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ordered_roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_policy: Option<Value>,
    pub domain_id: String,
    pub version: u64,
    pub issued_at_hlc: Hlc,
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub relays: Vec<Relay>,
    pub parent: Option<Parent>,
}

/// Keep the original JSON value: absent optional fields and extensions are signed too.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedRoster {
    pub roster: Value,
    pub signature: String,
}

pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut sorted = value.clone();
    sorted.sort_all_objects();
    Ok(serde_json::to_vec(&sorted)?)
}

pub fn public_key(hex: &str) -> Result<VerifyingKey> {
    let bytes = HEXLOWER_PERMISSIVE
        .decode(hex.trim().as_bytes())
        .context("invalid public key hex")?;
    VerifyingKey::from_bytes(
        bytes
            .as_slice()
            .try_into()
            .context("expected 32-byte public key")?,
    )
    .map_err(|e| anyhow!("invalid Ed25519 public key: {e}"))
}

impl SignedRoster {
    pub fn sign(roster: Value, key: &SigningKey) -> Result<Self> {
        serde_json::from_value::<Roster>(roster.clone()).context("invalid roster")?;
        let signature = key.sign(&canonical_bytes(&roster)?);
        Ok(Self {
            roster,
            signature: data_encoding::HEXLOWER.encode(&signature.to_bytes()),
        })
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<Roster> {
        let bytes = HEXLOWER_PERMISSIVE
            .decode(self.signature.as_bytes())
            .context("invalid signature hex")?;
        let signature =
            Signature::from_slice(&bytes).map_err(|_| anyhow!("expected 64-byte signature"))?;
        key.verify_strict(&canonical_bytes(&self.roster)?, &signature)
            .map_err(|_| anyhow!("roster signature verification failed"))?;
        Ok(serde_json::from_value(self.roster.clone()).context("invalid roster")?)
    }

    pub fn read(path: &Path) -> Result<Self> {
        Ok(serde_json::from_reader(
            File::open(path).with_context(|| format!("read {}", path.display()))?,
        )?)
    }
}

pub struct Cache {
    pub path: PathBuf,
    pub key: VerifyingKey,
}

impl Cache {
    pub fn load(&self) -> Result<Roster> {
        SignedRoster::read(&self.path)?.verify(&self.key)
    }

    /// Returns the effective roster and whether this candidate replaced the cache.
    pub fn accept(&self, candidate: &SignedRoster) -> Result<(Roster, bool)> {
        let next = candidate.verify(&self.key)?;
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        // The lock inode must survive cache renames. All writers re-read under this lock.
        let mut lockname = self.path.as_os_str().to_owned();
        lockname.push(".lock");
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lockname)?;
        lock.lock()?;
        match File::open(&self.path) {
            Ok(file) => {
                let cached = serde_json::from_reader::<_, SignedRoster>(file)
                    .map_err(anyhow::Error::from)
                    .and_then(|s| s.verify(&self.key));
                match cached {
                    Ok(old)
                        if (next.version, next.issued_at_hlc)
                            <= (old.version, old.issued_at_hlc) =>
                    {
                        return Ok((old, false))
                    }
                    Err(e) => eprintln!("Replacing unverifiable roster cache: {e}"),
                    _ => (),
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let mut tmp = NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut tmp, candidate)?;
        tmp.write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path)?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok((next, true))
    }

    pub fn startup(&self, source: Option<&Path>) -> Result<Roster> {
        let Some(path) = source else {
            return self.load();
        };
        match SignedRoster::read(path).and_then(|s| self.accept(&s)) {
            Ok((roster, _)) => Ok(roster),
            Err(e) => {
                let cached = self
                    .load()
                    .with_context(|| format!("incoming roster: {e:#}; no verified cache"))?;
                eprintln!("Using cached roster v{}: {e:#}", cached.version);
                Ok(cached)
            }
        }
    }
}

pub fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let bytes = fs::read(path).context("read private signing key")?;
    ensure!(
        bytes.len() == 32,
        "expected raw 32-byte Ed25519 signing key"
    );
    Ok(SigningKey::from_bytes(bytes.as_slice().try_into()?))
}
