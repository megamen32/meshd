//! Standalone network-only daemon. No application authorization or execution.
#[path = "../named_service.rs"]
mod named_service;

use anyhow::{bail, ensure, Context, Result};
use iroh::{
    endpoint::presets, Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl,
    SecretKey, Watcher,
};
use mesh_core::roster::{public_key, Cache, SignedRoster};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{RwLock, Semaphore},
    time::timeout,
};

const ALPN: &[u8] = b"mesh-core/1";
const RPC: u8 = 2;

#[derive(Deserialize)]
struct Config {
    socket_path: PathBuf,
    roster_file: PathBuf,
    domain_pubkey: String,
    roster_cache: PathBuf,
    key_path: PathBuf,
    bind_addr: Option<SocketAddr>,
    #[serde(default)]
    services: BTreeMap<String, PathBuf>,
    #[serde(default)]
    use_n0_public_relays: bool,
    #[serde(default)]
    relay_only: bool,
}

#[derive(Deserialize)]
struct SendRequest {
    peer: EndpointId,
    #[serde(flatten)]
    request: named_service::Request,
}

struct State {
    endpoint: Endpoint,
    view: RwLock<View>,
    cache: Cache,
    roster_file: PathBuf,
}

struct View {
    peers: BTreeMap<EndpointId, EndpointAddr>,
    roster: mesh_core::roster::Roster,
}

fn load_key(path: &Path) -> Result<SecretKey> {
    fn read(path: &Path) -> Result<SecretKey> {
        Ok(SecretKey::from_bytes(
            fs::read(path)?
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid node key length"))?,
        ))
    }
    match read(path) {
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            ()
        }
        result => return result,
    }
    let parent = path.parent().context("missing key directory")?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    let key = SecretKey::generate();
    file.write_all(&key.to_bytes())?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(path) {
        Ok(_) => Ok(key),
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => read(path),
        Err(e) => Err(e.into()),
    }
}

async fn setup(config: &Config) -> Result<(Arc<State>, Arc<named_service::Services>)> {
    let cache = Cache {
        path: config.roster_cache.clone(),
        key: public_key(&config.domain_pubkey)?,
    };
    let roster = cache.startup(Some(&config.roster_file))?;
    let key = load_key(&config.key_path)?;
    let peers = peer_map(&roster, key.public())?;
    let relays: Vec<RelayUrl> = roster
        .relays
        .iter()
        .map(|r| r.url.parse())
        .collect::<std::result::Result<_, _>>()?;
    let mut builder = if config.use_n0_public_relays && relays.is_empty() {
        Endpoint::builder(presets::N0)
    } else {
        let mode = if relays.is_empty() {
            RelayMode::Disabled
        } else {
            RelayMode::Custom(RelayMap::from_iter(relays))
        };
        Endpoint::builder(presets::Minimal).relay_mode(mode)
    };
    if config.relay_only {
        builder = builder.clear_ip_transports();
    } else if let Some(addr) = config.bind_addr {
        builder = builder.clear_ip_transports().bind_addr(addr)?;
    }
    let endpoint = builder
        .secret_key(key)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    let services = Arc::new(named_service::Services::new(config.services.clone()));
    Ok((
        Arc::new(State {
            endpoint,
            view: RwLock::new(View { peers, roster }),
            cache,
            roster_file: config.roster_file.clone(),
        }),
        services,
    ))
}

fn peer_map(
    roster: &mesh_core::roster::Roster,
    own_id: EndpointId,
) -> Result<BTreeMap<EndpointId, EndpointAddr>> {
    let mut peers = BTreeMap::new();
    for node in &roster.nodes {
        let id: EndpointId = node.node_id.parse()?;
        let mut addr = EndpointAddr::new(id);
        for ip in &node.addrs_hint {
            addr = addr.with_ip_addr(*ip);
        }
        if let Some(relay) = &node.relay_url {
            addr = addr.with_relay_url(relay.parse::<RelayUrl>()?);
        }
        ensure!(peers.insert(id, addr).is_none(), "duplicate peer identity");
    }
    ensure!(peers.contains_key(&own_id), "local identity not in roster");
    Ok(peers)
}

async fn receive(state: Arc<State>, services: Arc<named_service::Services>) {
    let connections = Arc::new(Semaphore::new(64));
    let streams = Arc::new(Semaphore::new(64));
    while let Some(incoming) = state.endpoint.accept().await {
        let Ok(connection_permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let services = services.clone();
        let state = state.clone();
        let streams = streams.clone();
        tokio::spawn(async move {
            let _connection_permit = connection_permit;
            let Ok(conn) = incoming.await else { return };
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(stream_permit) = streams.clone().try_acquire_owned() else {
                    continue;
                };
                let services = services.clone();
                let state = state.clone();
                let peer = conn.remote_id();
                tokio::spawn(async move {
                    let _stream_permit = stream_permit;
                    let _ = timeout(named_service::DEADLINE, async {
                        let kind = recv.read_u8().await?;
                        ensure!(kind == RPC, "unsupported frame");
                        let input = recv.read_to_end(named_service::LIMIT).await?;
                        let view = state.view.read().await;
                        ensure!(view.peers.contains_key(&peer), "unlisted RPC caller");
                        let reply = services.call(peer, &input).await?;
                        send.write_all(&reply).await?;
                        send.finish()?;
                        Ok::<_, anyhow::Error>(())
                    })
                    .await;
                });
            }
        });
    }
}

async fn send(state: &State, address: EndpointAddr, input: SendRequest) -> Result<Value> {
    let mut request = input.request;
    if request.task_id.is_empty() {
        request.task_id = format!(
            "body-{}",
            data_encoding::HEXLOWER.encode(&Sha256::digest(serde_json::to_vec(&request.body)?))
        );
    }
    let bytes = serde_json::to_vec(&request)?;
    ensure!(bytes.len() <= named_service::LIMIT, "request too large");
    timeout(named_service::DEADLINE, async {
        let conn = state.endpoint.connect(address, ALPN).await?;
        let (mut tx, mut rx) = conn.open_bi().await?;
        tx.write_u8(RPC).await?;
        tx.write_all(&bytes).await?;
        tx.finish()?;
        Ok::<Value, anyhow::Error>(serde_json::from_slice(
            &rx.read_to_end(named_service::LIMIT).await?,
        )?)
    })
    .await?
}

async fn response(stream: &mut UnixStream, status: &str, body: Value) -> Result<()> {
    let body = serde_json::to_vec(&body)?;
    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn handle(mut stream: UnixStream, owner: u32, state: Arc<State>) -> Result<()> {
    let uid = stream.peer_cred()?.uid();
    ensure!(uid == owner || uid == 0, "foreign local peer");
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        ensure!(header.len() < 8192, "headers too large");
        header.push(stream.read_u8().await?);
    }
    let header = std::str::from_utf8(&header)?;
    let mut lines = header.split("\r\n");
    let mut first = lines.next().context("request line")?.split_whitespace();
    let method = first.next().context("method")?;
    let path = first.next().context("path")?;
    ensure!(
        first.next() == Some("HTTP/1.1") && first.next().is_none(),
        "bad request line"
    );
    let mut length = None;
    let mut content_type = None;
    for line in lines.filter(|s| !s.is_empty()) {
        let (name, value) = line.split_once(':').context("bad header")?;
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                ensure!(length.is_none(), "duplicate length");
                length = Some(value.trim().parse::<usize>()?);
            }
            "content-type" => {
                ensure!(content_type.is_none(), "duplicate content type");
                content_type = Some(value.trim());
            }
            "transfer-encoding" => bail!("transfer encoding unsupported"),
            _ => (),
        }
    }
    if method == "GET" {
        ensure!(length.unwrap_or(0) == 0, "GET body");
        let view = state.view.read().await;
        return match path {
            "/v1/status" => {
                let relay = state.endpoint.home_relay_status().get().iter()
                    .find(|item| item.is_connected()).map(|item| item.url().clone());
                response(&mut stream, "200 OK", json!({"node_id":state.endpoint.id(),"roster":view.roster,"relay":relay})).await
            },
            "/v1/peers" => response(&mut stream, "200 OK", json!({"peers":view.peers.keys().filter(|id| **id != state.endpoint.id()).collect::<Vec<_>>()})).await,
            _ => response(&mut stream, "404 Not Found", json!({"error":"unknown_operation"})).await,
        };
    }
    ensure!(
        method == "POST" && (path == "/v1/send" || path == "/v1/roster/reload"),
        "unsupported operation"
    );
    let length = length.context("length required")?;
    ensure!(
        length <= named_service::LIMIT && content_type == Some("application/json"),
        "invalid request"
    );
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    if path == "/v1/roster/reload" {
        if serde_json::from_slice::<Value>(&body).ok() != Some(json!({})) {
            return response(
                &mut stream,
                "400 Bad Request",
                json!({"error":"invalid_request"}),
            )
            .await;
        }
        let mut view = state.view.write().await;
        let updated = (|| -> Result<View> {
            let candidate = SignedRoster::read(&state.roster_file)?;
            let next = candidate.verify(&state.cache.key)?;
            ensure!(next.domain_id == view.roster.domain_id, "domain changed");
            ensure!(
                (next.version, next.issued_at_hlc)
                    > (view.roster.version, view.roster.issued_at_hlc),
                "roster is not newer"
            );
            ensure!(
                serde_json::to_value(&next.relays)? == serde_json::to_value(&view.roster.relays)?,
                "relay changes require restart"
            );
            let peers = peer_map(&next, state.endpoint.id())?;
            let (persisted, accepted) = state.cache.accept(&candidate)?;
            ensure!(
                accepted
                    && (persisted.version, persisted.issued_at_hlc)
                        == (next.version, next.issued_at_hlc),
                "roster cache superseded"
            );
            Ok(View {
                peers,
                roster: persisted,
            })
        })();
        return match updated {
            Ok(next) => {
                let version = next.roster.version;
                *view = next;
                response(&mut stream, "200 OK", json!({"roster_version":version})).await
            }
            Err(_) => {
                response(
                    &mut stream,
                    "409 Conflict",
                    json!({"error":"roster_rejected"}),
                )
                .await
            }
        };
    }
    let input: SendRequest = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(_) => {
            return response(
                &mut stream,
                "400 Bad Request",
                json!({"error":"invalid_request"}),
            )
            .await
        }
    };
    let view = state.view.read().await;
    let Some(address) = view.peers.get(&input.peer).cloned() else {
        return response(
            &mut stream,
            "403 Forbidden",
            json!({"error":"peer_not_trusted"}),
        )
        .await;
    };
    match send(&state, address, input).await {
        Ok(body) => response(&mut stream, "200 OK", body).await,
        Err(_) => {
            response(
                &mut stream,
                "502 Bad Gateway",
                json!({"error":"delivery_unknown"}),
            )
            .await
        }
    }
}

struct OwnedSocket {
    path: PathBuf,
    dev: u64,
    ino: u64,
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.dev() == self.dev && m.ino() == self.ino)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn run(config: Config) -> Result<()> {
    ensure!(
        config.socket_path.is_absolute(),
        "absolute socket path required"
    );
    let parent = config.socket_path.parent().context("socket parent")?;
    let metadata = fs::symlink_metadata(parent)?;
    ensure!(
        metadata.is_dir()
            && metadata.permissions().mode() & 0o777 == 0o700
            && parent.canonicalize()? == parent,
        "canonical private directory required"
    );
    ensure!(
        fs::symlink_metadata(&config.socket_path).is_err(),
        "socket already exists"
    );
    let (state, services) = setup(&config).await?;
    let listener = UnixListener::bind(&config.socket_path)?;
    let socket = fs::symlink_metadata(&config.socket_path)?;
    let _owned = OwnedSocket {
        path: config.socket_path.clone(),
        dev: socket.dev(),
        ino: socket.ino(),
    };
    ensure!(socket.uid() == metadata.uid(), "directory owner mismatch");
    fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
    tokio::spawn(receive(state.clone(), services));
    let permits = Arc::new(Semaphore::new(8));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
            incoming = listener.accept() => {
                let (stream, _) = incoming?;
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                let state = state.clone(); let owner = socket.uid();
                tokio::spawn(async move { let _permit = permit; let _ = timeout(Duration::from_secs(8), handle(stream,owner,state)).await; });
            }
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--config", path] => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(run(toml::from_str(&fs::read_to_string(path)?)?)),
        ["init-config", roster, pubkey, socket, state] => {
            let roster = Path::new(roster).canonicalize()?;
            SignedRoster::read(&roster)?.verify(&public_key(pubkey)?)?;
            let quote = |p: &Path| -> Result<String> {
                Ok(
                    toml::Value::String(p.to_str().context("UTF-8 path required")?.into())
                        .to_string(),
                )
            };
            let state = Path::new(state);
            println!("socket_path = {}\nroster_file = {}\ndomain_pubkey = {:?}\nroster_cache = {}\nkey_path = {}\nuse_n0_public_relays = false",quote(Path::new(socket))?,quote(&roster)?,pubkey,quote(&state.join("roster.json"))?,quote(&state.join("node.key"))?);
            Ok(())
        }
        _ => bail!("usage: meshd --config FILE | init-config ROSTER PUBLIC_HEX SOCKET STATE_DIR"),
    }
}
