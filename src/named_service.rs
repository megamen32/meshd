//! RPC stream kind 2. Applications own their durable idempotency receipts.
use anyhow::{ensure, Context, Result};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const LIMIT: usize = 128 * 1024;
pub const DEADLINE: Duration = Duration::from_secs(3);

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub service: String,
    #[serde(default)]
    pub task_id: String,
    pub body: Value,
}

pub struct Services {
    paths: BTreeMap<String, PathBuf>,
    peers: BTreeSet<EndpointId>,
    receipts: Mutex<VecDeque<Receipt>>,
}

// One slot per sender, service and key. Pending calls share the same response.
struct Receipt {
    sender: EndpointId,
    service: String,
    task_id: String,
    digest: [u8; 32],
    reply: Arc<tokio::sync::OnceCell<Vec<u8>>>,
}

impl Services {
    pub(crate) fn new(paths: BTreeMap<String, PathBuf>, peers: BTreeSet<EndpointId>) -> Self {
        Self {
            paths,
            peers,
            receipts: Default::default(),
        }
    }

    pub(crate) async fn call(&self, sender: EndpointId, bytes: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.peers.contains(&sender), "unlisted RPC caller");
        let request: Request = serde_json::from_slice(bytes)?;
        ensure!(
            !request.task_id.is_empty() && request.task_id.len() <= 256,
            "invalid task_id"
        );
        let path = self
            .paths
            .get(&request.service)
            .context("unknown service")?;
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(serde_json::to_vec(&request.body)?).into();
        let cell = {
            let mut receipts = self.receipts.lock().unwrap();
            if let Some(i) = receipts.iter().position(|r| {
                (r.sender, &r.service, &r.task_id) == (sender, &request.service, &request.task_id)
            }) {
                ensure!(receipts[i].digest == digest, "task_id collision");
                let receipt = receipts.remove(i).unwrap();
                let cell = receipt.reply.clone();
                receipts.push_back(receipt);
                cell
            } else {
                if receipts.len() == 32 {
                    let i = receipts
                        .iter()
                        .position(|r| Arc::strong_count(&r.reply) == 1)
                        .context("services busy")?;
                    receipts.remove(i);
                }
                let cell = Arc::new(tokio::sync::OnceCell::new());
                receipts.push_back(Receipt {
                    sender,
                    service: request.service.clone(),
                    task_id: request.task_id.clone(),
                    digest,
                    reply: cell.clone(),
                });
                cell
            }
        };
        cell.get_or_try_init(|| forward(path, sender, &request))
            .await
            .cloned()
    }
}

#[cfg(unix)]
async fn forward(path: &std::path::Path, sender: EndpointId, request: &Request) -> Result<Vec<u8>> {
    let mut stream = tokio::net::UnixStream::connect(path).await?;
    let envelope = serde_json::json!({"peer":sender,"task_id":request.task_id,"body":request.body});
    stream.write_all(&serde_json::to_vec(&envelope)?).await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    stream
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut reply)
        .await?;
    ensure!(reply.len() <= LIMIT, "reply too large");
    serde_json::from_slice::<Value>(&reply)?;
    Ok(reply)
}

#[cfg(not(unix))]
async fn forward(_: &std::path::Path, _: EndpointId, _: &Request) -> Result<Vec<u8>> {
    anyhow::bail!("Unix service socket unavailable")
}
