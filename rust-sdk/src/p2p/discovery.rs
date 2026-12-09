//! Discovery client (`aran-discovery`): register, heartbeat, peer lookup and
//! unregister. The group token rides in the query or body and is never logged.
use super::wire::numeric_endpoint;
use anyhow::{anyhow, ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

pub const MAX_PEERS: usize = 1000;
const MAX_CANDIDATES: usize = 10;
const MAX_HOST_CANDIDATES: usize = 8;
const MAX_BYTES: usize = 1024 * 1024;
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// One discovered peer and its typed candidates (host / srflx / public).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    pub id: String,
    pub candidates: Vec<SocketAddr>,
}

/// Peers from a discovery `/peers` response (Android `Discovery.readPeers`).
pub fn parse_peers(body: &[u8], own: &str, statics: usize) -> Result<Vec<PeerEntry>> {
    let root: serde_json::Value = serde_json::from_slice(body).context("Invalid discovery JSON")?;
    let root = root
        .as_object()
        .context("Discovery response is not an object")?;
    let peers = match root.get("peers") {
        None | Some(serde_json::Value::Null) => return Ok(Vec::new()),
        Some(serde_json::Value::Array(peers)) => peers,
        Some(_) => anyhow::bail!("Invalid discovery peer list"),
    };
    ensure!(
        peers.len() + statics <= MAX_PEERS,
        "Invalid discovery peer list"
    );
    let mut out: Vec<PeerEntry> = Vec::new();
    for peer in peers {
        let peer = peer.as_object().context("Invalid discovery peer")?;
        let id = peer
            .get("id")
            .and_then(|v| v.as_str())
            .context("Missing discovery field id")?;
        ensure!(
            id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "Invalid discovery peer ID"
        );
        let candidates = peer
            .get("cands")
            .and_then(|v| v.as_array())
            .context("Invalid candidate list")?;
        ensure!(
            candidates.len() <= MAX_CANDIDATES,
            "Discovery candidate limit exceeded"
        );
        let mut addresses = Vec::new();
        for candidate in candidates {
            let candidate = candidate.as_object().context("Invalid candidate")?;
            let kind = candidate
                .get("t")
                .and_then(|v| v.as_str())
                .context("Missing discovery field t")?;
            let address = candidate
                .get("a")
                .and_then(|v| v.as_str())
                .context("Missing discovery field a")?;
            if !matches!(kind, "host" | "srflx" | "public") {
                continue;
            }
            if let Some(address) = numeric_endpoint(address) {
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        if id == own || addresses.is_empty() || out.iter().any(|p| p.id == id) {
            continue;
        }
        out.push(PeerEntry {
            id: id.to_string(),
            candidates: addresses,
        });
    }
    Ok(out)
}

/// What `/register` answered.
#[derive(Debug, Clone, Default)]
pub struct Registration {
    /// The discovery's STUN endpoint, when it offers one.
    pub stun: Option<SocketAddr>,
}

pub struct Discovery {
    client: reqwest::Client,
    base: url::Url,
    group: String,
    token: String,
    /// This node's 32-hex id.
    pub own: String,
}

impl Discovery {
    pub fn new(base: url::Url, group: &str, token: &str, own: &str) -> Result<Self> {
        let client = crate::types::http_client_builder()?
            .connect_timeout(TIMEOUT)
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            client,
            base,
            group: group.to_string(),
            token: token.to_string(),
            own: own.to_string(),
        })
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn endpoint(&self, name: &str) -> url::Url {
        let mut url = self.base.clone();
        let path = format!("{}/{name}", url.path().trim_end_matches('/'));
        url.set_path(&path);
        url
    }

    pub async fn peers(&self, statics: usize) -> Result<Vec<PeerEntry>> {
        let mut url = self.endpoint("peers");
        url.query_pairs_mut()
            .append_pair("group", &self.group)
            .append_pair("self", &self.own)
            .append_pair("token", &self.token);
        let response = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            // The URL carries the token; keep it out of errors and logs.
            .map_err(|error| anyhow!("Discovery request failed: {}", error.without_url()))?;
        let body = read(response).await?;
        parse_peers(&body, &self.own, statics)
    }

    fn body(&self, port: u16, candidates: &[SocketAddr]) -> serde_json::Value {
        serde_json::json!({
            "group": self.group,
            "token": self.token,
            "id": self.own,
            "port": port,
            "cands": candidates.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        })
    }

    pub async fn register(&self, port: u16, candidates: &[SocketAddr]) -> Result<Registration> {
        let response = self
            .client
            .post(self.endpoint("register"))
            .json(&self.body(port, candidates))
            .send()
            .await
            .map_err(|error| anyhow!("Discovery register failed: {}", error.without_url()))?;
        let body = read(response).await?;
        let root: serde_json::Value =
            serde_json::from_slice(&body).context("Invalid discovery register response")?;
        ensure!(
            root.get("ok").and_then(|v| v.as_bool()) == Some(true),
            "Discovery refused registration"
        );
        let stun = match root.get("udp_addr").and_then(|v| v.as_str()) {
            Some(addr) => resolve_stun(addr).await,
            None => None,
        };
        Ok(Registration { stun })
    }

    pub async fn heartbeat(&self, port: u16, candidates: &[SocketAddr]) -> Result<()> {
        let response = self
            .client
            .post(self.endpoint("heartbeat"))
            .json(&self.body(port, candidates))
            .send()
            .await
            .map_err(|error| anyhow!("Discovery heartbeat failed: {}", error.without_url()))?;
        read(response).await.map(|_| ())
    }

    pub async fn unregister(&self) -> Result<()> {
        let body = serde_json::json!({"group": self.group, "token": self.token, "id": self.own});
        let response = self
            .client
            .delete(self.endpoint("unregister"))
            .json(&body)
            .send()
            .await
            .map_err(|error| anyhow!("Discovery unregister failed: {}", error.without_url()))?;
        read(response).await.map(|_| ())
    }
}

async fn read(mut response: reqwest::Response) -> Result<Vec<u8>> {
    ensure!(
        response.status().as_u16() == 200,
        "Discovery HTTP {}",
        response.status().as_u16()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|l| l <= MAX_BYTES as u64),
        "Discovery response exceeds byte limit"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| anyhow!("Discovery read failed: {}", error.without_url()))?
    {
        ensure!(
            body.len() + chunk.len() <= MAX_BYTES,
            "Discovery response exceeds byte limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// LAN host candidates for `port`: the source addresses the OS would use for the
/// public internet (learned by connecting a UDP socket, which sends nothing).
pub fn host_candidates(port: u16) -> Vec<SocketAddr> {
    let probes: [(IpAddr, SocketAddr); 2] = [
        (
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::from(([8, 8, 8, 8], 80)),
        ),
        (
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            SocketAddr::from((Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), 80)),
        ),
    ];
    let mut out = Vec::new();
    for (bind, target) in probes {
        let Ok(socket) = UdpSocket::bind(SocketAddr::new(bind, 0)) else {
            continue;
        };
        if socket.connect(target).is_err() {
            continue;
        }
        if let Ok(local) = socket.local_addr() {
            let ip = local.ip();
            if !ip.is_loopback() && !ip.is_unspecified() {
                out.push(SocketAddr::new(ip, port));
            }
        }
    }
    out.truncate(MAX_HOST_CANDIDATES);
    out
}

async fn resolve_stun(addr: &str) -> Option<SocketAddr> {
    if let Some(numeric) = numeric_endpoint(addr) {
        return Some(numeric);
    }
    let resolved = tokio::time::timeout(TIMEOUT, tokio::net::lookup_host(addr))
        .await
        .ok()?
        .ok()?;
    resolved
        .into_iter()
        .find(|a| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast())
}
