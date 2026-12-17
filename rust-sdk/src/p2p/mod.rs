//! `.Aran` P2P node: block consumer (multi-peer fetch), discovery registration
//! with STUN and hole-punching pings, and a seeder for cached blocks.
//! Shared spec: docs/changes/20261119-aran-p2p-spec.md.
//!
//! Manifests and keys never travel over P2P. UDP is unauthenticated, so every
//! reassembled block is SHA-1 verified before use and bad peers are skipped.
//! Discovery tokens protect discovery only and are never logged.
mod discovery;
mod fetch;
mod seed;
mod stats;
#[cfg(test)]
mod tests;
mod wire;

use super::source::{BlockSource, BoxFuture, FetchError};
use crate::types::{
    P2pActionResult, P2pCacheCleared, P2pGroup, P2pSettings, P2pSettingsPatch, P2pStatus,
};
use anyhow::{ensure, Context, Result};
use discovery::{Discovery, PeerEntry};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex, RwLock, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::mpsc};
use wire::{Packet, BLOCK_ABSENT, BLOCK_REQUEST, BLOCK_RESPONSE, PING, PONG};

pub use seed::BlockStore;
pub use stats::global as stats;

const MAX_PROBES: usize = 64;
const PROBE_TTL: Duration = Duration::from_secs(3);
const MAX_FETCHES: usize = 4;
const MAX_REASSEMBLY_BYTES: u32 = crate::manifest::MAX_CIPHERTEXT_BYTES as u32;
const MAX_FETCH: Duration = Duration::from_secs(60);
const REFRESH: Duration = Duration::from_secs(30);
const HEARTBEAT: Duration = Duration::from_secs(60);
const STUN_EVERY: Duration = Duration::from_secs(25);
const MESH_EVERY: Duration = Duration::from_secs(20);
const MESH_PEERS: usize = 32;
const QUIET: Duration = REFRESH;
const BAD_PEER_FOR: Duration = Duration::from_secs(600);
const REGISTER_BACKOFF: Duration = Duration::from_secs(30);
const REGISTER_BACKOFF_MAX: Duration = Duration::from_secs(300);
const UNREGISTER_TIMEOUT: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// Device-wide settings (master switch, WAN seeding)

fn settings_cell() -> &'static RwLock<P2pSettings> {
    static SETTINGS: std::sync::OnceLock<RwLock<P2pSettings>> =
        std::sync::OnceLock::new();
    SETTINGS.get_or_init(|| RwLock::new(P2pSettings::default()))
}

pub fn settings() -> P2pSettings {
    *settings_cell().read().unwrap()
}

/// Applies new settings; turning P2P off closes every node (and unregisters).
pub async fn apply_settings(next: P2pSettings) {
    let previous = std::mem::replace(&mut *settings_cell().write().unwrap(), next);
    if previous.enabled && !next.enabled {
        stop_all().await;
    }
    #[cfg(not(target_os = "android"))]
    if !previous.enabled && next.enabled {
        start_resident().await;
    }
}

/// Sets the initial settings at Agent start, before any node exists.
pub fn load_settings(initial: P2pSettings) {
    *settings_cell().write().unwrap() = initial;
}

/// Desktop settings live beside the state file (`agent.p2p.json`), like the
/// picture settings, so packaged installs with a read-only config still keep them.
static SETTINGS_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

fn init_settings(state_file: &std::path::Path) {
    let path = state_file.with_extension("p2p.json");
    let stored = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<P2pSettings>(&bytes).ok())
        .unwrap_or_default();
    let _ = SETTINGS_PATH.set(path);
    load_settings(stored);
}

fn save_settings(settings: &P2pSettings) -> Result<()> {
    let Some(path) = SETTINGS_PATH.get() else {
        return Ok(());
    };
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Cannot create {}", parent.display()))?;
    }
    let temporary = path.with_extension("p2p.json.tmp");
    std::fs::write(&temporary, serde_json::to_vec_pretty(settings)?)
        .with_context(|| format!("Cannot save P2P settings to {}", temporary.display()))?;
    std::fs::rename(&temporary, path)
        .with_context(|| format!("Cannot save P2P settings to {}", path.display()))?;
    Ok(())
}

/// `p2p` action: optionally clear the block cache, apply and persist a settings
/// patch, then report settings and status.
pub async fn action(
    set: P2pSettingsPatch,
    clear_cache: bool,
) -> Result<P2pActionResult> {
    set.validate().map_err(anyhow::Error::msg)?;
    let mut cleared = None;
    if clear_cache {
        let (blocks, bytes) = match super::cache::shared() {
            Some(cache) => cache.clear().await,
            None => (0, 0),
        };
        cleared = Some(P2pCacheCleared { blocks, bytes });
        tracing::info!(blocks, bytes, ".Aran block cache cleared");
        // Nothing left to seed: the resident node stops until blocks are cached again.
        #[cfg(not(target_os = "android"))]
        stop_resident().await;
    }
    if !set.is_empty() {
        let mut next = settings();
        set.apply(&mut next);
        save_settings(&next)?;
        apply_settings(next).await;
        tracing::info!(
            enabled = next.enabled,
            seed_wan = next.seed_wan,
            seed_wan_limit = next.seed_wan_limit,
            ".Aran P2P settings changed"
        );
    }
    Ok(P2pActionResult {
        settings: settings(),
        status: status().await,
        cleared,
    })
}

/// Runs for as long as the Agent's connection service: loads the settings and,
/// on desktop, keeps the default group's node registered and seeding.
pub struct Service(());

impl Drop for Service {
    fn drop(&mut self) {
        SERVICE_RUNNING.store(false, Ordering::Relaxed);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(stop_all());
        }
    }
}

pub fn start_service(state_file: &std::path::Path) -> Service {
    init_settings(state_file);
    SERVICE_RUNNING.store(true, Ordering::Relaxed);
    #[cfg(not(target_os = "android"))]
    tokio::spawn(start_resident());
    Service(())
}

// ---------------------------------------------------------------------------
// Node internals

/// One peer to fetch from: discovery peers are keyed by id, static peers by address.
#[derive(Debug, Clone)]
pub struct Target {
    pub key: String,
    pub id: Option<String>,
    pub candidates: Vec<SocketAddr>,
}

pub enum Incoming {
    Validated {
        key: String,
        address: SocketAddr,
        rtt: Duration,
    },
    Reply(Packet, SocketAddr),
}

struct Probe {
    address: SocketAddr,
    peer_id: Option<String>,
    key: Option<String>,
    request: Option<u32>,
    sent: Instant,
}

/// Configuration resolved from `MediaP2p`.
pub struct Config {
    pub group: String,
    pub token: String,
    /// Base URL of the discovery service.
    pub discovery: Option<url::Url>,
    pub statics: Vec<SocketAddr>,
    pub timeout: Duration,
    /// Register with discovery (STUN + heartbeat + mesh pings) instead of lookup only.
    pub register: bool,
    /// Serve blocks from this store to other peers; `None` never seeds.
    pub store: Option<Arc<dyn BlockStore>>,
}

pub struct Inner {
    socket: UdpSocket,
    /// Same socket for sends: tokio's `try_send_to` reports `WouldBlock` until
    /// write readiness was first observed, which would silently drop early pings.
    sender: std::net::UdpSocket,
    /// The socket is IPv6 dual-stack: IPv4 targets are sent as mapped addresses.
    dual_stack: bool,
    group: String,
    raw_id: [u8; 16],
    counter: AtomicU32,
    requests: Mutex<HashMap<u32, mpsc::Sender<Incoming>>>,
    probes: Mutex<HashMap<u32, Probe>>,
    peers: RwLock<Vec<PeerEntry>>,
    statics: Vec<SocketAddr>,
    /// Addresses that answered one of our pings: when and with what RTT.
    ponged: Mutex<HashMap<SocketAddr, (Instant, Duration)>>,
    bad: Mutex<HashMap<String, Instant>>,
    fetches: tokio::sync::Semaphore,
    bytes: tokio::sync::Semaphore,
    timeout: Duration,
    closed: AtomicBool,
    quiet_until: Mutex<Option<Instant>>,
    discovery_error: Mutex<Option<String>>,
    stun: Mutex<Option<SocketAddr>>,
    srflx: Mutex<Option<SocketAddr>>,
    registered: AtomicBool,
    seeder: Option<mpsc::Sender<seed::Job>>,
}

impl Inner {
    pub fn next_id(&self) -> u32 {
        self.counter.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn wire(&self, address: SocketAddr) -> SocketAddr {
        match address {
            SocketAddr::V4(v4) if self.dual_stack => {
                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            other => other,
        }
    }

    pub fn send(&self, packet: &Packet, address: SocketAddr) -> bool {
        self.send_raw(&wire::encode(packet), address)
    }

    /// Non-blocking: a full socket buffer drops the datagram, which the
    /// retransmit logic recovers from, instead of stalling the receiver.
    pub fn send_raw(&self, bytes: &[u8], address: SocketAddr) -> bool {
        self.sender.send_to(bytes, self.wire(address)).is_ok()
    }

    pub fn register(&self, request: u32, queue: mpsc::Sender<Incoming>) {
        self.requests.lock().unwrap().insert(request, queue);
    }

    pub fn unregister(&self, request: u32) {
        self.requests.lock().unwrap().remove(&request);
        self.probes
            .lock()
            .unwrap()
            .retain(|_, probe| probe.request != Some(request));
    }

    pub fn mark_bad(&self, key: &str) {
        self.bad
            .lock()
            .unwrap()
            .insert(key.to_string(), Instant::now() + BAD_PEER_FOR);
    }

    fn verified(&self, address: SocketAddr) -> bool {
        self.ponged
            .lock()
            .unwrap()
            .get(&address)
            .is_some_and(|(at, _)| at.elapsed() < seed::VERIFIED_FOR)
    }

    /// Pings `address`; `request` ties the pong to a fetch, `None` is a mesh or
    /// verification ping. Returns false when the probe table is full.
    pub fn probe(
        &self,
        key: &str,
        peer_id: Option<&str>,
        address: SocketAddr,
        request: Option<u32>,
    ) -> bool {
        let id = {
            let mut probes = self.probes.lock().unwrap();
            let now = Instant::now();
            probes.retain(|_, probe| now.duration_since(probe.sent) < PROBE_TTL);
            if self.is_closed() {
                return false;
            }
            match probes
                .iter()
                .find(|(_, probe)| probe.request == request && probe.address == address)
                .map(|(id, _)| *id)
            {
                Some(id) => id,
                None => {
                    if probes.len() >= MAX_PROBES {
                        return false;
                    }
                    let id = self.next_id();
                    probes.insert(
                        id,
                        Probe {
                            address,
                            peer_id: peer_id.map(str::to_string),
                            key: Some(key.to_string()),
                            request,
                            sent: now,
                        },
                    );
                    id
                }
            }
        };
        let ping = Packet {
            kind: PING,
            request_id: id,
            group: self.group.clone(),
            payload: self.raw_id.to_vec(),
        };
        if !self.send(&ping, address) {
            self.probes.lock().unwrap().remove(&id);
        }
        true
    }

    fn handle(&self, packet: Packet, address: SocketAddr) {
        match packet.kind {
            PING if packet.group == self.group && packet.payload.len() == 16 => {
                let pong = Packet {
                    kind: PONG,
                    request_id: packet.request_id,
                    group: self.group.clone(),
                    payload: self.raw_id.to_vec(),
                };
                self.send(&pong, address);
                // A WAN peer that may ask us for blocks proves its address by
                // answering our ping (anti-amplification).
                if self.seeder.is_some()
                    && !wire::is_lan(address.ip())
                    && settings().seed_wan
                    && !self.verified(address)
                {
                    self.probe("verify", None, address, None);
                }
            }
            PONG if packet.group == self.group && packet.payload.len() == 16 => {
                let probe = {
                    let mut probes = self.probes.lock().unwrap();
                    let Some(found) = probes.get(&packet.request_id) else {
                        return;
                    };
                    if found.address != address
                        || found
                            .peer_id
                            .as_ref()
                            .is_some_and(|peer| *peer != wire::hex(&packet.payload))
                    {
                        return;
                    }
                    probes.remove(&packet.request_id).unwrap()
                };
                let rtt = probe.sent.elapsed();
                self.ponged
                    .lock()
                    .unwrap()
                    .insert(address, (Instant::now(), rtt));
                if let (Some(request), Some(key)) = (probe.request, probe.key) {
                    if let Some(queue) = self.requests.lock().unwrap().get(&request) {
                        let _ = queue.try_send(Incoming::Validated { key, address, rtt });
                    }
                }
            }
            BLOCK_REQUEST
                if packet.payload.len() == 42
                    && packet.payload[..40].iter().all(u8::is_ascii_hexdigit) =>
            {
                let hash = String::from_utf8_lossy(&packet.payload[..40]).to_ascii_uppercase();
                let index = wire::ushort(&packet.payload, 40) as u16;
                let absent = || {
                    self.send(
                        &Packet {
                            kind: BLOCK_ABSENT,
                            request_id: packet.request_id,
                            group: String::new(),
                            payload: hash.as_bytes().to_vec(),
                        },
                        address,
                    );
                };
                let Some(seeder) = &self.seeder else {
                    absent();
                    return;
                };
                match seed::admit(address, self.verified(address), settings()) {
                    seed::Admission::Absent => absent(),
                    seed::Admission::Verify => {
                        self.probe("verify", None, address, None);
                    }
                    seed::Admission::Serve { lan } => {
                        // A full queue drops the request; the peer retransmits.
                        let _ = seeder.try_send(seed::Job {
                            hash,
                            index,
                            request_id: packet.request_id,
                            address,
                            lan,
                        });
                    }
                }
            }
            BLOCK_RESPONSE | BLOCK_ABSENT => {
                if let Some(queue) = self.requests.lock().unwrap().get(&packet.request_id) {
                    let _ = queue.try_send(Incoming::Reply(packet, address));
                }
            }
            _ => {}
        }
    }

    async fn receive(self: Arc<Self>) {
        let mut storage = vec![0u8; wire::MAX_DATAGRAM + 1];
        while !self.is_closed() {
            match self.socket.recv_from(&mut storage).await {
                Ok((length, address)) => {
                    if length > wire::MAX_DATAGRAM {
                        continue;
                    }
                    let address = SocketAddr::new(address.ip().to_canonical(), address.port());
                    let stun = *self.stun.lock().unwrap();
                    if stun == Some(address) {
                        if let Some(srflx) = wire::stun_response(&storage[..length]) {
                            *self.srflx.lock().unwrap() = Some(srflx);
                        }
                        continue;
                    }
                    if let Some(packet) = wire::decode(&storage[..length]) {
                        self.handle(packet, address);
                    }
                }
                // Windows reports an earlier datagram's ICMP "port unreachable" here.
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(error) => {
                    tracing::warn!(%error, ".Aran P2P socket failed");
                    self.closed.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    }

    /// Fetch targets: discovery peers by id (reachable candidates first), then
    /// static peers, without peers recently caught sending bad bytes.
    fn targets(&self) -> Vec<Target> {
        let now = Instant::now();
        let bad: Vec<String> = {
            let mut bad = self.bad.lock().unwrap();
            bad.retain(|_, until| *until > now);
            bad.keys().cloned().collect()
        };
        let ponged = self.ponged.lock().unwrap();
        let rank = |address: &SocketAddr| match ponged.get(address) {
            Some((at, rtt)) if at.elapsed() < Duration::from_secs(120) => rtt.as_millis(),
            _ => u128::MAX,
        };
        let mut seen: Vec<SocketAddr> = Vec::new();
        let mut targets = Vec::new();
        for peer in self.peers.read().unwrap().iter() {
            if bad.contains(&peer.id) {
                continue;
            }
            let mut candidates: Vec<SocketAddr> = peer
                .candidates
                .iter()
                .filter(|c| !seen.contains(c))
                .copied()
                .collect();
            candidates.sort_by_key(|c| rank(c));
            seen.extend(candidates.iter().copied());
            if !candidates.is_empty() {
                targets.push(Target {
                    key: peer.id.clone(),
                    id: Some(peer.id.clone()),
                    candidates,
                });
            }
        }
        for address in &self.statics {
            let key = format!("static:{address}");
            if seen.contains(address) || bad.contains(&key) {
                continue;
            }
            seen.push(*address);
            targets.push(Target {
                key,
                id: None,
                candidates: vec![*address],
            });
        }
        targets
    }

    /// Hole punching: ping every candidate of the first peers so both NATs open.
    fn mesh(&self) {
        let peers = self.peers.read().unwrap().clone();
        for peer in peers.iter().take(MESH_PEERS) {
            for address in &peer.candidates {
                self.probe(&peer.id, Some(&peer.id), *address, None);
            }
        }
    }

    fn reachable(&self) -> u32 {
        let ponged = self.ponged.lock().unwrap();
        let peers = self.peers.read().unwrap();
        peers
            .iter()
            .filter(|peer| {
                peer.candidates.iter().any(|c| {
                    ponged
                        .get(c)
                        .is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(120))
                })
            })
            .count() as u32
    }
}

// ---------------------------------------------------------------------------
// Node

/// A started P2P node. Dropping the last handle closes the socket, stops
/// discovery and unregisters (best effort).
pub struct P2p {
    inner: Arc<Inner>,
    tasks: Vec<tokio::task::AbortHandle>,
    discovery: Option<Arc<Discovery>>,
}

impl Drop for P2p {
    fn drop(&mut self) {
        self.close();
    }
}

fn bind() -> Result<(UdpSocket, std::net::UdpSocket, bool)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let dual = (|| -> std::io::Result<Socket> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)).into())?;
        Ok(socket)
    })();
    let (socket, dual_stack) = match dual {
        Ok(socket) => (socket, true),
        Err(_) => {
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            socket.bind(&SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0)).into())?;
            (socket, false)
        }
    };
    // A 4 MiB block is ~3000 fragments; windows keep far fewer in flight.
    let _ = socket.set_recv_buffer_size(2 * 1024 * 1024);
    socket.set_nonblocking(true)?;
    let socket: std::net::UdpSocket = socket.into();
    let sender = socket.try_clone()?;
    Ok((UdpSocket::from_std(socket)?, sender, dual_stack))
}

impl P2p {
    pub async fn start(config: Config) -> Result<Arc<Self>> {
        let raw_id: [u8; 16] = rand::random();
        let (socket, sender, dual_stack) = bind().context("Bind .Aran P2P socket")?;
        let (seeder, jobs) = match &config.store {
            Some(store) => {
                let (tx, rx) = seed::queue();
                (Some(tx), Some((rx, store.clone())))
            }
            None => (None, None),
        };
        let inner = Arc::new(Inner {
            socket,
            sender,
            dual_stack,
            group: config.group.clone(),
            raw_id,
            counter: AtomicU32::new(rand::random()),
            requests: Mutex::new(HashMap::new()),
            probes: Mutex::new(HashMap::new()),
            peers: RwLock::new(Vec::new()),
            statics: config.statics.clone(),
            ponged: Mutex::new(HashMap::new()),
            bad: Mutex::new(HashMap::new()),
            fetches: tokio::sync::Semaphore::new(MAX_FETCHES),
            bytes: tokio::sync::Semaphore::new(MAX_REASSEMBLY_BYTES as usize),
            timeout: config.timeout,
            closed: AtomicBool::new(false),
            quiet_until: Mutex::new(None),
            discovery_error: Mutex::new(None),
            stun: Mutex::new(None),
            srflx: Mutex::new(None),
            registered: AtomicBool::new(false),
            seeder,
        });
        struct AbortGuard(Vec<tokio::task::AbortHandle>);
        impl Drop for AbortGuard {
            fn drop(&mut self) {
                for task in &self.0 {
                    task.abort();
                }
            }
        }
        let mut guard = AbortGuard(vec![tokio::spawn(inner.clone().receive()).abort_handle()]);
        if let Some((jobs, store)) = jobs {
            guard.0.push(
                tokio::spawn(seed::serve(Arc::downgrade(&inner), jobs, store)).abort_handle(),
            );
        }
        let mut shared_discovery = None;
        if let Some(base) = config.discovery {
            let discovery = Arc::new(Discovery::new(
                base,
                &config.group,
                &config.token,
                &wire::hex(&raw_id),
            )?);
            match discovery.peers(inner.statics.len()).await {
                Ok(peers) => *inner.peers.write().unwrap() = peers,
                Err(error) => {
                    tracing::warn!(error = %format!("{error:#}"), ".Aran P2P discovery failed");
                    *inner.discovery_error.lock().unwrap() = Some(format!("{error:#}"));
                }
            }
            // Open our NAT towards the known peers right away.
            inner.mesh();
            let worker = inner.clone();
            let lifecycle = discovery.clone();
            let register = config.register;
            guard.0.push(
                tokio::spawn(async move { maintain(worker, lifecycle, register).await })
                    .abort_handle(),
            );
            shared_discovery = Some(discovery);
        }
        let tasks = std::mem::take(&mut guard.0);
        Ok(Arc::new(Self {
            inner,
            tasks,
            discovery: shared_discovery,
        }))
    }

    /// Stops the socket and background work even while block sources still hold
    /// this node; unregisters from discovery in the background.
    pub fn close(&self) {
        if self.inner.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        for task in &self.tasks {
            task.abort();
        }
        if self.inner.registered.swap(false, Ordering::Relaxed) {
            if let (Some(discovery), Ok(handle)) = (
                self.discovery.clone(),
                tokio::runtime::Handle::try_current(),
            ) {
                handle.spawn(async move {
                    let _ = tokio::time::timeout(UNREGISTER_TIMEOUT, discovery.unregister()).await;
                });
            }
        }
    }

    /// Closes and waits for the unregister request (used at Agent shutdown).
    pub async fn shutdown(&self) {
        let registered = self.inner.registered.load(Ordering::Relaxed);
        self.inner.registered.store(false, Ordering::Relaxed);
        self.close();
        if registered {
            if let Some(discovery) = &self.discovery {
                let _ = tokio::time::timeout(UNREGISTER_TIMEOUT, discovery.unregister()).await;
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    #[cfg(test)]
    pub fn port(&self) -> u16 {
        self.inner.socket.local_addr().map_or(0, |a| a.port())
    }

    #[cfg(test)]
    pub fn inner(&self) -> &Inner {
        &self.inner
    }
}

/// Registration, heartbeat, STUN, peer refresh and mesh pings for one node.
async fn maintain(inner: Arc<Inner>, discovery: Arc<Discovery>, register: bool) {
    let port = inner.socket.local_addr().map_or(0, |a| a.port());
    let start = Instant::now();
    let mut next_register = start;
    let mut backoff = REGISTER_BACKOFF;
    let mut next_heartbeat = start + HEARTBEAT;
    let mut next_stun = start;
    let mut next_peers = start + REFRESH;
    let mut next_mesh = start + MESH_EVERY;
    let mut registered = false;
    loop {
        let now = Instant::now();
        if register && !registered && now >= next_register {
            let candidates = discovery::host_candidates(port);
            match discovery.register(port, &candidates).await {
                Ok(registration) => {
                    registered = true;
                    inner.registered.store(true, Ordering::Relaxed);
                    *inner.stun.lock().unwrap() = registration.stun.map(|stun| {
                        SocketAddr::new(stun.ip().to_canonical(), stun.port())
                    });
                    backoff = REGISTER_BACKOFF;
                    next_stun = now;
                    next_heartbeat = now + HEARTBEAT;
                    tracing::info!(group = %inner.group, ".Aran P2P registered with discovery");
                }
                Err(error) => {
                    tracing::debug!(error = %format!("{error:#}"), ".Aran P2P register failed");
                    next_register = now + backoff;
                    backoff = (backoff * 2).min(REGISTER_BACKOFF_MAX);
                }
            }
        }
        if registered && now >= next_heartbeat {
            let candidates = discovery::host_candidates(port);
            if let Err(error) = discovery.heartbeat(port, &candidates).await {
                tracing::debug!(error = %format!("{error:#}"), ".Aran P2P heartbeat failed");
                registered = false;
                inner.registered.store(false, Ordering::Relaxed);
                next_register = now;
            }
            next_heartbeat = now + HEARTBEAT;
        }
        if registered && now >= next_stun {
            let stun = *inner.stun.lock().unwrap();
            if let Some(stun) = stun {
                let request = wire::stun_request(&inner.group, discovery.token(), &inner.raw_id);
                inner.send_raw(&request, stun);
            }
            next_stun = now + STUN_EVERY;
        }
        if now >= next_peers {
            match discovery.peers(inner.statics.len()).await {
                Ok(peers) => {
                    *inner.peers.write().unwrap() = peers;
                    // New peers deserve a fresh probe.
                    *inner.quiet_until.lock().unwrap() = None;
                    *inner.discovery_error.lock().unwrap() = None;
                }
                Err(error) => {
                    tracing::debug!(error = %format!("{error:#}"), ".Aran P2P discovery refresh failed");
                    *inner.discovery_error.lock().unwrap() = Some(format!("{error:#}"));
                }
            }
            next_peers = now + REFRESH;
        }
        if now >= next_mesh {
            inner.mesh();
            next_mesh = now + MESH_EVERY;
        }
        let mut wake = next_peers.min(next_mesh);
        if register {
            wake = wake.min(if registered {
                next_heartbeat.min(next_stun)
            } else {
                next_register
            });
        }
        tokio::time::sleep_until(tokio::time::Instant::from_std(wake.max(Instant::now()))).await;
    }
}


impl BlockSource for P2p {
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            let absent = |message: String| FetchError::Absent(message);
            if self.inner.is_closed() {
                return Err(absent("P2P source is not running".into()));
            }
            if !settings().enabled {
                return Err(absent("P2P is disabled on this device".into()));
            }
            if !(1..=MAX_REASSEMBLY_BYTES as usize).contains(&size) {
                return Err(absent(format!(
                    "Expected ciphertext size must be 1..={MAX_REASSEMBLY_BYTES}"
                )));
            }
            if self
                .inner
                .quiet_until
                .lock()
                .unwrap()
                .is_some_and(|until| Instant::now() < until)
            {
                return Err(absent(format!(
                    "P2P skipped: no peer answered in the last {}s",
                    QUIET.as_secs()
                )));
            }
            let deadline = Instant::now() + self.inner.timeout;
            let wait = tokio::time::Instant::from_std(deadline);
            let capacity = async {
                let fetch = self.inner.fetches.acquire().await.ok()?;
                let bytes = self.inner.bytes.acquire_many(size as u32).await.ok()?;
                Some((fetch, bytes))
            };
            let Ok(Some(_permits)) = tokio::time::timeout_at(wait, capacity).await else {
                return Err(absent("P2P capacity deadline exceeded".into()));
            };
            let targets = self.inner.targets();
            let result = fetch::BlockFetch::new(
                &self.inner,
                targets,
                block.to_ascii_uppercase(),
                size,
                deadline,
            )
            .run()
            .await;
            // No answer or no data: P2P only costs time until the peer list
            // changes. "Absent" and stalls keep P2P on.
            *self.inner.quiet_until.lock().unwrap() = match &result {
                Err(error) if error == fetch::NO_PEER_ANSWERED || error == fetch::NO_PEER_DATA => {
                    Some(Instant::now() + QUIET)
                }
                _ => None,
            };
            match result {
                Ok(outcome) => {
                    for (key, address, bytes, rtt) in &outcome.contributions {
                        stats::global().contributed(key, *address, *bytes, *rtt);
                    }
                    Ok(outcome.bytes)
                }
                Err(error) => {
                    // Detail is added only after the classification above saw the bare text.
                    let error = match self.inner.discovery_error.lock().unwrap().as_deref() {
                        Some(discovery) if error == fetch::NO_PEERS => {
                            format!("{error} (last discovery failed: {discovery})")
                        }
                        _ => error,
                    };
                    stats::global().failed(&error);
                    Err(absent(error))
                }
            }
        })
    }

    fn name(&self) -> &'static str {
        "P2P"
    }
}

/// Builds a node config from the operator's request. Static peers may be
/// hostnames; they resolve here (bounded), never on the block fetch path.
pub async fn config(p2p: &P2pGroup) -> Result<Config> {
    ensure!(!p2p.disabled, "P2P is disabled for this source");
    let discovery = match &p2p.discovery {
        Some(url) => {
            let url = url::Url::parse(url).context("Invalid P2P discovery URL")?;
            ensure!(url.scheme() == "https", "P2P discovery URL must use https");
            Some(url)
        }
        None => None,
    };
    let mut statics = Vec::new();
    for peer in &p2p.peers {
        if let Some(address) = wire::numeric_endpoint(peer) {
            statics.push(address);
            continue;
        }
        match tokio::time::timeout(discovery::TIMEOUT, tokio::net::lookup_host(peer.as_str()))
            .await
        {
            Ok(Ok(addresses)) => {
                if let Some(address) = addresses
                    .into_iter()
                    .find(|a| !a.ip().is_unspecified() && !a.ip().is_multicast())
                {
                    statics.push(address);
                }
            }
            _ => tracing::warn!(".Aran P2P static peer did not resolve"),
        }
    }
    ensure!(
        discovery.is_some() || !statics.is_empty(),
        "P2P needs a discovery URL or a reachable static peer"
    );
    Ok(Config {
        group: p2p.group.clone(),
        token: p2p.token.clone().unwrap_or_default(),
        discovery,
        statics,
        timeout: MAX_FETCH,
        register: true,
        store: Some(Arc::new(DesktopStore)),
    })
}

// ---------------------------------------------------------------------------
// Registry: one node per (group, discovery, token, static peers)

type Key = (String, Option<String>, String, Vec<String>);

fn key_of(p2p: &P2pGroup) -> Key {
    let mut peers = p2p.peers.clone();
    peers.sort();
    (
        p2p.group.clone(),
        p2p.discovery.clone(),
        p2p.token.clone().unwrap_or_default(),
        peers,
    )
}

struct Registry {
    nodes: Vec<(Key, Weak<P2p>)>,
    resident: Option<Arc<P2p>>,
}

fn registry() -> &'static tokio::sync::Mutex<Registry> {
    static REGISTRY: std::sync::OnceLock<tokio::sync::Mutex<Registry>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| {
        tokio::sync::Mutex::new(Registry {
            nodes: Vec::new(),
            resident: None,
        })
    })
}

/// The node for these settings, shared with other sessions using the same group.
pub async fn acquire(p2p: &P2pGroup) -> Result<Arc<P2p>> {
    ensure!(!p2p.disabled, "P2P is disabled for this source");
    ensure!(settings().enabled, "P2P is disabled on this device");
    let key = key_of(p2p);
    let mut registry = registry().lock().await;
    registry.nodes.retain(|(_, node)| node.strong_count() > 0);
    if let Some(node) = registry
        .nodes
        .iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, node)| node.upgrade())
        .filter(|node| !node.is_closed())
    {
        return Ok(node);
    }
    let node = P2p::start(config(p2p).await?).await?;
    registry.nodes.push((key, Arc::downgrade(&node)));
    Ok(node)
}

/// Desktop: keep the default group's node running for the Agent's lifetime so
/// this device stays registered and seeds its cache.
#[cfg(not(target_os = "android"))]
pub async fn start_resident() {
    if !settings().enabled {
        return;
    }
    // An empty cache has nothing to seed; registering would only cost traffic.
    // Playback and file fetch still use P2P; the first cached block starts it.
    let cached = match super::cache::shared() {
        Some(cache) => cache.usage().await.0,
        None => 0,
    };
    if cached == 0 {
        tracing::info!(".Aran block cache is empty; resident P2P node not started");
        return;
    }
    if registry().lock().await.resident.is_some() {
        return;
    }
    let defaults = P2pGroup::default_group();
    match acquire(&defaults).await {
        Ok(node) => {
            registry().lock().await.resident = Some(node);
            tracing::info!(".Aran P2P resident node started");
        }
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), ".Aran P2P resident node unavailable");
        }
    }
}

/// Drops the resident node; it closes (and unregisters) once no session uses it.
#[cfg(not(target_os = "android"))]
async fn stop_resident() {
    let resident = registry().lock().await.resident.take();
    drop(resident);
}

/// A block was stored in the disk cache: start the resident node if it is not
/// running yet (desktop, P2P enabled, Agent service running).
pub fn cache_filled() {
    #[cfg(not(target_os = "android"))]
    {
        if !SERVICE_RUNNING.load(Ordering::Relaxed) || !settings().enabled {
            return;
        }
        if RESIDENT_STARTING.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async {
                if registry().lock().await.resident.is_none() {
                    start_resident().await;
                }
                RESIDENT_STARTING.store(false, Ordering::Relaxed);
            });
        } else {
            RESIDENT_STARTING.store(false, Ordering::Relaxed);
        }
    }
}

#[cfg(not(target_os = "android"))]
static RESIDENT_STARTING: AtomicBool = AtomicBool::new(false);
/// Set while the Agent's connection service runs, so cache writes from unit
/// tests or stopped services never start a resident node.
static SERVICE_RUNNING: AtomicBool = AtomicBool::new(false);

/// Closes every node (P2P turned off or Agent stopping) and unregisters.
pub async fn stop_all() {
    let nodes: Vec<Arc<P2p>> = {
        let mut registry = registry().lock().await;
        registry.resident = None;
        let nodes = registry
            .nodes
            .iter()
            .filter_map(|(_, node)| node.upgrade())
            .collect();
        registry.nodes.clear();
        nodes
    };
    for node in nodes {
        node.shutdown().await;
    }
}

/// Node state plus the process-wide counters, for `media status` and `p2p`.
pub async fn status() -> P2pStatus {
    let mut status = P2pStatus {
        enabled: settings().enabled,
        ..Default::default()
    };
    let registry = registry().lock().await;
    // As an address: a raw pointer would make this future !Send.
    let resident = registry.resident.as_ref().map(|node| Arc::as_ptr(node) as usize);
    for (key, node) in &registry.nodes {
        let Some(node) = node.upgrade() else {
            continue;
        };
        if node.is_closed() {
            continue;
        }
        let inner = &node.inner;
        if !status.groups.contains(&key.0) {
            status.groups.push(key.0.clone());
        }
        status.registered |= inner.registered.load(Ordering::Relaxed);
        status.peers_known += inner.peers.read().unwrap().len() as u32;
        status.peers_reachable += inner.reachable();
        let srflx = *inner.srflx.lock().unwrap();
        if status.srflx.is_none() || Some(Arc::as_ptr(&node) as usize) == resident {
            if let Some(srflx) = srflx {
                status.srflx = Some(srflx.to_string());
            }
        }
    }
    drop(registry);
    stats::global().fill(&mut status);
    if let Some(cache) = super::cache::shared() {
        (status.cache_blocks, status.cache_bytes) = cache.usage().await;
    }
    status
}

// ---------------------------------------------------------------------------
// Seeding store: the disk block cache plus explicitly opted-in local session pools

/// Scoped local `meta/` pool offer, restricted to the manifest's block hashes.
pub struct PoolOffer {
    dir: PathBuf,
    hashes: std::collections::HashSet<String>,
}

fn pools() -> &'static Mutex<Vec<Weak<PoolOffer>>> {
    static POOLS: std::sync::OnceLock<Mutex<Vec<Weak<PoolOffer>>>> = std::sync::OnceLock::new();
    POOLS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Offers a local `.Aran` session's `meta/` blocks (limited to `hashes`) to the
/// seeder while the returned handle lives.
pub fn offer_pool(dir: PathBuf, hashes: std::collections::HashSet<String>) -> Arc<PoolOffer> {
    let handle = Arc::new(PoolOffer { dir, hashes });
    let mut pools = pools().lock().unwrap();
    pools.retain(|pool| pool.strong_count() > 0);
    pools.push(Arc::downgrade(&handle));
    handle
}

struct DesktopStore;

impl BlockStore for DesktopStore {
    fn get<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            if !hash.bytes().all(|b| b.is_ascii_hexdigit()) || hash.len() != 40 {
                return None;
            }
            if let Some(cache) = super::cache::shared() {
                if let Some(bytes) = cache.get(hash).await {
                    return Some(bytes);
                }
            }
            let offers: Vec<Arc<PoolOffer>> = pools()
                .lock()
                .unwrap()
                .iter()
                .filter_map(Weak::upgrade)
                .collect();
            for offer in offers {
                if !offer.hashes.contains(hash) {
                    continue;
                }
                let path = offer.dir.join(hash);
                let Ok(metadata) = tokio::fs::metadata(&path).await else {
                    continue;
                };
                if !metadata.is_file() || metadata.len() > MAX_REASSEMBLY_BYTES as u64 {
                    continue;
                }
                if let Ok(bytes) = tokio::fs::read(&path).await {
                    if super::cipher::hash(&bytes) == hash {
                        return Some(bytes);
                    }
                }
            }
            None
        })
    }
}

