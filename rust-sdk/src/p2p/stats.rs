//! Process-wide P2P counters reported in `media status` and the Agent log.
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::Duration,
};

#[derive(Default)]
pub struct Stats {
    pub p2p_blocks: AtomicU64,
    pub p2p_bytes: AtomicU64,
    pub http_blocks: AtomicU64,
    pub http_bytes: AtomicU64,
    pub race_p2p_wins: AtomicU64,
    pub race_http_wins: AtomicU64,
    pub uploaded_lan_bytes: AtomicU64,
    pub uploaded_wan_bytes: AtomicU64,
    last_error: Mutex<Option<String>>,
    peers: Mutex<HashMap<String, PeerStat>>,
}

#[derive(Clone)]
struct PeerStat {
    address: SocketAddr,
    bytes: u64,
    rtt: Option<Duration>,
}

pub fn global() -> &'static Stats {
    static STATS: OnceLock<Stats> = OnceLock::new();
    STATS.get_or_init(Stats::default)
}

fn add(counter: &AtomicU64, value: u64) {
    counter.fetch_add(value, Ordering::Relaxed);
}

impl Stats {
    pub fn p2p_won(&self, bytes: usize, raced: bool) {
        add(&self.p2p_blocks, 1);
        add(&self.p2p_bytes, bytes as u64);
        if raced {
            add(&self.race_p2p_wins, 1);
        }
    }

    pub fn http_won(&self, bytes: usize, raced: bool) {
        add(&self.http_blocks, 1);
        add(&self.http_bytes, bytes as u64);
        if raced {
            add(&self.race_http_wins, 1);
        }
    }

    pub fn uploaded(&self, bytes: usize, lan: bool) {
        if lan {
            add(&self.uploaded_lan_bytes, bytes as u64);
        } else {
            add(&self.uploaded_wan_bytes, bytes as u64);
        }
    }

    pub fn failed(&self, error: &str) {
        *self.last_error.lock().unwrap() = Some(error.chars().take(300).collect());
    }

    /// Bytes a peer contributed to a verified block.
    pub fn contributed(&self, key: &str, address: SocketAddr, bytes: u64, rtt: Option<Duration>) {
        let mut peers = self.peers.lock().unwrap();
        let entry = peers.entry(key.to_string()).or_insert(PeerStat {
            address,
            bytes: 0,
            rtt: None,
        });
        entry.address = address;
        entry.bytes += bytes;
        if rtt.is_some() {
            entry.rtt = rtt;
        }
        // Bounded: keep the biggest contributors only.
        if peers.len() > 64 {
            let mut keys: Vec<(String, u64)> =
                peers.iter().map(|(k, v)| (k.clone(), v.bytes)).collect();
            keys.sort_by_key(|(_, bytes)| *bytes);
            for (key, _) in keys.into_iter().take(peers.len() - 64) {
                peers.remove(&key);
            }
        }
    }

    pub fn fill(&self, status: &mut crate::types::P2pStatus) {
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        status.p2p_blocks = load(&self.p2p_blocks);
        status.p2p_bytes = load(&self.p2p_bytes);
        status.http_blocks = load(&self.http_blocks);
        status.http_bytes = load(&self.http_bytes);
        status.race_p2p_wins = load(&self.race_p2p_wins);
        status.race_http_wins = load(&self.race_http_wins);
        status.uploaded_lan_bytes = load(&self.uploaded_lan_bytes);
        status.uploaded_wan_bytes = load(&self.uploaded_wan_bytes);
        status.last_error = self.last_error.lock().unwrap().clone();
        let peers = self.peers.lock().unwrap();
        let mut top: Vec<_> = peers.iter().collect();
        top.sort_by_key(|(_, stat)| std::cmp::Reverse(stat.bytes));
        status.top_peers = top
            .into_iter()
            .take(5)
            .map(|(key, stat)| crate::types::P2pPeerStat {
                id8: key.trim_start_matches("static:").chars().take(8).collect(),
                address: stat.address.to_string(),
                bytes: stat.bytes,
                rtt_ms: stat.rtt.map(|rtt| rtt.as_millis().min(u32::MAX as u128) as u32),
            })
            .collect();
    }
}
