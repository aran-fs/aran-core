//! Serving cached blocks to other peers (spec section D): LAN by default, WAN
//! only when enabled, only to addresses that answered our ping, rate-limited.
use super::wire::{
    encode, is_lan, response_payload, Packet, ALL, BLOCK_ABSENT, BLOCK_RESPONSE, FRAGMENT_BYTES,
};
use super::Inner;
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

/// Queued block requests per node; beyond that requests are dropped (peers retransmit).
const QUEUE: usize = 4096;
const LRU_BLOCKS: usize = 4;
const LRU_BYTES: usize = 32 * 1024 * 1024;
/// How long a WAN address stays verified after answering our ping.
pub const VERIFIED_FOR: Duration = Duration::from_secs(600);

/// Where the seeder looks blocks up; content-addressed by uppercase SHA-1.
pub trait BlockStore: Send + Sync {
    fn get<'a>(&'a self, hash: &'a str) -> super::super::source::BoxFuture<'a, Option<Vec<u8>>>;
}

pub struct Job {
    pub hash: String,
    pub index: u16,
    pub request_id: u32,
    pub address: SocketAddr,
    pub lan: bool,
}

pub fn queue() -> (mpsc::Sender<Job>, mpsc::Receiver<Job>) {
    mpsc::channel(QUEUE)
}

/// Token bucket in bytes; `rate == 0` means unlimited.
pub(super) struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl Bucket {
    pub(super) fn new() -> Self {
        Self {
            tokens: 0.0,
            updated: Instant::now(),
        }
    }

    pub(super) async fn take(&mut self, bytes: usize, rate: u64) {
        if rate == 0 {
            return;
        }
        let rate = rate as f64;
        let burst = (rate / 4.0).max((FRAGMENT_BYTES * 16) as f64);
        loop {
            let now = Instant::now();
            self.tokens =
                (self.tokens + now.duration_since(self.updated).as_secs_f64() * rate).min(burst);
            self.updated = now;
            if self.tokens >= bytes as f64 {
                self.tokens -= bytes as f64;
                return;
            }
            let wait = (bytes as f64 - self.tokens) / rate;
            tokio::time::sleep(Duration::from_secs_f64(wait.min(1.0))).await;
        }
    }
}

/// Serves queued jobs one at a time, keeping recently served blocks in memory so a
/// burst of single-fragment requests reads each block once.
pub async fn serve(inner: Weak<Inner>, mut jobs: mpsc::Receiver<Job>, store: Arc<dyn BlockStore>) {
    let mut recent: VecDeque<(String, Arc<Vec<u8>>)> = VecDeque::new();
    let mut wan = Bucket::new();
    while let Some(job) = jobs.recv().await {
        let Some(inner) = inner.upgrade() else {
            return;
        };
        if inner.is_closed() {
            return;
        }
        let block = match recent.iter().position(|(hash, _)| *hash == job.hash) {
            Some(position) => {
                let entry = recent.remove(position).unwrap();
                let block = entry.1.clone();
                recent.push_front(entry);
                Some(block)
            }
            None => match store.get(&job.hash).await {
                Some(bytes) => {
                    let block = Arc::new(bytes);
                    recent.push_front((job.hash.clone(), block.clone()));
                    while recent.len() > LRU_BLOCKS
                        || recent.iter().map(|(_, b)| b.len()).sum::<usize>() > LRU_BYTES
                    {
                        recent.pop_back();
                    }
                    Some(block)
                }
                None => None,
            },
        };
        let Some(block) = block else {
            absent(&inner, &job);
            continue;
        };
        let total = block.len().div_ceil(FRAGMENT_BYTES).max(1);
        if total > u16::MAX as usize {
            absent(&inner, &job);
            continue;
        }
        let indices: Vec<usize> = if job.index == ALL {
            (0..total).collect()
        } else if (job.index as usize) < total {
            vec![job.index as usize]
        } else {
            absent(&inner, &job);
            continue;
        };
        for index in indices {
            if inner.is_closed() {
                return;
            }
            let start = index * FRAGMENT_BYTES;
            let end = (start + FRAGMENT_BYTES).min(block.len());
            let packet = Packet {
                kind: BLOCK_RESPONSE,
                request_id: job.request_id,
                group: String::new(),
                payload: response_payload(&job.hash, index as u16, total as u16, &block[start..end]),
            };
            let bytes = encode(&packet);
            if !job.lan {
                let settings = super::settings();
                if !settings.enabled || !settings.seed_wan {
                    break;
                }
                wan.take(bytes.len(), settings.seed_wan_limit).await;
            } else if job.index == ALL && index % 64 == 63 {
                // Let the receive loop and other jobs breathe during a LAN burst.
                tokio::task::yield_now().await;
            }
            if inner.send_raw(&bytes, job.address) {
                super::stats::global().uploaded(end - start, job.lan);
            }
        }
    }
}

fn absent(inner: &Inner, job: &Job) {
    let packet = Packet {
        kind: BLOCK_ABSENT,
        request_id: job.request_id,
        group: String::new(),
        payload: job.hash.as_bytes().to_vec(),
    };
    inner.send(&packet, job.address);
}

/// What the receive loop decides for an inbound block request before queueing.
pub enum Admission {
    Serve { lan: bool },
    Absent,
    /// WAN address not verified yet: ping it and drop the request.
    Verify,
}

pub fn admit(
    address: SocketAddr,
    verified: bool,
    settings: crate::types::P2pSettings,
) -> Admission {
    if !settings.enabled {
        return Admission::Absent;
    }
    if is_lan(address.ip()) {
        return Admission::Serve { lan: true };
    }
    if !settings.seed_wan {
        return Admission::Absent;
    }
    if !verified {
        return Admission::Verify;
    }
    Admission::Serve { lan: false }
}
