//! One block from every peer that holds it: per-peer AIMD windows of
//! single-fragment requests, fast "absent" per peer (not per address), endgame
//! duplication and single-source blame when a multi-peer block fails SHA-1.
//! Shared spec: docs/changes/20261119-aran-p2p-spec.md section A.
use super::wire::{
    request_payload, ushort, Packet, BLOCK_ABSENT, BLOCK_REQUEST, BLOCK_RESPONSE, FRAGMENT_BYTES,
};
use super::{Incoming, Inner, Target};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

pub const TICK: Duration = Duration::from_millis(100);
pub const PROBE_WINDOW: Duration = Duration::from_secs(1);
pub const DATA_WINDOW: Duration = Duration::from_secs(2);
pub const STALL: Duration = Duration::from_secs(3);
const PROBE_RESEND: Duration = Duration::from_millis(500);
const INITIAL_RTO: Duration = Duration::from_secs(1);
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(2);
const INITIAL_CWND: f64 = 16.0;
const INITIAL_SSTHRESH: f64 = 256.0;
const MAX_CWND: f64 = 512.0;
const MIN_SSTHRESH: f64 = 4.0;
const MAX_TIMEOUTS: u32 = 8;
const HOLDER_IDLE: Duration = Duration::from_secs(2);
const HAVE_TRIES: u32 = 3;

pub const NO_PEERS: &str = "No P2P peers available";
pub const NO_PEER_ANSWERED: &str = "No P2P peer answered";
pub const NO_PEER_DATA: &str = "No P2P peer sent data";
pub const ABSENT: &str = "Block absent from P2P peers";
pub const STALLED: &str = "P2P stalled";
pub const BAD_DATA: &str = "P2P peers sent bad data";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Probing,
    /// Validated; waiting for the answer to the single-fragment "have?" request.
    Have,
    Holder,
    Absent,
    /// Validated but stopped answering.
    Dropped,
    /// Sent bytes that failed verification.
    Banned,
}

struct Peer {
    key: String,
    id: Option<String>,
    candidates: Vec<SocketAddr>,
    address: Option<SocketAddr>,
    phase: Phase,
    have_sent: Option<Instant>,
    have_tries: u32,
    cwnd: f64,
    ssthresh: f64,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    ping_rtt: Option<Duration>,
    inflight: usize,
    last_cut: Option<Instant>,
    timeouts: u32,
    since: Instant,
    last_delivery: Instant,
    contributed: u64,
}

impl Peer {
    fn new(target: Target, now: Instant) -> Self {
        Self {
            key: target.key,
            id: target.id,
            candidates: target.candidates,
            address: None,
            phase: Phase::Probing,
            have_sent: None,
            have_tries: 0,
            cwnd: INITIAL_CWND,
            ssthresh: INITIAL_SSTHRESH,
            srtt: None,
            rttvar: Duration::ZERO,
            rto: INITIAL_RTO,
            ping_rtt: None,
            inflight: 0,
            last_cut: None,
            timeouts: 0,
            since: now,
            last_delivery: now,
            contributed: 0,
        }
    }

    fn validated(&self) -> bool {
        self.phase != Phase::Probing
    }

    fn sample(&mut self, rtt: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
            Some(srtt) => {
                let delta = srtt.abs_diff(rtt);
                self.rttvar = self.rttvar * 3 / 4 + delta / 4;
                self.srtt = Some(srtt * 7 / 8 + rtt / 8);
            }
        }
        self.rto = (self.srtt.unwrap() + self.rttvar * 4).clamp(MIN_RTO, MAX_RTO);
    }

    fn rate(&self, now: Instant) -> f64 {
        self.contributed as f64 / now.duration_since(self.since).as_secs_f64().max(0.05)
    }
}

struct Sent {
    peer: usize,
    at: Instant,
    retransmit: bool,
}

/// A verified block plus who contributed to it (key, address, bytes, rtt).
pub struct Outcome {
    pub bytes: Vec<u8>,
    pub contributions: Vec<(String, SocketAddr, u64, Option<Duration>)>,
}

pub struct BlockFetch<'a> {
    inner: &'a Inner,
    request: u32,
    hash: String,
    size: usize,
    total: usize,
    deadline: Instant,
    peers: Vec<Peer>,
    by_address: HashMap<SocketAddr, usize>,
    buffer: Vec<u8>,
    received: Vec<bool>,
    from: Vec<usize>,
    lost: Vec<bool>,
    received_count: usize,
    pool: VecDeque<usize>,
    inflight: HashMap<usize, Vec<Sent>>,
    started: Instant,
    first_validated: Option<Instant>,
    first_data: Option<Instant>,
    last_data: Instant,
    next_probe: Instant,
    solo: Option<usize>,
    blame: Vec<usize>,
    blame_contributors: usize,
    losses: usize,
    loops: usize,
}

/// Removes the fetch's queue and probes however the fetch ends.
struct Registration<'a> {
    inner: &'a Inner,
    request: u32,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.inner.unregister(self.request);
    }
}

impl<'a> BlockFetch<'a> {
    pub fn new(
        inner: &'a Inner,
        targets: Vec<Target>,
        hash: String,
        size: usize,
        deadline: Instant,
    ) -> Self {
        let now = Instant::now();
        let total = size.div_ceil(FRAGMENT_BYTES);
        Self {
            inner,
            request: inner.next_id(),
            hash,
            size,
            total,
            deadline,
            peers: targets.into_iter().map(|t| Peer::new(t, now)).collect(),
            by_address: HashMap::new(),
            buffer: vec![0u8; size],
            received: vec![false; total],
            from: vec![usize::MAX; total],
            lost: vec![false; total],
            received_count: 0,
            pool: (0..total).collect(),
            inflight: HashMap::new(),
            started: now,
            first_validated: None,
            first_data: None,
            last_data: now,
            next_probe: now,
            solo: None,
            blame: Vec::new(),
            blame_contributors: 0,
            losses: 0,
            loops: 0,
        }
    }

    pub async fn run(mut self) -> Result<Outcome, String> {
        if self.peers.is_empty() {
            return Err(NO_PEERS.into());
        }
        let (queue, mut events) = mpsc::channel(1024);
        self.inner.register(self.request, queue);
        let _registration = Registration {
            inner: self.inner,
            request: self.request,
        };
        loop {
            self.loops += 1;
            let now = Instant::now();
            if self.inner.is_closed() {
                return Err("P2P socket closed".into());
            }
            if now >= self.deadline {
                return Err("P2P fetch deadline exceeded".into());
            }
            if now >= self.next_probe {
                self.probe();
                self.next_probe = now + PROBE_RESEND;
            }
            self.expire_have(now);
            self.expire(now);
            self.check(now)?;
            self.schedule(now);
            let wake = tokio::time::Instant::from_std(now + TICK);
            tokio::select! {
                event = events.recv() => match event {
                    Some(event) => {
                        if let Some(done) = self.handle(event)? {
                            return Ok(done);
                        }
                        // Batch whatever else already arrived before rescheduling.
                        while let Ok(event) = events.try_recv() {
                            if let Some(done) = self.handle(event)? {
                                return Ok(done);
                            }
                        }
                    }
                    None => return Err("P2P source closed".into()),
                },
                _ = tokio::time::sleep_until(wake) => {}
            }
        }
    }

    fn probe(&mut self) {
        for peer in self.peers.iter().filter(|p| p.phase == Phase::Probing) {
            for address in &peer.candidates {
                self.inner
                    .probe(&peer.key, peer.id.as_deref(), *address, Some(self.request));
            }
        }
    }

    fn send(&self, address: SocketAddr, index: usize) {
        let packet = Packet {
            kind: BLOCK_REQUEST,
            request_id: self.request,
            group: String::new(),
            payload: request_payload(&self.hash, index as u16),
        };
        self.inner.send(&packet, address);
    }

    fn first_missing(&self) -> usize {
        self.received.iter().position(|r| !r).unwrap_or(0)
    }

    fn send_have(&mut self, peer: usize, now: Instant) {
        let index = self.first_missing();
        let Some(address) = self.peers[peer].address else {
            return;
        };
        self.send(address, index);
        let state = &mut self.peers[peer];
        state.have_sent = Some(now);
        state.have_tries += 1;
    }

    fn expire_have(&mut self, now: Instant) {
        for peer in 0..self.peers.len() {
            let state = &self.peers[peer];
            if state.phase != Phase::Have {
                continue;
            }
            if state
                .have_sent
                .is_some_and(|sent| now.duration_since(sent) >= state.rto)
            {
                if state.have_tries >= HAVE_TRIES {
                    self.peers[peer].phase = Phase::Dropped;
                } else {
                    self.send_have(peer, now);
                }
            }
        }
    }

    fn check(&self, now: Instant) -> Result<(), String> {
        let any_validated = self.peers.iter().any(Peer::validated);
        let probing = self.peers.iter().any(|p| p.phase == Phase::Probing);
        let probe_over = !probing || now >= self.started + PROBE_WINDOW;
        if !any_validated {
            return if now >= self.started + PROBE_WINDOW {
                Err(NO_PEER_ANSWERED.into())
            } else {
                Ok(())
            };
        }
        let live = self
            .peers
            .iter()
            .any(|p| matches!(p.phase, Phase::Have | Phase::Holder));
        if !live && probe_over {
            let validated: Vec<&Peer> = self.peers.iter().filter(|p| p.validated()).collect();
            if self.peers.iter().any(|p| p.phase == Phase::Banned) {
                return Err(BAD_DATA.into());
            }
            if self.first_data.is_some() {
                return Err(STALLED.into());
            }
            if validated.iter().all(|p| p.phase == Phase::Absent) {
                return Err(ABSENT.into());
            }
            return Err(NO_PEER_DATA.into());
        }
        match self.first_data {
            None => {
                if self
                    .first_validated
                    .is_some_and(|first| now >= first + DATA_WINDOW)
                {
                    return Err(NO_PEER_DATA.into());
                }
            }
            Some(_) => {
                if now.duration_since(self.last_data) >= STALL {
                    return Err(STALLED.into());
                }
            }
        }
        Ok(())
    }

    fn holders(&self, now: Instant) -> Vec<usize> {
        let mut holders: Vec<usize> = (0..self.peers.len())
            .filter(|&p| self.peers[p].phase == Phase::Holder)
            .filter(|&p| self.solo.is_none_or(|solo| solo == p))
            .collect();
        holders.sort_by(|a, b| {
            self.peers[*b]
                .rate(now)
                .partial_cmp(&self.peers[*a].rate(now))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        holders
    }

    fn next_index(&mut self) -> Option<usize> {
        while let Some(index) = self.pool.pop_front() {
            if !self.received[index] && !self.inflight.contains_key(&index) {
                return Some(index);
            }
        }
        None
    }

    fn schedule(&mut self, now: Instant) {
        let holders = self.holders(now);
        let mut exhausted = false;
        for &peer in &holders {
            let Some(address) = self.peers[peer].address else {
                continue;
            };
            while (self.peers[peer].inflight as f64) < self.peers[peer].cwnd.floor() {
                let Some(index) = self.next_index() else {
                    exhausted = true;
                    break;
                };
                self.send(address, index);
                self.inflight.entry(index).or_default().push(Sent {
                    peer,
                    at: now,
                    retransmit: self.lost[index],
                });
                self.peers[peer].inflight += 1;
            }
        }
        // Endgame: nothing left to assign, so race the oldest outstanding
        // fragments on other holders (each fragment at most twice).
        if exhausted && holders.len() > 1 && !self.inflight.is_empty() {
            let mut oldest: Vec<(usize, Instant, usize)> = self
                .inflight
                .iter()
                .filter(|(_, sends)| sends.len() == 1)
                .map(|(index, sends)| (*index, sends[0].at, sends[0].peer))
                .collect();
            oldest.sort_by_key(|(_, at, _)| *at);
            let mut oldest = oldest.into_iter();
            for &peer in &holders {
                let Some(address) = self.peers[peer].address else {
                    continue;
                };
                while (self.peers[peer].inflight as f64) < self.peers[peer].cwnd.floor() {
                    let Some((index, _, owner)) = oldest.next() else {
                        return;
                    };
                    if owner == peer {
                        continue;
                    }
                    self.send(address, index);
                    self.inflight.entry(index).or_default().push(Sent {
                        peer,
                        at: now,
                        retransmit: true,
                    });
                    self.peers[peer].inflight += 1;
                }
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        let mut losers: Vec<usize> = Vec::new();
        let mut requeue: Vec<usize> = Vec::new();
        for (index, sends) in self.inflight.iter_mut() {
            sends.retain(|sent| {
                let expired = now.duration_since(sent.at) >= self.peers[sent.peer].rto;
                if expired {
                    losers.push(sent.peer);
                }
                !expired
            });
            if sends.is_empty() {
                requeue.push(*index);
            }
        }
        for index in requeue.iter().rev() {
            self.inflight.remove(index);
            if !self.received[*index] {
                self.lost[*index] = true;
                self.pool.push_front(*index);
            }
        }
        for peer in losers {
            self.peers[peer].inflight = self.peers[peer].inflight.saturating_sub(1);
            self.loss(peer, now);
        }
    }

    fn loss(&mut self, peer: usize, now: Instant) {
        self.losses += 1;
        let state = &mut self.peers[peer];
        state.timeouts += 1;
        let window = state.srtt.unwrap_or(state.rto);
        if state
            .last_cut
            .is_none_or(|cut| now.duration_since(cut) >= window)
        {
            state.ssthresh = (state.cwnd / 2.0).max(MIN_SSTHRESH);
            state.cwnd = state.ssthresh;
            state.rto = (state.rto * 2).min(MAX_RTO);
            state.last_cut = Some(now);
        }
        if state.phase == Phase::Holder
            && state.timeouts >= MAX_TIMEOUTS
            && now.duration_since(state.last_delivery) >= HOLDER_IDLE
        {
            state.phase = Phase::Dropped;
            self.release(peer);
        }
    }

    /// Returns a peer's outstanding fragments to the pool.
    fn release(&mut self, peer: usize) {
        let mut requeue = Vec::new();
        for (index, sends) in self.inflight.iter_mut() {
            sends.retain(|sent| sent.peer != peer);
            if sends.is_empty() {
                requeue.push(*index);
            }
        }
        for index in requeue {
            self.inflight.remove(&index);
            if !self.received[index] {
                self.pool.push_front(index);
            }
        }
        self.peers[peer].inflight = 0;
    }

    fn handle(&mut self, event: Incoming) -> Result<Option<Outcome>, String> {
        let now = Instant::now();
        match event {
            Incoming::Validated { key, address, rtt } => {
                let Some(peer) = self.peers.iter().position(|p| p.key == key) else {
                    return Ok(None);
                };
                if self.peers[peer].phase != Phase::Probing {
                    return Ok(None);
                }
                let state = &mut self.peers[peer];
                state.address = Some(address);
                state.phase = Phase::Have;
                state.ping_rtt = Some(rtt);
                state.sample(rtt);
                self.by_address.insert(address, peer);
                self.first_validated.get_or_insert(now);
                self.send_have(peer, now);
                Ok(None)
            }
            Incoming::Reply(packet, address) => self.reply(packet, address, now),
        }
    }

    fn reply(
        &mut self,
        packet: Packet,
        address: SocketAddr,
        now: Instant,
    ) -> Result<Option<Outcome>, String> {
        let Some(&peer) = self.by_address.get(&address) else {
            return Ok(None);
        };
        let payload = &packet.payload;
        if self.peers[peer].address != Some(address)
            || payload.len() < 40
            || payload[..40] != *self.hash.as_bytes()
        {
            return Ok(None);
        }
        match packet.kind {
            BLOCK_ABSENT if payload.len() == 40 => {
                if matches!(self.peers[peer].phase, Phase::Have | Phase::Holder) {
                    self.peers[peer].phase = Phase::Absent;
                    self.release(peer);
                }
                Ok(None)
            }
            BLOCK_RESPONSE if payload.len() >= 44 => {
                let index = ushort(payload, 40);
                if ushort(payload, 42) != self.total || index >= self.total {
                    return Ok(None);
                }
                let length = FRAGMENT_BYTES.min(self.size - index * FRAGMENT_BYTES);
                if payload.len() != 44 + length {
                    return Ok(None);
                }
                match self.peers[peer].phase {
                    Phase::Banned | Phase::Probing => return Ok(None),
                    Phase::Have | Phase::Absent | Phase::Dropped => {
                        let state = &mut self.peers[peer];
                        state.phase = Phase::Holder;
                        state.since = now;
                        state.timeouts = 0;
                    }
                    Phase::Holder => {}
                }
                if self.solo.is_some_and(|solo| solo != peer) {
                    return Ok(None);
                }
                self.accept(peer, index, &payload[44..], now);
                if self.received_count == self.total {
                    return self.complete();
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn accept(&mut self, peer: usize, index: usize, data: &[u8], now: Instant) {
        if let Some(sends) = self.inflight.remove(&index) {
            for sent in sends {
                let state = &mut self.peers[sent.peer];
                state.inflight = state.inflight.saturating_sub(1);
                if sent.peer == peer && !sent.retransmit {
                    state.sample(now.duration_since(sent.at));
                }
            }
        }
        let state = &mut self.peers[peer];
        state.timeouts = 0;
        state.last_delivery = now;
        state.cwnd = if state.cwnd < state.ssthresh {
            state.cwnd + 1.0
        } else {
            state.cwnd + 1.0 / state.cwnd
        }
        .min(MAX_CWND);
        if self.received[index] {
            return;
        }
        copy_fragment(&mut self.buffer, index, data);
        self.received[index] = true;
        self.from[index] = peer;
        self.received_count += 1;
        self.peers[peer].contributed += data.len() as u64;
        self.first_data.get_or_insert(now);
        self.last_data = now;
    }

    fn complete(&mut self) -> Result<Option<Outcome>, String> {
        tracing::debug!(
            losses = self.losses,
            loops = self.loops,
            elapsed_ms = self.started.elapsed().as_millis() as u64,
            ".Aran P2P block reassembled"
        );
        if super::super::cipher::hash(&self.buffer) == self.hash {
            if self.solo.is_some() && self.blame_contributors == 2 && self.blame.len() == 1 {
                let culprit = self.blame[0];
                self.ban(culprit);
            }
            let mut contributions = Vec::new();
            for peer in &self.peers {
                if peer.contributed > 0 {
                    if let Some(address) = peer.address {
                        contributions.push((
                            peer.key.clone(),
                            address,
                            peer.contributed,
                            peer.srtt.or(peer.ping_rtt),
                        ));
                    }
                }
            }
            return Ok(Some(Outcome {
                bytes: std::mem::take(&mut self.buffer),
                contributions,
            }));
        }
        let mut contributors: Vec<usize> = self.from.clone();
        contributors.sort_unstable();
        contributors.dedup();
        contributors.retain(|p| *p != usize::MAX);
        match self.solo {
            Some(solo) => {
                self.ban(solo);
                self.solo = self.next_blame();
            }
            None if contributors.len() == 1 => self.ban(contributors[0]),
            None => {
                self.blame_contributors = contributors.len();
                contributors.sort_by_key(|p| std::cmp::Reverse(self.peers[*p].contributed));
                self.blame = contributors;
                self.solo = self.next_blame();
            }
        }
        self.reset();
        Ok(None)
    }

    fn next_blame(&mut self) -> Option<usize> {
        while !self.blame.is_empty() {
            let peer = self.blame.remove(0);
            if self.peers[peer].phase == Phase::Holder {
                return Some(peer);
            }
        }
        None
    }

    fn ban(&mut self, peer: usize) {
        self.peers[peer].phase = Phase::Banned;
        self.inner.mark_bad(&self.peers[peer].key);
        self.release(peer);
    }

    fn reset(&mut self) {
        self.received.iter_mut().for_each(|r| *r = false);
        self.from.iter_mut().for_each(|f| *f = usize::MAX);
        self.lost.iter_mut().for_each(|l| *l = false);
        self.received_count = 0;
        self.pool = (0..self.total).collect();
        self.inflight.clear();
        for peer in &mut self.peers {
            peer.inflight = 0;
            peer.contributed = 0;
        }
    }
}

/// Copies an accepted fragment into the reassembly buffer.
fn copy_fragment(buffer: &mut [u8], index: usize, data: &[u8]) {
    buffer[index * FRAGMENT_BYTES..index * FRAGMENT_BYTES + data.len()].copy_from_slice(data);
}
