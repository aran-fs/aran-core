use super::discovery::parse_peers;
use super::wire::*;
use super::*;
use std::sync::atomic::AtomicUsize;

const HASH_LOWER: &str = "0123456789abcdef0123456789abcdef01234567";

fn block(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

fn hash_of(data: &[u8]) -> String {
    super::super::cipher::hash(data)
}

// ---------------------------------------------------------------------------
// Wire format (golden bytes shared with Go and Python)

/// Metafile tests/test_p2presolver.py `test_packet_golden_ping` (packet.go:60-107).
#[test]
fn ping_golden_matches_go_and_python() {
    let packet = Packet {
        kind: PING,
        request_id: 0x04030201,
        group: "home".into(),
        payload: vec![0xAA, 0xBB],
    };
    let mut expected = vec![0xAD, 0xAD, 0x01, 0x01, 0x01, 0x02, 0x03, 0x04, 0x04];
    expected.extend_from_slice(b"home");
    expected.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0xAA, 0xBB]);
    assert_eq!(encode(&packet), expected);
    assert_eq!(decode(&expected).unwrap(), packet);
}

#[test]
fn block_packets_carry_no_group_byte() {
    let packet = Packet {
        kind: BLOCK_REQUEST,
        request_id: 1,
        group: "ignored".into(),
        payload: b"XY".to_vec(),
    };
    let expected = [
        0xAD, 0xAD, 0x01, 0x03, 0x01, 0, 0, 0, 0x02, 0, 0, 0, b'X', b'Y',
    ];
    assert_eq!(encode(&packet), expected);
    assert_eq!(decode(&expected).unwrap().group, "");
}

#[test]
fn block_payload_layouts_match_go_and_python() {
    let upper = HASH_LOWER.to_ascii_uppercase();
    let mut expected = upper.clone().into_bytes();
    expected.extend_from_slice(&[0xFF, 0xFF]);
    assert_eq!(request_payload(HASH_LOWER, 0xFFFF), expected);
    assert_eq!(&request_payload(&upper, 0x0201)[40..], &[0x01, 0x02]);
    let response = response_payload(&upper, 1, 3, b"xyz");
    assert_eq!((ushort(&response, 40), ushort(&response, 42)), (1, 3));
    assert_eq!(&response[44..], b"xyz");
}

#[test]
fn truncated_and_foreign_packets_are_dropped() {
    let request = encode(&Packet {
        kind: BLOCK_REQUEST,
        request_id: 1,
        group: String::new(),
        payload: b"hello".to_vec(),
    });
    let ping = encode(&Packet {
        kind: PING,
        request_id: 1,
        group: "home".into(),
        payload: b"x".to_vec(),
    });
    let mut bad_type = request.clone();
    bad_type[3] = 9;
    for bytes in [
        &[][..],
        &[0xAD, 0xAD][..],
        &request[..request.len() - 1],
        &ping[..11],
        &bad_type[..],
    ] {
        assert!(decode(bytes).is_none(), "{bytes:?}");
    }
}

/// aran-discovery README: STUN_REQ / STUN_RESP framing.
#[test]
fn stun_packets_match_the_discovery_service() {
    let id = [7u8; 16];
    let request = stun_request("home", "tk", &id);
    let mut expected = vec![0xAD, 0xAD, 0x02, 0x06, 4];
    expected.extend_from_slice(b"home");
    expected.push(2);
    expected.extend_from_slice(b"tk");
    expected.push(16);
    expected.extend_from_slice(&id);
    assert_eq!(request, expected);
    let mut response = vec![0xAD, 0xAD, 0x02, 0x07, 14];
    response.extend_from_slice(b"203.0.113.9:44");
    assert_eq!(
        stun_response(&response),
        Some("203.0.113.9:44".parse().unwrap())
    );
    assert!(stun_response(&response[..10]).is_none());
    // A block packet is never mistaken for STUN.
    assert!(stun_response(&encode(&Packet {
        kind: PONG,
        request_id: 1,
        group: "g".into(),
        payload: vec![0; 16],
    }))
    .is_none());
}

#[test]
fn numeric_endpoints_only() {
    assert_eq!(
        numeric_endpoint("[2001:db8::1]:4183"),
        Some("[2001:db8::1]:4183".parse().unwrap())
    );
    for bad in ["example.com:80", "2001:db8::1:80", "1.2.3.4:0", "0.0.0.0:80", "1.2.3.4"] {
        assert!(numeric_endpoint(bad).is_none(), "{bad}");
    }
}

/// Spec D: LAN = private, link-local, unique-local, loopback; CGNAT is WAN.
#[test]
fn lan_classification_follows_the_spec() {
    for lan in [
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.3.4",
        "127.0.0.1",
        "fd00::1",
        "fe80::1",
        "::1",
        "::ffff:192.168.1.9",
    ] {
        assert!(is_lan(lan.parse().unwrap()), "{lan}");
    }
    for wan in [
        "100.64.0.1",
        "172.32.0.1",
        "8.8.8.8",
        "240e:370::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(!is_lan(wan.parse().unwrap()), "{wan}");
    }
}

#[test]
fn seeding_admission_lan_by_default_wan_only_when_enabled_and_verified() {
    let lan: SocketAddr = "192.168.1.5:4000".parse().unwrap();
    let wan: SocketAddr = "203.0.113.5:4000".parse().unwrap();
    let defaults = P2pSettings::default();
    assert!(matches!(
        seed::admit(lan, false, defaults),
        seed::Admission::Serve { lan: true }
    ));
    assert!(matches!(
        seed::admit(wan, true, defaults),
        seed::Admission::Absent
    ));
    let open = P2pSettings {
        seed_wan: true,
        ..defaults
    };
    assert!(matches!(seed::admit(wan, false, open), seed::Admission::Verify));
    assert!(matches!(
        seed::admit(wan, true, open),
        seed::Admission::Serve { lan: false }
    ));
    let off = P2pSettings {
        enabled: false,
        seed_wan: true,
        ..defaults
    };
    assert!(matches!(seed::admit(lan, true, off), seed::Admission::Absent));
}

#[tokio::test]
async fn wan_bucket_holds_the_configured_rate() {
    let mut bucket = seed::Bucket::new();
    let started = Instant::now();
    // 256 KiB at 512 KiB/s from an empty bucket: about half a second.
    for _ in 0..(256 * 1024 / 1456) {
        bucket.take(1456, 512 * 1024).await;
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(330) && elapsed < Duration::from_millis(900),
        "{elapsed:?}"
    );
    let started = Instant::now();
    for _ in 0..1000 {
        bucket.take(1456, 0).await;
    }
    assert!(started.elapsed() < Duration::from_millis(50));
}

#[test]
fn discovery_peers_group_candidates_by_id_and_skip_self() {
    let own = "a".repeat(32);
    let other = "b".repeat(32);
    let body = serde_json::json!({"peers": [
        {"id": own, "cands": [{"t": "host", "a": "10.0.0.1:1"}]},
        {"id": other, "cands": [
            {"t": "host", "a": "10.0.0.2:4183"},
            {"t": "srflx", "a": "203.0.113.9:4444"},
            {"t": "relay", "a": "203.0.113.10:1"},
            {"t": "public", "a": "peer.example:1"},
            {"t": "host", "a": "10.0.0.2:4183"}
        ]}
    ]});
    let peers = parse_peers(body.to_string().as_bytes(), &own, 0).unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].id, other);
    let addresses: Vec<String> = peers[0].candidates.iter().map(|a| a.to_string()).collect();
    assert_eq!(addresses, vec!["10.0.0.2:4183", "203.0.113.9:4444"]);
    assert!(parse_peers(br#"{"peers":null}"#, &own, 0)
        .unwrap()
        .is_empty());
    for bad in [
        r#"{"peers":[{"id":"XYZ","cands":[]}]}"#.to_string(),
        r#"{"peers":"nope"}"#.to_string(),
    ] {
        assert!(parse_peers(bad.as_bytes(), &own, 0).is_err(), "{bad}");
    }
}

// ---------------------------------------------------------------------------
// Fake peers speaking the Go peer's protocol

#[derive(Clone, Copy, PartialEq, Debug)]
enum Behaviour {
    Serve,
    /// Like the live peer (2026-11-19): of any burst of responses only the first
    /// `n` within 100 ms get through (tail drop).
    BurstCap(usize),
    /// Drops responses beyond `n` per second (a policer).
    Policer(usize),
    Corrupt,
    Absent,
    Silent,
    /// Answers pings but never answers block requests.
    Mute,
}

struct FakePeer {
    address: SocketAddr,
    sent: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
}

async fn fake_peer(block: Vec<u8>, behaviour: Behaviour) -> FakePeer {
    fake_peer_with_id(block, behaviour, rand::random()).await
}

async fn fake_peer_with_id(block: Vec<u8>, behaviour: Behaviour, id: [u8; 16]) -> FakePeer {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let hash = hash_of(&block);
    let sent = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let (sent_count, request_count) = (sent.clone(), requests.clone());
    // Prepared once: per-request copies would emulate the old Go server's
    // whole-block read per request rather than the client.
    let mut served = block;
    if behaviour == Behaviour::Corrupt {
        for chunk in served.chunks_mut(FRAGMENT_BYTES) {
            chunk[0] ^= 0xFF;
        }
    }
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut window = (Instant::now(), 0usize);
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                continue;
            };
            let Some(packet) = decode(&buf[..n]) else {
                continue;
            };
            if behaviour == Behaviour::Silent {
                continue;
            }
            match packet.kind {
                PING => {
                    let pong = Packet {
                        kind: PONG,
                        request_id: packet.request_id,
                        group: packet.group.clone(),
                        payload: id.to_vec(),
                    };
                    let _ = socket.send_to(&encode(&pong), from).await;
                }
                BLOCK_REQUEST if packet.payload.len() == 42 => {
                    request_count.fetch_add(1, Ordering::Relaxed);
                    if behaviour == Behaviour::Mute {
                        continue;
                    }
                    let requested = String::from_utf8_lossy(&packet.payload[..40]).to_string();
                    let index = ushort(&packet.payload, 40) as u16;
                    if behaviour == Behaviour::Absent || requested != hash {
                        let absent = Packet {
                            kind: BLOCK_ABSENT,
                            request_id: packet.request_id,
                            group: String::new(),
                            payload: requested.into_bytes(),
                        };
                        let _ = socket.send_to(&encode(&absent), from).await;
                        continue;
                    }
                    let data = &served;
                    let total = data.len().div_ceil(FRAGMENT_BYTES) as u16;
                    let indices: Vec<u16> = if index == ALL {
                        (0..total).collect()
                    } else {
                        vec![index]
                    };
                    for i in indices {
                        let now = Instant::now();
                        let (span, cap) = match behaviour {
                            Behaviour::BurstCap(n) => (Duration::from_millis(100), n),
                            Behaviour::Policer(n) => (Duration::from_secs(1), n),
                            _ => (Duration::from_secs(1), usize::MAX),
                        };
                        if now.duration_since(window.0) >= span {
                            window = (now, 0);
                        }
                        window.1 += 1;
                        if window.1 > cap {
                            continue;
                        }
                        let start = i as usize * FRAGMENT_BYTES;
                        let end = (start + FRAGMENT_BYTES).min(data.len());
                        let response = Packet {
                            kind: BLOCK_RESPONSE,
                            request_id: packet.request_id,
                            group: String::new(),
                            payload: response_payload(&requested, i, total, &data[start..end]),
                        };
                        let _ = socket.send_to(&encode(&response), from).await;
                        sent_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
        }
    });
    FakePeer {
        address,
        sent,
        requests,
    }
}

async fn consumer(statics: Vec<SocketAddr>, timeout: Duration) -> Arc<P2p> {
    P2p::start(Config {
        group: "home".into(),
        token: String::new(),
        discovery: None,
        statics,
        timeout,
        register: false,
        store: None,
    })
    .await
    .unwrap()
}

/// A node whose only peers are injected discovery entries (id-keyed groups).
async fn consumer_with_peers(peers: Vec<PeerEntry>, timeout: Duration) -> Arc<P2p> {
    let node = consumer(Vec::new(), timeout).await;
    *node.inner().peers.write().unwrap() = peers;
    node
}

// ---------------------------------------------------------------------------
// Fetch behaviour

#[tokio::test]
async fn fetches_reassemble_with_single_fragment_requests_only() {
    let data = block(100_000);
    let peer = fake_peer(data.clone(), Behaviour::Serve).await;
    let p2p = consumer(vec![peer.address], Duration::from_secs(5)).await;
    assert_eq!(p2p.fetch(&hash_of(&data), data.len()).await.unwrap(), data);
    // 72 fragments, each requested individually (no ALL), with few duplicates.
    let requests = peer.requests.load(Ordering::Relaxed);
    assert!((72..=90).contains(&requests), "{requests}");
}

/// AC2: the live peer's tail drop (only the first fragments of a burst get
/// through). The pre-11-19 consumer (bulk ALL replays) hit its deadline here;
/// see CR 20261119-aran-p2p-overhaul for that counterexample run.
#[tokio::test]
async fn burst_tail_drop_is_survived() {
    let data = block(1_000_000); // 715 fragments
    let hash = hash_of(&data);
    let peer = fake_peer(data.clone(), Behaviour::BurstCap(120)).await;
    let p2p = consumer(vec![peer.address], Duration::from_secs(10)).await;
    let started = Instant::now();
    assert_eq!(p2p.fetch(&hash, data.len()).await.unwrap(), data);
    eprintln!("new fetcher vs BurstCap(120): {:?}", started.elapsed());

}

/// AC1: one peer, two candidates: one answers ABSENT, the other is silent.
/// The answer is "absent" (fast, no quiet period), not "no data".
#[tokio::test]
async fn one_absent_candidate_makes_the_whole_peer_absent() {
    let data = block(5_000);
    let id: [u8; 16] = rand::random();
    let absent = fake_peer_with_id(data.clone(), Behaviour::Absent, id).await;
    let silent = fake_peer_with_id(data.clone(), Behaviour::Silent, id).await;
    let p2p = consumer_with_peers(
        vec![PeerEntry {
            id: hex(&id),
            candidates: vec![silent.address, absent.address],
        }],
        Duration::from_secs(5),
    )
    .await;
    let started = Instant::now();
    let error = p2p
        .fetch(&hash_of(&data), data.len())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("absent"), "{error}");
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "{:?}",
        started.elapsed()
    );
    // No quiet period: the next fetch probes again instead of skipping.
    let error = p2p
        .fetch(&hash_of(&data), data.len())
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains("skipped"), "{error}");
}

#[tokio::test]
async fn silence_costs_the_probe_window_then_p2p_goes_quiet() {
    let data = block(5_000);
    let hash = hash_of(&data);
    let silent = fake_peer(data.clone(), Behaviour::Silent).await;
    let p2p = consumer(vec![silent.address], Duration::from_secs(5)).await;
    let started = Instant::now();
    let error = p2p.fetch(&hash, data.len()).await.unwrap_err().to_string();
    assert!(error.contains("answered"), "{error}");
    assert!(started.elapsed() < Duration::from_millis(1500));
    let started = Instant::now();
    let error = p2p.fetch(&hash, data.len()).await.unwrap_err().to_string();
    assert!(error.contains("skipped"), "{error}");
    assert!(started.elapsed() < Duration::from_millis(100));
    // A peer that pongs but never answers block requests: "no data", then quiet.
    let mute = fake_peer(data.clone(), Behaviour::Mute).await;
    let p2p = consumer(vec![mute.address], Duration::from_secs(5)).await;
    let started = Instant::now();
    let error = p2p.fetch(&hash, data.len()).await.unwrap_err().to_string();
    assert!(error.contains("sent data"), "{error}");
    assert!(started.elapsed() < Duration::from_millis(2600));
}

/// AC3: three policed peers all contribute and beat a single one; a corrupt
/// peer is blamed and the block still verifies.
#[tokio::test]
async fn several_peers_share_the_block_and_a_corrupt_one_is_blamed() {
    let data = block(1_400_000); // 1000 fragments
    let hash = hash_of(&data);
    let single = fake_peer(data.clone(), Behaviour::Policer(400)).await;
    let p2p = consumer(vec![single.address], Duration::from_secs(20)).await;
    let started = Instant::now();
    assert_eq!(p2p.fetch(&hash, data.len()).await.unwrap(), data);
    let one = started.elapsed();

    let peers = [
        fake_peer(data.clone(), Behaviour::Policer(400)).await,
        fake_peer(data.clone(), Behaviour::Policer(400)).await,
        fake_peer(data.clone(), Behaviour::Policer(400)).await,
    ];
    let p2p = consumer(
        peers.iter().map(|p| p.address).collect(),
        Duration::from_secs(20),
    )
    .await;
    let started = Instant::now();
    assert_eq!(p2p.fetch(&hash, data.len()).await.unwrap(), data);
    let three = started.elapsed();
    eprintln!("one policed peer {one:?}, three {three:?}");
    for peer in &peers {
        assert!(peer.sent.load(Ordering::Relaxed) > 0, "a peer was unused");
    }
    assert!(three < one, "three {three:?} vs one {one:?}");

    let bad = fake_peer(data.clone(), Behaviour::Corrupt).await;
    let good = fake_peer(data.clone(), Behaviour::Serve).await;
    let gone = fake_peer(data.clone(), Behaviour::Absent).await;
    let p2p = consumer(
        vec![bad.address, gone.address, good.address],
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(p2p.fetch(&hash, data.len()).await.unwrap(), data);
    // The corrupt peer stays excluded for later blocks.
    assert!(p2p
        .inner()
        .targets()
        .iter()
        .all(|t| t.candidates != vec![bad.address]));
}

/// AC10: an unconstrained loopback peer delivers 4 MiB quickly (the pre-11-19
/// ALL-burst consumer took about the same; see the CR for the comparison run).
#[tokio::test]
async fn an_unconstrained_peer_is_fast() {
    let data = block(4 * 1024 * 1024);
    let hash = hash_of(&data);
    let peer = fake_peer(data.clone(), Behaviour::Serve).await;
    let p2p = consumer(vec![peer.address], Duration::from_secs(20)).await;
    let started = Instant::now();
    assert_eq!(p2p.fetch(&hash, data.len()).await.unwrap(), data);
    let elapsed = started.elapsed();
    eprintln!("4 MiB loopback: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
}

#[tokio::test]
async fn dropping_a_fetch_stops_its_requests() {
    let data = block(1_400_000);
    let hash = hash_of(&data);
    let peer = fake_peer(data.clone(), Behaviour::Policer(300)).await;
    let p2p = consumer(vec![peer.address], Duration::from_secs(20)).await;
    let _ = tokio::time::timeout(Duration::from_millis(800), p2p.fetch(&hash, data.len())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let after_cancel = peer.requests.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(peer.requests.load(Ordering::Relaxed), after_cancel);
    assert!(p2p.inner().requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pongs_must_match_group_address_and_discovered_peer_id() {
    let p2p = consumer(vec!["127.0.0.1:9".parse().unwrap()], Duration::from_secs(1)).await;
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let id = "ab".repeat(16);
    let (queue, mut events) = mpsc::channel(4);
    p2p.inner().register(5, queue);
    assert!(p2p.inner().probe(&id, Some(&id), peer, Some(5)));
    let probe = *p2p.inner().probes.lock().unwrap().keys().next().unwrap();
    let pong = |group: &str, payload: Vec<u8>| Packet {
        kind: PONG,
        request_id: probe,
        group: group.into(),
        payload,
    };
    p2p.inner().handle(pong("other", vec![0xab; 16]), peer);
    p2p.inner()
        .handle(pong("home", vec![0xab; 16]), "127.0.0.1:10".parse().unwrap());
    p2p.inner().handle(pong("home", vec![0xcd; 16]), peer);
    assert!(events.try_recv().is_err());
    p2p.inner().handle(pong("home", vec![0xab; 16]), peer);
    assert!(matches!(
        events.try_recv(),
        Ok(Incoming::Validated { key, address, .. }) if key == id && address == peer
    ));
    for port in 0..80u16 {
        let other = SocketAddr::from(([127, 0, 0, 1], 20_000 + port));
        p2p.inner().probe("x", None, other, Some(6));
    }
    assert_eq!(p2p.inner().probes.lock().unwrap().len(), MAX_PROBES);
}

// ---------------------------------------------------------------------------
// Seeding

struct MapStore(HashMap<String, Vec<u8>>, Arc<AtomicUsize>);

impl BlockStore for MapStore {
    fn get<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        self.1.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move { self.0.get(hash).cloned() })
    }
}

#[tokio::test]
async fn a_seeding_node_serves_lan_peers_and_reads_each_block_once() {
    let data = block(300_000);
    let hash = hash_of(&data);
    let reads = Arc::new(AtomicUsize::new(0));
    let seeder = P2p::start(Config {
        group: "home".into(),
        token: String::new(),
        discovery: None,
        statics: Vec::new(),
        timeout: Duration::from_secs(5),
        register: false,
        store: Some(Arc::new(MapStore(
            HashMap::from([(hash.clone(), data.clone())]),
            reads.clone(),
        ))),
    })
    .await
    .unwrap();
    let address: SocketAddr = format!("127.0.0.1:{}", seeder.port()).parse().unwrap();
    // Another node of ours fetches from it over loopback (LAN).
    let p2p = consumer(vec![address], Duration::from_secs(5)).await;
    assert_eq!(p2p.fetch(&hash, data.len()).await.unwrap(), data);
    assert_eq!(reads.load(Ordering::Relaxed), 1, "block read once from the store");
    // Unknown blocks are absent, quickly.
    let other = block(10_000);
    let error = p2p
        .fetch(&hash_of(&other), other.len())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("absent"), "{error}");
    // An old-style ALL request is still answered in full (big receive buffer:
    // Windows' default would drop part of the loopback burst).
    let socket = {
        use socket2::{Domain, Protocol, Socket, Type};
        let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        raw.set_recv_buffer_size(8 * 1024 * 1024).unwrap();
        raw.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
        raw.set_nonblocking(true).unwrap();
        UdpSocket::from_std(raw.into()).unwrap()
    };
    socket
        .send_to(
            &encode(&Packet {
                kind: BLOCK_REQUEST,
                request_id: 9,
                group: String::new(),
                payload: request_payload(&hash, ALL),
            }),
            address,
        )
        .await
        .unwrap();
    let mut seen = std::collections::HashSet::new();
    let mut buf = vec![0u8; 2048];
    while let Ok(Ok((n, _))) =
        tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut buf)).await
    {
        if let Some(packet) = decode(&buf[..n]) {
            if packet.kind == BLOCK_RESPONSE {
                seen.insert(ushort(&packet.payload, 40));
            }
        }
    }
    assert_eq!(seen.len(), data.len().div_ceil(FRAGMENT_BYTES));
}

#[tokio::test]
async fn a_non_seeding_node_answers_absent() {
    let p2p = consumer(vec!["127.0.0.1:9".parse().unwrap()], Duration::from_secs(1)).await;
    let target: SocketAddr = format!("127.0.0.1:{}", p2p.port()).parse().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(
            &encode(&Packet {
                kind: BLOCK_REQUEST,
                request_id: 8,
                group: String::new(),
                payload: request_payload(HASH_LOWER, 0),
            }),
            target,
        )
        .await
        .unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let absent = decode(&buf[..n]).unwrap();
    assert_eq!(absent.kind, BLOCK_ABSENT);
    assert_eq!(absent.payload, HASH_LOWER.to_ascii_uppercase().into_bytes());
}

// ---------------------------------------------------------------------------
// Discovery registration, STUN, mesh, unregister

#[tokio::test]
async fn registration_heartbeat_stun_and_unregister_reach_discovery() {
    use axum::{
        extract::RawQuery,
        routing::{delete, get, post},
        Json,
    };
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let stun = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    stun.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let stun_address = stun.local_addr().unwrap();
    let data = block(3_000);
    let peer = fake_peer(data.clone(), Behaviour::Serve).await;
    let peer_id = "c".repeat(32);
    let (l1, l2, l3, l4) = (log.clone(), log.clone(), log.clone(), log.clone());
    let peers_body = serde_json::json!({"peers":[{"id": peer_id,"cands":[{"t":"host","a":peer.address.to_string()}]}]});
    let app = axum::Router::new()
        .route(
            "/base/peers",
            get(move |RawQuery(query): RawQuery| {
                let log = l1.clone();
                let body = peers_body.clone();
                async move {
                    log.lock().unwrap().push(format!("peers {}", query.unwrap_or_default()));
                    Json(body)
                }
            }),
        )
        .route(
            "/base/register",
            post(move |Json(body): Json<serde_json::Value>| {
                let log = l2.clone();
                async move {
                    log.lock().unwrap().push(format!("register {body}"));
                    Json(serde_json::json!({"ok": true, "id": body["id"], "public_ip": "198.51.100.7", "udp_addr": stun_address.to_string()}))
                }
            }),
        )
        .route(
            "/base/heartbeat",
            post(move |Json(body): Json<serde_json::Value>| {
                let log = l3.clone();
                async move {
                    log.lock().unwrap().push(format!("heartbeat {body}"));
                    Json(serde_json::json!({"ok": true}))
                }
            }),
        )
        .route(
            "/base/unregister",
            delete(move |Json(body): Json<serde_json::Value>| {
                let log = l4.clone();
                async move {
                    log.lock().unwrap().push(format!("unregister {body}"));
                    Json(serde_json::json!({"ok": true}))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let node = P2p::start(Config {
        group: "home".into(),
        token: "s3cr t".into(),
        discovery: Some(url::Url::parse(&format!("http://{http}/base/")).unwrap()),
        statics: Vec::new(),
        timeout: Duration::from_secs(5),
        register: true,
        store: None,
    })
    .await
    .unwrap();
    // STUN_REQ arrives from the block socket; answer with a srflx address.
    let mut buf = [0u8; 512];
    let (n, from) = tokio::task::spawn_blocking(move || {
        let r = stun.recv_from(&mut buf);
        (r, buf, stun)
    })
    .await
    .map(|(r, b, s)| {
        let (n, f) = r.unwrap();
        buf = b;
        let mut reply = vec![0xAD, 0xAD, 0x02, 0x07, 14];
        reply.extend_from_slice(b"203.0.113.9:44");
        s.send_to(&reply, f).unwrap();
        (n, f)
    })
    .unwrap();
    assert_eq!(&buf[..4], &[0xAD, 0xAD, 0x02, 0x06]);
    assert_eq!(from.port(), node.port());
    assert!(n > 20);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        node.inner().srflx.lock().unwrap().map(|a| a.to_string()),
        Some("203.0.113.9:44".to_string())
    );
    assert!(node.inner().registered.load(Ordering::Relaxed));
    // The mesh ping already reached the discovered peer, and the id-keyed
    // target fetches from it (the fake peer's random id differs, so its pong
    // is refused and the block must not arrive over P2P).
    let hash = hash_of(&data);
    assert!(node.fetch(&hash, data.len()).await.is_err());
    node.shutdown().await;
    let log = log.lock().unwrap().clone();
    let register = log.iter().find(|l| l.starts_with("register")).unwrap();
    assert!(register.contains("\"group\":\"home\""), "{register}");
    assert!(register.contains(&format!("\"port\":{}", node.port())), "{register}");
    let peers = log.iter().find(|l| l.starts_with("peers")).unwrap();
    assert!(peers.contains("group=home&self="), "{peers}");
    assert!(peers.ends_with("&token=s3cr+t"), "{peers}");
    assert!(log.iter().any(|l| l.starts_with("unregister")), "{log:?}");
}

#[tokio::test]
async fn config_requires_https_discovery_and_resolves_static_names() {
    let mut p2p = P2pGroup {
        group: "g".into(),
        discovery: Some("http://p2p.example".into()),
        ..Default::default()
    };
    assert!(config(&p2p).await.is_err());
    p2p.discovery = None;
    p2p.peers = vec!["localhost:4183".into(), "192.0.2.1:7300".into()];
    let config = config(&p2p).await.unwrap();
    assert!(config.statics.contains(&"192.0.2.1:7300".parse().unwrap()));
    assert!(config.register && config.store.is_some());
}

// ---------------------------------------------------------------------------
// Live checks (manual)

/// Live check against the production default group: run with `--ignored --nocapture`.
/// `ARAN_LIVE_HASH` / `ARAN_LIVE_SIZE` pick a block the peer holds.
#[tokio::test]
#[ignore = "needs network access to p2p.ivjn.us and its peers"]
async fn live_default_group_fetch() {
    let mut config = config(&P2pGroup::default_group())
        .await
        .unwrap();
    config.store = None;
    config.register = std::env::var("ARAN_LIVE_REGISTER").is_ok();
    let started = Instant::now();
    let p2p = P2p::start(config).await.unwrap();
    eprintln!(
        "started in {:?}; {} target(s)",
        started.elapsed(),
        p2p.inner().targets().len()
    );
    let hash = std::env::var("ARAN_LIVE_HASH")
        .unwrap_or_else(|_| "E28C422B244F698FF4632290D3B9EEE79FA8333F".into());
    let size: usize = std::env::var("ARAN_LIVE_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4_194_304);
    for attempt in 0..2 {
        let started = Instant::now();
        let result = p2p.fetch(&hash, size).await;
        eprintln!(
            "attempt {attempt}: {:?} after {:?}",
            result.as_ref().map(|b| b.len()).map_err(|e| e.to_string()),
            started.elapsed()
        );
    }
    let mut status = P2pStatus::default();
    stats::global().fill(&mut status);
    eprintln!("stats: {status:?}");
    p2p.shutdown().await;
}

/// Real interop with a Go udpresolver peer:
/// `ARAN_GO_PEER=127.0.0.1:PORT ARAN_GO_HASH=<SHA1> ARAN_GO_SIZE=<bytes> cargo test -p agent aran::p2p -- --ignored`
#[tokio::test]
#[ignore = "needs a running Go udpresolver peer"]
async fn fetches_a_block_from_a_go_peer() {
    let peer: SocketAddr = std::env::var("ARAN_GO_PEER").unwrap().parse().unwrap();
    let hash = std::env::var("ARAN_GO_HASH").unwrap();
    let size: usize = std::env::var("ARAN_GO_SIZE").unwrap().parse().unwrap();
    let group = std::env::var("ARAN_GO_GROUP").unwrap_or_else(|_| "interop".into());
    let p2p = P2p::start(Config {
        group,
        token: String::new(),
        discovery: None,
        statics: vec![peer],
        timeout: Duration::from_secs(30),
        register: false,
        store: None,
    })
    .await
    .unwrap();
    let started = Instant::now();
    let bytes = p2p.fetch(&hash, size).await.unwrap();
    eprintln!("go interop: {} bytes in {:?}", bytes.len(), started.elapsed());
    assert_eq!(hash_of(&bytes), hash.to_ascii_uppercase());
}

// ---------------------------------------------------------------------------
// Settings action and resident node

#[tokio::test]
async fn p2p_action_reports_settings_status_and_clears_the_cache() {
    // Only WAN seeding is toggled: loopback tests running alongside are LAN.
    let before = settings();
    let result = action(
        P2pSettingsPatch {
            seed_wan: Some(true),
            seed_wan_limit: Some(2048),
            ..Default::default()
        },
        true,
    )
    .await
    .unwrap();
    let P2pActionResult {
        settings: applied,
        status,
        cleared,
    } = result;
    assert!(applied.seed_wan && applied.seed_wan_limit == 2048 && applied.enabled);
    assert!(status.enabled);
    // Unit tests have no shared disk cache: nothing to remove.
    assert_eq!(cleared, Some(P2pCacheCleared { blocks: 0, bytes: 0 }));
    load_settings(before);
    let P2pActionResult { cleared, .. } = action(Default::default(), false).await.unwrap();
    assert_eq!(cleared, None);
}

#[cfg(not(target_os = "android"))]
#[tokio::test]
async fn the_resident_node_is_not_started_without_cached_blocks() {
    start_resident().await;
    assert!(registry().lock().await.resident.is_none());
    // Cache writes outside a running Agent service never start it either.
    cache_filled();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(registry().lock().await.resident.is_none());
}
