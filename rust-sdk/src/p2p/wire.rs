//! Block-exchange and STUN wire formats, byte-compatible with the Go
//! (`caddy-aran/aran/udpresolver`), Python (`winfsp-drive/p2presolver.py`) and
//! Android SDK peers, plus the discovery STUN packets (`aran-discovery`).
use std::net::{IpAddr, SocketAddr};

pub const FRAGMENT_BYTES: usize = 1400;
pub const MAX_DATAGRAM: usize = 1456;
/// Fragment index meaning "send every fragment". New consumers never send it;
/// the seeder still answers it for older peers.
pub const ALL: u16 = 0xFFFF;

pub const PING: u8 = 1;
pub const PONG: u8 = 2;
pub const BLOCK_REQUEST: u8 = 3;
pub const BLOCK_RESPONSE: u8 = 4;
pub const BLOCK_ABSENT: u8 = 5;
pub const CONTROL: u8 = 16;

const STUN_VERSION: u8 = 2;
const STUN_REQUEST: u8 = 6;
const STUN_RESPONSE: u8 = 7;

/// Ping, pong and control packets carry the group; block packets do not.
fn grouped(kind: u8) -> bool {
    matches!(kind, PING | PONG | CONTROL)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kind: u8,
    pub request_id: u32,
    pub group: String,
    pub payload: Vec<u8>,
}

/// magic `AD AD`, version 1, type, request id (u32 LE), [group len + group],
/// payload len (u32 LE), payload.
pub fn encode(packet: &Packet) -> Vec<u8> {
    let group = packet.group.as_bytes();
    let mut out = Vec::with_capacity(13 + group.len() + packet.payload.len());
    out.extend_from_slice(&[0xAD, 0xAD, 1, packet.kind]);
    out.extend_from_slice(&packet.request_id.to_le_bytes());
    if grouped(packet.kind) {
        out.push(group.len().min(255) as u8);
        out.extend_from_slice(&group[..group.len().min(255)]);
    }
    out.extend_from_slice(&(packet.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&packet.payload);
    out
}

pub fn decode(bytes: &[u8]) -> Option<Packet> {
    if !(12..=MAX_DATAGRAM).contains(&bytes.len()) || bytes[..3] != [0xAD, 0xAD, 1] {
        return None;
    }
    let kind = bytes[3];
    if !matches!(
        kind,
        PING | PONG | BLOCK_REQUEST | BLOCK_RESPONSE | BLOCK_ABSENT | CONTROL
    ) {
        return None;
    }
    let request_id = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let mut rest = &bytes[8..];
    let mut group = String::new();
    if grouped(kind) {
        let length = *rest.first()? as usize;
        if rest.len() < 1 + length + 4 {
            return None;
        }
        group = String::from_utf8(rest[1..1 + length].to_vec()).ok()?;
        rest = &rest[1 + length..];
    }
    if rest.len() < 4 {
        return None;
    }
    let size = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    if size != rest.len() - 4 {
        return None;
    }
    Some(Packet {
        kind,
        request_id,
        group,
        payload: rest[4..].to_vec(),
    })
}

/// Uppercase 40-character hash + fragment index (u16 LE).
pub fn request_payload(hash: &str, index: u16) -> Vec<u8> {
    let mut out = hash.to_ascii_uppercase().into_bytes();
    out.extend_from_slice(&index.to_le_bytes());
    out
}

/// Hash (40) + index (u16 LE) + total (u16 LE) + fragment bytes.
pub fn response_payload(hash: &str, index: u16, total: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44 + data.len());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(data);
    out
}

pub fn ushort(bytes: &[u8], offset: usize) -> usize {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize
}

/// `STUN_REQ`: magic, version 2, type 6, group, token, 16-byte raw peer id.
pub fn stun_request(group: &str, token: &str, raw_id: &[u8; 16]) -> Vec<u8> {
    let group = &group.as_bytes()[..group.len().min(255)];
    let token = &token.as_bytes()[..token.len().min(255)];
    let mut out = Vec::with_capacity(8 + group.len() + token.len() + 16);
    out.extend_from_slice(&[0xAD, 0xAD, STUN_VERSION, STUN_REQUEST]);
    out.push(group.len() as u8);
    out.extend_from_slice(group);
    out.push(token.len() as u8);
    out.extend_from_slice(token);
    out.push(16);
    out.extend_from_slice(raw_id);
    out
}

/// The server-reflexive `ip:port` carried by a `STUN_RESP`.
pub fn stun_response(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 5 || bytes[..4] != [0xAD, 0xAD, STUN_VERSION, STUN_RESPONSE] {
        return None;
    }
    let length = bytes[4] as usize;
    let text = std::str::from_utf8(bytes.get(5..5 + length)?).ok()?;
    numeric_endpoint(text)
}

/// A literal IP endpoint (`a.b.c.d:port` or `[v6]:port`); hostnames are refused
/// because discovered candidates must never trigger DNS on the fetch path.
pub fn numeric_endpoint(text: &str) -> Option<SocketAddr> {
    if text.len() > 72 {
        return None;
    }
    let (host, port) = text.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return None;
    }
    let ip: IpAddr = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}

/// Private, link-local, unique-local and loopback sources count as LAN; every
/// other address (CGNAT 100.64/10 included) is WAN.
pub fn is_lan(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xFE00) == 0xFC00 || (first & 0xFFC0) == 0xFE80
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
