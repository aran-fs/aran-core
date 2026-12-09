"""Native P2P block tier for aranfs -- a pure-stdlib Python port of the Go
``caddy-aran/aran/udpresolver`` package, byte-for-byte wire compatible.

A :class:`P2PResolver` is a full peer: it fetches ciphertext blocks from other
peers over UDP (fragmented, retransmitted, SHA-1 verified) *and* serves its own
blocks back, registers with the aran-discovery service (``p2p.ivjn.us``), sends
STUN keepalives from the block-exchange socket so NAT holes stay open, and
mesh-probes discovered peers so Fetch always dials the fastest candidate.

Every constant, message layout, and state machine here is transcribed from the
authoritative Go implementation (file:line anchors in comments). Do not "fix"
anything on one side only -- a Go peer and this module must interoperate on the
wire; ``resolver.go`` / ``packet.go`` / ``fragment.go`` are the contract.

Wire notes that are easy to get wrong (see ARAN-FORMAT/CLAUDE.md):
  * block hashes travel as exactly 40 UPPERCASE hex ASCII bytes;
  * all integers are little-endian;
  * the group name is carried only by PING / PONG / CONTROL packets;
  * the peer ID is 32 lowercase hex in discovery JSON but 16 raw bytes in
    PING/PONG payloads and STUN_REQ frames.

The module is stdlib-only (socket/struct/hashlib/threading/queue/urllib/
secrets/ipaddress) so the frozen (PyInstaller) build needs no new packages.
"""
from collections import OrderedDict, deque
import hashlib
import ipaddress
import json
import queue
import re
import secrets
import socket
import struct
import sys
import threading
import time
from urllib.request import Request, urlopen
from urllib.parse import urlencode

# --- protocol constants (packet.go:10-40, resolver.go:20-33) ----------------

MSG_PING = 0x01
MSG_PONG = 0x02
MSG_BLOCK_REQUEST = 0x03
MSG_BLOCK_RESPONSE = 0x04
MSG_BLOCK_NOTFOUND = 0x05
MSG_CONTROL = 0x10  # cluster control-plane JSON; carries group like PING/PONG

MAGIC = b"\xad\xad"
VERSION = 0x01

# STUN keepalive frames for the discovery service -- a SEPARATE wire format
# (packet.go:31-40), sent from the block-exchange socket so the service echoes
# that socket's server-reflexive address.
STUN_MAGIC = 0xADAD
STUN_VERSION = 0x02
STUN_TYPE_REQ = 0x06
STUN_TYPE_RESP = 0x07

DEFAULT_TIMEOUT = 5.0          # per-fetch budget (resolver.go:20)
MAX_FRAGMENT_DATA_SIZE = 1400  # resolver.go:23
PING_TIMEOUT = 3.0             # resolver.go:24
PING_CACHE_TTL = 300.0         # resolver.go:25
RETRANSMIT_INTERVAL = 0.5      # resolver.go:26
HEARTBEAT_INTERVAL = 60.0      # resolver.go:27
REFRESH_INTERVAL = 30.0        # resolver.go:28
STUN_INTERVAL = 25.0           # resolver.go:29 (shorter than NAT UDP idle)
MESH_INTERVAL = 20.0           # resolver.go:30
WARM_SET_SIZE = 32             # resolver.go:31 (mesh N^2 guard)
FAILOVER_THRESHOLD = 2         # resolver.go:32 (stale ticks before rotation)
FRAG_ALL = 0xFFFF              # BLOCK_REQUEST fragIdx wildcard: send everything

MAX_HOST_CANDS = 6             # candidates.go:20

# --- serving / pacing constants (serve.go:22-39) ----------------------------

DEFAULT_SERVE_PEER_RATE = 4 * 1024 * 1024     # per-requester upload budget (B/s)
DEFAULT_SERVE_GLOBAL_RATE = 32 * 1024 * 1024  # node-wide upload budget (B/s)
DEFAULT_SERVE_CACHE_BYTES = 64 * 1024 * 1024  # recently-served block LRU budget
SERVE_QUEUE_LEN = 4096                        # pending BLOCK_REQUESTs awaiting workers
SERVE_WORKERS = 2                             # worker threads resolving BLOCK_REQUESTs
MAX_QUEUED_FRAGS_PER_REQ = 4096               # fragments queued per requester before dropping
MAX_ACTIVE_REQUESTERS = 256                   # cap concurrent active requester queues/pacers
PACER_IDLE_EXIT = 2.0                         # seconds before an idle pacer thread exits
SERVE_CACHE_TTL = 30.0                        # re-read a hot block from disk at most this often
MAX_TRANSFERABLE_BLOCK_SIZE = 0xFFFF * MAX_FRAGMENT_DATA_SIZE

_HASH_RE = re.compile(r"[0-9A-Fa-f]{40}")
_GROUP_TYPES = (MSG_PING, MSG_PONG, MSG_CONTROL)  # packet.go:51-53


# --- wire codec (packet.go:60-210, resolver.go:854-903) ---------------------

class Packet:
    """Decoded UDP envelope. ``group`` is only meaningful for PING/PONG/CONTROL."""

    __slots__ = ("type", "request_id", "group", "payload")

    def __init__(self, msg_type, request_id, group="", payload=b""):
        self.type = msg_type
        self.request_id = request_id
        self.group = group
        self.payload = payload


def encode_packet(msg_type, request_id, payload=b"", group=""):
    """Encode the envelope (packet.go:60-107).

    Layout (little-endian):
      magic(2) + version(1) + type(1) + requestID(4)
      [groupLen(1) + group]        (only for PING / PONG / CONTROL)
      payloadLen(4) + payload
    """
    parts = [MAGIC, bytes((VERSION, msg_type)),
             struct.pack("<I", request_id & 0xFFFFFFFF)]
    if msg_type in _GROUP_TYPES:
        g = group.encode("utf-8") if isinstance(group, str) else bytes(group)
        if len(g) > 255:
            raise ValueError("group name exceeds 255 bytes")
        parts.append(bytes((len(g),)))
        parts.append(g)
    parts.append(struct.pack("<I", len(payload)))
    parts.append(bytes(payload))
    return b"".join(parts)


def decode_packet(data):
    """Decode an envelope; raise ``ValueError`` on truncation/bad framing
    (packet.go:111-168)."""
    if len(data) < 8:
        raise ValueError("packet too short for header")
    if data[0:2] != MAGIC:
        raise ValueError("bad magic: %02x %02x" % (data[0], data[1]))
    if data[2] != VERSION:
        raise ValueError("unsupported version: %d" % data[2])
    msg_type = data[3]
    request_id = struct.unpack_from("<I", data, 4)[0]
    off = 8
    group = ""
    if msg_type in _GROUP_TYPES:
        if len(data) < off + 1:
            raise ValueError("packet truncated before group length")
        gl = data[off]
        off += 1
        if len(data) < off + gl:
            raise ValueError("packet truncated before group body")
        group = data[off:off + gl].decode("utf-8", errors="replace")
        off += gl
    if len(data) < off + 4:
        raise ValueError("packet truncated before payload length")
    pl = struct.unpack_from("<I", data, off)[0]
    off += 4
    if len(data) < off + pl:
        raise ValueError("packet truncated before payload body")
    return Packet(msg_type, request_id, group, bytes(data[off:off + pl]))


def _hash40(block_hash):
    """A block hash as exactly 40 upper-case ASCII bytes (Go copies into a
    fixed 40-byte field; resolver.go:855-860)."""
    h = str(block_hash).upper().encode("ascii", errors="replace")
    return h[:40].ljust(40, b"\x00")


def encode_block_request_payload(block_hash, frag_idx):
    """hash(40) + fragIdx(u16 LE); FRAG_ALL requests every fragment
    (resolver.go:854-861)."""
    return _hash40(block_hash) + struct.pack("<H", frag_idx)


def decode_block_request_payload(data):
    """Return ``(hash, frag_idx)`` or ``None`` (resolver.go:863-870)."""
    if len(data) < 42:
        return None
    block_hash = data[:40].decode("ascii", errors="replace")
    frag_idx = struct.unpack_from("<H", data, 40)[0]
    return block_hash, frag_idx


def encode_block_response_payload(block_hash, frag_idx, total_frags, data):
    """hash(40) + fragIdx(2) + totalFrags(2) + fragment data
    (resolver.go:872-881)."""
    return (_hash40(block_hash) + struct.pack("<HH", frag_idx, total_frags)
            + bytes(data))


def decode_block_response_payload(data):
    """Return ``(hash, frag_idx, total_frags, frag_data)`` or ``None``
    (resolver.go:883-892)."""
    if len(data) < 44:
        return None
    block_hash = data[:40].decode("ascii", errors="replace")
    frag_idx, total_frags = struct.unpack_from("<HH", data, 40)
    return block_hash, frag_idx, total_frags, bytes(data[44:])


def encode_block_notfound_payload(block_hash):
    """The bare 40-byte upper-case hash (resolver.go:894-896)."""
    return _hash40(block_hash)


def decode_block_notfound_payload(data):
    if len(data) < 40:
        return None
    return data[:40].decode("ascii", errors="replace")


def encode_stun_req(group, token, peer_id_hex):
    """STUN_REQ for the discovery service (packet.go:175-193)::

        magic(2 LE) + ver(1) + type(1)
        + groupLen(1)+group + tokenLen(1)+token + idLen(1)+id(16 raw bytes)

    Returns ``None`` for a malformed peer ID or oversized field (mirrors Go).
    """
    try:
        raw_id = bytes.fromhex(peer_id_hex)
    except (ValueError, TypeError):
        return None
    if len(raw_id) != 16:
        return None
    g = group.encode("utf-8")
    t = token.encode("utf-8")
    if len(g) > 255 or len(t) > 255:
        return None
    return (struct.pack("<H", STUN_MAGIC) + bytes((STUN_VERSION, STUN_TYPE_REQ))
            + bytes((len(g),)) + g + bytes((len(t),)) + t
            + bytes((len(raw_id),)) + raw_id)


def decode_stun_resp(data):
    """Extract the srflx address from a STUN_RESP, or ``None``
    (packet.go:198-210)."""
    if len(data) < 5:
        return None
    if (struct.unpack_from("<H", data, 0)[0] != STUN_MAGIC
            or data[2] != STUN_VERSION or data[3] != STUN_TYPE_RESP):
        return None
    length = data[4]
    if 5 + length > len(data):
        return None
    return data[5:5 + length].decode("ascii", errors="replace")


def sha1_hex(data):
    """Upper-case SHA-1 hex digest (fragment.go:186-189)."""
    return hashlib.sha1(data).hexdigest().upper()


# --- fragment reassembly (fragment.go) ---------------------------------------

class FragmentReassembler:
    """Collects UDP fragments keyed by upper-cased block hash and assembles
    complete blocks, verifying ``sha1(assembled) == hash`` on completion.

    Transcribed from ``fragment.go``; consumers create a fresh instance per
    fetch (like the Go client), so no expiry sweep is wired up here.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._buffers = {}  # hash -> {"total", "received": set, "data": list}

    def add_fragment(self, block_hash, frag_idx, total_frags, data):
        """Add one fragment. Returns ``(complete, assembled_or_None)``.

        Raises ``ValueError`` on a totalFrags mismatch, an out-of-range index,
        or (on completion) a SHA-1 mismatch -- the same three error cases as
        ``fragment.go:90-155``. Duplicates are ignored.
        """
        h = str(block_hash).upper()
        with self._lock:
            buf = self._buffers.get(h)
            if buf is None:
                buf = {"total": total_frags, "received": set(),
                       "data": [None] * total_frags}
                self._buffers[h] = buf
            if total_frags != buf["total"]:
                raise ValueError("fragment totalFrags mismatch")
            if frag_idx >= total_frags:
                raise ValueError("fragment index out of range")
            if frag_idx in buf["received"]:
                if len(buf["received"]) == buf["total"]:
                    return self._finish(h, buf)
                return False, None
            buf["received"].add(frag_idx)
            buf["data"][frag_idx] = bytes(data)  # defensive copy (fragment.go:127)
            if len(buf["received"]) == buf["total"]:
                return self._finish(h, buf)
            return False, None

    def _finish(self, h, buf):
        """Assemble + verify + drop the buffer. Caller holds the lock."""
        assembled = b"".join(buf["data"])
        del self._buffers[h]
        if sha1_hex(assembled) != h:
            raise ValueError("reassembled block SHA-1 mismatch")
        return True, assembled

    def missing_indices(self, block_hash):
        """Fragment indices not yet received, or ``None`` if no buffer exists
        (fragment.go:159-170)."""
        h = str(block_hash).upper()
        with self._lock:
            buf = self._buffers.get(h)
            if buf is None:
                return None
            return [i for i in range(buf["total"]) if i not in buf["received"]]


# --- discovery HTTP client (discovery_client.go) -----------------------------

def new_peer_id():
    """Fresh 16-byte random ID as 32 lowercase hex chars (candidates.go:26-37).

    Stable for the process lifetime; the primary key discovery and peers use,
    so two nodes behind one public IP stay individually addressable.
    """
    return secrets.token_hex(16)


def local_host_candidates(port):
    """This host's LAN addresses paired with ``port`` as ``ip:port`` "host"
    candidates (candidates.go:43-70): non-loopback, non-link-local, capped at
    :data:`MAX_HOST_CANDS`.

    stdlib has no ``net.InterfaceAddrs`` equivalent, so combine the
    default-route trick (a connected-but-unsent UDP socket reveals the
    outbound interface address) with ``getaddrinfo(gethostname())``. IPv4 only
    -- the block-exchange socket is AF_INET (see :meth:`P2PResolver.start`).
    """
    if port <= 0:
        return []
    out, seen = [], set()

    def add(ip):
        if ip in seen:
            return
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return
        if (parsed.version != 4 or parsed.is_loopback or parsed.is_link_local
                or parsed.is_unspecified):
            return
        seen.add(ip)
        out.append("%s:%d" % (ip, port))

    try:  # default-route address (no packet is actually sent)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 53))
            add(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None,
                                       socket.AF_INET, socket.SOCK_DGRAM):
            add(info[4][0])
    except OSError:
        pass
    return out[:MAX_HOST_CANDS]


class DiscoveryClient:
    """Talks to the aran-discovery HTTP service (discovery_client.go).

    All requests carry this node's stable ``peer_id``; the service keys on it
    (not on IP). ``base_url`` is right-trimmed of ``/`` because paths are
    concatenated -- a double slash gets 301-redirected by reverse proxies and
    the POST body is lost on the replay (discovery_client.go:30-36).
    """

    HTTP_TIMEOUT = 10.0

    def __init__(self, base_url, group, port, token, peer_id):
        self.base_url = str(base_url).rstrip("/")
        self.group = group
        self.port = port
        self.token = token
        self.peer_id = peer_id
        self.stun_addr = ""   # discovery UDP endpoint echoed by /register
        self.public_ip = ""   # our public IP as observed by the service

    def _do_json(self, method, path, body):
        data = json.dumps(body).encode("utf-8")
        req = Request(self.base_url + path, data=data, method=method,
                      headers={"Content-Type": "application/json"})
        with urlopen(req, timeout=self.HTTP_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def register(self):
        """Register this peer, advertising current host candidates. Returns
        the STUN endpoint (public UDP addr of the service) or ``""``."""
        result = self._do_json("POST", "/register", {
            "group": self.group,
            "token": self.token,
            "id": self.peer_id,
            "port": self.port,
            "cands": local_host_candidates(self.port),
        })
        if not result.get("ok"):
            raise RuntimeError("discovery register failed")
        self.stun_addr = result.get("udp_addr") or ""
        self.public_ip = result.get("public_ip") or ""
        return self.stun_addr

    def heartbeat(self):
        """Refresh the registration and host candidates (best-effort caller)."""
        self._do_json("POST", "/heartbeat", {
            "group": self.group,
            "token": self.token,
            "id": self.peer_id,
            "port": self.port,
            "cands": local_host_candidates(self.port),
        })

    def unregister(self):
        self._do_json("DELETE", "/unregister", {
            "group": self.group,
            "token": self.token,
            "id": self.peer_id,
        })

    def refresh_peers(self):
        """Fetch the current peer list (self excluded server-side) with
        structured candidates: ``[{"id": ..., "cands": [{"t","a"}, ...]}]``."""
        query = {"group": self.group, "self": self.peer_id}
        if self.token:
            query["token"] = self.token
        url = self.base_url + "/peers?" + urlencode(query)
        with urlopen(url, timeout=self.HTTP_TIMEOUT) as resp:
            result = json.loads(resp.read().decode("utf-8"))
        peers = []
        for p in result.get("peers") or []:
            cands = [{"t": c.get("t") or "", "a": c.get("a") or ""}
                     for c in (p.get("cands") or [])]
            peers.append({"id": p.get("id") or "", "cands": cands})
        return peers


# --- peer / candidate management (candidates.go:72-193) ----------------------

class PeerManager:
    """Discovered peers keyed by peer ID, each with candidate addresses and
    their last probe results, so the fastest validated path can be chosen."""

    def __init__(self):
        self._lock = threading.Lock()
        self._peers = {}  # id -> {"id", "cands": [{"addr","typ","rtt","valid","last_ok"}]}

    def update(self, discovered):
        """Replace the peer set, preserving probe results (rtt/valid/last_ok)
        for candidates whose address is unchanged (candidates.go:116-142)."""
        with self._lock:
            nxt = {}
            for dp in discovered:
                pid = dp.get("id") or ""
                if not pid:
                    continue
                prior = self._peers.get(pid)
                cands = []
                for dc in dp.get("cands") or []:
                    cand = {"addr": dc.get("a") or "", "typ": dc.get("t") or "",
                            "rtt": 0.0, "valid": False, "last_ok": 0.0}
                    if prior is not None:
                        for pc in prior["cands"]:
                            if pc["addr"] == cand["addr"]:
                                cand["rtt"] = pc["rtt"]
                                cand["valid"] = pc["valid"]
                                cand["last_ok"] = pc["last_ok"]
                                break
                    cands.append(cand)
                nxt[pid] = {"id": pid, "cands": cands}
            self._peers = nxt

    def snapshot(self):
        with self._lock:
            return list(self._peers.values())

    def best(self, peer_id):
        """Lowest-RTT valid candidate for a peer, or ``None``."""
        with self._lock:
            rp = self._peers.get(peer_id)
            if rp is None:
                return None
            best = None
            for c in rp["cands"]:
                if not c["valid"]:
                    continue
                if best is None or c["rtt"] < best["rtt"]:
                    best = c
            return best

    def set_probe(self, addr, rtt, ok):
        """Record a probe outcome against whichever peer owns ``addr``."""
        with self._lock:
            for rp in self._peers.values():
                for c in rp["cands"]:
                    if c["addr"] == addr:
                        c["valid"] = ok
                        if ok:
                            c["rtt"] = rtt
                            c["last_ok"] = time.time()


# --- address helpers ----------------------------------------------------------

def _split_host_port(s):
    """``host:port`` / ``[v6]:port`` -> ``(host, port)``; raises ValueError."""
    s = s.strip()
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        if not rest.startswith(":"):
            raise ValueError("bad address %r" % s)
        return host, int(rest[1:])
    host, sep, port = s.rpartition(":")
    if not sep:
        raise ValueError("bad address %r" % s)
    return host, int(port)


def _resolve_peer_addr(s):
    """Resolve ``host:port`` to an IPv4 ``(ip, port)`` sockaddr, or ``None``.

    The block-exchange socket is AF_INET, so IPv6-only candidates resolve to
    nothing and are skipped (the discovery deployment hands out IPv4).
    """
    try:
        host, port = _split_host_port(s)
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    except (OSError, ValueError):
        return None
    if not infos:
        return None
    return infos[0][4][:2]


def _disable_udp_connreset(sock):
    """Windows: stop ICMP port-unreachable from surfacing as
    ``ConnectionResetError`` on ``recvfrom`` (WSAECONNRESET).

    Python's ``socket.ioctl`` whitelists only a few control codes, so call
    ``WSAIoctl`` directly. Best-effort -- the recv loop also catches
    ``ConnectionResetError`` as a second line of defence.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes
        SIO_UDP_CONNRESET = 0x9800000C
        flag = ctypes.c_ulong(0)  # FALSE: do not report
        ret_bytes = ctypes.c_ulong(0)
        ctypes.windll.ws2_32.WSAIoctl(
            ctypes.c_void_p(sock.fileno()), ctypes.c_ulong(SIO_UDP_CONNRESET),
            ctypes.byref(flag), ctypes.sizeof(flag), None, 0,
            ctypes.byref(ret_bytes), None, None)
    except Exception:
        pass


class _PendingRequest:
    """One in-flight block fetch (resolver.go:44-90). Only the owning fetch
    thread touches the fields (packets are serialized through ``queue``)."""

    __slots__ = ("hash", "request_id", "owner", "not_found_count", "peer_count",
                 "queue", "candidates", "stale_ticks", "last_missing")

    def __init__(self, block_hash, request_id, peer_count):
        self.hash = block_hash
        self.request_id = request_id
        self.owner = None          # (ip, port) of the first peer to respond
        self.not_found_count = 0
        self.peer_count = peer_count
        self.queue = queue.Queue(64)  # packetChan cap 64 (resolver.go:188)
        self.candidates = []       # peers seen serving this block (failover)
        self.stale_ticks = 0
        self.last_missing = -1

    def try_set_owner(self, addr):
        if self.owner is not None:
            return self.owner == addr
        self.owner = addr
        return True

    def add_candidate(self, addr):
        if addr not in self.candidates:
            self.candidates.append(addr)

    def rotate_owner(self):
        for c in self.candidates:
            if c != self.owner:
                self.owner = c
                return True
        return False


# --- serving cache & pacing (serve.go) ----------------------------------------

class _TokenBucket:
    """Reservation-style byte bucket (serve.go:118-161).

    ``reserve(n)`` debits ``n`` bytes and returns how long (in seconds) the
    caller must wait before sending; tokens may go negative so small bursts
    go out immediately with zero delay. ``rate <= 0`` means unlimited.
    """

    def __init__(self, rate):
        self._lock = threading.Lock()
        self.rate = float(rate or 0)
        self.burst = 0.0
        self.tokens = 0.0
        self.last = time.monotonic()
        if self.rate > 0:
            # About 20 ms of traffic, but at least 16 full fragments.
            burst = self.rate / 50.0
            min_burst = float(16 * (MAX_FRAGMENT_DATA_SIZE + 64))
            self.burst = max(burst, min_burst)
            self.tokens = self.burst

    def reserve(self, n, now=None):
        if self.rate <= 0:
            return 0.0
        if now is None:
            now = time.monotonic()
        with self._lock:
            el = now - self.last
            if el > 0:
                self.tokens = min(self.burst, self.tokens + el * self.rate)
                self.last = now
            self.tokens -= float(n)
            if self.tokens >= 0:
                return 0.0
            return -self.tokens / self.rate


class _CacheLoad:
    __slots__ = ("event", "data", "err")

    def __init__(self):
        self.event = threading.Event()
        self.data = None
        self.err = None


class _ServeBlockCache:
    """Thread-safe byte-bounded LRU of recently served blocks with TTL and
    single-flight loading (serve.go:163-239)."""

    def __init__(self, max_bytes=DEFAULT_SERVE_CACHE_BYTES, ttl=SERVE_CACHE_TTL):
        self._lock = threading.Lock()
        self._max_bytes = max(0, int(max_bytes))
        self._ttl = float(ttl)
        self._size = 0
        self._items = OrderedDict()  # hash -> (data, expires_monotonic)
        self._loading = {}           # hash -> _CacheLoad

    def get(self, block_hash, load_fn):
        now = time.monotonic()
        with self._lock:
            entry = self._items.get(block_hash)
            if entry is not None:
                data, expires = entry
                if now < expires:
                    self._items.move_to_end(block_hash)
                    return data
                self._size -= len(data)
                del self._items[block_hash]
            inflight = self._loading.get(block_hash)
            if inflight is None:
                inflight = _CacheLoad()
                self._loading[block_hash] = inflight
                leader = True
            else:
                leader = False

        if not leader:
            inflight.event.wait()
            if inflight.err is not None:
                raise inflight.err
            return inflight.data

        data = None
        err = None
        try:
            data = load_fn(block_hash)
        except BaseException as exc:
            err = exc
        finally:
            with self._lock:
                self._loading.pop(block_hash, None)
                inflight.data = data
                inflight.err = err
                if (err is None and data is not None
                        and self._max_bytes > 0 and len(data) <= self._max_bytes):
                    prev = self._items.pop(block_hash, None)
                    if prev is not None:
                        self._size -= len(prev[0])
                    self._items[block_hash] = (data, time.monotonic() + self._ttl)
                    self._size += len(data)
                    while self._size > self._max_bytes and self._items:
                        _, (evicted, _) = self._items.popitem(last=False)
                        self._size -= len(evicted)
            inflight.event.set()
        if err is not None:
            raise err
        return data


class _ServeJob:
    """A run of fragments [next, end) of one block owed to one requester
    (serve.go:49-60)."""

    __slots__ = ("req_id", "hash", "data", "total", "next", "end", "all")

    def __init__(self, req_id, block_hash, data, total, next_idx, end_idx, is_all):
        self.req_id = req_id
        self.hash = block_hash
        self.data = data
        self.total = total
        self.next = next_idx
        self.end = end_idx
        self.all = is_all


class _RequesterQueue:
    """Outbound fragment queue and token bucket for one requester address
    (serve.go:70-116). Guarded by P2PResolver._serve_lock."""

    __slots__ = ("key", "addr", "bucket", "jobs", "queued", "pending", "wake")

    def __init__(self, key, addr, rate):
        self.key = key
        self.addr = addr
        self.bucket = _TokenBucket(rate)
        self.jobs = deque()
        self.queued = 0
        self.pending = set()  # (req_id, hash, idx_or_FRAG_ALL)
        self.wake = threading.Event()

    def owed_by_all(self, req_id, block_hash, idx):
        for j in self.jobs:
            if (j.all and j.req_id == req_id and j.hash == block_hash
                    and j.next <= idx < j.end):
                return True
        return False

    def pop(self):
        while self.jobs:
            j = self.jobs[0]
            if j.next >= j.end:
                self.jobs.popleft()
                continue
            idx = j.next
            j.next += 1
            self.queued -= 1
            if not j.all:
                self.pending.discard((j.req_id, j.hash, idx))
            if j.next >= j.end:
                self.jobs.popleft()
                if j.all:
                    self.pending.discard((j.req_id, j.hash, FRAG_ALL))
            return j, idx
        return None, 0


# --- the resolver -------------------------------------------------------------

class P2PResolver:
    """Fetches (and serves) ciphertext blocks over UDP, wire-compatible with
    the Go ``udpresolver.UDPPeerResolver``.

    Threading model: one UDP socket + one recv thread demultiplexing by source
    address (STUN) then message type; BLOCK_REQUEST packets are offloaded to a
    bounded worker queue backed by a byte-bounded serve LRU and per-requester
    paced outbound queues; per-fetch state machines run on their caller's thread
    fed through a bounded queue; discovery lifecycle loops (heartbeat / refresh
    / STUN keepalive / mesh probe) are daemon threads.

    ``block_source(hash) -> bytes|None`` supplies blocks to serve to peers
    (e.g. ``main.get_block``); with ``serve=False`` or no source, every
    BLOCK_REQUEST is answered NOT_FOUND (Go: nil localPool, resolver.go:616).
    """

    name = "p2p"

    def __init__(self, group, port=0, discovery_url="", static_peers=(),
                 token="", timeout=DEFAULT_TIMEOUT, block_source=None,
                 serve=True, bind_host="0.0.0.0"):
        self.group = group
        self.port = int(port or 0)
        self.bind_host = bind_host
        self.discovery_url = discovery_url or ""
        self.static_peers = [p for p in (static_peers or []) if p]
        self.token = token or ""
        self.timeout = timeout if timeout and timeout > 0 else DEFAULT_TIMEOUT
        self.block_source = block_source
        self.serve = serve

        self.peer_id = ""       # 32 lowercase hex, minted at start()
        self.srflx = ""         # our server-reflexive addr per last STUN_RESP

        self._sock = None
        self._peers = PeerManager()
        self._discovery = None
        self._stun_sockaddr = None  # resolved (ip, port) of the STUN endpoint

        self._lock = threading.Lock()
        self._pending = {}          # request_id -> _PendingRequest
        self._ping_cache = {}       # "ip:port" -> (valid, rtt, expires_at)
        self._pong_waiters = {}     # request_id -> Queue(1)
        self._request_counter = 0
        self._closed = False
        self._close_event = threading.Event()
        self._threads = []

        self._serve_lock = threading.Lock()
        self._serve_queue = queue.Queue(maxsize=SERVE_QUEUE_LEN)
        self._serve_peer_rate = DEFAULT_SERVE_PEER_RATE
        self._serve_global_rate = DEFAULT_SERVE_GLOBAL_RATE
        self._global_bucket = _TokenBucket(DEFAULT_SERVE_GLOBAL_RATE)
        self._serve_cache = _ServeBlockCache(DEFAULT_SERVE_CACHE_BYTES)
        self._requesters = {}       # "ip:port" -> _RequesterQueue
        self._pacer_threads = set()

    def set_serve_limits(self, per_requester=-1, global_rate=-1):
        """Set upload pacing budgets in bytes/second (serve.go:244-254).

        Zero means unlimited; negative values keep the current setting.
        """
        with self._serve_lock:
            if per_requester is not None and per_requester >= 0:
                self._serve_peer_rate = int(per_requester)
                for q in self._requesters.values():
                    q.bucket = _TokenBucket(self._serve_peer_rate)
            if global_rate is not None and global_rate >= 0:
                self._serve_global_rate = int(global_rate)
                self._global_bucket = _TokenBucket(self._serve_global_rate)

    def set_serve_cache_bytes(self, max_bytes):
        """Set the byte budget of the recently-served block LRU (serve.go:259-266).

        Zero disables caching; negative values keep the current setting.
        """
        if max_bytes is None or max_bytes < 0:
            return
        with self._serve_lock:
            self._serve_cache = _ServeBlockCache(int(max_bytes))

    # -- lifecycle -------------------------------------------------------

    def start(self):
        """Bind the UDP socket, register with discovery (best-effort), pull an
        initial peer list, and start the background loops (resolver.go:263-366).
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _disable_udp_connreset(sock)
        # A whole block arrives as ~3000 back-to-back fragments; the Windows
        # default receive buffer overflows long before that. Best-effort bump.
        for opt, size in ((socket.SO_RCVBUF, 8 * 1024 * 1024),
                          (socket.SO_SNDBUF, 4 * 1024 * 1024)):
            try:
                sock.setsockopt(socket.SOL_SOCKET, opt, size)
            except OSError:
                pass
        sock.bind((self.bind_host, self.port))
        self.port = sock.getsockname()[1]  # resolve a dynamic port (port=0)
        self._sock = sock
        if not self.peer_id:
            self.peer_id = new_peer_id()

        for i in range(SERVE_WORKERS):
            self._spawn(self._serve_worker_loop, "aran-p2p-serve-%d" % i)
        self._spawn(self._recv_loop, "aran-p2p-recv")

        if self.discovery_url:
            self._discovery = DiscoveryClient(
                self.discovery_url, self.group, self.port, self.token, self.peer_id)
            try:
                stun_addr = self._discovery.register()  # best-effort (Go: `_ =`)
            except Exception:
                stun_addr = ""
            if stun_addr:
                self._stun_sockaddr = _resolve_peer_addr(stun_addr)
            try:
                self._refresh_peers()  # synchronous first refresh: usable at return
            except Exception:
                pass
            self._spawn(lambda: self._interval_loop(
                HEARTBEAT_INTERVAL, self._heartbeat), "aran-p2p-heartbeat")
            self._spawn(lambda: self._interval_loop(
                REFRESH_INTERVAL, self._refresh_peers), "aran-p2p-refresh")
            if self._stun_sockaddr is not None:
                self._spawn(lambda: self._interval_loop(
                    STUN_INTERVAL, self._send_stun, immediate=True), "aran-p2p-stun")
            self._spawn(lambda: self._interval_loop(
                MESH_INTERVAL, self._mesh_probe), "aran-p2p-mesh")
        # static_peers are read directly by _fetch_targets; nothing to seed.
        return self

    def close(self):
        """Idempotent: unregister, close the socket, stop all threads
        (resolver.go:370-404)."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            waiters = list(self._pong_waiters.values())
            pending = list(self._pending.values())
        self._close_event.set()
        for ch in waiters:  # release any probe blocked on a PONG
            try:
                ch.put_nowait(None)
            except queue.Full:
                pass
        for pr in pending:  # release any fetch blocked on pr.queue.get()
            try:
                pr.queue.put_nowait(None)
            except queue.Full:
                try:
                    pr.queue.get_nowait()
                except queue.Empty:
                    pass
                try:
                    pr.queue.put_nowait(None)
                except queue.Full:
                    pass
        for _ in range(SERVE_WORKERS):
            try:
                self._serve_queue.put_nowait(None)
            except queue.Full:
                pass
        with self._serve_lock:
            for q in self._requesters.values():
                q.wake.set()
            pacers = list(self._pacer_threads)
        if self._discovery is not None:
            try:
                self._discovery.unregister()
            except Exception:
                pass
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        current = threading.current_thread()
        for t in self._threads + pacers:
            if t is not current:
                t.join(timeout=2)

    def peer_count(self):
        """Distinct peers currently fetchable from: discovered swarm peers plus
        configured static peers not already covered by a discovered candidate.
        Safe to call from any thread, before or after start() -- ``_peers`` and
        ``static_peers`` are both set unconditionally in __init__ and
        PeerManager.snapshot() locks internally."""
        discovered = self._peers.snapshot()
        discovered_addrs = {c["addr"] for rp in discovered for c in rp["cands"] if c["addr"]}
        extra_static = sum(1 for p in self.static_peers if p not in discovered_addrs)
        return len(discovered) + extra_static

    def _spawn(self, target, tname):
        def runner():
            try:
                target()
            except Exception:
                pass  # background loops must never take the process down
        t = threading.Thread(target=runner, name=tname, daemon=True)
        t.start()
        self._threads.append(t)

    def _interval_loop(self, interval, fn, immediate=False):
        if immediate and not self._close_event.is_set():
            try:
                fn()
            except Exception:
                pass
        while not self._close_event.wait(interval):
            try:
                fn()
            except Exception:
                pass

    # -- consumer: Fetch ---------------------------------------------------

    def fetch(self, block_hash, cancel_event=None):
        """Resolve a block by SHA-1 hex from peers (resolver.go:175-256).

        Fans a BLOCK_REQUEST out to every known peer (each validated by a
        cached PING first), accepts fragments only from the first responder
        (the "owner"), retransmits missing fragments every 500 ms, and fails
        the owner over to another serving peer after two stale ticks. Returns
        SHA-1-verified ciphertext or raises ``FileNotFoundError`` so the
        resolver chain falls through to the CDN tier.
        """
        if not isinstance(block_hash, str) or not re.fullmatch(r"[0-9A-Fa-f]{40}", block_hash):
            raise ValueError("invalid block hash")
        h = block_hash.upper()
        if cancel_event is not None and cancel_event.is_set():
            raise FileNotFoundError("p2p: block %s: cancelled" % h)
        with self._lock:
            if self._closed or self._sock is None:
                raise FileNotFoundError("p2p: resolver not running")
            self._request_counter = (self._request_counter + 1) & 0xFFFFFFFF
            req_id = self._request_counter
        targets = self._fetch_targets()
        pr = _PendingRequest(h, req_id, len(targets))
        with self._lock:
            if self._closed or self._close_event.is_set():
                raise FileNotFoundError("p2p: resolver closed")
            if cancel_event is not None and cancel_event.is_set():
                raise FileNotFoundError("p2p: block %s: cancelled" % h)
            self._pending[req_id] = pr
        _EMPTY = object()
        try:
            if not targets:
                raise FileNotFoundError("p2p: block %s: no peers known" % h)
            for addr in targets:
                self._request_from(addr, req_id, h, cancel_event=cancel_event)
            reassembler = FragmentReassembler()
            deadline = time.monotonic() + self.timeout
            next_tick = time.monotonic() + RETRANSMIT_INTERVAL
            while True:
                if self._close_event.is_set():
                    raise FileNotFoundError("p2p: resolver closed")
                if cancel_event is not None and cancel_event.is_set():
                    raise FileNotFoundError("p2p: block %s: cancelled" % h)
                now = time.monotonic()
                if now >= deadline:
                    raise FileNotFoundError("p2p: block %s: timed out" % h)
                wait_for = max(0.0, min(next_tick, deadline) - now)
                if cancel_event is not None:
                    wait_for = min(wait_for, 0.05)
                try:
                    item = pr.queue.get(timeout=wait_for)
                except queue.Empty:
                    item = _EMPTY
                if item is None or self._close_event.is_set():
                    raise FileNotFoundError("p2p: resolver closed")
                if cancel_event is not None and cancel_event.is_set():
                    raise FileNotFoundError("p2p: block %s: cancelled" % h)
                if item is not _EMPTY:
                    done, result = self._handle_packet_for_pending(
                        pr, item, reassembler)
                    if done:
                        if result is None:
                            raise FileNotFoundError(
                                "p2p: block %s not found on any peer" % h)
                        return result
                if time.monotonic() >= next_tick:
                    next_tick += RETRANSMIT_INTERVAL
                    if pr.owner is None:
                        continue
                    missing = reassembler.missing_indices(h) or []
                    # Fail over if the owner made no progress for
                    # FAILOVER_THRESHOLD consecutive ticks (resolver.go:236-253).
                    if pr.last_missing >= 0 and len(missing) >= pr.last_missing:
                        pr.stale_ticks += 1
                        if pr.stale_ticks >= FAILOVER_THRESHOLD and pr.rotate_owner():
                            pr.stale_ticks = 0
                    else:
                        pr.stale_ticks = 0
                    pr.last_missing = len(missing)
                    for idx in missing:
                        self._send_block_request(pr.owner, req_id, h, idx)
        finally:
            with self._lock:
                self._pending.pop(req_id, None)

    def purge(self, block_hash):
        """No-op -- remote blocks cannot be purged (resolver.go:259)."""

    def _request_from(self, addr, req_id, block_hash, cancel_event=None):
        """PING-validate then BLOCK_REQUEST one candidate. A fresh cached probe
        answers inline; otherwise validate on a helper thread so one
        unreachable candidate's ping timeout never stalls the fetch fan-out
        (resolver.go:210-219)."""
        if self._close_event.is_set() or (cancel_event is not None and cancel_event.is_set()):
            return
        cached = self._cached_probe(addr)
        if cached is not None:
            if cached[1]:
                self._send_block_request(addr, req_id, block_hash, FRAG_ALL)
            return

        def probe_and_request():
            _rtt, ok = self._probe(addr)
            if ok and not self._close_event.is_set() and (
                    cancel_event is None or not cancel_event.is_set()):
                self._send_block_request(addr, req_id, block_hash, FRAG_ALL)
        threading.Thread(target=probe_and_request, daemon=True,
                         name="aran-p2p-probe").start()

    def _handle_packet_for_pending(self, pr, item, reassembler):
        """One packet against one pending fetch (resolver.go:715-747).
        Returns ``(done, result)``; ``(True, None)`` means not-found."""
        pkt, addr = item
        if pkt.type == MSG_BLOCK_RESPONSE:
            decoded = decode_block_response_payload(pkt.payload)
            if decoded is None:
                return False, None
            resp_hash, frag_idx, total_frags, frag_data = decoded
            if resp_hash != pr.hash:
                return False, None
            if not pr.try_set_owner(addr):
                pr.add_candidate(addr)  # remember for failover
                return False, None
            pr.add_candidate(addr)
            try:
                complete, assembled = reassembler.add_fragment(
                    pr.hash, frag_idx, total_frags, frag_data)
            except ValueError:
                return True, None
            if complete:
                return True, assembled
            return False, None
        if pkt.type == MSG_BLOCK_NOTFOUND:
            if pr.owner is not None:
                return False, None
            pr.not_found_count += 1
            if pr.not_found_count >= pr.peer_count:
                return True, None
            return False, None
        return False, None

    def _fetch_targets(self):
        """Addresses to try: static peers, plus each hot peer's fastest
        validated candidate or every candidate of a cold peer. Deduplicated
        (resolver.go:414-442)."""
        seen = set()
        out = []

        def add(addr_str):
            if not addr_str or addr_str in seen:
                return
            seen.add(addr_str)
            resolved = _resolve_peer_addr(addr_str)
            if resolved is not None:
                out.append(resolved)

        for p in self.static_peers:
            add(p)
        for rp in self._peers.snapshot():
            best = self._peers.best(rp["id"])
            if best is not None:
                add(best["addr"])  # hot peer: fastest validated candidate only
                continue
            for c in rp["cands"]:
                add(c["addr"])     # cold peer: probe everything
        return out

    # -- probing (PING/PONG) ----------------------------------------------

    def _cached_probe(self, addr):
        """Fresh cached probe result ``(rtt, valid)`` or ``None``."""
        addr_str = "%s:%d" % addr
        with self._lock:
            cached = self._ping_cache.get(addr_str)
            if cached is not None and time.time() < cached[2]:
                return cached[1], cached[0]
        return None

    def _probe(self, addr):
        """Send a PING (carrying our raw peer ID) and await the PONG, recording
        RTT in the ping cache and peer manager. Always sends -- the mesh loop
        relies on that to keep NAT holes open (resolver.go:775-829)."""
        addr_str = "%s:%d" % addr
        with self._lock:
            if self._closed or self._sock is None:
                return 0.0, False
            self._request_counter = (self._request_counter + 1) & 0xFFFFFFFF
            req_id = self._request_counter
            ch = queue.Queue(1)
            self._pong_waiters[req_id] = ch
        data = encode_packet(MSG_PING, req_id, self._peer_id_bytes(), self.group)
        sent_at = time.monotonic()
        if not self._send(data, addr):
            with self._lock:
                self._pong_waiters.pop(req_id, None)
            return 0.0, False
        try:
            pong = ch.get(timeout=PING_TIMEOUT)
        except queue.Empty:
            pong = None
        with self._lock:
            self._pong_waiters.pop(req_id, None)
            if pong is None:  # timeout or released by close()
                self._ping_cache[addr_str] = (False, 0.0, time.time() + PING_CACHE_TTL)
                rtt, valid = 0.0, False
            else:
                rtt = time.monotonic() - sent_at
                valid = pong.group == self.group
                self._ping_cache[addr_str] = (valid, rtt, time.time() + PING_CACHE_TTL)
        self._peers.set_probe(addr_str, rtt, valid)
        return rtt, valid

    # -- discovery lifecycle ------------------------------------------------

    def _heartbeat(self):
        if self._discovery is not None:
            self._discovery.heartbeat()

    def _refresh_peers(self):
        if self._discovery is None:
            return
        self._peers.update(self._discovery.refresh_peers())

    def _send_stun(self):
        """STUN keepalive from the block-exchange socket, so the discovery
        service observes (and echoes) exactly the srflx other peers must dial
        (resolver.go:473-487)."""
        dst = self._stun_sockaddr
        if dst is None or self._sock is None:
            return
        pkt = encode_stun_req(self.group, self.token, self.peer_id)
        if pkt is None:
            return
        self._send(pkt, dst)

    def _mesh_probe(self):
        """Probe discovered peers' candidates to keep NAT holes open and RTT
        fresh; bounded to WARM_SET_SIZE peers per round (resolver.go:518-532)."""
        peers = self._peers.snapshot()
        if len(peers) > WARM_SET_SIZE:
            peers = peers[:WARM_SET_SIZE]
        for rp in peers:
            for c in rp["cands"]:
                resolved = _resolve_peer_addr(c["addr"])
                if resolved is None:
                    continue
                threading.Thread(target=self._probe, args=(resolved,),
                                 daemon=True, name="aran-p2p-mesh-probe").start()

    # -- recv loop + dispatch ------------------------------------------------

    def _recv_loop(self):
        sock = self._sock
        while True:
            try:
                data, raw_addr = sock.recvfrom(65536)
            except ConnectionResetError:
                # Windows delivers ICMP port-unreachable as WSAECONNRESET on a
                # UDP socket; it refers to a *previous send*, not this read.
                continue
            except OSError:
                if self._closed:
                    return
                continue
            addr = (raw_addr[0], raw_addr[1])
            # STUN_RESP arrives on this same socket; demux by source address
            # before trying the peer wire format (resolver.go:547-554).
            if self._stun_sockaddr is not None and addr == self._stun_sockaddr:
                srflx = decode_stun_resp(data)
                if srflx is not None:
                    self.srflx = srflx
                continue
            try:
                pkt = decode_packet(data)
            except ValueError:
                continue
            try:
                self._handle_packet(pkt, addr)
            except Exception:
                continue  # a malformed peer must never kill the recv loop

    def _handle_packet(self, pkt, addr):
        if pkt.type == MSG_PING:
            self._handle_ping(pkt, addr)
        elif pkt.type == MSG_PONG:
            self._handle_pong(pkt)
        elif pkt.type == MSG_BLOCK_REQUEST:
            self._enqueue_block_request(pkt, addr)
        elif pkt.type in (MSG_BLOCK_RESPONSE, MSG_BLOCK_NOTFOUND):
            self._handle_block_response_or_notfound(pkt, addr)
        # MSG_CONTROL is the cluster layer's side-channel (aran-metastore);
        # aranfs is a plain peer and ignores it.

    def _handle_ping(self, pkt, addr):
        # Echo the requester's group; payload is our raw 16-byte peer ID
        # (resolver.go:583-597).
        self._send(encode_packet(MSG_PONG, pkt.request_id,
                                 self._peer_id_bytes(), pkt.group), addr)

    def _handle_pong(self, pkt):
        with self._lock:
            ch = self._pong_waiters.get(pkt.request_id)
        if ch is not None:
            try:
                ch.put_nowait(pkt)
            except queue.Full:
                pass

    def _enqueue_block_request(self, pkt, addr):
        """Non-blocking hand-off from _recv_loop to serve workers
        (serve.go:288-297)."""
        decoded = decode_block_request_payload(pkt.payload)
        if decoded is None:
            return
        block_hash, frag_idx = decoded
        if not _HASH_RE.fullmatch(block_hash):
            return
        try:
            self._serve_queue.put_nowait(
                (pkt.request_id, block_hash.upper(), frag_idx, addr))
        except queue.Full:
            pass  # drop under overload; requester retransmits

    def _serve_worker_loop(self):
        while not self._close_event.is_set():
            try:
                item = self._serve_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            if item is None:
                return
            if self._close_event.is_set():
                return
            req_id, block_hash, frag_idx, addr = item
            try:
                self._serve_block_request(req_id, block_hash, frag_idx, addr)
            except Exception:
                pass

    def _load_serve_block(self, block_hash):
        if not self.serve or self.block_source is None:
            return None
        try:
            data = self.block_source(block_hash)
        except Exception:
            return None
        if data is None or sha1_hex(data) != block_hash:
            return None
        return data

    def _serve_block_request(self, req_id, block_hash, frag_idx, addr):
        """Resolve a validated BLOCK_REQUEST via the serve LRU and queue its
        fragments onto the requester's paced outbound queue (serve.go:311-339)."""
        if not self.serve or self.block_source is None:
            self._send(encode_packet(
                MSG_BLOCK_NOTFOUND, req_id,
                encode_block_notfound_payload(block_hash)), addr)
            return
        with self._serve_lock:
            cache = self._serve_cache
        data = cache.get(block_hash, self._load_serve_block)
        if data is None or len(data) > MAX_TRANSFERABLE_BLOCK_SIZE:
            self._send(encode_packet(
                MSG_BLOCK_NOTFOUND, req_id,
                encode_block_notfound_payload(block_hash)), addr)
            return
        total_frags = max(1, (len(data) + MAX_FRAGMENT_DATA_SIZE - 1)
                          // MAX_FRAGMENT_DATA_SIZE)
        if frag_idx == FRAG_ALL:
            job = _ServeJob(req_id, block_hash, data, total_frags,
                            0, total_frags, True)
        elif frag_idx >= total_frags:
            self._send(encode_packet(
                MSG_BLOCK_NOTFOUND, req_id,
                encode_block_notfound_payload(block_hash)), addr)
            return
        else:
            job = _ServeJob(req_id, block_hash, data, total_frags,
                            frag_idx, frag_idx + 1, False)
        self._queue_serve_job(addr, job)

    def _queue_serve_job(self, addr, job):
        """Append ``job`` to its requester's deduplicated, bounded queue and
        start a pacer thread if not already running (serve.go:343-397)."""
        if self._close_event.is_set():
            return
        key = "%s:%d" % addr
        idx = FRAG_ALL if job.all else job.next
        jk = (job.req_id, job.hash, idx)
        n = job.end - job.next

        with self._serve_lock:
            if self._closed or self._close_event.is_set():
                return
            q = self._requesters.get(key)
            if q is not None:
                if jk in q.pending:
                    return
                if not job.all and q.owed_by_all(job.req_id, job.hash, idx):
                    return
                # Bounded: drop when full, except an ALL for a very large block
                # may still start on an empty queue so it can be served at all.
                if q.queued + n > MAX_QUEUED_FRAGS_PER_REQ and q.queued > 0:
                    return
            start_pacer = False
            if q is None:
                if len(self._requesters) >= MAX_ACTIVE_REQUESTERS:
                    return
                q = _RequesterQueue(key, addr, self._serve_peer_rate)
                self._requesters[key] = q
                start_pacer = True
            q.jobs.append(job)
            q.queued += n
            q.pending.add(jk)
            if start_pacer:
                t = threading.Thread(target=self._run_pacer, args=(q,),
                                     name="aran-p2p-pacer", daemon=True)
                self._pacer_threads.add(t)
                try:
                    t.start()
                except BaseException:
                    self._pacer_threads.discard(t)
                    if self._requesters.get(key) is q:
                        self._requesters.pop(key, None)
                    raise
            else:
                q.wake.set()

    def _run_pacer(self, q):
        """Drain one requester's outbound queue under per-requester and global
        token buckets, exiting after PACER_IDLE_EXIT idle (serve.go:401-458)."""
        try:
            while True:
                with self._serve_lock:
                    job, idx = q.pop()
                    peer_bucket = q.bucket
                    global_bucket = self._global_bucket
                    if job is None:
                        q.wake.clear()
                if job is None:
                    if self._close_event.is_set():
                        return
                    woken = q.wake.wait(timeout=PACER_IDLE_EXIT)
                    if self._close_event.is_set():
                        return
                    if not woken:
                        with self._serve_lock:
                            if not q.jobs:
                                if self._requesters.get(q.key) is q:
                                    self._requesters.pop(q.key, None)
                                return
                    continue

                start = idx * MAX_FRAGMENT_DATA_SIZE
                frag = job.data[start:start + MAX_FRAGMENT_DATA_SIZE]
                pkt_bytes = encode_packet(
                    MSG_BLOCK_RESPONSE, job.req_id,
                    encode_block_response_payload(job.hash, idx, job.total, frag))
                now = time.monotonic()
                wait = peer_bucket.reserve(len(pkt_bytes), now)
                g_wait = global_bucket.reserve(len(pkt_bytes), now)
                if g_wait > wait:
                    wait = g_wait
                if wait > 0:
                    if self._close_event.wait(wait):
                        return
                self._send(pkt_bytes, q.addr)
        finally:
            with self._serve_lock:
                if self._requesters.get(q.key) is q:
                    self._requesters.pop(q.key, None)
                self._pacer_threads.discard(threading.current_thread())

    def _handle_block_request(self, pkt, addr):
        """Serve a block from ``block_source``, fragmented at 1400 bytes
        (direct entry point preserved for callers/tests)."""
        decoded = decode_block_request_payload(pkt.payload)
        if decoded is None:
            return
        block_hash, frag_idx = decoded
        if not _HASH_RE.fullmatch(block_hash):
            return
        self._serve_block_request(pkt.request_id, block_hash.upper(), frag_idx, addr)

    def _handle_block_response_or_notfound(self, pkt, addr):
        with self._lock:
            pr = self._pending.get(pkt.request_id)
        if pr is None:
            return
        try:
            pr.queue.put_nowait((pkt, addr))
        except queue.Full:
            pass  # drop, mirroring Go's non-blocking channel send

    # -- low-level send ------------------------------------------------------

    def _send_block_request(self, addr, req_id, block_hash, frag_idx):
        self._send(encode_packet(
            MSG_BLOCK_REQUEST, req_id,
            encode_block_request_payload(block_hash, frag_idx)), addr)

    def _send(self, data, addr):
        sock = self._sock
        if sock is None:
            return False
        try:
            sock.sendto(data, addr)
            return True
        except OSError:
            return False

    def _peer_id_bytes(self):
        try:
            return bytes.fromhex(self.peer_id)
        except ValueError:
            return b""
