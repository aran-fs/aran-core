"""Wire codec and localhost loopback tests for aran_core.p2p."""

import hashlib
import os
import tempfile
import unittest

from aran_core import LocalBlockStore, P2PBlockSource, p2p


class TestPythonP2P(unittest.TestCase):
    def test_wire_packet_roundtrips_and_rejection(self):
        # PING / PONG / CONTROL carry group names
        ping_pkt = p2p.encode_packet(p2p.MSG_PING, 42, b"peer16bytes00001", group="demo-grp")
        dec_ping = p2p.decode_packet(ping_pkt)
        self.assertEqual(dec_ping.type, p2p.MSG_PING)
        self.assertEqual(dec_ping.request_id, 42)
        self.assertEqual(dec_ping.group, "demo-grp")
        self.assertEqual(dec_ping.payload, b"peer16bytes00001")

        # BLOCK_REQUEST / BLOCK_RESPONSE / BLOCK_NOTFOUND carry no group field
        h = "A" * 40
        req_payload = p2p.encode_block_request_payload(h, 0xFFFF)
        req_pkt = p2p.encode_packet(p2p.MSG_BLOCK_REQUEST, 99, req_payload)
        dec_req = p2p.decode_packet(req_pkt)
        self.assertEqual(dec_req.type, p2p.MSG_BLOCK_REQUEST)
        self.assertEqual(dec_req.group, "")
        self.assertEqual(p2p.decode_block_request_payload(dec_req.payload), (h, 0xFFFF))

        resp_payload = p2p.encode_block_response_payload(h, 0, 2, b"chunk-bytes")
        resp_pkt = p2p.encode_packet(p2p.MSG_BLOCK_RESPONSE, 99, resp_payload)
        dec_resp = p2p.decode_packet(resp_pkt)
        self.assertEqual(p2p.decode_block_response_payload(dec_resp.payload), (h, 0, 2, b"chunk-bytes"))

        nf_payload = p2p.encode_block_notfound_payload(h)
        nf_pkt = p2p.encode_packet(p2p.MSG_BLOCK_NOTFOUND, 99, nf_payload)
        dec_nf = p2p.decode_packet(nf_pkt)
        self.assertEqual(p2p.decode_block_notfound_payload(dec_nf.payload), h)

        # STUN v2 roundtrip (magic + ver + type + addrLen + addr)
        peer_hex = "0123456789abcdef" * 2
        stun_req = p2p.encode_stun_req("grp", "tok", peer_hex)
        self.assertEqual(stun_req[:4], b"\xad\xad\x02\x06")
        addr_bytes = b"127.0.0.1:7300"
        stun_resp = b"\xad\xad\x02\x07" + bytes((len(addr_bytes),)) + addr_bytes
        self.assertEqual(p2p.decode_stun_resp(stun_resp), "127.0.0.1:7300")
        self.assertIsNone(p2p.decode_stun_resp(b"\xad\xad\x02\x07\xffshort"))

        # Malformed / foreign / truncated packets rejected
        for bad in (b"", b"bad", b"\xad\xad\x99\x01\x00\x00\x00\x00\x00\x00\x00\x00"):
            with self.assertRaises(ValueError):
                p2p.decode_packet(bad)

    def test_loopback_two_peer_fragmented_block_seed_and_fetch(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = LocalBlockStore(tmp)
            # > 3 KiB ensures multi-fragment transfer (> MAX_FRAGMENT_DATA_SIZE 1400 B)
            block_bytes = os.urandom(5000)
            block_hash = hashlib.sha1(block_bytes).hexdigest().upper()
            store.put(block_hash, block_bytes)

            seeder = p2p.P2PResolver(
                group="py-test-swarm",
                port=0,
                bind_host="127.0.0.1",
                block_source=store,
                serve=True,
                timeout=3.0,
            )
            leecher = None
            seeder.start()
            try:
                seeder_port = seeder._sock.getsockname()[1]
                leecher = p2p.P2PResolver(
                    group="py-test-swarm",
                    port=0,
                    bind_host="127.0.0.1",
                    static_peers=[f"127.0.0.1:{seeder_port}"],
                    serve=False,
                    timeout=3.0,
                )
                leecher.start()

                src = P2PBlockSource(leecher)
                got = src.fetch(block_hash)
                self.assertEqual(got, block_bytes)

                # Missing block returns None via P2PBlockSource
                missing = "F" * 40
                self.assertIsNone(src.fetch(missing))
            finally:
                if leecher is not None:
                    leecher.close()
                seeder.close()


if __name__ == "__main__":
    unittest.main()
