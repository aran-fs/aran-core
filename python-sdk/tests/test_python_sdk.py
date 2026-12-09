"""Unit tests for aran-core Python SDK (AES-GCM, AES-GCM-DET, PBKDF2 & ML-KEM key_wrap, AranFileDefine, P2P)."""

import base64
import hashlib
import json
import os
import tempfile
import unittest

from aran_core import (
    AranFileDefine,
    decrypt_block,
    encrypt_block,
    engine,
    generate_mlkem_keypair,
    mlkem,
    p2p,
    resolve_key,
    unwrap_key,
    wrap_key,
    wrap_key_mlkem,
)

CANONICAL_DET_CT_HEX = (
    "ccf48d05eefdf95d7ca21db0f3e2f0f91d8bae71d02cb2076ae4e82bc795ded2"
    "3eaceaef6f187dad8d5463c7b5943aeeacbdb66f25de554eed2a664a"
)
CANONICAL_DET_SHA1 = "142905AC238FFD7141ABEFB36138997BE6A44874"


class TestPythonSDK(unittest.TestCase):
    def test_aes_gcm_det_canonical_vector_and_dedup(self):
        pt = bytes(range(32))
        ct1 = encrypt_block(pt, "AES-GCM-DET", b"my-block-key", 32)
        ct2 = encrypt_block(pt, "AES-GCM-DET", b"my-block-key", 32)
        self.assertEqual(ct1, ct2)
        self.assertEqual(ct1.hex(), CANONICAL_DET_CT_HEX)
        self.assertEqual(hashlib.sha1(ct1).hexdigest().upper(), CANONICAL_DET_SHA1)
        self.assertEqual(decrypt_block(ct1, "AES-GCM-DET", b"my-block-key", 32), pt)

    def test_aes_gcm_randomized_and_tamper_rejection(self):
        pt = b"hello authenticated world!"
        ct1 = encrypt_block(pt, "AES-GCM", b"secret-key", 64)
        ct2 = encrypt_block(pt, "AES-GCM", b"secret-key", 64)
        self.assertEqual(len(ct1), 64 + 28)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(decrypt_block(ct1, "AES-GCM", b"secret-key", len(pt)), pt)
        with self.assertRaises(ValueError):
            decrypt_block(ct1, "AES-GCM", b"wrong-key", len(pt))
        with self.assertRaises(ValueError):
            decrypt_block(ct1, "AES-GCM-DET", b"secret-key", len(pt))
        bad = bytearray(ct1)
        bad[-1] ^= 0x01
        with self.assertRaises(ValueError):
            decrypt_block(bytes(bad), "AES-GCM", b"secret-key", len(pt))

    def test_password_key_wrap_canonical_vector(self):
        kw = {
            "kdf": "pbkdf2-sha256",
            "salt": "AAECAwQFBgcICQoLDA0ODw==",
            "iter": 200000,
            "cipher": "aes-256-gcm",
            "nonce": "EBESExQVFhcYGRob",
            "wrapped": "UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w==",
        }
        self.assertEqual(unwrap_key(kw, b"hunter2"), b"my-block-key")
        with self.assertRaises(ValueError):
            unwrap_key(kw, b"wrong")

        rt = wrap_key(b"roundtrip-key", b"s3cr3t")
        self.assertEqual(unwrap_key(rt, b"s3cr3t"), b"roundtrip-key")

    def test_mlkem_key_wrap_canonical_vectors(self):
        vectors = [
            (
                "ml-kem-768",
                "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9",
                "9d7UYaHCRR4wGYLqO3yMHiYgXef278gfBtmPfg==",
            ),
            (
                "ml-kem-1024",
                "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530",
                "3RnF5bLs+sk1EspzPbnCMGBNOcsUC8usHRasQA==",
            ),
        ]
        seed = bytes(range(64))
        for kem, want_ek_sha, want_wrapped in vectors:
            ek, dk = mlkem.keygen_from_seed(seed, kem)
            self.assertEqual(hashlib.sha256(ek).hexdigest(), want_ek_sha)
            kw = wrap_key_mlkem(
                b"my-block-key",
                ek,
                kem=kem,
                salt=bytes(range(16)),
                nonce=bytes(range(16, 28)),
                _m=bytes(range(32)),
            )
            self.assertEqual(kw["wrapped"], want_wrapped)
            b64_std = base64.b64encode(dk).decode("ascii")
            self.assertEqual(unwrap_key(kw, dk), b"my-block-key")
            self.assertEqual(unwrap_key(kw, b64_std), b"my-block-key")

    def test_aran_file_define_roundtrip_with_mlkem_and_aes_gcm(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_storage = engine.storage_path
            engine.storage_path = tmp
            try:
                ek, dk = generate_mlkem_keypair("ml-kem-768")
                manifest_path = os.path.join(tmp, "sample.bin.Aran")
                payload = b"Aran Python SDK post-quantum roundtrip! " * 120

                wf = AranFileDefine(method="AES-GCM-DET", block_size=1024, key=b"custom-secret-32b-key")
                wf.write(payload)
                wf.save_file(manifest_path, kem_public_key=ek, kem="ml-kem-768")

                with open(manifest_path, "r", encoding="utf-8") as fh:
                    meta = json.load(fh)
                self.assertEqual(meta["method"], "AES-GCM-DET")
                self.assertEqual(meta["key_wrap"]["kem"], "ml-kem-768")
                self.assertEqual(resolve_key(None, meta, kem_private_key=dk), b"custom-secret-32b-key")

                rf = AranFileDefine()
                rf.load_file(manifest_path, kem_private_key=dk)
                self.assertEqual(rf.read(), payload)
            finally:
                engine.storage_path = old_storage

    def test_p2p_wire_packet_helpers_available(self):
        self.assertTrue(hasattr(p2p, "P2PResolver"))

    def test_method_validation_and_normalization(self):
        pt = b"normalized-method-payload"
        ct = encrypt_block(pt, " aes-gcm-det ", b"k", 32)
        self.assertEqual(decrypt_block(ct, "aes-gcm-det", b"k", len(pt), block_size=32), pt)
        with self.assertRaises(ValueError):
            encrypt_block(pt, "AES-GCM-TYPO", b"k", 32)
        with self.assertRaises(ValueError):
            decrypt_block(ct, "AES-GCM-TYPO", b"k", len(pt), block_size=32)
        with self.assertRaises(ValueError):
            AranFileDefine(method="BOGUS")
        # Explicit NONE method
        raw = encrypt_block(pt, "none", b"k", 32)
        self.assertEqual(len(raw), 32)
        self.assertEqual(decrypt_block(raw, "NONE", b"k", len(pt), block_size=32), pt)

    def test_save_file_refuses_wrapping_public_default_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_storage = engine.storage_path
            engine.storage_path = tmp
            try:
                ek, _ = generate_mlkem_keypair("ml-kem-768")
                af = AranFileDefine(method="AES-GCM", block_size=64)
                af.write(b"sensitive payload")
                with self.assertRaises(ValueError):
                    af.save_file(os.path.join(tmp, "pw.Aran"), password="secret")
                with self.assertRaises(ValueError):
                    af.save_file(os.path.join(tmp, "kem.Aran"), kem_public_key=ek)
            finally:
                engine.storage_path = old_storage

    def test_aead_empty_and_wrong_frame_length_rejected(self):
        with self.assertRaises(ValueError):
            decrypt_block(b"", "AES-GCM", b"k", 0)
        with self.assertRaises(ValueError):
            decrypt_block(b"", "AES-GCM-DET", b"k", 0)
        ct16 = encrypt_block(b"hello", "AES-GCM", b"k", 16)
        self.assertEqual(decrypt_block(ct16, "AES-GCM", b"k", 5, block_size=16), b"hello")
        with self.assertRaises(ValueError):
            decrypt_block(ct16, "AES-GCM", b"k", 5, block_size=32)

    def test_password_key_wrap_strict_validation(self):
        with self.assertRaises(ValueError):
            wrap_key(b"k", b"pw", salt=b"short")
        with self.assertRaises(ValueError):
            wrap_key(b"k", b"pw", nonce=b"12345678")
        good = wrap_key(b"k", b"pw", iterations=1000)
        bad_salt = dict(good, salt=base64.b64encode(b"12345678").decode())
        with self.assertRaises(ValueError):
            unwrap_key(bad_salt, b"pw")
        bad_nonce = dict(good, nonce=base64.b64encode(b"12345678").decode())
        with self.assertRaises(ValueError):
            unwrap_key(bad_nonce, b"pw")
        bad_iter_float = dict(good, iter=1000.5)
        with self.assertRaises(ValueError):
            unwrap_key(bad_iter_float, b"pw")
        bad_iter_str = dict(good, iter="1000")
        with self.assertRaises(ValueError):
            unwrap_key(bad_iter_str, b"pw")
        bad_b64 = dict(good, salt="!!!not-base64!!!")
        with self.assertRaises(ValueError):
            unwrap_key(bad_b64, b"pw")

    def test_manifest_validation_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_storage = engine.storage_path
            engine.storage_path = tmp
            try:
                kw = wrap_key(b"my-secret-key", b"pw", iterations=1000)
                block = encrypt_block(b"abc", "AES", b"my-secret-key", 16)
                bhash = hashlib.sha1(block).hexdigest().upper()
                engine.save_block(block, bhash)

                # Reject both key (even empty) and key_wrap
                both_path = os.path.join(tmp, "both.Aran")
                with open(both_path, "w", encoding="utf-8") as fh:
                    json.dump({"block_list": [f"{bhash},3"], "block_size": 16, "method": "AES", "size": 3, "key": "", "key_wrap": kw}, fh)
                with self.assertRaises(ValueError):
                    AranFileDefine().load_file(both_path, password="pw")

                # Reject short interior block entry
                short_int = os.path.join(tmp, "short_int.Aran")
                with open(short_int, "w", encoding="utf-8") as fh:
                    json.dump({"block_list": [f"{bhash},3", f"{bhash},3"], "block_size": 16, "method": "AES", "size": 6}, fh)
                with self.assertRaises(ValueError):
                    AranFileDefine().load_file(short_int)

                # Omitted method and size default per ARAN-FORMAT.md §2
                default_path = os.path.join(tmp, "defaults.Aran")
                with open(default_path, "w", encoding="utf-8") as fh:
                    json.dump({"block_list": [f"{bhash},3"], "block_size": 16}, fh)
                rf = AranFileDefine(key=b"my-secret-key")
                rf.load_file(default_path)
                self.assertEqual(rf.method, "AES")
                self.assertEqual(rf.size, 3)
                self.assertEqual(rf.read(), b"abc")
            finally:
                engine.storage_path = old_storage

    def test_sm4_dual_framing_go_raw_and_python_pkcs7(self):
        if engine._gmssl_sm4 is None:
            self.skipTest("gmssl not installed")
        with tempfile.TemporaryDirectory() as tmp:
            old_storage = engine.storage_path
            engine.storage_path = tmp
            try:
                key = b"sm4-dual-framing-key"
                # 32-byte aligned plaintext ending in 0x01 (would lose last byte if wrongly PKCS#7 unpadded)
                pt = bytes(range(31)) + b"\x01"
                pw = (key * 16)[:16]
                raw_cipher = engine._gmssl_sm4.CryptSM4(padding_mode=None)
                raw_cipher.set_key(pw, engine._gmssl_sm4.SM4_ENCRYPT)
                go_raw_ct = raw_cipher.crypt_ecb(pt)
                self.assertEqual(len(go_raw_ct), 32)
                go_hash = hashlib.sha1(go_raw_ct).hexdigest().upper()
                engine.save_block(go_raw_ct, go_hash)

                mpath = os.path.join(tmp, "go_sm4.Aran")
                with open(mpath, "w", encoding="utf-8") as fh:
                    json.dump({"block_list": [f"{go_hash},32"], "block_size": 32, "method": "SM4", "size": 32}, fh)
                rf = AranFileDefine(key=key)
                rf.load_file(mpath)
                self.assertEqual(rf.read(), pt)

                # Python PKCS#7 SM4 block (48 bytes for block_size=32)
                py_ct = encrypt_block(pt, "SM4", key, 32)
                self.assertEqual(len(py_ct), 48)
                self.assertEqual(decrypt_block(py_ct, "SM4", key, 32, block_size=32), pt)

                # Bad PKCS#7 padding must be rejected
                bad_pad = bytearray(pt) + b"\x10" * 15 + b"\x0f"
                bad_ct = raw_cipher.crypt_ecb(bytes(bad_pad))
                with self.assertRaises(ValueError):
                    decrypt_block(bad_ct, "SM4", key, 32, block_size=32)
            finally:
                engine.storage_path = old_storage

    def test_shared_canonical_vectors_fixture(self):
        fixture_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "docs", "canonical-vectors.json")
        )
        if not os.path.isfile(fixture_path):
            self.skipTest("docs/canonical-vectors.json not found")
        with open(fixture_path, "r", encoding="utf-8") as fh:
            vectors = json.load(fh)

        det = vectors["aes_gcm_det"]
        ct = encrypt_block(bytes.fromhex(det["plaintext_hex"]), "AES-GCM-DET", det["key"].encode("utf-8"), det["block_size"])
        self.assertEqual(ct.hex(), det["ciphertext_hex"])
        self.assertEqual(hashlib.sha1(ct).hexdigest().upper(), det["sha1"])

        pw = vectors["password_key_wrap"]
        self.assertEqual(unwrap_key(pw["key_wrap"], pw["password"]), pw["key"].encode("utf-8"))

        for kem in ("ml-kem-768", "ml-kem-1024"):
            entry = vectors["mlkem_key_wrap"][kem]
            seed = base64.b64decode(entry["seed_b64"])
            ek, _ = mlkem.keygen_from_seed(seed, kem)
            self.assertEqual(hashlib.sha256(ek).hexdigest(), entry["ek_sha256"])
            self.assertEqual(unwrap_key(entry["key_wrap"], seed), entry["key"].encode("utf-8"))

    def test_per_instance_storage_path_cursor_offset_and_zero_byte_sentinel(self):
        with tempfile.TemporaryDirectory() as pool_dir, tempfile.TemporaryDirectory() as manifest_dir:
            sentinel_global = os.path.join(manifest_dir, "unused-global")
            old_storage = engine.storage_path
            engine.storage_path = sentinel_global
            try:
                manifest_path = os.path.join(manifest_dir, "streamed.bin.Aran")
                wf = AranFileDefine(method="AES-GCM-DET", block_size=16, key=b"py-offset-secret", storage_path=pool_dir)
                wf.write(b"0123456789")
                self.assertEqual(wf.tell(), 10)
                wf.write(b"abcdef")
                self.assertEqual(wf.tell(), 16)
                wf.write(b"XYZ")
                self.assertEqual(wf.tell(), 19)
                wf.seek(0)
                self.assertEqual(wf.read(6), b"012345")
                self.assertEqual(wf.read(4), b"6789")
                self.assertEqual(wf.read(), b"abcdefXYZ")
                self.assertEqual(wf.read(), b"")
                wf.save_file(manifest_path)

                self.assertFalse(os.path.exists(sentinel_global))

                rf = AranFileDefine(storage_path=pool_dir)
                rf.load_file(manifest_path, key=b"py-offset-secret")
                self.assertEqual(rf.read(7), b"0123456")
                self.assertEqual(rf.read(), b"789abcdefXYZ")

                # Zero-byte sentinel roundtrip
                empty_manifest = os.path.join(manifest_dir, "empty.bin.Aran")
                ef = AranFileDefine(method="AES-GCM", block_size=32, key=b"py-empty-secret", storage_path=pool_dir)
                ef.save_file(empty_manifest)
                with open(empty_manifest, "r", encoding="utf-8") as fh:
                    meta = json.load(fh)
                self.assertEqual(meta["size"], 0)
                self.assertEqual(len(meta["block_list"]), 1)
                self.assertTrue(meta["block_list"][0].endswith(",0"))

                ef_read = AranFileDefine(storage_path=pool_dir)
                ef_read.load_file(empty_manifest, key=b"py-empty-secret")
                self.assertEqual(ef_read.size, 0)
                self.assertEqual(ef_read.read(), b"")
            finally:
                engine.storage_path = old_storage

    def test_block_sources_local_http_and_fallback(self):
        import http.server
        import threading
        from aran_core import FallbackBlockSource, HttpBlockSource, LocalBlockStore

        with tempfile.TemporaryDirectory() as remote_dir, tempfile.TemporaryDirectory() as local_dir:
            key = b"http-fallback-secret"
            payload = b"Aran Python HTTP & Fallback BlockSource payload!" * 5
            remote_store = LocalBlockStore(remote_dir)
            local_store = LocalBlockStore(local_dir)
            manifest_path = os.path.join(remote_dir, "item.bin.Aran")

            wf = AranFileDefine(method="AES-GCM-DET", block_size=64, key=key, block_source=remote_store)
            wf.write(payload)
            wf.save_file(manifest_path)

            class PoolHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    h = self.path.rsplit("/", 1)[-1]
                    data = remote_store.fetch(h)
                    if data is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

                def log_message(self, format, *args):
                    pass

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PoolHandler)
            port = srv.server_address[1]
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                http_src = HttpBlockSource.from_manifest_url(f"http://127.0.0.1:{port}/files/item.bin.Aran", timeout=5.0)
                # Corrupt one local copy in local_store to ensure FallbackBlockSource skips corrupt copy and recovers from HTTP
                with open(manifest_path, "r", encoding="utf-8") as fh:
                    first_hash = json.load(fh)["block_list"][0].split(",")[0]
                with open(os.path.join(local_dir, first_hash), "wb") as bf:
                    bf.write(b"corrupt")

                fallback = FallbackBlockSource([local_store, http_src])
                rf = AranFileDefine(block_source=fallback)
                rf.load_file(manifest_path, key=key)
                self.assertEqual(rf.read(), payload)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()


class TestSourcesAndSave(unittest.TestCase):
    def test_fallback_block_source_put_and_save_not_implemented(self):
        from aran_core import (
            AranFileDefine,
            BlockMissingError,
            BlockSource,
            FallbackBlockSource,
            LocalBlockStore,
        )

        class ReadOnlySource(BlockSource):
            def fetch(self, block_hash):
                return None

        ro_fb = FallbackBlockSource([ReadOnlySource()])
        fake_hash = "A" * 40
        with self.assertRaises(NotImplementedError):
            ro_fb.put(fake_hash, b"cipher")

        with tempfile.TemporaryDirectory() as tmp:
            ro_file = AranFileDefine(
                method="AES-GCM-DET",
                block_size=64,
                key=b"readonly-test-key",
                block_source=ro_fb,
            )
            ro_file.write(b"should not hit disk fallback")
            with self.assertRaises(NotImplementedError):
                ro_file.save_file(os.path.join(tmp, "ro.Aran"))
            self.assertEqual(os.listdir(tmp), [])

            store = LocalBlockStore(tmp)
            rw_fb = FallbackBlockSource([ReadOnlySource(), store])
            manifest_path = os.path.join(tmp, "rw.Aran")
            wf = AranFileDefine(
                method="AES-GCM-DET",
                block_size=64,
                key=b"writable-test-key",
                block_source=rw_fb,
            )
            wf.write(b"fallback-put-ok")
            wf.save_file(manifest_path)

            rf = AranFileDefine(key=b"writable-test-key", block_source=rw_fb)
            rf.load_file(manifest_path)
            self.assertEqual(rf.read(), b"fallback-put-ok")

    def test_http_block_source_content_length_with_whitespace_rejected(self):
        import socket
        import threading
        from aran_core import HttpBlockSource

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve_once():
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.recv(4096)
                    resp = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Content-Length:  {engine.MAX_BLOCK_BYTES + 1} \r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    conn.sendall(resp)
            finally:
                srv.close()

        t = threading.Thread(target=serve_once, daemon=True)
        t.start()
        src = HttpBlockSource(f"http://127.0.0.1:{port}")
        with self.assertRaises(ValueError):
            src.fetch("B" * 40)
        t.join(timeout=2)

    def test_load_file_rejects_empty_block_list_and_allows_tail_truncation(self):
        from aran_core import LocalBlockStore

        with tempfile.TemporaryDirectory() as tmp:
            store = LocalBlockStore(tmp)
            # 1. Reject empty block_list
            empty_path = os.path.join(tmp, "empty_list.Aran")
            with open(empty_path, "w", encoding="utf-8") as fh:
                json.dump({"block_list": [], "block_size": 16, "method": "AES", "size": 0}, fh)
            with self.assertRaises(ValueError):
                AranFileDefine(key=b"k", block_source=store).load_file(empty_path)

            # 2. Allow 0 <= size < total_size (tail truncation matching Go/Rust/JS/Android)
            pt = b"0123456789ABCDEF"
            ct = encrypt_block(pt, "AES-GCM-DET", b"trunc-key", 16)
            bhash = hashlib.sha1(ct).hexdigest().upper()
            store.put(bhash, ct)

            trunc_path = os.path.join(tmp, "trunc.Aran")
            with open(trunc_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "block_list": [f"{bhash},16"],
                        "block_size": 16,
                        "method": "AES-GCM-DET",
                        "size": 10,
                    },
                    fh,
                )
            rf = AranFileDefine(key=b"trunc-key", block_source=store)
            rf.load_file(trunc_path)
            self.assertEqual(rf.read(), b"0123456789")

            # 3. Still reject size > total_size
            over_path = os.path.join(tmp, "over.Aran")
            with open(over_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "block_list": [f"{bhash},16"],
                        "block_size": 16,
                        "method": "AES-GCM-DET",
                        "size": 17,
                    },
                    fh,
                )
            with self.assertRaises(ValueError):
                AranFileDefine(key=b"trunc-key", block_source=store).load_file(over_path)

    def test_canonical_packed_subblock_vector_and_rejections(self):
        from aran_core import LocalBlockStore

        vec_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "docs", "canonical-vectors.json")
        )
        with open(vec_path, encoding="utf-8") as fh:
            vp = json.load(fh)["packed_subblock"]

        with tempfile.TemporaryDirectory() as tmp:
            store = LocalBlockStore(tmp)
            for blk in vp["blocks"]:
                ct = encrypt_block(bytes.fromhex(blk["plaintext_hex"]), vp["method"], vp["key"].encode(), vp["block_size"])
                self.assertEqual(ct.hex(), blk["ciphertext_hex"])
                store.put(blk["sha1"], ct)

            for name, node, check_range in [
                ("single_slice", vp["single_slice"], False),
                ("split_tail", vp["split_tail"], True),
            ]:
                mpath = os.path.join(tmp, f"{name}.Aran")
                with open(mpath, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "block_list": node["block_list"],
                            "block_size": vp["block_size"],
                            "method": vp["method"],
                            "size": node["size"],
                        },
                        fh,
                    )
                rf = AranFileDefine(key=vp["key"].encode(), block_source=store)
                rf.load_file(mpath)
                self.assertEqual(rf.read().hex(), node["expected_hex"], name)
                if check_range:
                    got_r = rf.read_range(node["range_start"], node["range_end"] + 1)
                    self.assertEqual(got_r.hex(), node["range_expected_hex"], f"{name} range")

            h1 = vp["blocks"][0]["sha1"]
            h2 = vp["blocks"][1]["sha1"]
            for idx, bad in enumerate([
                {"block_list": [f"{h1},10@23"], "block_size": 32, "method": "AES", "size": 10},
                {"block_list": [f"{h1},0@1"], "block_size": 32, "method": "AES-GCM", "size": 0},
                {"block_list": [f"{h1},10", f"{h2},5"], "block_size": 32, "method": "AES", "size": 15},
                {"block_list": [f"{h1},10@+1"], "block_size": 32, "method": "AES", "size": 10},
                {"block_list": [f"{h1},10@-1"], "block_size": 32, "method": "AES", "size": 10},
                {"block_list": [f"{h1},10@1@2"], "block_size": 32, "method": "AES", "size": 10},
            ]):
                bad_path = os.path.join(tmp, f"bad_{idx}.Aran")
                with open(bad_path, "w", encoding="utf-8") as fh:
                    json.dump(bad, fh)
                with self.assertRaises(ValueError):
                    AranFileDefine(key=b"k", block_source=store).load_file(bad_path)


