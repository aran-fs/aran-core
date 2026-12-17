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

        aes_v = vectors["aes_cbc"]
        aes_ct = encrypt_block(bytes.fromhex(aes_v["plaintext_hex"]), "AES", aes_v["key"].encode("utf-8"), aes_v["block_size"])
        self.assertEqual(aes_ct.hex(), aes_v["ciphertext_hex"])
        self.assertEqual(hashlib.sha1(aes_ct).hexdigest().upper(), aes_v["sha1"])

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
                        f"Content-Length:  {engine.MAX_CIPHERTEXT_BYTES + 1} \r\n"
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
            vec_doc = json.load(fh)
        vp = vec_doc["packed_subblock"]

        with tempfile.TemporaryDirectory() as tmp:
            store = LocalBlockStore(tmp)
            for blk in vp["blocks"]:
                ct = encrypt_block(bytes.fromhex(blk["plaintext_hex"]), vp["method"], vp["key"].encode(), vp["block_size"])
                self.assertEqual(ct.hex(), blk["ciphertext_hex"])
                store.put(blk["sha1"], ct)

            for name, node, check_range in [
                ("single_slice", vp["single_slice"], False),
                ("split_tail", vp["split_tail"], True),
                ("truncated_explicit_size", vp["truncated_explicit_size"], False),
                ("truncated_packed", vp["truncated_packed"], False),
                ("zero_size_sentinel", vp["zero_size_sentinel"], False),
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

            for bad_case in vec_doc["invalid_manifests"]:
                bad_path = os.path.join(tmp, f"bad_vec_{bad_case['name']}.Aran")
                with open(bad_path, "w", encoding="utf-8") as fh:
                    json.dump(bad_case["manifest"], fh)
                with self.assertRaises(ValueError, msg=bad_case["name"]):
                    AranFileDefine(key=b"k", block_source=store).load_file(bad_path)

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

    def test_packed_file_edits_cow_and_rechunk(self):
        with tempfile.TemporaryDirectory() as tmp:
            def put_none(data: bytes) -> str:
                h = hashlib.sha1(data).hexdigest().upper()
                with open(os.path.join(tmp, h), "wb") as bf:
                    bf.write(data)
                return h

            def make_manifest(name: str, entries: list[str], size: int, method: str = "NONE",
                              block_size: int = 16) -> str:
                path = os.path.join(tmp, name)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(
                        {"block_list": entries, "block_size": block_size, "method": method, "size": size},
                        fh,
                    )
                return path

            a_bytes = b"0123456789abcdef"
            b_bytes = b"ghijklmnopqrstuv"
            c_bytes = b"ABCDEFGHIJKLMNOP"
            ha = put_none(a_bytes)
            hb = put_none(b_bytes)
            hc = put_none(c_bytes)

            # Sibling file sharing physical blocks a and b must stay untouched after all CoW edits.
            sibling_path = make_manifest("sibling.Aran", [f"{hb},12@4", f"{ha},10"], 22)
            sibling_expected = b"klmnopqrstuv0123456789"

            edit_cases = [
                # (label, entries, size, edits[(pos, bytes)], expected)
                ("second_segment", [f"{ha},6@10", f"{hb},4"], 10, [(7, b"X")], b"abcdefgXij"),
                ("first_segment", [f"{ha},6@10", f"{hb},4"], 10, [(1, b"Y")], b"aYcdefghij"),
                ("cross_segment", [f"{ha},6@10", f"{hb},4"], 10, [(4, b"WXYZ")], b"abcdWXYZij"),
                ("append_multi_block", [f"{ha},6@10", f"{hb},4"], 10, [(10, b"0123456789ABCDEF")],
                 b"abcdefghij0123456789ABCDEF"),
                ("single_packed_overwrite", [f"{ha},6@10"], 6, [(2, b"Z")], b"abZdef"),
                ("single_packed_append", [f"{ha},6@10"], 6, [(6, b"12345678901234")], b"abcdef12345678901234"),
                ("single_packed_cross_eof", [f"{ha},6@10"], 6, [(4, b"WXYZ0123456789ABCD")],
                 b"abcdWXYZ0123456789ABCD"),
                ("prefix_full_plus_packed_cross", [f"{hc},16", f"{ha},6@10", f"{hb},4"], 26,
                 [(14, b"++++")], b"ABCDEFGHIJKLMN++++cdefghij"),
                ("prefix_full_plus_packed_tail", [f"{hc},16", f"{ha},6@10", f"{hb},4"], 26,
                 [(23, b"!")], b"ABCDEFGHIJKLMNOPabcdefg!ij"),
            ]
            for label, entries, size, edits, expected in edit_cases:
                src = make_manifest(f"src_{label}.Aran", entries, size)
                dst = os.path.join(tmp, f"dst_{label}.Aran")
                f = AranFileDefine(storage_path=tmp)
                f.load_file(src)
                for pos, payload in edits:
                    f.seek(pos)
                    f.write(payload)
                # Read before save should also match
                f.seek(0)
                self.assertEqual(f.read(), expected, f"{label} in-memory")
                f.save_file(dst)

                reloaded = AranFileDefine(storage_path=tmp)
                reloaded.load_file(dst)
                self.assertEqual(reloaded.size, len(expected), f"{label} size")
                self.assertEqual(reloaded.read(), expected, f"{label} reloaded")

            # Encrypted AES-GCM-DET packed CoW check
            key = b"packed-cow-secret"
            ct_a = encrypt_block(a_bytes, "AES-GCM-DET", key, 16)
            ct_b = encrypt_block(b_bytes, "AES-GCM-DET", key, 16)
            eha = hashlib.sha1(ct_a).hexdigest().upper()
            ehb = hashlib.sha1(ct_b).hexdigest().upper()
            engine.save_block(ct_a, eha, storage_path=tmp)
            engine.save_block(ct_b, ehb, storage_path=tmp)
            enc_src = make_manifest("enc_packed.Aran", [f"{eha},6@10", f"{ehb},4"], 10, method="AES-GCM-DET")
            enc_dst = os.path.join(tmp, "enc_packed_out.Aran")
            ef = AranFileDefine(key=key, storage_path=tmp)
            ef.load_file(enc_src)
            ef.seek(1)
            ef.write(b"123456")
            ef.save_file(enc_dst)
            ef2 = AranFileDefine(key=key, storage_path=tmp)
            ef2.load_file(enc_dst)
            self.assertEqual(ef2.read(), b"a123456hij")
            # Original physical blocks remain unmodified
            self.assertEqual(engine.get_block(eha, storage_path=tmp), ct_a)
            self.assertEqual(engine.get_block(ehb, storage_path=tmp), ct_b)

            # Verify sibling file still reads exact original bytes
            sib = AranFileDefine(storage_path=tmp)
            sib.load_file(sibling_path)
            self.assertEqual(sib.read(), sibling_expected)

    def test_explicit_size_truncation_preserved_on_save_and_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            def put_none(data: bytes) -> str:
                h = hashlib.sha1(data).hexdigest().upper()
                with open(os.path.join(tmp, h), "wb") as bf:
                    bf.write(data)
                return h

            ha = put_none(b"0123456789abcdef")
            hb = put_none(b"ghijklmnopqrstuv")

            # Unmodified re-save cases (both with and without prior read)
            save_cases = [
                ("single_block", [f"{ha},16"], 4, b"0123"),
                ("multi_block_first", [f"{ha},16", f"{hb},16"], 4, b"0123"),
                ("multi_block_second", [f"{ha},16", f"{hb},16"], 20, b"0123456789abcdefghij"),
                ("packed_first", [f"{ha},6@10", f"{hb},4"], 4, b"abcd"),
                ("packed_second", [f"{ha},6@10", f"{hb},4"], 8, b"abcdefgh"),
                ("zero_single", [f"{ha},16"], 0, b""),
                ("zero_packed", [f"{ha},6@10", f"{hb},4"], 0, b""),
            ]
            for read_first in (False, True):
                for label, entries, size, expected in save_cases:
                    tag = f"{label}_{'read' if read_first else 'noread'}"
                    src = os.path.join(tmp, f"trunc_src_{tag}.Aran")
                    dst = os.path.join(tmp, f"trunc_dst_{tag}.Aran")
                    with open(src, "w", encoding="utf-8") as fh:
                        json.dump({"block_list": entries, "block_size": 16, "method": "NONE", "size": size}, fh)
                    f = AranFileDefine(storage_path=tmp)
                    f.load_file(src)
                    if read_first:
                        self.assertEqual(f.read(), expected, f"{tag} before save")
                    f.save_file(dst)

                    with open(dst, "r", encoding="utf-8") as fh:
                        saved_meta = json.load(fh)
                    self.assertEqual(saved_meta["size"], len(expected), f"{tag} json size")
                    if len(expected) == 0:
                        self.assertEqual(len(saved_meta["block_list"]), 1, f"{tag} single sentinel")
                        self.assertTrue(saved_meta["block_list"][0].endswith(",0"), f"{tag} sentinel ,0")

                    reloaded = AranFileDefine(storage_path=tmp)
                    reloaded.load_file(dst)
                    self.assertEqual(reloaded.size, len(expected), f"{tag} reloaded size")
                    self.assertEqual(reloaded.read(), expected, f"{tag} reloaded bytes")

            # Overwrite and append on truncated files must respect logical EOF
            edit_trunc_cases = [
                ("overwrite_in_trunc", [f"{ha},16"], 4, 1, b"X", b"0X23"),
                ("append_at_trunc_eof", [f"{ha},16"], 4, 4, b"XY", b"0123XY"),
                ("overwrite_cross_trunc_eof", [f"{ha},16", f"{hb},16"], 4, 2, b"WXYZ", b"01WXYZ"),
                ("write_on_zero_trunc", [f"{ha},16"], 0, 0, b"AB", b"AB"),
            ]
            for label, entries, size, pos, payload, expected in edit_trunc_cases:
                src = os.path.join(tmp, f"etrunc_src_{label}.Aran")
                dst = os.path.join(tmp, f"etrunc_dst_{label}.Aran")
                with open(src, "w", encoding="utf-8") as fh:
                    json.dump({"block_list": entries, "block_size": 16, "method": "NONE", "size": size}, fh)
                f = AranFileDefine(storage_path=tmp)
                f.load_file(src)
                f.seek(pos)
                f.write(payload)
                f.save_file(dst)
                reloaded = AranFileDefine(storage_path=tmp)
                reloaded.load_file(dst)
                self.assertEqual(reloaded.size, len(expected), f"{label} size")
                self.assertEqual(reloaded.read(), expected, f"{label} bytes")

    def test_max_block_size_aead_roundtrip_and_rsa_limit(self):
        import http.server
        import threading
        from aran_core import FallbackBlockSource, HttpBlockSource, LocalBlockStore

        max_bs = engine.MAX_BLOCK_BYTES
        key = b"max-64mib-aead-key"
        with tempfile.TemporaryDirectory() as tmp:
            store = LocalBlockStore(tmp)
            # 1. Both AES-GCM and AES-GCM-DET at 64 MiB plaintext block_size (64 MiB + 28 ciphertext)
            for method in ("AES-GCM", "AES-GCM-DET"):
                mpath = os.path.join(tmp, f"max_{method}.Aran")
                wf = AranFileDefine(method=method, block_size=max_bs, key=key, storage_path=tmp)
                wf.write(b"Z")
                wf.save_file(mpath)

                # Local pool read
                rf = AranFileDefine(key=key, storage_path=tmp)
                rf.load_file(mpath)
                self.assertEqual(rf.read(), b"Z", f"{method} local 64 MiB read")

                # Verify AES-GCM-DET over HTTP + FallbackBlockSource as well
                if method == "AES-GCM-DET":
                    class Handler(http.server.BaseHTTPRequestHandler):
                        def do_GET(self):
                            h = self.path.rsplit("/", 1)[-1]
                            data = store.fetch(h)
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

                    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                    th = threading.Thread(target=srv.serve_forever, daemon=True)
                    th.start()
                    try:
                        http_src = HttpBlockSource(f"http://127.0.0.1:{srv.server_address[1]}/meta/")
                        fb = FallbackBlockSource([http_src])
                        rf_http = AranFileDefine(key=key, block_source=fb)
                        rf_http.load_file(mpath)
                        self.assertEqual(rf_http.read(), b"Z")
                    finally:
                        srv.shutdown()
                        srv.server_close()

            # 2. Unsupported RSA 64 MiB block_size must fail immediately before encrypting
            with self.assertRaises(ValueError):
                encrypt_block(b"x", "RSA", engine.DEFAULT_KEY, max_bs)

    def test_rsa_key_wrap_password_and_mlkem_roundtrip(self):
        if engine._rsa is None:
            self.skipTest("rsa package not installed")
        pub_obj, priv_obj = engine._rsa.newkeys(1024)
        pub_pem = pub_obj.save_pkcs1("PEM")
        priv_pem = priv_obj.save_pkcs1("PEM")
        ek, dk = generate_mlkem_keypair("ml-kem-768")
        payload = b"python-rsa-key-wrap-payload-0123456789"

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Public-key-only wrap requests must be rejected before saving.
            pub_file = AranFileDefine(method="RSA", block_size=16, key=pub_pem, storage_path=tmp)
            pub_file.write(payload)
            with self.assertRaises(ValueError):
                pub_file.save_file(os.path.join(tmp, "bad_pw.Aran"), password="pw")
            with self.assertRaises(ValueError):
                pub_file.save_file(os.path.join(tmp, "bad_kem.Aran"), kem_public_key=ek)
            self.assertEqual(os.listdir(tmp), [])

            # 2. Public-key encrypt + external private-key decrypt (without wrapping) still works.
            pub_manifest = os.path.join(tmp, "pub_only.Aran")
            pub_file.save_file(pub_manifest)
            rf_pub = AranFileDefine(storage_path=tmp)
            rf_pub.load_file(pub_manifest, key=priv_pem)
            self.assertEqual(rf_pub.read(), payload)

            # 3. Private-key password wrap roundtrip (derives pubkey to encrypt, wraps privkey).
            pw_manifest = os.path.join(tmp, "rsa_pw.Aran")
            wf_pw = AranFileDefine(method="RSA", block_size=16, key=priv_pem, storage_path=tmp)
            wf_pw.write(payload)
            wf_pw.save_file(pw_manifest, password="rsa-password")
            with open(pw_manifest, "r", encoding="utf-8") as fh:
                raw_pw = fh.read()
            self.assertNotIn("BEGIN RSA PRIVATE KEY", raw_pw)
            rf_pw = AranFileDefine(storage_path=tmp)
            rf_pw.load_file(pw_manifest, password="rsa-password")
            self.assertEqual(rf_pw.read(), payload)

            # 4. Private-key ML-KEM wrap roundtrip.
            kem_manifest = os.path.join(tmp, "rsa_kem.Aran")
            wf_kem = AranFileDefine(method="RSA", block_size=16, key=priv_pem, storage_path=tmp)
            wf_kem.write(payload)
            wf_kem.save_file(kem_manifest, kem_public_key=ek, kem="ml-kem-768")
            with open(kem_manifest, "r", encoding="utf-8") as fh:
                raw_kem = fh.read()
            self.assertNotIn("BEGIN RSA PRIVATE KEY", raw_kem)
            rf_kem = AranFileDefine(storage_path=tmp)
            rf_kem.load_file(kem_manifest, kem_private_key=dk)
            self.assertEqual(rf_kem.read(), payload)




