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


if __name__ == "__main__":
    unittest.main()
