use aran_core::{
    block_hash, generate_mlkem_keypair, wrap_key_mlkem, Cipher, Credentials, Entry, Manifest,
    Method, MlKemAlgorithm, Options, Origin, Session,
};

const CANONICAL_DET_CT_HEX: &str = "ccf48d05eefdf95d7ca21db0f3e2f0f91d8bae71d02cb2076ae4e82bc795ded23eaceaef6f187dad8d5463c7b5943aeeacbdb66f25de554eed2a664a";
const CANONICAL_DET_SHA1: &str = "142905AC238FFD7141ABEFB36138997BE6A44874";

#[test]
fn aes_gcm_det_matches_canonical_vector_and_encrypts_all_methods() {
    let pt: Vec<u8> = (0u8..32).collect();
    let c = Cipher::new(Method::AesGcmDet, b"my-block-key").unwrap();
    let ct1 = c.encrypt(&pt, 32).unwrap();
    let ct2 = c.encrypt(&pt, 32).unwrap();
    assert_eq!(ct1, ct2);
    let hex_str: String = ct1.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex_str, CANONICAL_DET_CT_HEX);
    assert_eq!(block_hash(&ct1), CANONICAL_DET_SHA1);
    assert_eq!(c.decrypt(&ct1, 32).unwrap(), pt);

    // Cross-mode & tamper rejection
    let gcm = Cipher::new(Method::AesGcm, b"my-block-key").unwrap();
    assert!(gcm.decrypt(&ct1, 32).is_err());
    let mut tampered = ct1.clone();
    tampered[0] ^= 1;
    assert!(c.decrypt(&tampered, 32).is_err());

    // Roundtrip all symmetric methods
    for (method, bs) in [
        (Method::Aes, 32),
        (Method::AesGcm, 55),
        (Method::AesGcmDet, 55),
        (Method::Blowfish, 32),
        (Method::Sm4, 32),
        (Method::None, 29),
    ] {
        let enc = Cipher::new(method, b"secret-block-key").unwrap();
        let data = b"hello rust-sdk roundtrip!";
        let ct = enc.encrypt(data, bs).unwrap();
        let dec = enc.decrypt(&ct, bs).unwrap();
        assert_eq!(&dec[..data.len()], data, "{method:?}");
    }
}

#[tokio::test]
async fn local_session_opens_aes_gcm_det_with_mlkem_key_wrap() {
    let tmp = tempfile::tempdir().unwrap();
    let meta_dir = tmp.path().join("meta");
    std::fs::create_dir_all(&meta_dir).unwrap();

    let (ek, dk_seed) = generate_mlkem_keypair(MlKemAlgorithm::MlKem768).unwrap();
    let block_key = b"rust-sdk-pqc-block-key-32-bytes!";
    let cipher = Cipher::new(Method::AesGcmDet, block_key).unwrap();
    let payload = b"Aran Rust SDK ML-KEM + AES-GCM-DET end-to-end streaming test!".repeat(25);
    let bs = 256;

    let mut entries = Vec::new();
    for chunk in payload.chunks(bs) {
        let ct = cipher.encrypt(chunk, bs).unwrap();
        let h = block_hash(&ct);
        std::fs::write(meta_dir.join(&h), &ct).unwrap();
        entries.push(Entry {
            hash: h,
            data_size: chunk.len(),
            offset: 0,
        });
    }

    let manifest = Manifest {
        entries,
        block_size: bs,
        size: payload.len() as u64,
        method: Method::AesGcmDet,
        key: None,
        key_wrap: Some(wrap_key_mlkem(block_key, &ek, MlKemAlgorithm::MlKem768).unwrap()),
    };
    let manifest_path = tmp.path().join("pqc.bin.Aran");
    std::fs::write(&manifest_path, manifest.to_json().unwrap()).unwrap();

    // Without secret -> fails cleanly
    assert!(Session::open(Origin::Path(manifest_path.clone()), Options::default())
        .await
        .is_err());

    // With ML-KEM decapsulation seed -> streams exact plaintext, and Debug redacts secrets
    let creds = Credentials {
        key: None,
        secret: Some(dk_seed.to_vec()),
    };
    let dbg = format!("{creds:?}");
    assert!(dbg.contains("<redacted>") && !dbg.contains(&format!("{}", dk_seed[0])));
    let session = Session::open_with_credentials(
        Origin::Path(manifest_path),
        Options { warm: false, p2p: None },
        creds,
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    for i in 0..session.block_count() {
        let block = session.plaintext(i).await.unwrap();
        let remaining = (session.size() as usize).saturating_sub(got.len());
        let take = remaining.min(block.len());
        got.extend_from_slice(&block[..take]);
    }
    assert_eq!(got, payload);
}

#[test]
fn shared_canonical_vectors_fixture_matches_rust() {
    use base64::Engine as _;
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("docs")
            .join("canonical-vectors.json"),
    )
    .expect("read docs/canonical-vectors.json");
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();

    // 0. AES-CBC deterministic full-block vector
    let aes_v = &v["aes_cbc"];
    let aes_pt: Vec<u8> = (0u8..32).collect();
    let aes_c = Cipher::new(Method::Aes, aes_v["key"].as_str().unwrap().as_bytes()).unwrap();
    let aes_ct = aes_c.encrypt(&aes_pt, aes_v["block_size"].as_u64().unwrap() as usize).unwrap();
    let aes_ct_hex: String = aes_ct.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(aes_ct_hex, aes_v["ciphertext_hex"].as_str().unwrap());
    assert_eq!(block_hash(&aes_ct), aes_v["sha1"].as_str().unwrap());

    // 1. AES-GCM-DET
    let det = &v["aes_gcm_det"];
    let pt: Vec<u8> = (0u8..32).collect();
    let c = Cipher::new(Method::AesGcmDet, det["key"].as_str().unwrap().as_bytes()).unwrap();
    let ct = c.encrypt(&pt, det["block_size"].as_u64().unwrap() as usize).unwrap();
    let ct_hex: String = ct.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(ct_hex, det["ciphertext_hex"].as_str().unwrap());
    assert_eq!(block_hash(&ct), det["sha1"].as_str().unwrap());

    // 2. Password key_wrap
    let pw_kw: aran_core::KeyWrap = serde_json::from_value(v["password_key_wrap"]["key_wrap"].clone()).unwrap();
    let pw_out = aran_core::unwrap_key(&pw_kw, v["password_key_wrap"]["password"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(pw_out, v["password_key_wrap"]["key"].as_str().unwrap().as_bytes());

    // 3. ML-KEM-768 and ML-KEM-1024 key_wrap
    for kem in ["ml-kem-768", "ml-kem-1024"] {
        let entry = &v["mlkem_key_wrap"][kem];
        let seed = base64::engine::general_purpose::STANDARD
            .decode(entry["seed_b64"].as_str().unwrap())
            .unwrap();
        let kw: aran_core::KeyWrap = serde_json::from_value(entry["key_wrap"].clone()).unwrap();
        let got = aran_core::unwrap_key(&kw, &seed).unwrap();
        assert_eq!(got, entry["key"].as_str().unwrap().as_bytes(), "{kem}");
    }

    // 4. packed_subblock vector check (single_slice & split_tail + range stream)
    let packed = &v["packed_subblock"];
    let packed_key = packed["key"].as_str().unwrap().as_bytes().to_vec();
    let packed_bs = packed["block_size"].as_u64().unwrap() as usize;
    let packed_cipher = Cipher::new(Method::AesGcmDet, &packed_key).unwrap();
    let mut block_map: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
    for blk in packed["blocks"].as_array().unwrap() {
        let pt: Vec<u8> = (0..blk["plaintext_hex"].as_str().unwrap().len() / 2)
            .map(|i| u8::from_str_radix(&blk["plaintext_hex"].as_str().unwrap()[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        let ct = packed_cipher.encrypt(&pt, packed_bs).unwrap();
        let h = block_hash(&ct);
        assert_eq!(h, blk["sha1"].as_str().unwrap());
        block_map.insert(h, ct);
    }

    struct VecSource(std::collections::HashMap<String, Vec<u8>>);
    impl aran_core::BlockSource for VecSource {
        fn fetch<'a>(
            &'a self,
            block: &'a str,
            _size: usize,
        ) -> aran_core::source::BoxFuture<'a, Result<Vec<u8>, aran_core::FetchError>> {
            let res = self
                .0
                .get(block)
                .cloned()
                .ok_or_else(|| aran_core::FetchError::Absent("missing".into()));
            Box::pin(async move { res })
        }
    }
    let src = std::sync::Arc::new(VecSource(block_map));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let hex_decode = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    };

    for (name, node, check_range) in [
        ("single_slice", &packed["single_slice"], false),
        ("split_tail", &packed["split_tail"], true),
        ("truncated_explicit_size", &packed["truncated_explicit_size"], false),
        ("truncated_packed", &packed["truncated_packed"], false),
        ("zero_size_sentinel", &packed["zero_size_sentinel"], false),
    ] {
        let manifest_json = serde_json::json!({
            "block_list": node["block_list"],
            "block_size": packed_bs,
            "method": packed["method"],
            "size": node["size"],
        })
        .to_string();
        let session = rt
            .block_on(Session::open_with_source(
                manifest_json.as_bytes(),
                format!("{name}.bin"),
                src.clone(),
                Options::default(),
                Credentials {
                    key: Some(packed_key.clone()),
                    secret: None,
                },
            ))
            .unwrap();
        let want = hex_decode(node["expected_hex"].as_str().unwrap());
        let got = if want.is_empty() {
            assert_eq!(session.size(), 0);
            Vec::new()
        } else {
            rt.block_on(async {
                use futures_util::StreamExt;
                let mut s = Box::pin(session.clone().stream(0, want.len() as u64 - 1));
                let mut buf = Vec::new();
                while let Some(chunk) = s.next().await {
                    buf.extend_from_slice(&chunk.unwrap());
                }
                buf
            })
        };
        assert_eq!(got, want, "{name}");

        if check_range {
            let rs = node["range_start"].as_u64().unwrap();
            let re = node["range_end"].as_u64().unwrap();
            let want_r = hex_decode(node["range_expected_hex"].as_str().unwrap());
            let got_r = rt.block_on(async {
                use futures_util::StreamExt;
                let mut s = Box::pin(session.clone().stream(rs, re));
                let mut buf = Vec::new();
                while let Some(chunk) = s.next().await {
                    buf.extend_from_slice(&chunk.unwrap());
                }
                buf
            });
            assert_eq!(got_r, want_r, "{name} range");
        }
    }

    // 5. Shared invalid_manifests must all fail Manifest::parse
    for bad in v["invalid_manifests"].as_array().unwrap() {
        let name = bad["name"].as_str().unwrap();
        let raw_bad = serde_json::to_vec(&bad["manifest"]).unwrap();
        assert!(
            aran_core::Manifest::parse(&raw_bad).is_err(),
            "expected invalid_manifest {name} to be rejected"
        );
    }
}

#[tokio::test]
async fn writer_encrypt_bytes_zero_byte_sentinel_and_custom_source_roundtrip() {
    use aran_core::{
        encrypt_bytes, source::BoxFuture, write_file, BlockSource, FetchError, WriteOptions,
    };
    use std::{collections::HashMap, io::Cursor, sync::Arc};

    let tmp = tempfile::tempdir().unwrap();
    let pool_dir = tmp.path().join("meta");
    let manifest_path = tmp.path().join("written.bin.Aran");
    let (ek, dk_seed) = generate_mlkem_keypair(MlKemAlgorithm::MlKem768).unwrap();

    // 1. write_file with auto-generated random key + ML-KEM wrap + intra-file dedup
    let repeated_block = vec![0xABu8; 64];
    let mut payload = Vec::new();
    payload.extend_from_slice(&repeated_block);
    payload.extend_from_slice(&repeated_block);
    payload.extend_from_slice(b"tail!");

    let opts = WriteOptions {
        method: Method::AesGcmDet,
        block_size: 64,
        wrap_kem_public_key: Some(ek.clone()),
        wrap_kem: MlKemAlgorithm::MlKem768,
        ..Default::default()
    };
    let manifest = write_file(Cursor::new(&payload), &pool_dir, &manifest_path, &opts).unwrap();
    assert_eq!(manifest.entries.len(), 3);
    assert_eq!(manifest.entries[0].hash, manifest.entries[1].hash);
    assert_eq!(manifest.size, payload.len() as u64);

    let session = Session::open_with_credentials(
        Origin::Path(manifest_path),
        Options::default(),
        Credentials {
            key: None,
            secret: Some(dk_seed.to_vec()),
        },
    )
    .await
    .unwrap();
    let mut got = Vec::new();
    for i in 0..session.block_count() {
        let blk = session.plaintext(i).await.unwrap();
        let rem = (session.size() as usize).saturating_sub(got.len());
        got.extend_from_slice(&blk[..rem.min(blk.len())]);
    }
    assert_eq!(got, payload);

    // 2. Zero-byte sentinel via write_file and encrypt_bytes
    let empty_manifest_path = tmp.path().join("empty.bin.Aran");
    let empty_m = write_file(Cursor::new(b""), &pool_dir, &empty_manifest_path, &opts).unwrap();
    assert_eq!(empty_m.size, 0);
    assert_eq!(empty_m.entries.len(), 1);
    assert_eq!(empty_m.entries[0].data_size, 0);
    let empty_session = Session::open_with_credentials(
        Origin::Path(empty_manifest_path),
        Options::default(),
        Credentials {
            key: None,
            secret: Some(dk_seed.to_vec()),
        },
    )
    .await
    .unwrap();
    assert_eq!(empty_session.size(), 0);

    // 3. encrypt_bytes + custom BlockSource via Session::open_with_source
    struct MemSource(HashMap<String, Vec<u8>>);
    impl BlockSource for MemSource {
        fn fetch<'a>(
            &'a self,
            block: &'a str,
            _size: usize,
        ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
            let res = self
                .0
                .get(block)
                .cloned()
                .ok_or_else(|| FetchError::Absent("missing".into()));
            Box::pin(async move { res })
        }
    }
    let (mem_m, mem_blocks) = encrypt_bytes(
        b"custom block source payload!",
        &WriteOptions {
            method: Method::AesGcm,
            block_size: 16,
            key: Some(b"custom-mem-key".to_vec()),
            ..Default::default()
        },
    )
    .unwrap();
    let mem_src = Arc::new(MemSource(mem_blocks.into_iter().collect()));
    let mem_session = Session::open_with_source(
        &mem_m.to_json().unwrap(),
        "mem.txt".into(),
        mem_src,
        Options::default(),
        Credentials {
            key: Some(b"custom-mem-key".to_vec()),
            secret: None,
        },
    )
    .await
    .unwrap();
    let mut mem_got = Vec::new();
    for i in 0..mem_session.block_count() {
        let blk = mem_session.plaintext(i).await.unwrap();
        let rem = (mem_session.size() as usize).saturating_sub(mem_got.len());
        mem_got.extend_from_slice(&blk[..rem.min(blk.len())]);
    }
    assert_eq!(mem_got, b"custom block source payload!");
}

#[test]
fn rsa_block_encrypt_and_decrypt_roundtrip() {
    let enc = Cipher::new(Method::Rsa, b"").unwrap();
    let dec = Cipher::new(Method::Rsa, b"").unwrap();
    let pt = b"hello RSA PKCS#1 v1.5 rust-sdk roundtrip!";
    let ct = enc.encrypt(pt, 64).unwrap();
    let recovered = dec.decrypt(&ct, 64).unwrap();
    assert_eq!(&recovered[..pt.len()], pt);

    // Public-key-only cipher can encrypt, but cannot decrypt.
    let sample_pub = b"-----BEGIN RSA PUBLIC KEY-----\nMEgCQQCSPKoXDppbQj7c9RsmUc15NLSkVqNzCdjU+sy8BjOJyHhz3mG5iX1Qpfse\ngFvn7xhCGeAgX+2veKHAnn2tQo3/AgMBAAE=\n-----END RSA PUBLIC KEY-----\n";
    let pub_only = Cipher::new(Method::Rsa, sample_pub).unwrap();
    let ct2 = pub_only.encrypt(pt, 64).unwrap();
    assert!(pub_only.decrypt(&ct2, 64).is_err());
    assert_eq!(&dec.decrypt(&ct2, 64).unwrap()[..pt.len()], pt);
}

#[tokio::test]
async fn write_file_overwrites_existing_manifest_and_repairs_corrupt_block() {
    let tmp = tempfile::tempdir().unwrap();
    let pool_dir = tmp.path().join("meta");
    let manifest_path = tmp.path().join("overwrite.bin.Aran");
    let (ek, dk_seed) = generate_mlkem_keypair(MlKemAlgorithm::MlKem768).unwrap();

    let opts = aran_core::WriteOptions {
        method: Method::AesGcmDet,
        block_size: 64,
        key: Some(b"deterministic-block-key-32bytes!".to_vec()),
        wrap_kem_public_key: Some(ek),
        wrap_kem: MlKemAlgorithm::MlKem768,
        ..Default::default()
    };

    let payload1 = [b'A'; 64];
    let m1 = aran_core::write_file(std::io::Cursor::new(&payload1), &pool_dir, &manifest_path, &opts)
        .unwrap();
    assert_eq!(m1.size, payload1.len() as u64);

    let block_file = pool_dir.join(&m1.entries[0].hash);
    std::fs::write(&block_file, b"corrupt-block-bytes").unwrap();

    let m1_repaired =
        aran_core::write_file(std::io::Cursor::new(&payload1), &pool_dir, &manifest_path, &opts)
            .unwrap();
    assert_eq!(m1_repaired.entries[0].hash, m1.entries[0].hash);
    assert_eq!(
        block_hash(&std::fs::read(&block_file).unwrap()),
        m1.entries[0].hash
    );

    let payload2 = b"second version payload replacing previous manifest!";
    let m2 = aran_core::write_file(std::io::Cursor::new(payload2), &pool_dir, &manifest_path, &opts)
        .unwrap();
    assert_eq!(m2.size, payload2.len() as u64);

    let session = Session::open_with_credentials(
        Origin::Path(manifest_path),
        Options::default(),
        Credentials {
            key: None,
            secret: Some(dk_seed.to_vec()),
        },
    )
    .await
    .unwrap();
    assert_eq!(session.size(), payload2.len() as u64);
    let mut got = Vec::new();
    for i in 0..session.block_count() {
        let blk = session.plaintext(i).await.unwrap();
        let rem = (session.size() as usize).saturating_sub(got.len());
        got.extend_from_slice(&blk[..rem.min(blk.len())]);
    }
    assert_eq!(got, payload2);
}

