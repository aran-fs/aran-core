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
}
