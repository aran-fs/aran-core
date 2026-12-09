//! `.Aran` manifest `key_wrap` sealing and unsealing (ARAN-FORMAT.md §2.5).
//!
//! Supports:
//! - Mode A: Password wrap (`pbkdf2-sha256` + `aes-256-gcm`)
//! - Mode B: Post-quantum FIPS 203 ML-KEM wrap (`ml-kem-768` / `ml-kem-1024` + `hkdf-sha256` + `aes-256-gcm`)

use crate::mlkem::{self, MlKemAlgorithm};
use anyhow::{anyhow, bail, ensure, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    digest::{digest, SHA256},
    hkdf, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;

pub const KEY_WRAP_KDF: &str = "pbkdf2-sha256";
pub const KEY_WRAP_CIPHER: &str = "aes-256-gcm";
pub const KEY_WRAP_ITERATIONS: u32 = 200_000;
pub const KEY_WRAP_MAX_ITERATIONS: u32 = 2_000_000;
pub const KEY_WRAP_KEM_KDF: &str = "hkdf-sha256";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyWrap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
    #[serde(default)]
    pub kdf: String,
    #[serde(default)]
    pub salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iter: Option<u32>,
    #[serde(default)]
    pub cipher: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct: Option<String>,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub wrapped: String,
}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let s = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
    let prk = s.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Len32)
        .map_err(|_| anyhow!("HKDF-SHA256 expand failed"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| anyhow!("HKDF-SHA256 fill failed"))?;
    Ok(out)
}

fn gcm_seal(kek: &[u8; 32], nonce_bytes: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, kek).map_err(|_| anyhow!("AES-256-GCM key init failed"))?,
    );
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce_bytes), Aad::empty(), &mut buf)
        .map_err(|_| anyhow!("AES-256-GCM seal failed"))?;
    Ok(buf)
}

fn gcm_open(kek: &[u8; 32], nonce_bytes: &[u8; 12], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>> {
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, kek).map_err(|_| anyhow!("AES-256-GCM key init failed"))?,
    );
    let mut buf = ciphertext_and_tag.to_vec();
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce_bytes), Aad::empty(), &mut buf)
        .map_err(|_| anyhow!("key_wrap authentication failed"))?;
    Ok(plain.to_vec())
}

fn decode_mlkem_key(raw: &[u8], expected_len: usize, label: &str) -> Result<Vec<u8>> {
    if raw.len() == expected_len {
        return Ok(raw.to_vec());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| anyhow!("invalid {label} length: expected {expected_len}, got {}", raw.len()))?
        .trim();
    ensure!(!text.is_empty(), "empty {label}");
    let mut norm = text.replace('-', "+").replace('_', "/");
    let rem = norm.len() % 4;
    if rem != 0 {
        for _ in 0..(4 - rem) {
            norm.push('=');
        }
    }
    let decoded = B64
        .decode(norm.as_bytes())
        .map_err(|e| anyhow!("invalid base64 {label}: {e}"))?;
    ensure!(
        decoded.len() == expected_len,
        "invalid {label} length: expected {expected_len}, got {}",
        decoded.len()
    );
    Ok(decoded)
}

fn mlkem_wrap_info(alg: MlKemAlgorithm, ct: &[u8]) -> Vec<u8> {
    let ct_hash = digest(&SHA256, ct);
    let prefix = format!("aran-key-wrap-{}-v1", alg.as_str());
    let mut info = Vec::with_capacity(prefix.len() + 32);
    info.extend_from_slice(prefix.as_bytes());
    info.extend_from_slice(ct_hash.as_ref());
    info
}

/// Seals `key` under `password` using PBKDF2-HMAC-SHA256 + AES-256-GCM.
pub fn wrap_key(key: &[u8], password: &[u8]) -> Result<KeyWrap> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| anyhow!("salt RNG failed"))?;
    rng.fill(&mut nonce).map_err(|_| anyhow!("nonce RNG failed"))?;

    let mut kek = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(KEY_WRAP_ITERATIONS).unwrap(),
        &salt,
        password,
        &mut kek,
    );
    let wrapped = gcm_seal(&kek, &nonce, key)?;
    Ok(KeyWrap {
        kem: None,
        kdf: KEY_WRAP_KDF.into(),
        salt: B64.encode(salt),
        iter: Some(KEY_WRAP_ITERATIONS),
        cipher: KEY_WRAP_CIPHER.into(),
        ct: None,
        nonce: B64.encode(nonce),
        wrapped: B64.encode(wrapped),
    })
}

pub(crate) fn wrap_key_mlkem_deterministic(
    key: &[u8],
    encapsulation_key: &[u8],
    alg: MlKemAlgorithm,
    salt: [u8; 16],
    nonce: [u8; 12],
    m: &[u8; 32],
) -> Result<KeyWrap> {
    let ek = decode_mlkem_key(encapsulation_key, alg.ek_size(), "ML-KEM encapsulation key")?;
    let (ct, ss) = mlkem::encapsulate_with_m(&ek, alg, m)?;
    let info = mlkem_wrap_info(alg, &ct);
    let kek = hkdf_sha256_32(&ss, &salt, &info)?;
    let wrapped = gcm_seal(&kek, &nonce, key)?;
    Ok(KeyWrap {
        kem: Some(alg.as_str().into()),
        kdf: KEY_WRAP_KEM_KDF.into(),
        salt: B64.encode(salt),
        iter: None,
        cipher: KEY_WRAP_CIPHER.into(),
        ct: Some(B64.encode(&ct)),
        nonce: B64.encode(nonce),
        wrapped: B64.encode(wrapped),
    })
}

/// Seals `key` under a FIPS 203 ML-KEM encapsulation key (raw bytes or Base64).
pub fn wrap_key_mlkem(key: &[u8], encapsulation_key: &[u8], alg: MlKemAlgorithm) -> Result<KeyWrap> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    let mut m = [0u8; 32];
    rng.fill(&mut salt).map_err(|_| anyhow!("salt RNG failed"))?;
    rng.fill(&mut nonce).map_err(|_| anyhow!("nonce RNG failed"))?;
    rng.fill(&mut m).map_err(|_| anyhow!("m RNG failed"))?;
    wrap_key_mlkem_deterministic(key, encapsulation_key, alg, salt, nonce, &m)
}

/// Unseals `KeyWrap` using a password (PBKDF2 mode) or a 64-byte FIPS 203 ML-KEM seed / Base64 seed (ML-KEM mode).
pub fn unwrap_key(kw: &KeyWrap, secret: &[u8]) -> Result<Vec<u8>> {
    if let Some(kem_name) = kw.kem.as_deref().filter(|s| !s.is_empty()) {
        return unwrap_key_mlkem(kw, kem_name, secret);
    }
    let kdf = if kw.kdf.is_empty() { KEY_WRAP_KDF } else { kw.kdf.as_str() };
    let ciph = if kw.cipher.is_empty() { KEY_WRAP_CIPHER } else { kw.cipher.as_str() };
    if kdf != KEY_WRAP_KDF || ciph != KEY_WRAP_CIPHER {
        bail!("unsupported key_wrap {kdf}/{ciph}");
    }
    let salt = B64.decode(kw.salt.as_bytes()).map_err(|e| anyhow!("key_wrap salt: {e}"))?;
    ensure!(salt.len() == 16, "key_wrap salt size {} != 16", salt.len());
    let nonce_vec = B64.decode(kw.nonce.as_bytes()).map_err(|e| anyhow!("key_wrap nonce: {e}"))?;
    ensure!(nonce_vec.len() == 12, "key_wrap nonce size {} != 12", nonce_vec.len());
    let nonce: [u8; 12] = nonce_vec.try_into().unwrap();
    let wrapped = B64.decode(kw.wrapped.as_bytes()).map_err(|e| anyhow!("key_wrap wrapped: {e}"))?;
    ensure!(wrapped.len() >= 16, "key_wrap wrapped too short");
    let iter = kw.iter.unwrap_or(KEY_WRAP_ITERATIONS);
    ensure!(
        (1..=KEY_WRAP_MAX_ITERATIONS).contains(&iter),
        "key_wrap iterations {iter} out of range 1..={KEY_WRAP_MAX_ITERATIONS}"
    );
    let mut kek = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(iter).unwrap(),
        &salt,
        secret,
        &mut kek,
    );
    gcm_open(&kek, &nonce, &wrapped).map_err(|_| anyhow!("wrong password (key_wrap authentication failed)"))
}

fn unwrap_key_mlkem(kw: &KeyWrap, kem_name: &str, decapsulation_key: &[u8]) -> Result<Vec<u8>> {
    let alg = MlKemAlgorithm::parse(kem_name)?;
    let kdf = if kw.kdf.is_empty() { KEY_WRAP_KEM_KDF } else { kw.kdf.as_str() };
    let ciph = if kw.cipher.is_empty() { KEY_WRAP_CIPHER } else { kw.cipher.as_str() };
    if kdf != KEY_WRAP_KEM_KDF || ciph != KEY_WRAP_CIPHER {
        bail!("unsupported ML-KEM key_wrap {kdf}/{ciph}");
    }
    let ct_b64 = kw.ct.as_deref().ok_or_else(|| anyhow!("missing ML-KEM key_wrap ct"))?;
    let ct = B64.decode(ct_b64.as_bytes()).map_err(|e| anyhow!("key_wrap ct: {e}"))?;
    let salt = B64.decode(kw.salt.as_bytes()).map_err(|e| anyhow!("key_wrap salt: {e}"))?;
    ensure!(salt.len() == 16, "key_wrap salt size {} != 16", salt.len());
    let nonce_vec = B64.decode(kw.nonce.as_bytes()).map_err(|e| anyhow!("key_wrap nonce: {e}"))?;
    ensure!(nonce_vec.len() == 12, "key_wrap nonce size {} != 12", nonce_vec.len());
    let nonce: [u8; 12] = nonce_vec.try_into().unwrap();
    let wrapped = B64.decode(kw.wrapped.as_bytes()).map_err(|e| anyhow!("key_wrap wrapped: {e}"))?;
    ensure!(wrapped.len() >= 16, "key_wrap wrapped too short");

    let seed = decode_mlkem_key(decapsulation_key, mlkem::SEED_SIZE, "ML-KEM decapsulation seed")?;
    let ss = mlkem::decapsulate(&seed, &ct, alg)?;
    let info = mlkem_wrap_info(alg, &ct);
    let kek = hkdf_sha256_32(&ss, &salt, &info)?;
    gcm_open(&kek, &nonce, &wrapped)
        .map_err(|_| anyhow!("wrong ML-KEM decapsulation key (key_wrap authentication failed)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::{keygen_from_seed, MlKemAlgorithm};

    #[test]
    fn password_key_wrap_matches_canonical_vector() {
        let kw = KeyWrap {
            kem: None,
            kdf: "pbkdf2-sha256".into(),
            salt: "AAECAwQFBgcICQoLDA0ODw==".into(),
            iter: Some(200_000),
            cipher: "aes-256-gcm".into(),
            ct: None,
            nonce: "EBESExQVFhcYGRob".into(),
            wrapped: "UJbg5Yu45beUpMYenIbw5o7J7mGIQskfQ02p+w==".into(),
        };
        assert_eq!(unwrap_key(&kw, b"hunter2").unwrap(), b"my-block-key");
        assert!(unwrap_key(&kw, b"wrong").is_err());

        let sealed = wrap_key(b"secret-key", b"p@ss").unwrap();
        assert_eq!(unwrap_key(&sealed, b"p@ss").unwrap(), b"secret-key");
    }

    #[test]
    fn mlkem_key_wrap_matches_canonical_vectors_768_and_1024() {
        let seed: Vec<u8> = (0u8..64).collect();
        let salt: [u8; 16] = std::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = std::array::from_fn(|i| (16 + i) as u8);
        let m: [u8; 32] = std::array::from_fn(|i| i as u8);

        for (alg, want_ek_sha, want_wrapped) in [
            (
                MlKemAlgorithm::MlKem768,
                "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9",
                "9d7UYaHCRR4wGYLqO3yMHiYgXef278gfBtmPfg==",
            ),
            (
                MlKemAlgorithm::MlKem1024,
                "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530",
                "3RnF5bLs+sk1EspzPbnCMGBNOcsUC8usHRasQA==",
            ),
        ] {
            let (ek, dk_seed) = keygen_from_seed(&seed, alg).unwrap();
            let ek_sha: String = digest(&SHA256, &ek)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(ek_sha, want_ek_sha, "{}", alg.as_str());

            let kw = wrap_key_mlkem_deterministic(b"my-block-key", &ek, alg, salt, nonce, &m).unwrap();
            assert_eq!(kw.wrapped, want_wrapped, "{}", alg.as_str());

            let b64_seed = B64.encode(dk_seed);
            assert_eq!(unwrap_key(&kw, &dk_seed).unwrap(), b"my-block-key");
            assert_eq!(unwrap_key(&kw, b64_seed.as_bytes()).unwrap(), b"my-block-key");

            let (_, wrong_seed) = mlkem::generate_keypair(alg).unwrap();
            assert!(unwrap_key(&kw, &wrong_seed).is_err());
        }
    }
}
