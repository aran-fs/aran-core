//! Block encryption & decryption for every `.Aran` method (Metafile ARAN-FORMAT.md §4).
use super::manifest::{
    Method, DEFAULT_KEY, MAX_BLOCK_BYTES, MAX_CIPHERTEXT_BYTES, SM4_PKCS7_OVERHEAD,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use cipher::{
    generic_array::GenericArray, BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut,
    KeyInit, KeyIvInit,
};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rsa::{
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey},
    rand_core::{CryptoRng, Error as RandError, RngCore},
    traits::PublicKeyParts,
    Pkcs1v15Encrypt, RsaPrivateKey, RsaPublicKey,
};

const AES_GCM_INFO: &[u8] = b"aran-block-aes-gcm-v1";
const AES_GCM_DET_ENC_INFO: &[u8] = b"aran-block-aes-gcm-det-enc-v1";
const AES_GCM_DET_NONCE_INFO: &[u8] = b"aran-block-aes-gcm-det-nonce-v1";
const AES_GCM_NONCE_SIZE: usize = 12;
const AES_GCM_TAG_SIZE: usize = 16;
const AES_GCM_OVERHEAD: usize = AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE;

struct RingRng(SystemRandom);

impl RngCore for RingRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill(dest).expect("SystemRandom fill failed");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), RandError> {
        self.0
            .fill(dest)
            .map_err(|_| RandError::from(std::num::NonZeroU32::new(1).unwrap()))
    }
}

impl CryptoRng for RingRng {}

struct Len32;
impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_block_key(key: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
    let prk = salt.extract(key);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Len32)
        .map_err(|_| anyhow!("HKDF-SHA256 expand failed"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| anyhow!("HKDF-SHA256 fill failed"))?;
    Ok(out)
}

/// The format's built-in sample keypair (Metafile android-sdk AranRsa.samplePrivate,
/// aran/crypto.go), used when an RSA manifest carries the default key.
const SAMPLE_RSA_PRIVATE: &str = "-----BEGIN RSA PRIVATE KEY-----
MIIBPAIBAAJBAJI8qhcOmltCPtz1GyZRzXk0tKRWo3MJ2NT6zLwGM4nIeHPeYbmJ
fVCl+x6AW+fvGEIZ4CBf7a94ocCefa1Cjf8CAwEAAQJAYSkLPYyHQ/DswXPcmQYq
xcgd6T5jFLDLLx5/XsGjgxVZQUtwXu1NmvCXfmyJkj32CaNsQFz2pAaDHqw92O9F
IQIjAMXGllAAqNEY+7T1cNvL51QPngZ6eBLgX7OJJ3roGZKKoY8CHwC9SdjL9fB6
m3IM35ZKxaX5vF/G7Dp+4KD/VO9UNJECIwCYsXe/kKLFvQoobg6SQ9z3047n5Ynq
2PxKOqwWgjesIggVAh4YcAlCQ805NwphaRhRLPVBqbU/zE29Bakjbca8O1ECIimC
wmcx8tnSh75d2jlMUF7dRfvWil3cnqZ4/7YEyKvMqqo=
-----END RSA PRIVATE KEY-----
";

struct Rsa {
    public: RsaPublicKey,
    private: Option<RsaPrivateKey>,
    modulus_bytes: usize,
    chunk: usize,
}

pub struct Cipher {
    method: Method,
    key: Vec<u8>,
    rsa: Option<Rsa>,
}

/// `derived[i] = key[i mod len]` for `i < n` (§4.2).
fn repeat(key: &[u8], n: usize) -> Vec<u8> {
    (0..n).map(|i| key[i % key.len()]).collect()
}

impl Cipher {
    pub fn new(method: Method, key: &[u8]) -> Result<Self> {
        let key = if key.is_empty() {
            DEFAULT_KEY.to_vec()
        } else {
            key.to_vec()
        };
        let rsa = (method == Method::Rsa)
            .then(|| Self::rsa(&key))
            .transpose()?;
        Ok(Self { method, key, rsa })
    }

    fn rsa(key: &[u8]) -> Result<Rsa> {
        let pem = if key == DEFAULT_KEY {
            SAMPLE_RSA_PRIVATE
        } else {
            std::str::from_utf8(key)
                .map_err(|error| anyhow!("Invalid .Aran RSA key: not UTF-8 ({error})"))?
        };
        let pem = pem.trim();
        let (public, private) = if pem.starts_with("-----BEGIN RSA PRIVATE KEY-----") {
            let priv_key = RsaPrivateKey::from_pkcs1_pem(pem)
                .map_err(|error| anyhow!("Invalid .Aran RSA private key: {error}"))?;
            let pub_key = RsaPublicKey::from(&priv_key);
            (pub_key, Some(priv_key))
        } else if pem.starts_with("-----BEGIN RSA PUBLIC KEY-----") {
            let pub_key = RsaPublicKey::from_pkcs1_pem(pem)
                .map_err(|error| anyhow!("Invalid .Aran RSA public key: {error}"))?;
            (pub_key, None)
        } else {
            bail!(".Aran RSA key must be a PKCS#1 PEM (RSA PUBLIC KEY or RSA PRIVATE KEY)");
        };
        let modulus_bytes = public.size();
        ensure!(
            modulus_bytes > 11,
            ".Aran RSA modulus too small ({modulus_bytes} bytes)"
        );
        Ok(Rsa {
            public,
            private,
            modulus_bytes,
            chunk: modulus_bytes - 11,
        })
    }

    pub(crate) fn has_rsa_private_key(&self) -> bool {
        self.rsa.as_ref().is_some_and(|r| r.private.is_some())
    }

    /// Possible ciphertext lengths of one block, in the order the reader tries them.
    pub fn ciphertext_sizes(&self, block_size: usize) -> Vec<usize> {
        match self.method {
            Method::Aes | Method::Blowfish | Method::None => vec![block_size],
            Method::AesGcm | Method::AesGcmDet => {
                let framed = block_size.saturating_add(AES_GCM_OVERHEAD);
                if framed <= MAX_CIPHERTEXT_BYTES {
                    vec![framed]
                } else {
                    Vec::new()
                }
            }
            Method::Rsa => {
                let rsa = self.rsa.as_ref().expect("RSA key parsed in new");
                let size = block_size.div_ceil(rsa.chunk) * rsa.modulus_bytes;
                if size <= MAX_BLOCK_BYTES {
                    vec![size]
                } else {
                    Vec::new()
                }
            }
            Method::Sm4 => {
                // PKCS#7 framing (Python / Android writers) first, then Go raw ECB.
                let mut sizes = Vec::with_capacity(2);
                let padded = (block_size / 16 + 1) * 16;
                if padded <= MAX_BLOCK_BYTES + SM4_PKCS7_OVERHEAD {
                    sizes.push(padded);
                }
                if block_size.is_multiple_of(16) {
                    sizes.push(block_size);
                }
                sizes
            }
        }
    }

    /// Decrypts one ciphertext block into exactly `block_size` plaintext bytes
    /// (the caller slices off the random tail by `data_size`). CPU-heavy: call it
    /// off the async runtime.
    pub fn decrypt(&self, ciphertext: &[u8], block_size: usize) -> Result<Vec<u8>> {
        let sizes = self.ciphertext_sizes(block_size);
        ensure!(
            sizes.contains(&ciphertext.len()),
            "Invalid .Aran ciphertext length {} (expected {sizes:?})",
            ciphertext.len()
        );
        let plaintext = match self.method {
            Method::Aes => {
                let key = repeat(&self.key, 32);
                let mut buffer = ciphertext.to_vec();
                cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, DEFAULT_KEY)
                    .expect("32-byte key and 16-byte IV")
                    .decrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut buffer)
                    .map_err(|_| {
                        anyhow!("Invalid .Aran AES ciphertext ({} bytes)", ciphertext.len())
                    })?;
                buffer
            }
            Method::AesGcm | Method::AesGcmDet => {
                ensure!(
                    ciphertext.len() > AES_GCM_OVERHEAD,
                    "Invalid .Aran AES-GCM ciphertext length {}",
                    ciphertext.len()
                );
                let info = if self.method == Method::AesGcmDet {
                    AES_GCM_DET_ENC_INFO
                } else {
                    AES_GCM_INFO
                };
                let k_enc = hkdf_block_key(&self.key, info)?;
                let aead = LessSafeKey::new(
                    UnboundKey::new(&AES_256_GCM, &k_enc)
                        .map_err(|_| anyhow!("AES-256-GCM key init failed"))?,
                );
                let nonce: [u8; AES_GCM_NONCE_SIZE] =
                    ciphertext[..AES_GCM_NONCE_SIZE].try_into().unwrap();
                let mut buf = ciphertext[AES_GCM_NONCE_SIZE..].to_vec();
                let plain = aead
                    .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
                    .map_err(|_| anyhow!("AES-GCM authentication failed"))?;
                plain.to_vec()
            }
            Method::Blowfish => {
                let length = if self.key.len() < 4 {
                    56
                } else {
                    self.key.len().min(56)
                };
                let engine: blowfish::Blowfish =
                    blowfish::Blowfish::new_from_slice(&repeat(&self.key, length))
                        .map_err(|_| anyhow!("Invalid .Aran Blowfish key ({length} bytes)"))?;
                ecb(&engine, ciphertext, 8)?
            }
            Method::Sm4 => {
                let engine = sm4::Sm4::new_from_slice(&repeat(&self.key, 16)).expect("16-byte key");
                let raw = ecb(&engine, ciphertext, 16)?;
                if ciphertext.len() == block_size {
                    raw
                } else {
                    let padding = *raw.last().context("Empty .Aran SM4 block")? as usize;
                    ensure!(
                        (1..=16).contains(&padding) && raw.len() - padding == block_size,
                        "Invalid .Aran SM4 PKCS#7 padding length {padding} (wrong key?)"
                    );
                    ensure!(
                        raw[block_size..].iter().all(|&b| b as usize == padding),
                        "Invalid .Aran SM4 PKCS#7 padding bytes (wrong key?)"
                    );
                    raw[..block_size].to_vec()
                }
            }
            Method::Rsa => {
                let rsa = self.rsa.as_ref().expect("RSA key parsed in new");
                let priv_key = rsa
                    .private
                    .as_ref()
                    .context(".Aran RSA decryption requires a private PKCS#1 PEM key")?;
                let mut output = Vec::with_capacity(block_size);
                for (index, chunk) in ciphertext.chunks(rsa.modulus_bytes).enumerate() {
                    let recovered = priv_key.decrypt(Pkcs1v15Encrypt, chunk).map_err(|_| {
                        anyhow!("Invalid .Aran RSA PKCS#1 v1.5 ciphertext in chunk {index} (wrong key?)")
                    })?;
                    let expected = rsa.chunk.min(block_size - output.len());
                    ensure!(
                        recovered.len() == expected,
                        "Invalid .Aran RSA plaintext chunk {index} length {} (expected {expected})",
                        recovered.len()
                    );
                    output.extend_from_slice(&recovered);
                }
                output
            }
            Method::None => ciphertext.to_vec(),
        };
        ensure!(
            plaintext.len() == block_size,
            "Invalid recovered .Aran plaintext length {} (expected {block_size})",
            plaintext.len()
        );
        Ok(plaintext)
    }

    /// Encrypts one plaintext chunk (1..=block_size bytes) into ciphertext per ARAN-FORMAT.md §4.
    pub fn encrypt(&self, data: &[u8], block_size: usize) -> Result<Vec<u8>> {
        ensure!(!data.is_empty(), "Cannot encrypt empty plaintext block");
        ensure!(
            data.len() <= block_size && block_size <= MAX_BLOCK_BYTES,
            "Invalid plaintext length {} for block_size {block_size}",
            data.len()
        );
        let mut padded = Vec::with_capacity(block_size);
        padded.extend_from_slice(data);
        if padded.len() < block_size {
            let pad_len = block_size - padded.len();
            let mut rnd = vec![0u8; pad_len];
            SystemRandom::new()
                .fill(&mut rnd)
                .map_err(|_| anyhow!("CSPRNG failed for block padding"))?;
            padded.extend_from_slice(&rnd);
        }

        match self.method {
            Method::Aes => {
                ensure!(block_size.is_multiple_of(16), "AES block_size must be a multiple of 16");
                let key = repeat(&self.key, 32);
                let mut buf = padded;
                cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, DEFAULT_KEY)
                    .expect("32-byte key and 16-byte IV")
                    .encrypt_padded_mut::<cipher::block_padding::NoPadding>(&mut buf, block_size)
                    .map_err(|_| anyhow!("AES-CBC encrypt failed"))?;
                Ok(buf)
            }
            Method::AesGcm | Method::AesGcmDet => {
                ensure!(
                    block_size.saturating_add(AES_GCM_OVERHEAD) <= MAX_CIPHERTEXT_BYTES,
                    "AES-GCM ciphertext exceeds 64 MiB + 28 B limit"
                );
                let deterministic = self.method == Method::AesGcmDet;
                let info = if deterministic { AES_GCM_DET_ENC_INFO } else { AES_GCM_INFO };
                let k_enc = hkdf_block_key(&self.key, info)?;
                let nonce: [u8; AES_GCM_NONCE_SIZE] = if deterministic {
                    let k_nonce = hkdf_block_key(&self.key, AES_GCM_DET_NONCE_INFO)?;
                    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &k_nonce), &padded);
                    tag.as_ref()[..AES_GCM_NONCE_SIZE].try_into().unwrap()
                } else {
                    let mut n = [0u8; AES_GCM_NONCE_SIZE];
                    SystemRandom::new()
                        .fill(&mut n)
                        .map_err(|_| anyhow!("CSPRNG failed for AES-GCM nonce"))?;
                    n
                };
                let aead = LessSafeKey::new(
                    UnboundKey::new(&AES_256_GCM, &k_enc)
                        .map_err(|_| anyhow!("AES-256-GCM key init failed"))?,
                );
                let mut sealed = padded;
                aead.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::empty(),
                    &mut sealed,
                )
                .map_err(|_| anyhow!("AES-GCM seal failed"))?;
                let mut out = Vec::with_capacity(AES_GCM_NONCE_SIZE + sealed.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&sealed);
                Ok(out)
            }
            Method::Blowfish => {
                ensure!(block_size.is_multiple_of(8), "BLOWFISH block_size must be a multiple of 8");
                let length = if self.key.len() < 4 { 56 } else { self.key.len().min(56) };
                let engine: blowfish::Blowfish =
                    blowfish::Blowfish::new_from_slice(&repeat(&self.key, length))
                        .map_err(|_| anyhow!("Invalid .Aran Blowfish key ({length} bytes)"))?;
                let mut out = padded;
                for chunk in out.as_chunks_mut::<8>().0 {
                    engine.encrypt_block(GenericArray::from_mut_slice(chunk));
                }
                Ok(out)
            }
            Method::Sm4 => {
                // Python/Android PKCS#7 ECB framing per ARAN-FORMAT.md §4.5
                let pad_len = 16 - (padded.len() % 16);
                ensure!(
                    padded.len().saturating_add(pad_len) <= MAX_BLOCK_BYTES + SM4_PKCS7_OVERHEAD,
                    "SM4 PKCS#7 ciphertext exceeds 64 MiB + 16 B limit"
                );
                let engine = sm4::Sm4::new_from_slice(&repeat(&self.key, 16)).expect("16-byte key");
                let mut out = padded;
                out.extend(std::iter::repeat_n(pad_len as u8, pad_len));
                for chunk in out.as_chunks_mut::<16>().0 {
                    engine.encrypt_block(GenericArray::from_mut_slice(chunk));
                }
                Ok(out)
            }
            Method::None => Ok(padded),
            Method::Rsa => {
                let rsa = self.rsa.as_ref().expect("RSA key parsed in new");
                let total = block_size.div_ceil(rsa.chunk) * rsa.modulus_bytes;
                ensure!(total <= MAX_BLOCK_BYTES, "RSA ciphertext exceeds 64 MiB limit");
                let mut rng = RingRng(SystemRandom::new());
                let mut out = Vec::with_capacity(total);
                for chunk in padded.chunks(rsa.chunk) {
                    let enc = rsa
                        .public
                        .encrypt(&mut rng, Pkcs1v15Encrypt, chunk)
                        .map_err(|e| anyhow!("RSA PKCS#1 v1.5 encrypt failed: {e}"))?;
                    out.extend_from_slice(&enc);
                }
                Ok(out)
            }
        }
    }
}

fn ecb<C: BlockDecrypt>(engine: &C, input: &[u8], block: usize) -> Result<Vec<u8>> {
    if !input.len().is_multiple_of(block) {
        bail!(
            "Invalid .Aran ECB ciphertext length {} (not a multiple of {block})",
            input.len()
        );
    }
    let mut output = input.to_vec();
    for chunk in output.chunks_exact_mut(block) {
        engine.decrypt_block(GenericArray::from_mut_slice(chunk));
    }
    Ok(output)
}

/// Uppercase SHA-1 hex, the block's content address (§3).
pub fn hash(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes_matches_the_fos_engine_vector() {
        // Metafile chrome-extension/lib/aes.test.mjs vector 2: default key and IV, three blocks.
        let ct = hex("042e92ba99e00f77f834ffea2aff555ecb9223fa38fc4c0ab0d31855ec9bc81a5195fdff72194c644e763de52b417bf6");
        let pt = Cipher::new(Method::Aes, b"")
            .unwrap()
            .decrypt(&ct, 48)
            .unwrap();
        assert_eq!(pt, (0u8..48).collect::<Vec<_>>());
    }

    /// Blocks written by the Python reference (SM4 PKCS#7) and the Go port (SM4 raw)
    /// decrypt to the original bytes under every method and both key shapes.
    #[test]
    fn decrypts_reference_blocks_from_python_and_go() {
        let mut checked = 0;
        for fixtures in [
            include_str!("testdata/python-main.json"),
            include_str!("testdata/go-caddy-aran.json"),
        ] {
            let fixtures: serde_json::Value = serde_json::from_str(fixtures).unwrap();
            for (name, fixture) in fixtures.as_object().unwrap() {
                let method = match fixture["method"].as_str().unwrap() {
                    "AES" => Method::Aes,
                    "BLOWFISH" => Method::Blowfish,
                    "SM4" => Method::Sm4,
                    "RSA" => Method::Rsa,
                    _ => Method::None,
                };
                let block_size = fixture["block_size"].as_u64().unwrap() as usize;
                let cipher =
                    Cipher::new(method, fixture["key"].as_str().unwrap().as_bytes()).unwrap();
                for block in fixture["blocks"].as_array().unwrap() {
                    let ciphertext = hex(block["ct"].as_str().unwrap());
                    assert_eq!(hash(&ciphertext), block["sha1"].as_str().unwrap(), "{name}");
                    let data = hex(block["data"].as_str().unwrap());
                    let plaintext = cipher.decrypt(&ciphertext, block_size).unwrap();
                    assert_eq!(&plaintext[..data.len()], &data[..], "{name}");
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 36);
    }

    /// Full blocks are deterministic, so both writers must agree byte for byte
    /// wherever they share a framing (all but SM4 and randomized RSA).
    #[test]
    fn python_and_go_full_blocks_agree_for_deterministic_methods() {
        let python: serde_json::Value =
            serde_json::from_str(include_str!("testdata/python-main.json")).unwrap();
        let go: serde_json::Value =
            serde_json::from_str(include_str!("testdata/go-caddy-aran.json")).unwrap();
        for name in [
            "AES-default",
            "AES-short",
            "BLOWFISH-default",
            "BLOWFISH-short",
            "NONE-default",
        ] {
            assert_eq!(
                python[name]["blocks"][0]["ct"], go[name]["blocks"][0]["ct"],
                "{name}"
            );
        }
    }

    #[test]
    fn key_derivation_repeats_and_truncates() {
        assert_eq!(
            repeat(b"Yes,We_Loving_U.", 32),
            b"Yes,We_Loving_U.Yes,We_Loving_U.".to_vec()
        );
        assert_eq!(repeat(b"abc", 5), b"abcab".to_vec());
        assert_eq!(repeat(&[7; 40], 32).len(), 32);
    }

    #[test]
    fn sm4_offers_pkcs7_then_raw_framing_and_rsa_sizes_follow_the_modulus() {
        let sm4 = Cipher::new(Method::Sm4, b"").unwrap();
        assert_eq!(sm4.ciphertext_sizes(32), vec![48, 32]);
        assert_eq!(sm4.ciphertext_sizes(30), vec![32]);
        let rsa = Cipher::new(Method::Rsa, b"").unwrap();
        // 512-bit sample key: 64-byte chunks carrying 53 plaintext bytes.
        assert_eq!(rsa.ciphertext_sizes(106), vec![128]);
        assert_eq!(rsa.ciphertext_sizes(107), vec![192]);
    }

    #[test]
    fn rejects_wrong_lengths_and_bad_padding() {
        let aes = Cipher::new(Method::Aes, b"").unwrap();
        assert!(aes.decrypt(&[0; 32], 48).is_err());
        let sm4 = Cipher::new(Method::Sm4, b"").unwrap();
        // 48 bytes of zeros decrypt to garbage whose last byte is not valid PKCS#7 for B=32.
        assert!(sm4.decrypt(&[0; 48], 32).is_err());
        assert!(Cipher::new(Method::Rsa, b"not a pem").is_err());
    }

    #[test]
    fn none_passes_through_and_hash_is_uppercase_sha1() {
        let plain = Cipher::new(Method::None, b"")
            .unwrap()
            .decrypt(b"abcd", 4)
            .unwrap();
        assert_eq!(plain, b"abcd");
        assert_eq!(hash(b"abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
    }

    #[test]
    fn max_block_size_aead_and_per_cipher_ciphertext_bounds() {
        for method in [Method::AesGcm, Method::AesGcmDet] {
            let c = Cipher::new(method, b"max-64mib-key").unwrap();
            assert_eq!(
                c.ciphertext_sizes(MAX_BLOCK_BYTES),
                vec![MAX_BLOCK_BYTES + AES_GCM_OVERHEAD]
            );
            let ct = c.encrypt(b"X", MAX_BLOCK_BYTES).unwrap();
            assert_eq!(ct.len(), MAX_BLOCK_BYTES + AES_GCM_OVERHEAD);
            let pt = c.decrypt(&ct, MAX_BLOCK_BYTES).unwrap();
            assert_eq!(pt.len(), MAX_BLOCK_BYTES);
            assert_eq!(pt[0], b'X');
        }
        // AES/BLOWFISH/NONE never get +28 overhead
        assert_eq!(
            Cipher::new(Method::Aes, b"k").unwrap().ciphertext_sizes(MAX_BLOCK_BYTES),
            vec![MAX_BLOCK_BYTES]
        );
        // SM4 PKCS#7 at 64 MiB is 64 MiB + 16 (not +28); raw ECB is 64 MiB
        assert_eq!(
            Cipher::new(Method::Sm4, b"k").unwrap().ciphertext_sizes(MAX_BLOCK_BYTES),
            vec![MAX_BLOCK_BYTES + 16, MAX_BLOCK_BYTES]
        );
        // RSA at 64 MiB expands beyond 64 MiB and must be rejected before encryption
        let rsa = Cipher::new(Method::Rsa, b"").unwrap();
        assert!(rsa.ciphertext_sizes(MAX_BLOCK_BYTES).is_empty());
        assert!(rsa.encrypt(b"X", MAX_BLOCK_BYTES).is_err());
    }
}
