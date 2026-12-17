//! High-level `.Aran` block encryption & manifest writer (ARAN-FORMAT.md §5.1).

use crate::{
    cipher::{hash as block_hash, Cipher},
    keywrap::{wrap_key, wrap_key_mlkem},
    manifest::{Entry, Manifest, Method, DEFAULT_BLOCK_SIZE, DEFAULT_KEY, MAX_BLOCK_BYTES, MAX_ENTRIES},
    mlkem::MlKemAlgorithm,
};
use anyhow::{bail, ensure, Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Options controlling `.Aran` encryption & manifest generation.
#[derive(Clone)]
pub struct WriteOptions {
    pub method: Method,
    pub block_size: usize,
    pub key: Option<Vec<u8>>,
    pub embed_plain_key: bool,
    pub wrap_password: Option<Vec<u8>>,
    pub wrap_kem_public_key: Option<Vec<u8>>,
    pub wrap_kem: MlKemAlgorithm,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            method: Method::AesGcmDet,
            block_size: DEFAULT_BLOCK_SIZE,
            key: None,
            embed_plain_key: false,
            wrap_password: None,
            wrap_kem_public_key: None,
            wrap_kem: MlKemAlgorithm::MlKem768,
        }
    }
}

fn validate_write_options(opts: &WriteOptions) -> Result<(usize, Vec<u8>)> {
    let block_size = if opts.block_size == 0 {
        DEFAULT_BLOCK_SIZE
    } else {
        opts.block_size
    };
    ensure!(
        (1..=MAX_BLOCK_BYTES).contains(&block_size),
        "Invalid block_size {block_size}: must be 1..={MAX_BLOCK_BYTES}"
    );
    let modes = usize::from(opts.wrap_kem_public_key.as_ref().is_some_and(|k| !k.is_empty()))
        + usize::from(opts.wrap_password.as_ref().is_some_and(|p| !p.is_empty()))
        + usize::from(opts.embed_plain_key);
    ensure!(
        modes <= 1,
        "embed_plain_key, wrap_password, and wrap_kem_public_key are mutually exclusive"
    );

    let key = match opts.key.as_deref().filter(|k| !k.is_empty()) {
        Some(k) => k.to_vec(),
        None => {
            if opts.wrap_password.as_ref().is_some_and(|p| !p.is_empty())
                || opts.wrap_kem_public_key.as_ref().is_some_and(|k| !k.is_empty())
            {
                if opts.method == Method::Rsa {
                    bail!("Explicit RSA private key is required when wrapping RSA manifests");
                }
                let mut rnd = vec![0u8; 32];
                SystemRandom::new()
                    .fill(&mut rnd)
                    .map_err(|_| anyhow::anyhow!("CSPRNG failed generating random block key"))?;
                rnd
            } else {
                DEFAULT_KEY.to_vec()
            }
        }
    };
    Ok((block_size, key))
}

fn build_manifest(
    entries: Vec<Entry>,
    block_size: usize,
    size: u64,
    key: &[u8],
    opts: &WriteOptions,
) -> Result<Manifest> {
    let mut manifest_key = None;
    let mut key_wrap = None;
    if let Some(ek) = opts.wrap_kem_public_key.as_deref().filter(|k| !k.is_empty()) {
        key_wrap = Some(wrap_key_mlkem(key, ek, opts.wrap_kem)?);
    } else if let Some(pw) = opts.wrap_password.as_deref().filter(|p| !p.is_empty()) {
        key_wrap = Some(wrap_key(key, pw)?);
    } else if opts.embed_plain_key {
        let _ = std::str::from_utf8(key).context("embed_plain_key requires a UTF-8 block key")?;
        manifest_key = Some(key.to_vec());
    }
    Ok(Manifest {
        entries,
        block_size,
        size,
        method: opts.method,
        key: manifest_key,
        key_wrap,
    })
}

fn validate_rsa_embedding(cipher: &Cipher, key: &[u8], opts: &WriteOptions) -> Result<()> {
    let wrapping = opts.wrap_password.as_ref().is_some_and(|p| !p.is_empty())
        || opts.wrap_kem_public_key.as_ref().is_some_and(|k| !k.is_empty());
    if opts.method == Method::Rsa && (wrapping || (opts.embed_plain_key && key != DEFAULT_KEY)) {
        ensure!(
            cipher.has_rsa_private_key(),
            "Wrapping or embedding an RSA manifest requires an RSA private key PEM"
        );
    }
    Ok(())
}

/// Content-addressed `(hash, ciphertext)` block pairs returned by [`encrypt_bytes`].
pub type EncryptedBlocks = Vec<(String, Vec<u8>)>;

/// Encrypts an in-memory byte slice into content-addressed ciphertext blocks and a [`Manifest`].
pub fn encrypt_bytes(data: &[u8], opts: &WriteOptions) -> Result<(Manifest, EncryptedBlocks)> {
    let (block_size, key) = validate_write_options(opts)?;
    let cipher = Cipher::new(opts.method, &key)?;
    validate_rsa_embedding(&cipher, &key, opts)?;
    let mut entries = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut blocks: EncryptedBlocks = Vec::new();

    if data.is_empty() {
        let mut zero_pad = [0u8; 1];
        SystemRandom::new()
            .fill(&mut zero_pad)
            .map_err(|_| anyhow::anyhow!("CSPRNG failed for zero-byte sentinel"))?;
        let ct = cipher.encrypt(&zero_pad, block_size)?;
        let hash = block_hash(&ct);
        blocks.push((hash.clone(), ct));
        entries.push(Entry { hash, data_size: 0, offset: 0 });
    } else {
        for chunk in data.chunks(block_size) {
            ensure!(
                entries.len() < MAX_ENTRIES,
                "Block count exceeds maximum ({MAX_ENTRIES})"
            );
            let ct = cipher.encrypt(chunk, block_size)?;
            let hash = block_hash(&ct);
            if !seen.contains_key(&hash) {
                seen.insert(hash.clone(), blocks.len());
                blocks.push((hash.clone(), ct));
            }
            entries.push(Entry {
                hash,
                data_size: chunk.len(),
                offset: 0,
            });
        }
    }

    let manifest = build_manifest(entries, block_size, data.len() as u64, &key, opts)?;
    Ok((manifest, blocks))
}

/// Streams `input` into encrypted blocks inside `pool_dir` (idempotent atomic writes) and atomically writes `manifest_path`.
pub fn write_file(
    mut input: impl Read,
    pool_dir: &Path,
    manifest_path: &Path,
    opts: &WriteOptions,
) -> Result<Manifest> {
    let (block_size, key) = validate_write_options(opts)?;
    let cipher = Cipher::new(opts.method, &key)?;
    validate_rsa_embedding(&cipher, &key, opts)?;
    fs::create_dir_all(pool_dir)
        .with_context(|| format!("create block pool directory {}", pool_dir.display()))?;
    if let Some(parent) = manifest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("create manifest parent {}", parent.display()))?;
    }

    let mut buf = vec![0u8; block_size];
    let mut entries = Vec::new();
    let mut total_size: u64 = 0;

    loop {
        let mut filled = 0;
        let mut hit_eof = false;
        while filled < block_size {
            match input.read(&mut buf[filled..]) {
                Ok(0) => {
                    hit_eof = true;
                    break;
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("read input stream"),
            }
        }
        if filled == 0 {
            break;
        }
        ensure!(
            entries.len() < MAX_ENTRIES,
            "Block count exceeds maximum ({MAX_ENTRIES})"
        );
        let ct = cipher.encrypt(&buf[..filled], block_size)?;
        let hash = block_hash(&ct);
        write_block_idempotent(pool_dir, &hash, &ct)?;
        entries.push(Entry {
            hash,
            data_size: filled,
            offset: 0,
        });
        total_size += filled as u64;
        if hit_eof {
            break;
        }
    }

    if entries.is_empty() {
        let mut zero_pad = [0u8; 1];
        SystemRandom::new()
            .fill(&mut zero_pad)
            .map_err(|_| anyhow::anyhow!("CSPRNG failed for zero-byte sentinel"))?;
        let ct = cipher.encrypt(&zero_pad, block_size)?;
        let hash = block_hash(&ct);
        write_block_idempotent(pool_dir, &hash, &ct)?;
        entries.push(Entry { hash, data_size: 0, offset: 0 });
        total_size = 0;
    }

    let manifest = build_manifest(entries, block_size, total_size, &key, opts)?;
    let json = manifest.to_json()?;
    atomic_write(manifest_path, &json)?;
    Ok(manifest)
}

fn write_block_idempotent(pool_dir: &Path, hash: &str, ct: &[u8]) -> Result<()> {
    let dest = pool_dir.join(hash);
    if let Ok(existing) = fs::read(&dest) {
        if existing.len() == ct.len() && block_hash(&existing) == hash {
            return Ok(());
        }
    }
    atomic_write(&dest, ct)
}

#[cfg(windows)]
fn replace_file_atomic(tmp_path: &Path, dest: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    extern "system" {
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
    }
    let src: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst: Vec<u16> = dest.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `src` and `dst` are valid NUL-terminated UTF-16 strings that stay alive for the call.
    let ok = unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(windows))]
fn replace_file_atomic(tmp_path: &Path, dest: &Path) -> std::io::Result<()> {
    fs::rename(tmp_path, dest)
}

fn atomic_write(dest: &Path, data: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut nonce = [0u8; 8];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed for temp filename"))?;
    let hex_suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_name = format!(
        ".{}.{hex_suffix}.tmp",
        dest.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("aran")
    );
    let tmp_path: PathBuf = parent.join(tmp_name);
    let write_res = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("create temp file {}", tmp_path.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    let rename_res = replace_file_atomic(&tmp_path, dest);
    if let Err(err) = rename_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("publish {}", dest.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_first_publish_overwrite_and_failure_preserves_existing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("manifest.Aran");

        // 1. First publish
        atomic_write(&target, b"version-1").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"version-1");

        // 2. Overwrite existing target
        atomic_write(&target, b"version-2").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"version-2");

        // 3. Replacement failure when target is a directory must preserve it and clean up tmp
        let dir_target = dir.path().join("as-dir.Aran");
        fs::create_dir(&dir_target).unwrap();
        assert!(atomic_write(&dir_target, b"nope").is_err());
        assert!(dir_target.is_dir());

        // 4. Windows: occupied/locked target AND read-only target must fail WITHOUT deleting or modifying target.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let locked = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&target)
                .unwrap();
            let res = atomic_write(&target, b"version-3-must-fail");
            drop(locked);
            assert!(res.is_err(), "expected replace of exclusively locked target to fail");
            assert!(target.exists(), "existing target must NOT be deleted on failed replace!");
            assert_eq!(fs::read(&target).unwrap(), b"version-2");

            // Read-only target also fails replace without losing previous bytes
            let mut perms = fs::metadata(&target).unwrap().permissions();
            perms.set_readonly(true);
            fs::set_permissions(&target, perms).unwrap();
            let ro_res = atomic_write(&target, b"version-4-must-fail");
            let mut rw_perms = fs::metadata(&target).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            rw_perms.set_readonly(false);
            fs::set_permissions(&target, rw_perms).unwrap();
            assert!(ro_res.is_err(), "expected replace of read-only target to fail");
            assert_eq!(fs::read(&target).unwrap(), b"version-2");
        }

        // No leftover .tmp files
        let tmps: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(tmps.is_empty(), "leftover tmp files: {tmps:?}");
    }

    #[test]
    fn rsa_wrap_rejects_public_only_pem_and_accepts_private_pem() {
        use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey, LineEnding};
        use rsa::rand_core::{CryptoRng, RngCore};
        use rsa::RsaPrivateKey;
        struct RingTestRng(SystemRandom);
        impl RngCore for RingTestRng {
            fn next_u32(&mut self) -> u32 {
                let mut b = [0u8; 4];
                self.fill_bytes(&mut b);
                u32::from_le_bytes(b)
            }
            fn next_u64(&mut self) -> u64 {
                let mut b = [0u8; 8];
                self.fill_bytes(&mut b);
                u64::from_le_bytes(b)
            }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                self.0.fill(dest).unwrap();
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rsa::rand_core::Error> {
                self.0.fill(dest).map_err(|_| std::num::NonZeroU32::new(1).unwrap().into())
            }
        }
        impl CryptoRng for RingTestRng {}

        let mut rng = RingTestRng(SystemRandom::new());
        let priv_key = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let pub_pem = priv_key.to_public_key().to_pkcs1_pem(LineEnding::LF).unwrap();
        let priv_pem = priv_key.to_pkcs1_pem(LineEnding::LF).unwrap();

        let bad_opts = WriteOptions {
            method: Method::Rsa,
            block_size: 16,
            key: Some(pub_pem.as_bytes().to_vec()),
            wrap_password: Some(b"pw".to_vec()),
            ..Default::default()
        };
        assert!(encrypt_bytes(b"secret", &bad_opts).is_err());

        let good_opts = WriteOptions {
            method: Method::Rsa,
            block_size: 16,
            key: Some(priv_pem.as_bytes().to_vec()),
            wrap_password: Some(b"pw".to_vec()),
            ..Default::default()
        };
        let (manifest, blocks) = encrypt_bytes(b"secret", &good_opts).unwrap();
        let resolved = manifest.resolve_key(None, Some(b"pw")).unwrap();
        let dec = Cipher::new(Method::Rsa, &resolved).unwrap();
        let pt = dec.decrypt(&blocks[0].1, 16).unwrap();
        assert_eq!(&pt[..6], b"secret");
    }
}
