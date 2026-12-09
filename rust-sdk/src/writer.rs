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

/// Content-addressed `(hash, ciphertext)` block pairs returned by [`encrypt_bytes`].
pub type EncryptedBlocks = Vec<(String, Vec<u8>)>;

/// Encrypts an in-memory byte slice into content-addressed ciphertext blocks and a [`Manifest`].
pub fn encrypt_bytes(data: &[u8], opts: &WriteOptions) -> Result<(Manifest, EncryptedBlocks)> {
    let (block_size, key) = validate_write_options(opts)?;
    let cipher = Cipher::new(opts.method, &key)?;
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
    let rename_res = match fs::rename(&tmp_path, dest) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(_) if dest.exists() => {
            let _ = fs::remove_file(dest);
            fs::rename(&tmp_path, dest)
        }
        Err(err) => Err(err),
    };
    if let Err(err) = rename_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("publish {}", dest.display()));
    }
    Ok(())
}
