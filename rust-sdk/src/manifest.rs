//! `.Aran` manifest parsing (Metafile ARAN-FORMAT.md §2), with the Android SDK's limits.
use crate::keywrap::{self, KeyWrap};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::Value;

pub const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BLOCK_BYTES: usize = 64 * 1024 * 1024;
pub const AES_GCM_OVERHEAD: usize = 28;
pub const SM4_PKCS7_OVERHEAD: usize = 16;
pub const MAX_CIPHERTEXT_BYTES: usize = MAX_BLOCK_BYTES + AES_GCM_OVERHEAD;
pub const MAX_ENTRIES: usize = 200_000;
pub const MAX_KEY_BYTES: usize = 4096;
pub const DEFAULT_BLOCK_SIZE: usize = 4_194_304;
/// Built-in test key and, for AES, the fixed IV of every block (§4.2, §4.3).
pub const DEFAULT_KEY: &[u8; 16] = b"Yes,We_Loving_U.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Aes,
    AesGcm,
    AesGcmDet,
    Blowfish,
    Sm4,
    Rsa,
    None,
}

impl Method {
    fn parse(name: &str) -> Result<Self> {
        // Method names are matched exactly, like the reference readers.
        Ok(match name {
            "AES" => Self::Aes,
            "AES-GCM" => Self::AesGcm,
            "AES-GCM-DET" => Self::AesGcmDet,
            "BLOWFISH" => Self::Blowfish,
            "SM4" => Self::Sm4,
            "RSA" => Self::Rsa,
            "NONE" => Self::None,
            _ => bail!("Unsupported .Aran cipher {}", shown(name)),
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes => "AES",
            Self::AesGcm => "AES-GCM",
            Self::AesGcmDet => "AES-GCM-DET",
            Self::Blowfish => "BLOWFISH",
            Self::Sm4 => "SM4",
            Self::Rsa => "RSA",
            Self::None => "NONE",
        }
    }

    fn alignment(self) -> usize {
        match self {
            Self::Aes => 16,
            Self::Blowfish => 8,
            Self::AesGcm | Self::AesGcmDet | Self::Sm4 | Self::Rsa | Self::None => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Uppercase SHA-1 hex of the ciphertext block.
    pub hash: String,
    /// Real plaintext bytes in this block, before padding.
    pub data_size: usize,
    /// 0-based byte offset inside the decrypted block frame.
    pub offset: usize,
}

/// Precomputed O(1)/O(log N) layout index for a [`Manifest`]'s entries.
///
/// Constructed from an immutable snapshot of a [`Manifest`] (such as inside
/// [`crate::Session`]) so callers that mutate public `Manifest::entries`
/// directly can never observe stale cached offsets.
#[derive(Debug, Clone)]
pub struct Layout {
    block_size: usize,
    size: u64,
    len: usize,
    uniform: bool,
    last_data_size: usize,
    /// Prefix sums (`len + 1` elements) for non-uniform/packed manifests; empty when uniform.
    starts: Vec<u64>,
}

impl Layout {
    pub fn from_manifest(manifest: &Manifest) -> Self {
        let len = manifest.entries.len();
        let block_size = manifest.block_size.max(1);
        let uniform = manifest
            .entries
            .iter()
            .take(len.saturating_sub(1))
            .all(|e| e.data_size == block_size);
        let last_data_size = manifest.entries.last().map_or(0, |e| e.data_size);
        let starts = if uniform {
            Vec::new()
        } else {
            let mut s = Vec::with_capacity(len + 1);
            let mut acc = 0u64;
            s.push(0);
            for e in &manifest.entries {
                acc = acc.saturating_add(e.data_size as u64);
                s.push(acc);
            }
            s
        };
        Self {
            block_size,
            size: manifest.size,
            len,
            uniform,
            last_data_size,
            starts,
        }
    }

    pub fn is_uniform(&self) -> bool {
        self.uniform
    }

    /// Plaintext byte start position covered by entry `index` in O(1).
    pub fn block_start(&self, index: usize) -> u64 {
        if index == 0 || self.len == 0 {
            return 0;
        }
        if self.uniform {
            if index < self.len {
                (index as u64).saturating_mul(self.block_size as u64)
            } else {
                ((self.len - 1) as u64)
                    .saturating_mul(self.block_size as u64)
                    .saturating_add(self.last_data_size as u64)
            }
        } else {
            self.starts[index.min(self.len)]
        }
    }

    /// Plaintext bytes that block `index` contributes, after the `size` cut, in O(1).
    pub fn block_len(&self, index: usize) -> usize {
        if index >= self.len {
            return 0;
        }
        let start = self.block_start(index);
        let data_size = if self.uniform {
            if index + 1 == self.len {
                self.last_data_size
            } else {
                self.block_size
            }
        } else {
            (self.starts[index + 1] - self.starts[index]) as usize
        };
        let end = (start + data_size as u64).min(self.size);
        end.saturating_sub(start) as usize
    }

    /// Index of the block holding plaintext `offset` (< size): O(1) uniform, O(log N) packed.
    pub fn block_of(&self, offset: u64) -> usize {
        if self.len == 0 {
            return 0;
        }
        if self.uniform {
            return ((offset / self.block_size as u64) as usize).min(self.len - 1);
        }
        self.starts[..self.len]
            .partition_point(|&s| s <= offset)
            .saturating_sub(1)
    }
}

impl Manifest {
    /// Builds a precomputed [`Layout`] for fast O(1)/O(log N) indexing.
    pub fn layout(&self) -> Layout {
        Layout::from_manifest(self)
    }
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub entries: Vec<Entry>,
    pub block_size: usize,
    /// Plaintext length; may be shorter than the sum of `data_size`.
    pub size: u64,
    pub method: Method,
    pub key: Option<Vec<u8>>,
    pub key_wrap: Option<KeyWrap>,
}

/// Manifest text quoted for an error message, cut to a readable length.
fn shown(text: &str) -> String {
    const LIMIT: usize = 64;
    if text.chars().count() <= LIMIT {
        format!("{text:?}")
    } else {
        let head: String = text.chars().take(LIMIT).collect();
        format!("{head:?}...")
    }
}

pub fn normalized_hash(hash: &str) -> Result<String> {
    ensure!(
        hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid .Aran block hash {} (expected 40 hex digits)",
        shown(hash)
    );
    Ok(hash.to_ascii_uppercase())
}

fn integer(root: &serde_json::Map<String, Value>, name: &str) -> Result<Option<u64>> {
    match root.get(name) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).with_context(|| {
            format!(
                "Invalid .Aran {name}: expected a non-negative integer, got {}",
                shown(&value.to_string())
            )
        }),
    }
}

impl Manifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_MANIFEST_BYTES,
            ".Aran manifest exceeds 16 MiB ({} bytes)",
            bytes.len()
        );
        // serde's message carries the line and column; keep it in the top-level text.
        let root: Value = serde_json::from_slice(bytes)
            .map_err(|error| anyhow!("Invalid .Aran manifest JSON: {error}"))?;
        let root = root
            .as_object()
            .context(".Aran manifest is not an object")?;
        let method = match root.get("method") {
            None => Method::Aes,
            Some(Value::String(name)) => Method::parse(name)?,
            Some(other) => bail!(
                "Invalid .Aran method: expected a string, got {}",
                shown(&other.to_string())
            ),
        };
        let block_size = integer(root, "block_size")?.unwrap_or(DEFAULT_BLOCK_SIZE as u64);
        ensure!(
            (1..=MAX_BLOCK_BYTES as u64).contains(&block_size),
            "Invalid .Aran block_size {block_size}: must be 1..={MAX_BLOCK_BYTES}"
        );
        let block_size = block_size as usize;
        ensure!(
            block_size.is_multiple_of(method.alignment()),
            "Invalid .Aran block_size {block_size} for {method:?}: must be a multiple of {}",
            method.alignment()
        );
        let records = root
            .get("block_list")
            .and_then(Value::as_array)
            .context("Missing .Aran block_list")?;
        ensure!(
            !records.is_empty() && records.len() <= MAX_ENTRIES,
            "Empty or excessive .Aran block_list ({} records, limit {MAX_ENTRIES})",
            records.len()
        );
        let mut entries = Vec::with_capacity(records.len());
        for (index, record) in records.iter().enumerate() {
            let record = record.as_str().with_context(|| {
                format!(
                    "Invalid .Aran block record {index}: expected a string, got {}",
                    shown(&record.to_string())
                )
            })?;
            let (hash, size_spec) = record.split_once(',').with_context(|| {
                format!(
                    "Invalid .Aran block record {index}: {} (expected HASH,SIZE[@OFFSET])",
                    shown(record)
                )
            })?;
            let (size_str, offset) = match size_spec.split_once('@') {
                Some((s, off_str)) => {
                    ensure!(
                        !off_str.is_empty() && off_str.bytes().all(|b| b.is_ascii_digit()),
                        "Invalid .Aran offset {} in block record {index}",
                        shown(off_str)
                    );
                    let off: usize = off_str.parse().map_err(|error| {
                        anyhow!(
                            "Invalid .Aran offset {} in block record {index}: {error}",
                            shown(off_str)
                        )
                    })?;
                    (s, off)
                }
                None => (size_spec, 0),
            };
            ensure!(
                !size_str.is_empty() && size_str.bytes().all(|b| b.is_ascii_digit()),
                "Invalid .Aran data_size {} in block record {index}",
                shown(size_str)
            );
            let data_size: usize = size_str.parse().map_err(|error| {
                anyhow!(
                    "Invalid .Aran data_size {} in block record {index}: {error}",
                    shown(size_str)
                )
            })?;
            let min_data_size = if records.len() == 1 { 0 } else { 1 };
            ensure!(
                offset <= block_size && data_size >= min_data_size && data_size <= block_size - offset,
                "Invalid .Aran extent {data_size}@{offset} in block record {index} for block_size {block_size}"
            );
            ensure!(
                !(data_size == 0 && offset != 0),
                "Invalid zero-data .Aran entry with non-zero offset {offset} in block record {index}"
            );
            ensure!(
                index + 1 == records.len() || data_size == block_size || offset > 0,
                "Short middle .Aran block {index}: data_size {data_size} < block_size {block_size}"
            );
            entries.push(Entry {
                hash: normalized_hash(hash)
                    .map_err(|error| anyhow!("Block record {index}: {error}"))?,
                data_size,
                offset,
            });
        }
        let available: u64 = entries.iter().map(|e| e.data_size as u64).sum();
        let size = integer(root, "size")?.unwrap_or(available);
        ensure!(
            size <= available,
            ".Aran size {size} exceeds available plaintext ({available} bytes)"
        );
        ensure!(
            !(root.contains_key("key") && root.contains_key("key_wrap")),
            ".Aran key and key_wrap are mutually exclusive"
        );
        let key = match root.get("key") {
            None => None,
            Some(Value::String(key)) => {
                ensure!(
                    key.len() <= MAX_KEY_BYTES,
                    ".Aran key exceeds {MAX_KEY_BYTES} bytes ({} bytes)",
                    key.len()
                );
                Some(key.as_bytes().to_vec())
            }
            Some(_) => bail!("Invalid .Aran key: expected a string"),
        };
        let key_wrap = match root.get("key_wrap") {
            None => None,
            Some(v @ Value::Object(_)) => {
                let kw: KeyWrap = serde_json::from_value(v.clone())
                    .map_err(|e| anyhow!("Invalid .Aran key_wrap: {e}"))?;
                Some(kw)
            }
            Some(_) => bail!("Invalid .Aran key_wrap: expected an object"),
        };
        Ok(Self {
            entries,
            block_size,
            size,
            method,
            key,
            key_wrap,
        })
    }

    /// Resolves the effective block key per ARAN-FORMAT.md §2.5 precedence:
    /// explicit key > manifest.key > manifest.key_wrap (unwrapped with secret) > default key.
    pub fn resolve_key(
        &self,
        explicit_key: Option<&[u8]>,
        secret: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        if let Some(k) = explicit_key.filter(|k| !k.is_empty()) {
            return Ok(k.to_vec());
        }
        if let Some(key) = &self.key {
            return Ok(key.clone());
        }
        if let Some(kw) = &self.key_wrap {
            let sec = secret.filter(|s| !s.is_empty()).ok_or_else(|| {
                if let Some(kem) = kw.kem.as_deref().filter(|s| !s.is_empty()) {
                    anyhow!("This .Aran file needs an ML-KEM ({kem}) decapsulation seed (password/key_wrap)")
                } else {
                    anyhow!("This .Aran file needs a password (key_wrap)")
                }
            })?;
            return keywrap::unwrap_key(kw, sec);
        }
        Ok(DEFAULT_KEY.to_vec())
    }

    /// Effective block key (§2.5) without an external key/password.
    pub fn block_key(&self) -> Result<Vec<u8>> {
        self.resolve_key(None, None)
    }

    /// Serializes this manifest to canonical `.Aran` JSON bytes.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        ensure!(!self.entries.is_empty(), "Cannot serialize empty .Aran block_list");
        ensure!(
            !(self.key.is_some() && self.key_wrap.is_some()),
            ".Aran key and key_wrap are mutually exclusive"
        );
        let min_data_size = if self.entries.len() == 1 { 0 } else { 1 };
        let block_list: Vec<String> = self
            .entries
            .iter()
            .enumerate()
            .map(|(index, e)| {
                let h = normalized_hash(&e.hash)?;
                ensure!(
                    e.offset <= self.block_size
                        && e.data_size >= min_data_size
                        && e.data_size <= self.block_size - e.offset,
                    "Cannot serialize invalid extent {}@{} in entry {index}",
                    e.data_size,
                    e.offset
                );
                ensure!(
                    !(e.data_size == 0 && e.offset != 0),
                    "Cannot serialize zero-data entry with non-zero offset {}",
                    e.offset
                );
                ensure!(
                    index + 1 == self.entries.len()
                        || e.data_size == self.block_size
                        || e.offset > 0,
                    "Cannot serialize short interior entry {index} without @offset"
                );
                if e.offset > 0 {
                    Ok(format!("{h},{}@{}", e.data_size, e.offset))
                } else {
                    Ok(format!("{h},{}", e.data_size))
                }
            })
            .collect::<Result<_>>()?;
        let mut obj = serde_json::Map::new();
        obj.insert("block_list".into(), Value::Array(block_list.into_iter().map(Value::String).collect()));
        obj.insert("block_size".into(), Value::from(self.block_size as u64));
        obj.insert("method".into(), Value::String(self.method.as_str().into()));
        obj.insert("size".into(), Value::from(self.size));
        if let Some(k) = &self.key {
            let s = std::str::from_utf8(k).context("Embedded manifest key must be UTF-8")?;
            obj.insert("key".into(), Value::String(s.to_owned()));
        }
        if let Some(kw) = &self.key_wrap {
            obj.insert("key_wrap".into(), serde_json::to_value(kw)?);
        }
        Ok(serde_json::to_vec(&Value::Object(obj))?)
    }

    fn is_uniform(&self) -> bool {
        self.entries
            .iter()
            .take(self.entries.len().saturating_sub(1))
            .all(|e| e.data_size == self.block_size)
    }

    /// Plaintext byte start position covered by entry `index`.
    pub fn block_start(&self, index: usize) -> u64 {
        if index == 0 {
            return 0;
        }
        if self.is_uniform() {
            return index as u64 * self.block_size as u64;
        }
        self.entries
            .iter()
            .take(index)
            .map(|e| e.data_size as u64)
            .sum()
    }

    /// Plaintext bytes that block `index` contributes, after the `size` cut.
    pub fn block_len(&self, index: usize) -> usize {
        let start = self.block_start(index);
        let end = (start + self.entries[index].data_size as u64).min(self.size);
        end.saturating_sub(start) as usize
    }

    /// Index of the block that holds plaintext offset `offset` (< size).
    pub fn block_of(&self, offset: u64) -> usize {
        if self.is_uniform() {
            return (offset / self.block_size as u64) as usize;
        }
        let mut acc: u64 = 0;
        for (i, e) in self.entries.iter().enumerate() {
            let end = acc + e.data_size as u64;
            if offset < end || i + 1 == self.entries.len() {
                return i;
            }
            acc = end;
        }
        self.entries.len().saturating_sub(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "5da29ecb0f0f1e2a3b4c5d6e7f8091a2b3c4d5e6";
    const H2: &str = "FD5A3A1C0011223344556677889900AABBCCDDEE";

    #[test]
    fn parses_spec_example_with_defaults_and_uppercases_hashes() {
        let json = format!(r#"{{"block_list":["{H1},16","{H2},5"],"block_size":16,"size":21}}"#);
        let manifest = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(manifest.method, Method::Aes);
        assert_eq!(manifest.entries[0].hash, H1.to_ascii_uppercase());
        assert_eq!(manifest.entries[0].offset, 0);
        assert_eq!(manifest.block_len(0), 16);
        assert_eq!(manifest.block_len(1), 5);
        assert_eq!(manifest.block_key().unwrap(), DEFAULT_KEY.to_vec());
        assert_eq!(manifest.block_of(16), 1);
        let layout = manifest.layout();
        assert!(layout.is_uniform());
        assert_eq!(layout.block_start(0), 0);
        assert_eq!(layout.block_start(1), 16);
        assert_eq!(layout.block_len(0), 16);
        assert_eq!(layout.block_len(1), 5);
        assert_eq!(layout.block_of(16), 1);
    }

    #[test]
    fn mutated_public_entries_do_not_desync_manifest_methods() {
        let json = format!(r#"{{"block_list":["{H1},16","{H2},16"],"block_size":16,"size":32}}"#);
        let mut m = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(m.block_start(1), 16);
        m.entries[0].data_size = 10;
        m.entries[0].offset = 6;
        m.size = 26;
        assert_eq!(m.block_start(1), 10);
        assert_eq!(m.block_of(10), 1);
        let layout = m.layout();
        assert!(!layout.is_uniform());
        assert_eq!(layout.block_start(1), 10);
        assert_eq!(layout.block_of(10), 1);
        assert_eq!(layout.block_len(1), 16);
    }

    #[test]
    fn parses_and_roundtrips_packed_offset_extents() {
        let json = format!(r#"{{"block_list":["{H1},10@6","{H2},4"],"block_size":16,"size":14}}"#);
        let manifest = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(manifest.entries[0].offset, 6);
        assert_eq!(manifest.entries[0].data_size, 10);
        assert_eq!(manifest.entries[1].offset, 0);
        assert_eq!(manifest.block_start(0), 0);
        assert_eq!(manifest.block_start(1), 10);
        assert_eq!(manifest.block_of(9), 0);
        assert_eq!(manifest.block_of(10), 1);
        assert_eq!(manifest.block_len(1), 4);
        let out = String::from_utf8(manifest.to_json().unwrap()).unwrap();
        assert!(out.contains(&format!("{},10@6", H1.to_ascii_uppercase())));
        assert!(out.contains(&format!("{H2},4")));
        assert!(!out.contains("@0"));
    }

    #[test]
    fn size_shorter_than_blocks_cuts_the_tail() {
        let json = format!(r#"{{"block_list":["{H1},16","{H2},5"],"block_size":16,"size":18}}"#);
        let manifest = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(manifest.block_len(1), 2);
    }

    #[test]
    fn rejects_malformed_manifests() {
        for json in [
            r#"{"block_list":[]}"#.to_string(),
            format!(r#"{{"block_list":["{H1},8","{H2},16"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},17"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},16","{H2},0"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},0","{H2},16"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},16"],"block_size":17}}"#),
            format!(r#"{{"block_list":["{H1},16"],"block_size":16,"size":17}}"#),
            format!(r#"{{"block_list":["{H1},16"],"block_size":16,"method":"aes"}}"#),
            format!(r#"{{"block_list":["{H1},+16"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},8@9"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},0@1"],"block_size":16,"size":0}}"#),
            format!(r#"{{"block_list":["{H1},8@+1"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},8@1@2"],"block_size":16}}"#),
            r#"{"block_list":["ZZ,16"],"block_size":16}"#.to_string(),
            format!(r#"{{"block_list":["{H1},16"],"block_size":"16"}}"#),
            format!(r#"{{"block_list":["{H1},16"],"key":"a","key_wrap":{{}}}}"#),
        ] {
            assert!(Manifest::parse(json.as_bytes()).is_err(), "{json}");
        }
    }

    #[test]
    fn accepts_single_zero_byte_sentinel_manifest() {
        let json = format!(r#"{{"block_list":["{H1},0"],"block_size":16,"method":"AES-GCM","size":0}}"#);
        let manifest = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(manifest.size, 0);
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].data_size, 0);
        assert_eq!(manifest.block_len(0), 0);
    }

    #[test]
    fn embedded_key_wins_and_key_wrap_needs_a_password() {
        let json = format!(r#"{{"block_list":["{H1},16"],"block_size":16,"key":"my-key"}}"#);
        assert_eq!(
            Manifest::parse(json.as_bytes())
                .unwrap()
                .block_key()
                .unwrap(),
            b"my-key".to_vec()
        );
        let json = format!(
            r#"{{"block_list":["{H1},16"],"block_size":16,"key_wrap":{{"kdf":"pbkdf2-sha256"}}}}"#
        );
        let error = Manifest::parse(json.as_bytes())
            .unwrap()
            .block_key()
            .unwrap_err();
        assert!(error.to_string().contains("password"), "{error}");
    }

    #[test]
    fn unaligned_block_sizes_follow_the_cipher() {
        for (method, ok) in [
            ("SM4", true),
            ("RSA", true),
            ("NONE", true),
            ("BLOWFISH", false),
            ("AES", false),
        ] {
            let json =
                format!(r#"{{"block_list":["{H1},12"],"block_size":12,"method":"{method}"}}"#);
            assert_eq!(Manifest::parse(json.as_bytes()).is_ok(), ok, "{method}");
        }
        let json = format!(r#"{{"block_list":["{H1},8"],"block_size":8,"method":"BLOWFISH"}}"#);
        assert!(Manifest::parse(json.as_bytes()).is_ok());
    }
}
