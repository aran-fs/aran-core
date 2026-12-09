//! `.Aran` manifest parsing (Metafile ARAN-FORMAT.md §2), with the Android SDK's limits.
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::Value;

pub const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BLOCK_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 200_000;
pub const MAX_KEY_BYTES: usize = 4096;
pub const DEFAULT_BLOCK_SIZE: usize = 4_194_304;
/// Built-in test key and, for AES, the fixed IV of every block (§4.2, §4.3).
pub const DEFAULT_KEY: &[u8; 16] = b"Yes,We_Loving_U.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Aes,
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
            "BLOWFISH" => Self::Blowfish,
            "SM4" => Self::Sm4,
            "RSA" => Self::Rsa,
            "NONE" => Self::None,
            _ => bail!("Unsupported .Aran cipher {}", shown(name)),
        })
    }

    fn alignment(self) -> usize {
        match self {
            Self::Aes => 16,
            Self::Blowfish => 8,
            Self::Sm4 | Self::Rsa | Self::None => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Uppercase SHA-1 hex of the ciphertext block.
    pub hash: String,
    /// Real plaintext bytes in this block, before padding.
    pub data_size: usize,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub entries: Vec<Entry>,
    pub block_size: usize,
    /// Plaintext length; may be shorter than the sum of `data_size`.
    pub size: u64,
    pub method: Method,
    key: Option<Vec<u8>>,
    key_wrapped: bool,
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
            let (hash, size) = record.split_once(',').with_context(|| {
                format!(
                    "Invalid .Aran block record {index}: {} (expected HASH,SIZE)",
                    shown(record)
                )
            })?;
            ensure!(
                !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()),
                "Invalid .Aran data_size {} in block record {index}",
                shown(size)
            );
            let data_size: usize = size.parse().map_err(|error| {
                anyhow!(
                    "Invalid .Aran data_size {} in block record {index}: {error}",
                    shown(size)
                )
            })?;
            ensure!(
                (1..=block_size).contains(&data_size),
                "Invalid .Aran data_size {data_size} in block record {index}: must be 1..={block_size}"
            );
            ensure!(
                index + 1 == records.len() || data_size == block_size,
                "Short middle .Aran block {index}: data_size {data_size} < block_size {block_size}"
            );
            entries.push(Entry {
                hash: normalized_hash(hash)
                    .map_err(|error| anyhow!("Block record {index}: {error}"))?,
                data_size,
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
        let key_wrapped = match root.get("key_wrap") {
            None => false,
            Some(Value::Object(_)) => true,
            Some(_) => bail!("Invalid .Aran key_wrap: expected an object"),
        };
        Ok(Self {
            entries,
            block_size,
            size,
            method,
            key,
            key_wrapped,
        })
    }

    /// Effective block key (§2.5): embedded key, else the default key. There is no
    /// password channel, so a password-wrapped key cannot be opened.
    pub fn block_key(&self) -> Result<Vec<u8>> {
        if let Some(key) = &self.key {
            return Ok(key.clone());
        }
        ensure!(
            !self.key_wrapped,
            "This .Aran file needs a password (key_wrap), which is not supported"
        );
        Ok(DEFAULT_KEY.to_vec())
    }

    /// Plaintext bytes that block `index` contributes, after the `size` cut.
    pub fn block_len(&self, index: usize) -> usize {
        let start = index as u64 * self.block_size as u64;
        let end = (start + self.entries[index].data_size as u64).min(self.size);
        end.saturating_sub(start) as usize
    }

    /// Index of the block that holds plaintext offset `offset` (< size).
    pub fn block_of(&self, offset: u64) -> usize {
        (offset / self.block_size as u64) as usize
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
        assert_eq!(manifest.block_len(0), 16);
        assert_eq!(manifest.block_len(1), 5);
        assert_eq!(manifest.block_key().unwrap(), DEFAULT_KEY.to_vec());
        assert_eq!(manifest.block_of(16), 1);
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
            format!(r#"{{"block_list":["{H1},0"],"block_size":16}}"#),
            format!(r#"{{"block_list":["{H1},16"],"block_size":17}}"#),
            format!(r#"{{"block_list":["{H1},16"],"block_size":16,"size":17}}"#),
            format!(r#"{{"block_list":["{H1},16"],"block_size":16,"method":"aes"}}"#),
            format!(r#"{{"block_list":["{H1},+16"],"block_size":16}}"#),
            r#"{"block_list":["ZZ,16"],"block_size":16}"#.to_string(),
            format!(r#"{{"block_list":["{H1},16"],"block_size":"16"}}"#),
            format!(r#"{{"block_list":["{H1},16"],"key":"a","key_wrap":{{}}}}"#),
        ] {
            assert!(Manifest::parse(json.as_bytes()).is_err(), "{json}");
        }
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
