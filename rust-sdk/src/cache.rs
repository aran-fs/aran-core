//! Disk LRU of verified `.Aran` ciphertext blocks, shared by every session.
//!
//! Blocks are content-addressed, so one entry serves every manifest, seek and
//! replay that references it. Hits are re-verified (size + SHA-1); a bad file is
//! dropped and refetched. Concurrent misses for one hash wait on a per-hash lock
//! and then find the block on disk, so it is downloaded once. Eviction removes the
//! oldest entries while over the size cap or while free space is low (mirrors the
//! Android Agent's `AranBlockCache`).
use super::source::{verify_any, BlockSource, BoxFuture, FetchError};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime},
};

pub const MAX_BYTES: u64 = 1 << 30;
const LOW_FREE_BYTES: u64 = 64 * 1024 * 1024;
const STALE_PARTIAL: Duration = Duration::from_secs(60 * 60);

pub struct DiskCache {
    dir: PathBuf,
    max_bytes: u64,
    locks: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    evicting: tokio::sync::Mutex<()>,
}

static CUSTOM_CACHE_DIR: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();

/// Overrides the default disk block cache directory before the shared cache is
/// initialized. Passing `None` disables the process-wide disk cache.
pub fn set_cache_dir(dir: Option<PathBuf>) {
    let _ = CUSTOM_CACHE_DIR.set(dir);
}

/// The desktop cache directory; Android runs memory-only unless overridden.
fn default_dir() -> Option<PathBuf> {
    // Unit tests pass explicit caches; never write blocks into the real profile.
    if cfg!(test) {
        return None;
    }
    if let Some(custom) = CUSTOM_CACHE_DIR.get() {
        return custom.clone();
    }
    #[cfg(target_os = "android")]
    {
        None
    }
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(|base| PathBuf::from(base).join("aran").join("aran-blocks"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join("Library/Caches/aran/aran-blocks"))
    }
    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
    {
        std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
            .map(|base| base.join("aran").join("aran-blocks"))
    }
}

/// One process-wide instance so in-flight sharing spans sessions.
pub fn shared() -> Option<Arc<DiskCache>> {
    static SHARED: std::sync::OnceLock<Option<Arc<DiskCache>>> = std::sync::OnceLock::new();
    SHARED
        .get_or_init(|| default_dir().map(|dir| Arc::new(DiskCache::new(dir, MAX_BYTES))))
        .clone()
}

impl DiskCache {
    pub fn new(dir: PathBuf, max_bytes: u64) -> Self {
        Self {
            dir,
            max_bytes,
            locks: Mutex::new(HashMap::new()),
            evicting: tokio::sync::Mutex::new(()),
        }
    }

    /// Whether at least 20% of the cap is still free, so speculative downloads
    /// leave room for blocks playback actually needs (caddy-aran `warmupOK`).
    pub async fn has_reserve(&self) -> bool {
        let dir = self.dir.clone();
        let max = self.max_bytes;
        tokio::task::spawn_blocking(move || {
            let used: u64 = block_files(&dir).into_iter().map(|(_, size)| size).sum();
            max.saturating_sub(used) >= max.div_ceil(5)
        })
        .await
        .unwrap_or(false)
    }

    /// A cached block by hash alone (the seeder does not know its size); verified.
    pub async fn get(&self, block: &str) -> Option<Vec<u8>> {
        let path = self.dir.join(block);
        let metadata = tokio::fs::metadata(&path).await.ok()?;
        if !metadata.is_file() || metadata.len() > super::manifest::MAX_CIPHERTEXT_BYTES as u64 {
            return None;
        }
        let bytes = tokio::fs::read(&path).await.ok()?;
        (super::cipher::hash(&bytes) == block).then_some(bytes)
    }

    pub fn contains(&self, block: &str) -> bool {
        self.dir.join(block).is_file()
    }

    fn lock(&self, block: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap();
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(block).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(block.to_string(), Arc::downgrade(&lock));
        lock
    }

    async fn read_any(&self, block: &str, sizes: &[usize]) -> Option<Vec<u8>> {
        let path = self.dir.join(block);
        let metadata = tokio::fs::metadata(&path).await.ok()?;
        if sizes.iter().any(|&size| metadata.len() == size as u64) {
            if let Ok(bytes) = tokio::fs::read(&path).await {
                if let Ok(bytes) = verify_any(bytes, block, sizes) {
                    // Refresh the LRU position; failure only ages the entry early.
                    let _ = std::fs::File::options()
                        .append(true)
                        .open(&path)
                        .and_then(|file| file.set_modified(SystemTime::now()));
                    return Some(bytes);
                }
            }
        }
        tracing::warn!(block = &block[..8], ".Aran block cache entry invalid");
        let _ = tokio::fs::remove_file(&path).await;
        None
    }

    async fn store(&self, block: &str, bytes: &[u8]) {
        if let Err(error) = self.write(block, bytes).await {
            // The cache is an optimisation; playback continues from the fetched bytes.
            tracing::warn!(%error, ".Aran block cache write failed");
            return;
        }
        self.evict().await;
    }

    async fn write(&self, block: &str, bytes: &[u8]) -> std::io::Result<()> {
        tokio::fs::create_dir_all(&self.dir).await?;
        let partial = self
            .dir
            .join(format!("{block}.partial-{:016x}", rand::random::<u64>()));
        if let Err(error) = tokio::fs::write(&partial, bytes).await {
            let _ = tokio::fs::remove_file(&partial).await;
            return Err(error);
        }
        let result = tokio::fs::rename(&partial, self.dir.join(block)).await;
        if result.is_err() {
            let _ = tokio::fs::remove_file(&partial).await;
        }
        result
    }

    pub async fn evict(&self) {
        let _guard = self.evicting.lock().await;
        let dir = self.dir.clone();
        let max = self.max_bytes;
        let _ = tokio::task::spawn_blocking(move || evict_dir(&dir, max)).await;
    }

    /// Serves `block` from disk or fetches it once from `upstream` and stores it.
    pub async fn fetch(
        &self,
        block: &str,
        size: usize,
        upstream: &dyn BlockSource,
    ) -> Result<Vec<u8>, FetchError> {
        self.fetch_any(block, &[size], upstream).await
    }

    /// Serves `block` matching any acceptable size in `sizes`.
    pub async fn fetch_any(
        &self,
        block: &str,
        sizes: &[usize],
        upstream: &dyn BlockSource,
    ) -> Result<Vec<u8>, FetchError> {
        if let Some(hit) = self.read_any(block, sizes).await {
            return Ok(hit);
        }
        let lock = self.lock(block);
        let _guard = lock.lock().await;
        // Whoever held the lock may have stored it meanwhile.
        if let Some(hit) = self.read_any(block, sizes).await {
            return Ok(hit);
        }
        let bytes = upstream.fetch_any(block, sizes).await?;
        let bytes = verify_any(bytes, block, sizes)?;
        self.store(block, &bytes).await;
        // The first cached block makes seeding worthwhile (desktop resident node).
        super::p2p::cache_filled();
        Ok(bytes)
    }

    /// Blocks and bytes in the cache (partial downloads excluded).
    pub async fn usage(&self) -> (u64, u64) {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut usage = (0u64, 0u64);
            for (_, size) in block_files(&dir) {
                usage.0 += 1;
                usage.1 += size;
            }
            usage
        })
        .await
        .unwrap_or_default()
    }

    /// Deletes every cached block; returns what was removed (blocks, bytes).
    pub async fn clear(&self) -> (u64, u64) {
        let _guard = self.evicting.lock().await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let mut removed = (0u64, 0u64);
            for (path, size) in block_files(&dir) {
                if std::fs::remove_file(&path).is_ok() {
                    removed.0 += 1;
                    removed.1 += size;
                }
            }
            removed
        })
        .await
        .unwrap_or_default()
    }
}

fn is_block_name(name: &str) -> bool {
    name.len() == 40 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_partial_name(name: &str) -> bool {
    name.split_once(".partial-").is_some_and(|(hash, suffix)| {
        is_block_name(hash)
            && suffix.len() == 16
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// Complete block files (named by their 40-hex hash) and their sizes.
fn block_files(dir: &Path) -> Vec<(PathBuf, u64)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            name.to_str().is_some_and(is_block_name)
        })
        .filter_map(|entry| {
            let metadata = entry.metadata().ok()?;
            metadata.is_file().then(|| (entry.path(), metadata.len()))
        })
        .collect()
}

fn evict_dir(dir: &Path, max_bytes: u64) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    let mut blocks = Vec::new();
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if is_partial_name(name) {
            if now.duration_since(modified).unwrap_or_default() > STALE_PARTIAL {
                let _ = std::fs::remove_file(entry.path());
            }
            continue;
        }
        if !is_block_name(name) {
            continue;
        }
        total += metadata.len();
        blocks.push((modified, metadata.len(), entry.path()));
    }
    blocks.sort_by_key(|(modified, ..)| *modified);
    for (_, size, path) in blocks {
        let low_free = fs2::available_space(dir).is_ok_and(|free| free < LOW_FREE_BYTES);
        if total <= max_bytes && !low_free {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total = total.saturating_sub(size);
        }
    }
}

/// A source whose blocks go through the shared disk cache.
pub struct Cached {
    pub upstream: Arc<dyn BlockSource>,
    pub cache: Arc<DiskCache>,
}

impl BlockSource for Cached {
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(self.cache.fetch(block, size, self.upstream.as_ref()))
    }

    fn fetch_any<'a>(
        &'a self,
        block: &'a str,
        sizes: &'a [usize],
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(self.cache.fetch_any(block, sizes, self.upstream.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::hash;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counting {
        bytes: Vec<u8>,
        calls: AtomicUsize,
    }

    impl BlockSource for Counting {
        fn fetch<'a>(&'a self, _: &'a str, _: usize) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(self.bytes.clone())
            })
        }
    }

    #[tokio::test]
    async fn usage_counts_complete_blocks_and_clear_removes_them() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::new(dir.path().to_path_buf(), MAX_BYTES);
        assert_eq!(cache.usage().await, (0, 0));
        for (data, name) in [(b"one".to_vec(), hash(b"one")), (b"three".to_vec(), hash(b"three"))] {
            std::fs::write(dir.path().join(name), data).unwrap();
        }
        std::fs::write(dir.path().join(format!("{}.partial-1", hash(b"x"))), b"x").unwrap();
        std::fs::write(dir.path().join("notes.txt"), b"keep").unwrap();
        assert_eq!(cache.usage().await, (2, 8));
        assert_eq!(cache.clear().await, (2, 8));
        assert_eq!(cache.usage().await, (0, 0));
        assert!(dir.path().join("notes.txt").exists());
    }

    #[tokio::test]
    async fn concurrent_misses_download_once_and_hits_are_reverified() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(DiskCache::new(dir.path().to_path_buf(), MAX_BYTES));
        let bytes = vec![7u8; 4096];
        let block = hash(&bytes);
        let upstream = Arc::new(Counting {
            bytes: bytes.clone(),
            calls: AtomicUsize::new(0),
        });
        let source: Arc<dyn BlockSource> = Arc::new(Cached {
            upstream: upstream.clone(),
            cache: cache.clone(),
        });
        let results = futures_util::future::join_all((0..4).map(|_| {
            let source = source.clone();
            let block = block.clone();
            async move { source.fetch(&block, 4096).await }
        }))
        .await;
        assert!(results.iter().all(|r| r.as_ref().unwrap() == &bytes));
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
        assert!(cache.contains(&block));
        // A corrupted entry is dropped and fetched again.
        std::fs::write(dir.path().join(&block), vec![0u8; 4096]).unwrap();
        assert_eq!(source.fetch(&block, 4096).await.unwrap(), bytes);
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn upstream_bytes_that_do_not_match_the_hash_are_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::new(dir.path().to_path_buf(), MAX_BYTES);
        let upstream = Counting {
            bytes: vec![1u8; 16],
            calls: AtomicUsize::new(0),
        };
        let block = hash(&[2u8; 16]);
        assert!(matches!(
            cache.fetch(&block, 16, &upstream).await,
            Err(FetchError::Integrity(_))
        ));
        assert!(!cache.contains(&block));
    }

    #[test]
    fn eviction_removes_oldest_until_under_the_cap_and_stale_partials() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        for (index, age) in [30u64, 20, 10].into_iter().enumerate() {
            let path = dir.path().join(format!("{index:040}"));
            std::fs::write(&path, vec![0u8; 100]).unwrap();
            let file = std::fs::File::options().append(true).open(&path).unwrap();
            file.set_modified(now - Duration::from_secs(age)).unwrap();
        }
        let partial = dir
            .path()
            .join(format!("{:040}.partial-{:016x}", 9, 1u64));
        std::fs::write(&partial, b"x").unwrap();
        std::fs::File::options()
            .append(true)
            .open(&partial)
            .unwrap()
            .set_modified(now - Duration::from_secs(7200))
            .unwrap();
        // Unrelated files in a shared directory must never be counted or deleted.
        let unrelated = dir.path().join("keep-me.txt");
        std::fs::write(&unrelated, vec![7u8; 500]).unwrap();
        evict_dir(dir.path(), 150);
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, vec![format!("{:040}", 2), "keep-me.txt".to_string()]);
    }

    #[tokio::test]
    async fn cache_get_accepts_64mib_aead_block_and_rejects_oversized() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::new(dir.path().to_path_buf(), 256 * 1024 * 1024);
        let aead_max = vec![0x5Au8; crate::manifest::MAX_CIPHERTEXT_BYTES];
        let h_ok = hash(&aead_max);
        std::fs::write(dir.path().join(&h_ok), &aead_max).unwrap();
        assert_eq!(cache.get(&h_ok).await.unwrap().len(), crate::manifest::MAX_CIPHERTEXT_BYTES);

        let over = vec![0x5Bu8; crate::manifest::MAX_CIPHERTEXT_BYTES + 1];
        let h_over = hash(&over);
        std::fs::write(dir.path().join(&h_over), &over).unwrap();
        assert!(cache.get(&h_over).await.is_none());
    }
}
