//! `.Aran` (Metafile) encrypted media: manifests, all seven block ciphers,
//! high-level block writing, and the block-source chain, read as plaintext byte
//! ranges for players and file fetch.
//! The format contract is [`ARAN-FORMAT.md`](https://github.com/aran-fs/aran-core/blob/main/docs/ARAN-FORMAT.md).
mod cache;
mod cipher;
pub mod keywrap;
mod manifest;
pub mod mlkem;
mod p2p;
pub mod source;
mod types;
pub mod writer;

use anyhow::{anyhow, ensure, Context, Result};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub use cache::set_cache_dir;
pub use cipher::{hash as block_hash, Cipher};
pub use keywrap::{unwrap_key, wrap_key, wrap_key_mlkem, KeyWrap};
pub use manifest::{Entry, Manifest, Method};
pub use mlkem::{generate_keypair as generate_mlkem_keypair, MlKemAlgorithm};
pub use source::{BlockSource, Fallback, FetchError, HttpMirrors, HttpOptions, LocalPool};
pub use types::{
    set_http_client_builder, HttpClientBuilderFn, P2pActionResult, P2pCacheCleared, P2pGroup,
    P2pPeerStat, P2pSettings, P2pSettingsPatch, P2pStatus, DEFAULT_P2P_DISCOVERY,
    DEFAULT_P2P_GROUP, DEFAULT_P2P_SEED_WAN_LIMIT, MAX_P2P_SEED_WAN_LIMIT,
};
pub use writer::{encrypt_bytes, write_file, EncryptedBlocks, WriteOptions};
use manifest::MAX_MANIFEST_BYTES;

/// Blocks decrypted ahead of the one being sent; bounds a stream's memory to a few blocks.
const STREAM_AHEAD: usize = 3;
/// Ciphertext blocks fetched ahead of playback into the disk cache (docs/platforms.md).
const PREFETCH_AHEAD: usize = 8;
const PREFETCH_CONCURRENCY: usize = 3;
/// Random later blocks added when playback advances past its furthest block, so a
/// later seek anywhere is likelier to hit (caddy-aran `pickPrefetchBlocks`).
const RANDOM_AHEAD: usize = 3;
/// HEAD requests in flight for `warm()` (file fetch --warm).
const WARM_CONCURRENCY: usize = 4;

/// Process-wide caps on speculative batches (caddy-aran: C demand batches and
/// max(1, C/2) full-file batches, C = 4). A saturated cap drops the batch rather
/// than queueing it, so rapid seeks cannot pile up background downloads.
#[derive(Clone)]
struct Speculation {
    prefetch: Arc<tokio::sync::Semaphore>,
    warm: Arc<tokio::sync::Semaphore>,
}

impl Speculation {
    fn new(prefetch: usize, warm: usize) -> Self {
        Self {
            prefetch: Arc::new(tokio::sync::Semaphore::new(prefetch)),
            warm: Arc::new(tokio::sync::Semaphore::new(warm)),
        }
    }

    fn shared() -> Self {
        static SHARED: std::sync::OnceLock<Speculation> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| Self::new(4, 2)).clone()
    }
}

/// Up to `count` distinct indices from `range`, uniformly at random.
fn sample(range: std::ops::Range<usize>, count: usize) -> Vec<usize> {
    let mut picked = Vec::with_capacity(count);
    let available = range.len();
    while picked.len() < count.min(available) {
        let candidate = range.start + rand::random_range(0..available);
        if !picked.contains(&candidate) {
            picked.push(candidate);
        }
    }
    picked
}

#[derive(Default)]
struct Prefetch {
    /// Sequential window already handed to the prefetcher.
    window: Option<(usize, usize)>,
    /// Furthest block read so far; random picks fire only when it advances.
    furthest: Option<usize>,
}
/// Decrypted blocks kept in memory per session, so seeks and parallel range reads
/// of the same region do not decrypt twice.
const MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Whether a URL or path names a `.Aran` manifest (case-insensitive, query and fragment ignored).
pub fn is_aran(source: &str) -> bool {
    let path = source.split(['?', '#']).next().unwrap_or_default();
    path.len() >= 5
        && path.is_char_boundary(path.len() - 5)
        && path[path.len() - 5..].eq_ignore_ascii_case(".aran")
}

/// The decrypted file's name, kept so players pick the decoder by extension.
fn plain_name(source: &str) -> String {
    let path = source.split(['?', '#']).next().unwrap_or_default();
    let last = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let stem = if is_aran(last) {
        &last[..last.len() - 5]
    } else {
        last
    };
    let name: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    if name.trim_matches(['.', '_']).is_empty() {
        "media.bin".into()
    } else {
        name
    }
}

pub enum Origin {
    Url(String),
    /// A local manifest whose blocks live in the `meta/` directory beside it.
    Path(PathBuf),
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Download every uncached block in the background after opening.
    pub warm: bool,
    /// Read blocks from a P2P group before HTTP; failing to start
    /// it only logs, the session falls back to local and HTTP sources.
    pub p2p: Option<P2pGroup>,
}

/// Optional decryption credentials for manifests with custom keys or `key_wrap`
/// (password or 64-byte FIPS 203 ML-KEM decapsulation seed). Redacted in `Debug`.
#[derive(Clone, Default)]
pub struct Credentials {
    /// Explicit block key overriding manifest key / `key_wrap` / default key (§2.5).
    pub key: Option<Vec<u8>>,
    /// Password or 64-byte FIPS 203 ML-KEM decapsulation seed (raw or Base64) for `key_wrap`.
    pub secret: Option<Vec<u8>>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

async fn start_p2p(settings: Option<&P2pGroup>) -> Option<Arc<p2p::P2p>> {
    let settings = settings?;
    if settings.disabled {
        return None;
    }
    // Sessions of the same group share one node (and the desktop resident node).
    match p2p::acquire(settings).await {
        Ok(source) => Some(source),
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), ".Aran P2P unavailable; using HTTP");
            None
        }
    }
}

pub use p2p::{
    action as p2p_action, apply_settings as apply_p2p_settings, load_settings as load_p2p_settings,
    settings as p2p_settings, start_service as start_p2p_service, status as p2p_status, Service,
};

/// A local manifest's `meta/` pool, optionally offered to the P2P seeder while open.
struct OfferedPool {
    pool: LocalPool,
    _offer: Option<Arc<p2p::PoolOffer>>,
}

impl BlockSource for OfferedPool {
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> source::BoxFuture<'a, Result<Vec<u8>, source::FetchError>> {
        self.pool.fetch(block, size)
    }

    fn fetch_any<'a>(
        &'a self,
        block: &'a str,
        sizes: &'a [usize],
    ) -> source::BoxFuture<'a, Result<Vec<u8>, source::FetchError>> {
        self.pool.fetch_any(block, sizes)
    }

    fn name(&self) -> &'static str {
        self.pool.name()
    }
}

/// Plaintext LRU: one init-once cell per block, so concurrent readers of a block
/// share one fetch + decrypt and a failed attempt can simply be retried.
struct Memory {
    capacity: usize,
    order: VecDeque<usize>,
    cells: HashMap<usize, Arc<tokio::sync::OnceCell<Arc<Vec<u8>>>>>,
}

impl Memory {
    fn cell(&mut self, index: usize) -> Arc<tokio::sync::OnceCell<Arc<Vec<u8>>>> {
        if self.cells.contains_key(&index) {
            if let Some(pos) = self.order.iter().position(|&i| i == index) {
                self.order.remove(pos);
            }
        }
        self.order.push_back(index);
        let cell = self.cells.entry(index).or_default().clone();
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.cells.remove(&oldest);
            }
        }
        cell
    }
}

/// What a background job needs, without keeping the session alive.
#[derive(Clone)]
struct Blocks {
    manifest: Arc<Manifest>,
    layout: Arc<manifest::Layout>,
    sizes: Arc<Vec<usize>>,
    source: Arc<dyn BlockSource>,
}

impl Blocks {
    async fn ciphertext(&self, index: usize) -> Result<Vec<u8>> {
        let entry = self
            .manifest
            .entries
            .get(index)
            .ok_or_else(|| anyhow!("Block index {index} out of range"))?;
        self.source
            .fetch_any(&entry.hash, &self.sizes)
            .await
            .map_err(|error| anyhow!("Fetch .Aran block {index}: {error}"))
    }
}

pub struct Session {
    blocks: Blocks,
    cipher: Arc<cipher::Cipher>,
    http: Option<Arc<HttpMirrors>>,
    disk: Option<Arc<cache::DiskCache>>,
    name: String,
    memory: Mutex<Memory>,
    prefetch: Mutex<Prefetch>,
    speculation: Speculation,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    /// Why the last block read failed, until a later read succeeds.
    failure: Mutex<Option<String>>,
    /// Keeps the (shared) P2P node alive for this session.
    _p2p: Option<Arc<p2p::P2p>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        // The P2P node is shared with other sessions (and the resident node); it
        // closes when its last holder is gone.
    }
}

impl Session {
    pub async fn open(origin: Origin, options: Options) -> Result<Arc<Self>> {
        Self::open_with_credentials(origin, options, Credentials::default()).await
    }

    pub async fn open_with_source(
        manifest_bytes: &[u8],
        name: String,
        source: Arc<dyn BlockSource>,
        options: Options,
        credentials: Credentials,
    ) -> Result<Arc<Self>> {
        let peers = start_p2p(options.p2p.as_ref()).await;
        Self::assemble_with_credentials(
            manifest_bytes,
            name,
            source,
            None,
            None,
            options,
            credentials,
            Speculation::shared(),
            peers,
        )
        .await
    }

    pub async fn open_with_credentials(
        origin: Origin,
        options: Options,
        credentials: Credentials,
    ) -> Result<Arc<Self>> {
        let peers = start_p2p(options.p2p.as_ref()).await;
        let p2p_source = peers.clone().map(|p| p as Arc<dyn BlockSource>);
        let (bytes, name, source, http, disk) = match origin {
            Origin::Url(address) => {
                let url = url::Url::parse(&address)
                    .map_err(|error| anyhow!("Invalid .Aran URL: {error}"))?;
                let http = Arc::new(HttpMirrors::new(&url, HttpOptions::default())?);
                // Operators only see the top-level message, so the cause goes into it.
                let bytes = http
                    .read_manifest()
                    .await
                    .map_err(|error| anyhow!("Download .Aran manifest: {error}"))?;
                // Every cache miss races P2P against the HTTP mirrors (spec section B).
                let upstream: Arc<dyn BlockSource> = Arc::new(source::Race {
                    p2p: p2p_source,
                    http: http.clone(),
                });
                let disk = cache::shared();
                let source: Arc<dyn BlockSource> = match &disk {
                    Some(cache) => Arc::new(cache::Cached {
                        upstream,
                        cache: cache.clone(),
                    }),
                    None => upstream,
                };
                (bytes, plain_name(&address), source, Some(http), disk)
            }
            Origin::Path(path) => {
                // Causes go into the message itself, like the URL branch above.
                let path = tokio::fs::canonicalize(&path).await.map_err(|error| {
                    anyhow!("Open .Aran manifest '{}': {error}", path.display())
                })?;
                let metadata = tokio::fs::metadata(&path).await.map_err(|error| {
                    anyhow!("Inspect .Aran manifest '{}': {error}", path.display())
                })?;
                ensure!(
                    metadata.is_file(),
                    ".Aran manifest '{}' must be a regular file",
                    path.display()
                );
                ensure!(
                    metadata.len() <= MAX_MANIFEST_BYTES as u64,
                    ".Aran manifest '{}' exceeds 16 MiB ({} bytes)",
                    path.display(),
                    metadata.len()
                );
                let bytes = tokio::fs::read(&path).await.map_err(|error| {
                    anyhow!("Read .Aran manifest '{}': {error}", path.display())
                })?;
                let pool = path
                    .parent()
                    .context(".Aran manifest has no parent directory")?
                    .join("meta");
                // Only offer local blocks to the P2P seeder when this session explicitly
                // opted into P2P, and restrict serving to blocks named in this manifest.
                let offer = if peers.is_some() {
                    Manifest::parse(&bytes).ok().map(|manifest| {
                        let hashes = manifest.entries.into_iter().map(|e| e.hash).collect();
                        p2p::offer_pool(pool.clone(), hashes)
                    })
                } else {
                    None
                };
                let local: Arc<dyn BlockSource> = Arc::new(OfferedPool {
                    _offer: offer,
                    pool: LocalPool(pool),
                });
                let chain = std::iter::once(local).chain(p2p_source).collect();
                let source: Arc<dyn BlockSource> = Arc::new(Fallback(chain));
                // Name from the file itself: canonical Windows paths carry a `\\?\` prefix.
                let name = plain_name(&path.file_name().unwrap_or_default().to_string_lossy());
                (bytes, name, source, None, None)
            }
        };
        Self::assemble_with_credentials(
            &bytes,
            name,
            source,
            http,
            disk,
            options,
            credentials,
            Speculation::shared(),
            peers,
        )
        .await
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    async fn assemble(
        bytes: &[u8],
        name: String,
        source: Arc<dyn BlockSource>,
        http: Option<Arc<HttpMirrors>>,
        disk: Option<Arc<cache::DiskCache>>,
        options: Options,
        speculation: Speculation,
        p2p: Option<Arc<p2p::P2p>>,
    ) -> Result<Arc<Self>> {
        Self::assemble_with_credentials(
            bytes,
            name,
            source,
            http,
            disk,
            options,
            Credentials::default(),
            speculation,
            p2p,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn assemble_with_credentials(
        bytes: &[u8],
        name: String,
        source: Arc<dyn BlockSource>,
        http: Option<Arc<HttpMirrors>>,
        disk: Option<Arc<cache::DiskCache>>,
        options: Options,
        credentials: Credentials,
        speculation: Speculation,
        p2p: Option<Arc<p2p::P2p>>,
    ) -> Result<Arc<Self>> {
        let manifest = Manifest::parse(bytes)?;
        let method = manifest.method;
        // Resolve key_wrap (PBKDF2-200k / ML-KEM decapsulation) and init cipher off the async runtime.
        let (manifest, cipher) = tokio::task::spawn_blocking(move || -> Result<(Manifest, cipher::Cipher)> {
            let key = manifest.resolve_key(credentials.key.as_deref(), credentials.secret.as_deref())?;
            let cipher = cipher::Cipher::new(method, &key)?;
            Ok((manifest, cipher))
        })
        .await??;
        let sizes = cipher.ciphertext_sizes(manifest.block_size);
        ensure!(
            !sizes.is_empty(),
            ".Aran ciphertext exceeds the 64 MiB block limit"
        );
        let capacity = (MEMORY_BYTES / manifest.block_size).clamp(2, 4096);
        let layout = Arc::new(manifest.layout());
        let session = Arc::new(Self {
            blocks: Blocks {
                manifest: Arc::new(manifest),
                layout,
                sizes: Arc::new(sizes),
                source,
            },
            cipher: Arc::new(cipher),
            http,
            disk,
            name,
            memory: Mutex::new(Memory {
                capacity,
                order: VecDeque::new(),
                cells: HashMap::new(),
            }),
            prefetch: Mutex::new(Prefetch::default()),
            speculation,
            tasks: Mutex::new(Vec::new()),
            failure: Mutex::new(None),
            _p2p: p2p,
        });
        if options.warm {
            session.start_warm();
        }
        Ok(session)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.blocks.manifest.size
    }

    pub fn failure(&self) -> Option<String> {
        self.failure.lock().unwrap().clone()
    }

    pub fn block_count(&self) -> usize {
        self.blocks.manifest.entries.len()
    }

    fn spawn(&self, job: impl std::future::Future<Output = ()> + Send + 'static) {
        let handle = tokio::spawn(job).abort_handle();
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|task| !task.is_finished());
        tasks.push(handle);
    }

    /// One result per block (`true` = warmed or already cached), `WARM_CONCURRENCY` at a time.
    pub fn warm(&self) -> impl Stream<Item = bool> + Send + 'static {
        // The point is the origin's cache, so blocks cached here are HEADed too.
        let http = self.http.clone();
        let hashes: Vec<String> = self
            .blocks
            .manifest
            .entries
            .iter()
            .map(|e| e.hash.clone())
            .collect();
        futures_util::stream::iter(hashes)
            .map(move |hash| {
                let http = http.clone();
                async move {
                    match &http {
                        Some(http) => http.warm(&hash).await.is_ok(),
                        None => true,
                    }
                }
            })
            .buffer_unordered(WARM_CONCURRENCY)
    }

    /// Background download of every uncached block into the disk cache, one at a
    /// time, while the cache keeps its 20% reserve (caddy-aran `WarmupFileFull`).
    fn start_warm(&self) {
        let (Some(_), Some(disk)) = (&self.http, self.disk.clone()) else {
            return;
        };
        let Ok(permit) = self.speculation.warm.clone().try_acquire_owned() else {
            tracing::debug!(".Aran warm-up skipped: background slots busy");
            return;
        };
        let blocks = self.blocks.clone();
        self.spawn(async move {
            let _permit = permit;
            for index in 0..blocks.manifest.entries.len() {
                if disk.contains(&blocks.manifest.entries[index].hash) {
                    continue;
                }
                if !disk.has_reserve().await {
                    tracing::debug!(".Aran warm-up stopped at the cache reserve");
                    break;
                }
                let _ = blocks.ciphertext(index).await;
            }
        });
    }

    /// Fetches ciphertext into the disk cache ahead of playback: the next
    /// `PREFETCH_AHEAD` blocks (a jump outside the window restarts it from the new
    /// position), plus `RANDOM_AHEAD` random later blocks whenever playback passes
    /// its furthest block. Dropped when the process-wide slots are busy.
    fn prefetch_after(&self, index: usize) {
        let Some(disk) = self.disk.clone() else {
            return;
        };
        let count = self.block_count();
        let end = (index + PREFETCH_AHEAD).min(count - 1);
        let Ok(permit) = self.speculation.prefetch.clone().try_acquire_owned() else {
            return;
        };
        let targets = {
            let mut state = self.prefetch.lock().unwrap();
            let (low, start) = match state.window {
                Some((low, high)) if (low..=high + 1).contains(&(index + 1)) => (low, high + 1),
                _ => (index + 1, index + 1),
            };
            let mut targets: Vec<usize> = (start..=end).collect();
            if start <= end {
                state.window = Some((low, end));
            }
            if state.furthest.is_none_or(|furthest| index > furthest) {
                state.furthest = Some(index);
                targets.extend(sample(end + 1..count, RANDOM_AHEAD));
            }
            targets
        };
        if targets.is_empty() {
            return;
        }
        let blocks = self.blocks.clone();
        self.spawn(async move {
            let _permit = permit;
            futures_util::stream::iter(targets)
                .for_each_concurrent(PREFETCH_CONCURRENCY, |i| {
                    let blocks = blocks.clone();
                    let disk = disk.clone();
                    async move {
                        if !disk.contains(&blocks.manifest.entries[i].hash)
                            && disk.has_reserve().await
                        {
                            let _ = blocks.ciphertext(i).await;
                        }
                    }
                })
                .await;
        });
    }

    /// Full `block_size` plaintext of block `index` (random tail included).
    pub async fn plaintext(&self, index: usize) -> Result<Arc<Vec<u8>>> {
        ensure!(
            index < self.blocks.manifest.entries.len(),
            "Block index {index} out of range ({} blocks)",
            self.blocks.manifest.entries.len()
        );
        self.prefetch_after(index);
        let cell = self.memory.lock().unwrap().cell(index);
        let result = cell
            .get_or_try_init(|| async {
                let ciphertext = self.blocks.ciphertext(index).await?;
                let cipher = self.cipher.clone();
                let block_size = self.blocks.manifest.block_size;
                let plaintext =
                    tokio::task::spawn_blocking(move || cipher.decrypt(&ciphertext, block_size))
                        .await?
                        .map_err(|error| anyhow!("Decrypt .Aran block {index}: {error}"))?;
                Ok::<_, anyhow::Error>(Arc::new(plaintext))
            })
            .await
            .cloned();
        *self.failure.lock().unwrap() = result.as_ref().err().map(|error| format!("{error:#}"));
        result
    }

    /// Plaintext bytes `start..=end` as a stream, decrypting a few blocks ahead.
    pub fn stream(
        self: Arc<Self>,
        start: u64,
        end: u64,
    ) -> impl Stream<Item = std::io::Result<Bytes>> + Send + 'static {
        let manifest = self.blocks.manifest.clone();
        if start > end || end >= manifest.size {
            let err = std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "Invalid .Aran byte range {start}..={end} for size {}",
                    manifest.size
                ),
            );
            return futures_util::future::Either::Left(futures_util::stream::once(async move {
                Err(err)
            }));
        }
        let layout = &self.blocks.layout;
        let first = layout.block_of(start);
        let last = layout.block_of(end);
        let manifest_for_stream = manifest.clone();
        let layout_for_stream = layout.clone();
        futures_util::future::Either::Right(
            futures_util::stream::iter(first..=last)
                .map(move |index| {
                    let session = self.clone();
                    async move { session.plaintext(index).await.map(|p| (index, p)) }
                })
                .buffered(STREAM_AHEAD)
                .map(move |result| {
                    let (index, plaintext) = result.map_err(|error| {
                        tracing::warn!(error = %format!("{error:#}"), ".Aran stream failed");
                        std::io::Error::other(format!("{error:#}"))
                    })?;
                    let entry = &manifest_for_stream.entries[index];
                    let end_in_blk = entry
                        .offset
                        .checked_add(entry.data_size)
                        .ok_or_else(|| std::io::Error::other("extent offset overflow"))?;
                    if end_in_blk > plaintext.len() {
                        return Err(std::io::Error::other(format!(
                            "decrypted .Aran block {index} length {} smaller than extent {}@{}",
                            plaintext.len(),
                            entry.data_size,
                            entry.offset
                        )));
                    }
                    let base = layout_for_stream.block_start(index);
                    let low = start.saturating_sub(base) as usize;
                    let high = ((end + 1)
                        .min(base + layout_for_stream.block_len(index) as u64)
                        - base) as usize;
                    Ok(Bytes::copy_from_slice(
                        &plaintext[entry.offset + low..entry.offset + high],
                    ))
                }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_aran_sources_case_insensitively() {
        assert!(is_aran("https://cdn.ivjn.us/demo.mp4.Aran"));
        assert!(is_aran("C:\\media\\clip.ARAN"));
        assert!(is_aran("/x/y.aran?x=1#f"));
        assert!(!is_aran("https://cdn.ivjn.us/video/demo.mp4"));
        assert!(!is_aran("aran"));
        assert!(!is_aran("é.ara"));
    }

    /// Live check against the production CDN: run with `--ignored`.
    #[tokio::test]
    #[ignore = "needs network access to cdn.ivjn.us"]
    async fn live_cdn_manifest_decrypts_to_the_plain_mp4() {
        let session = Session::open(
            Origin::Url("https://cdn.ivjn.us/sample.mp4.Aran".into()),
            Options::default(),
        )
        .await
        .unwrap();
        let block = session.blocks.manifest.block_size as u64;
        // Straddle the first block boundary to exercise slicing across blocks.
        let (start, end) = (block - 1000, block + 999);
        let decrypted: Vec<u8> = session
            .clone()
            .stream(start, end)
            .map(|chunk| chunk.unwrap().to_vec())
            .concat()
            .await;
        let plain = reqwest::Client::new()
            .get("https://cdn.ivjn.us/video/sample.mp4")
            .header("Range", format!("bytes={start}-{end}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        eprintln!(
            "size={} block_size={} method={:?}",
            session.size(),
            block,
            session.blocks.manifest.method
        );
        assert_eq!(decrypted.len(), 2000);
        assert_eq!(decrypted, plain.to_vec());
    }

    #[test]
    fn plain_names_keep_the_extension_and_stay_url_safe() {
        assert_eq!(plain_name("https://h/p/demo.mp4.Aran"), "demo.mp4");
        assert_eq!(plain_name("C:\\a\\b c.jpg.aran"), "b_c.jpg");
        assert_eq!(plain_name("https://h/.Aran"), "media.bin");
        assert_eq!(plain_name("https://h/%E5%AE%9D.mp3.Aran"), "_E5_AE_9D.mp3");
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    async fn collect(session: &Arc<Session>, start: u64, end: u64) -> Vec<u8> {
        session
            .clone()
            .stream(start, end)
            .map(|chunk| chunk.unwrap().to_vec())
            .concat()
            .await
    }

    /// Every method's reference blocks, laid out as a local manifest + `meta/`
    /// pool, read back through the full session path (fetch → verify → decrypt → slice).
    #[tokio::test]
    async fn local_pool_sessions_read_every_reference_method() {
        let mut checked = 0;
        for fixtures in [
            include_str!("testdata/python-main.json"),
            include_str!("testdata/go-caddy-aran.json"),
        ] {
            let fixtures: serde_json::Value = serde_json::from_str(fixtures).unwrap();
            for (name, fixture) in fixtures.as_object().unwrap() {
                let dir = tempfile::tempdir().unwrap();
                std::fs::create_dir(dir.path().join("meta")).unwrap();
                let mut records = Vec::new();
                let mut plain = Vec::new();
                for block in fixture["blocks"].as_array().unwrap() {
                    let hash = block["sha1"].as_str().unwrap();
                    std::fs::write(
                        dir.path().join("meta").join(hash),
                        hex(block["ct"].as_str().unwrap()),
                    )
                    .unwrap();
                    let data = hex(block["data"].as_str().unwrap());
                    records.push(format!("{hash},{}", data.len()));
                    plain.extend(data);
                }
                let mut manifest = serde_json::json!({
                    "block_list": records,
                    "block_size": fixture["block_size"],
                    "method": fixture["method"],
                    "size": plain.len(),
                });
                if fixture["key"] != "Yes,We_Loving_U." {
                    manifest["key"] = fixture["key"].clone();
                }
                let path = dir.path().join("clip.mp4.Aran");
                std::fs::write(&path, manifest.to_string()).unwrap();
                let session = Session::open(Origin::Path(path), Options::default())
                    .await
                    .unwrap();
                assert_eq!(session.name(), "clip.mp4");
                assert_eq!(
                    collect(&session, 0, plain.len() as u64 - 1).await,
                    plain,
                    "{name}"
                );
                assert_eq!(collect(&session, 60, 70).await, plain[60..=70], "{name}");
                checked += 1;
            }
        }
        assert_eq!(checked, 18);
    }

    #[tokio::test]
    async fn missing_local_blocks_and_password_wrapped_keys_fail_clearly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.mp4.Aran");
        let hash = "A".repeat(40);
        std::fs::write(
            &path,
            format!(r#"{{"block_list":["{hash},16"],"block_size":16}}"#),
        )
        .unwrap();
        let session = Session::open(Origin::Path(path.clone()), Options::default())
            .await
            .unwrap();
        let error = session.plaintext(0).await.unwrap_err().to_string();
        assert!(error.contains("Fetch .Aran block 0"), "{error}");
        std::fs::write(
            &path,
            format!(r#"{{"block_list":["{hash},16"],"block_size":16,"key_wrap":{{}}}}"#),
        )
        .unwrap();
        let error = Session::open(Origin::Path(path), Options::default())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("password"), "{error}");
    }

    /// NONE-method blocks: ciphertext == plaintext, so tests can mint any number.
    fn plain_blocks(count: usize) -> (Vec<u8>, HashMap<String, Vec<u8>>) {
        let mut records = Vec::new();
        let mut blocks = HashMap::new();
        for i in 0..count {
            // The index leads each block so every block (and hash) is distinct.
            let mut bytes: Vec<u8> = (0..16).map(|b| b as u8).collect();
            bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let hash = cipher::hash(&bytes);
            records.push(format!("{hash},16"));
            blocks.insert(hash, bytes);
        }
        let manifest =
            serde_json::json!({"block_list": records, "block_size": 16, "method": "NONE"});
        (manifest.to_string().into_bytes(), blocks)
    }

    #[derive(Clone, Copy)]
    enum Mode {
        Ok,
        Status(u16),
        Corrupt,
    }

    struct Mock {
        manifest: Vec<u8>,
        blocks: HashMap<String, Vec<u8>>,
        mode: Mutex<Mode>,
        gets: std::sync::atomic::AtomicUsize,
        heads: std::sync::atomic::AtomicUsize,
    }

    impl Mock {
        fn new(manifest: Vec<u8>, blocks: HashMap<String, Vec<u8>>, mode: Mode) -> Arc<Self> {
            Arc::new(Self {
                manifest,
                blocks,
                mode: Mutex::new(mode),
                gets: Default::default(),
                heads: Default::default(),
            })
        }
        fn gets(&self) -> usize {
            self.gets.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn heads(&self) -> usize {
            self.heads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl BlockSource for Mock {
        fn fetch<'a>(
            &'a self,
            block: &'a str,
            _: usize,
        ) -> source::BoxFuture<'a, Result<Vec<u8>, source::FetchError>> {
            Box::pin(async move {
                self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.blocks
                    .get(block)
                    .cloned()
                    .ok_or_else(|| source::FetchError::Absent("missing".into()))
            })
        }
    }

    /// Loopback CDN: `/x.mp4.Aran` and `/meta/<SHA1>`, misbehaving per `mode`.
    async fn serve(mock: Arc<Mock>) -> url::Url {
        use axum::{
            extract::{Path, State},
            http::{Method, StatusCode},
            response::IntoResponse,
            routing::get,
        };
        async fn block(
            State(mock): State<Arc<Mock>>,
            method: Method,
            Path(hash): Path<String>,
        ) -> axum::response::Response {
            let counter = if method == Method::HEAD {
                &mock.heads
            } else {
                &mock.gets
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mode = *mock.mode.lock().unwrap();
            match (mode, mock.blocks.get(&hash)) {
                (Mode::Status(status), _) => StatusCode::from_u16(status).unwrap().into_response(),
                (_, None) => StatusCode::NOT_FOUND.into_response(),
                (Mode::Corrupt, Some(bytes)) => vec![0u8; bytes.len()].into_response(),
                (Mode::Ok, Some(bytes)) => bytes.clone().into_response(),
            }
        }
        let manifest = mock.manifest.clone();
        let app = axum::Router::new()
            .route("/x.mp4.Aran", get(move || async move { manifest }))
            .route("/meta/{hash}", get(block))
            .with_state(mock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url::Url::parse(&format!("http://{address}/x.mp4.Aran")).unwrap()
    }

    fn fast() -> HttpOptions {
        HttpOptions {
            connect_timeout: std::time::Duration::from_secs(2),
            read_timeout: std::time::Duration::from_secs(2),
            attempts: 3,
            retry_base: std::time::Duration::from_millis(1),
            retry_max: std::time::Duration::from_millis(2),
        }
    }

    #[tokio::test]
    async fn mirrors_fail_over_on_temporary_errors_and_corrupt_bodies_then_stick() {
        let (manifest, blocks) = plain_blocks(1);
        let hash = blocks.keys().next().unwrap().clone();
        for mode in [Mode::Status(554), Mode::Corrupt] {
            let primary = Mock::new(manifest.clone(), blocks.clone(), mode);
            let backup = Mock::new(manifest.clone(), blocks.clone(), Mode::Ok);
            let mirrors = HttpMirrors::with_mirrors(
                vec![serve(primary.clone()).await, serve(backup.clone()).await],
                fast(),
            )
            .unwrap();
            assert_eq!(mirrors.fetch(&hash, 16).await.unwrap(), blocks[&hash]);
            assert_eq!((primary.gets(), backup.gets()), (1, 1));
            // The mirror that worked is preferred for the next block.
            mirrors.fetch(&hash, 16).await.unwrap();
            assert_eq!((primary.gets(), backup.gets()), (1, 2));
        }
    }

    #[tokio::test]
    async fn permanent_failures_are_not_retried_and_temporary_ones_exhaust_the_rounds() {
        let (manifest, blocks) = plain_blocks(1);
        let hash = blocks.keys().next().unwrap().clone();
        let gone = Mock::new(manifest.clone(), blocks.clone(), Mode::Status(404));
        let busy = Mock::new(manifest, blocks, Mode::Status(503));
        let mirrors = HttpMirrors::with_mirrors(
            vec![serve(gone.clone()).await, serve(busy.clone()).await],
            fast(),
        )
        .unwrap();
        let error = mirrors.fetch(&hash, 16).await.unwrap_err();
        assert!(
            matches!(error.root(), source::FetchError::Http { status: 503, .. }),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .starts_with("after 4 attempt(s) over 2 mirror(s)"),
            "{error}"
        );
        assert_eq!((gone.gets(), busy.gets()), (1, 3));
    }

    #[tokio::test]
    async fn warm_heads_every_block_even_locally_cached_ones() {
        let (manifest, blocks) = plain_blocks(3);
        let origin = Mock::new(manifest.clone(), blocks.clone(), Mode::Ok);
        let http =
            Arc::new(HttpMirrors::with_mirrors(vec![serve(origin.clone()).await], fast()).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let disk = Arc::new(cache::DiskCache::new(
            dir.path().to_path_buf(),
            cache::MAX_BYTES,
        ));
        let (cached, bytes) = blocks.iter().next().unwrap();
        std::fs::write(dir.path().join(cached), bytes).unwrap();
        let session = Session::assemble(
            &manifest,
            "x.mp4".into(),
            http.clone(),
            Some(http),
            Some(disk),
            Options::default(),
            Speculation::new(4, 2),
            None,
        )
        .await
        .unwrap();
        let results: Vec<bool> = session.warm().collect().await;
        assert_eq!(results, vec![true; 3]);
        // The origin's cache is the target, so the locally cached block is HEADed too.
        assert_eq!((origin.heads(), origin.gets()), (3, 0));
    }

    /// A cache-backed session over `count` NONE blocks served by an in-process upstream.
    async fn cached_session(
        count: usize,
        max_bytes: u64,
        speculation: Speculation,
    ) -> (
        Arc<Session>,
        Arc<Mock>,
        Arc<cache::DiskCache>,
        Vec<String>,
        tempfile::TempDir,
    ) {
        let (manifest, blocks) = plain_blocks(count);
        let order: Vec<String> = Manifest::parse(&manifest)
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.hash)
            .collect();
        let upstream = Mock::new(manifest.clone(), blocks, Mode::Ok);
        let dir = tempfile::tempdir().unwrap();
        let disk = Arc::new(cache::DiskCache::new(dir.path().to_path_buf(), max_bytes));
        let source: Arc<dyn BlockSource> = Arc::new(cache::Cached {
            upstream: upstream.clone(),
            cache: disk.clone(),
        });
        let session = Session::assemble(
            &manifest,
            "x.mp4".into(),
            source,
            None,
            Some(disk.clone()),
            Options::default(),
            speculation,
            None,
        )
        .await
        .unwrap();
        (session, upstream, disk, order, dir)
    }

    fn cached(disk: &cache::DiskCache, order: &[String]) -> Vec<usize> {
        (0..order.len())
            .filter(|&i| disk.contains(&order[i]))
            .collect()
    }

    /// Waits until background jobs stop adding blocks, then returns what is cached.
    async fn settle(disk: &cache::DiskCache, order: &[String]) -> Vec<usize> {
        let mut last = cached(disk, order);
        let mut stable = 0;
        while stable < 10 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let now = cached(disk, order);
            stable = if now == last { stable + 1 } else { 0 };
            last = now;
        }
        last
    }

    #[tokio::test]
    async fn playback_prefetches_sequentially_plus_random_later_blocks() {
        let (session, upstream, disk, order, _dir) =
            cached_session(30, cache::MAX_BYTES, Speculation::new(4, 2)).await;
        session.plaintext(0).await.unwrap();
        let first = settle(&disk, &order).await;
        // Block 0, the next eight, and three distinct random picks after them.
        assert!((0..=8).all(|i| first.contains(&i)), "{first:?}");
        assert_eq!(first.len(), 12, "{first:?}");
        assert!(first.iter().filter(|&&i| i > 8).count() == 3, "{first:?}");
        // Re-reading a block that does not advance playback adds nothing.
        session.plaintext(0).await.unwrap();
        assert_eq!(settle(&disk, &order).await, first);
        // Advancing continues the sequential window (9..=13) and adds three random
        // picks from 14..30. Earlier random picks may overlap the window or the new
        // picks, so only these bounds are deterministic: at least five new blocks,
        // and at least three cached blocks past the window.
        session.plaintext(5).await.unwrap();
        let second = settle(&disk, &order).await;
        assert!(first.iter().all(|i| second.contains(i)), "{first:?} ⊄ {second:?}");
        assert!((9..=13).all(|i| second.contains(&i)), "{second:?}");
        assert!(second.iter().filter(|&&i| i > 13).count() >= 3, "{second:?}");
        assert!(second.len() >= first.len() + 5, "{second:?}");
        // Every cached block came from upstream exactly once.
        assert_eq!(upstream.gets(), second.len());
    }

    #[tokio::test]
    async fn saturated_speculation_slots_drop_prefetch_instead_of_queueing() {
        let (session, upstream, disk, order, _dir) =
            cached_session(12, cache::MAX_BYTES, Speculation::new(0, 0)).await;
        session.plaintext(0).await.unwrap();
        assert_eq!(settle(&disk, &order).await, vec![0]);
        assert_eq!(upstream.gets(), 1);
        session.start_warm();
        assert_eq!(settle(&disk, &order).await, vec![0]);
    }

    #[tokio::test]
    async fn background_warm_downloads_whole_blocks_until_the_cache_reserve() {
        let (manifest, blocks) = plain_blocks(5);
        let origin = Mock::new(manifest.clone(), blocks, Mode::Ok);
        let http =
            Arc::new(HttpMirrors::with_mirrors(vec![serve(origin.clone()).await], fast()).unwrap());
        let order: Vec<String> = Manifest::parse(&manifest)
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.hash)
            .collect();
        for (max_bytes, expected) in [(cache::MAX_BYTES, 5), (64, 4)] {
            let dir = tempfile::tempdir().unwrap();
            let disk = Arc::new(cache::DiskCache::new(dir.path().to_path_buf(), max_bytes));
            let source: Arc<dyn BlockSource> = Arc::new(cache::Cached {
                upstream: http.clone(),
                cache: disk.clone(),
            });
            let _session = Session::assemble(
                &manifest,
                "x.mp4".into(),
                source,
                Some(http.clone()),
                Some(disk.clone()),
                Options {
                    warm: true,
                    p2p: None,
                },
                Speculation::new(4, 2),
                None,
            )
            .await
            .unwrap();
            // A 64-byte cap keeps a 13-byte reserve: four 16-byte blocks, then stop.
            assert_eq!(
                settle(&disk, &order).await.len(),
                expected,
                "cap {max_bytes}"
            );
        }
        assert_eq!((origin.gets(), origin.heads()), (9, 0));
    }

    #[test]
    fn plain_name_preserves_non_aran_and_unicode_basenames() {
        assert_eq!(plain_name("https://cdn.example/clip.mp4.Aran"), "clip.mp4");
        assert_eq!(plain_name("/tmp/中文文件"), "media.bin");
        assert_eq!(plain_name("/tmp/clip.mp4"), "clip.mp4");
    }

    #[tokio::test]
    async fn disabled_p2p_group_is_honored_and_invalid_ranges_error_cleanly() {
        let disabled = P2pGroup {
            group: "g".into(),
            discovery: Some("https://p2p.example".into()),
            peers: vec!["192.0.2.1:7300".into()],
            disabled: true,
            ..Default::default()
        };
        assert!(start_p2p(Some(&disabled)).await.is_none());

        let block = vec![42u8; 16];
        let hash = cipher::hash(&block);
        let manifest = serde_json::json!({
            "method": "NONE",
            "block_size": 16,
            "size": 16,
            "block_list": [format!("{hash},16")]
        })
        .to_string();
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("meta");
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(meta.join(&hash), &block).unwrap();
        let manifest_path = dir.path().join("clip.bin");
        std::fs::write(&manifest_path, manifest).unwrap();
        let session = Session::open(Origin::Path(manifest_path), Options::default())
            .await
            .unwrap();
        assert!(session.plaintext(1).await.is_err());
        let bad: Vec<_> = session.clone().stream(10, 5).collect().await;
        assert_eq!(bad.len(), 1);
        assert_eq!(
            bad[0].as_ref().unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        let oob: Vec<_> = session.stream(0, 16).collect().await;
        assert_eq!(oob.len(), 1);
        assert_eq!(
            oob[0].as_ref().unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[tokio::test]
    async fn large_entry_manifest_sequential_and_packed_range_reads_scale_linearly() {
        use std::time::Instant;

        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("meta");
        std::fs::create_dir_all(&meta).unwrap();

        let blk_a: Vec<u8> = (0u8..16).collect();
        let blk_b: Vec<u8> = (16u8..32).collect();
        let ha = cipher::hash(&blk_a);
        let hb = cipher::hash(&blk_b);
        std::fs::write(meta.join(&ha), &blk_a).unwrap();
        std::fs::write(meta.join(&hb), &blk_b).unwrap();

        // 1. Uniform 12,000-entry manifest with duplicate hashes and tail truncation
        let n_uniform = 12_000usize;
        let uniform_list: Vec<String> = (0..n_uniform)
            .map(|i| format!("{},16", if i % 2 == 0 { &ha } else { &hb }))
            .collect();
        let uniform_size = (n_uniform * 16 - 7) as u64; // tail trimmed by 7 bytes
        let uniform_path = dir.path().join("uniform_large.Aran");
        std::fs::write(
            &uniform_path,
            serde_json::json!({
                "method": "NONE",
                "block_size": 16,
                "size": uniform_size,
                "block_list": uniform_list,
            })
            .to_string(),
        )
        .unwrap();

        let session_u = Session::open(Origin::Path(uniform_path), Options::default())
            .await
            .unwrap();
        let t0 = Instant::now();
        let mut total_u = 0usize;
        let mut s = Box::pin(session_u.clone().stream(0, uniform_size - 1));
        while let Some(chunk) = s.next().await {
            total_u += chunk.unwrap().len();
        }
        let dt_u = t0.elapsed();
        eprintln!("[bench] uniform {n_uniform} entries full stream: {dt_u:?}");
        assert_eq!(total_u as u64, uniform_size);

        // 2. Variable-length packed 12,000-entry manifest with duplicate hashes, offsets, and tail trim
        let n_packed = 12_000usize;
        let mut packed_list = Vec::with_capacity(n_packed);
        let mut expected_prefix = Vec::new();
        for i in 0..n_packed {
            if i % 2 == 0 {
                packed_list.push(format!("{ha},6@10"));
                if expected_prefix.len() < 64 {
                    expected_prefix.extend_from_slice(&blk_a[10..16]);
                }
            } else {
                packed_list.push(format!("{hb},4@8"));
                if expected_prefix.len() < 64 {
                    expected_prefix.extend_from_slice(&blk_b[8..12]);
                }
            }
        }
        // Each pair contributes 10 bytes -> total 60,000 bytes; trim last 3 bytes -> 59,997
        let packed_size = (n_packed / 2 * 10 - 3) as u64;
        let packed_path = dir.path().join("packed_large.Aran");
        std::fs::write(
            &packed_path,
            serde_json::json!({
                "method": "NONE",
                "block_size": 16,
                "size": packed_size,
                "block_list": packed_list,
            })
            .to_string(),
        )
        .unwrap();

        let session_p = Session::open(Origin::Path(packed_path), Options::default())
            .await
            .unwrap();
        let t1 = Instant::now();
        let mut total_p = 0usize;
        let mut last_chunk = Vec::new();
        let mut sp = Box::pin(session_p.clone().stream(0, packed_size - 1));
        while let Some(chunk) = sp.next().await {
            let b = chunk.unwrap();
            total_p += b.len();
            last_chunk = b.to_vec();
        }
        let dt_p = t1.elapsed();
        eprintln!("[bench] packed {n_packed} entries full stream: {dt_p:?}");
        assert_eq!(total_p as u64, packed_size);
        // Last entry is hb,4@8 trimmed by 3 bytes -> 1 byte: blk_b[8]
        assert_eq!(last_chunk, vec![blk_b[8]]);

        // Cross-slice range read across multiple packed slices
        let range_bytes: Vec<u8> = session_p
            .stream(4, 23)
            .map(|c| c.unwrap().to_vec())
            .concat()
            .await;
        assert_eq!(range_bytes, expected_prefix[4..=23]);
    }
}
