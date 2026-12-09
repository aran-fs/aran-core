//! Ciphertext block sources: local pool, HTTP mirrors and their composition.
use super::{cipher::hash, manifest::MAX_MANIFEST_BYTES};
use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, thiserror::Error)]
pub enum FetchError {
    /// Only the host: block and manifest paths stay out of operator-visible errors.
    #[error("HTTP status {status} from {host}{}", redirect_note(.status))]
    Http { status: u16, host: String },
    /// The bytes have the wrong length (also what a wrong SM4 size guess produces).
    #[error("{0}")]
    SizeMismatch(String),
    #[error("{0}")]
    Integrity(String),
    /// Timeouts, resets and DNS failures: worth another attempt.
    #[error("{0}")]
    Transport(String),
    /// Missing locally or at peers; try the next source.
    #[error("{0}")]
    Absent(String),
    #[error("{0}")]
    Fatal(String),
    /// A body longer than the expected block: permanent, like `Fatal`.
    #[error("{0}")]
    TooLarge(String),
    /// The mirrors' retry budget ran out; `last` is the final mirror's error.
    #[error("after {attempts} attempt(s) over {mirrors} mirror(s) in {seconds:.1}s: {last}")]
    Exhausted {
        attempts: u32,
        mirrors: usize,
        seconds: f64,
        last: Box<FetchError>,
    },
    /// Every source of a fallback chain failed, listed in chain order.
    #[error("{}", list_sources(.0))]
    Sources(Vec<(&'static str, FetchError)>),
}

fn redirect_note(status: &u16) -> &'static str {
    if (300..400).contains(status) {
        " (redirects are not followed)"
    } else {
        ""
    }
}

fn list_sources(errors: &[(&'static str, FetchError)]) -> String {
    errors
        .iter()
        .map(|(name, error)| format!("{name}: {error}"))
        .collect::<Vec<_>>()
        .join("; ")
}

impl FetchError {
    /// Same classification as the Android SDK (`retryableHttpFailure`).
    pub fn retryable(&self) -> bool {
        match self {
            // Some CDN block gateways return 554 for temporary upstream failures.
            Self::Http { status, .. } => matches!(
                status,
                408 | 429 | 500 | 502 | 503 | 504 | 520 | 521 | 522 | 523 | 524 | 554
            ),
            Self::SizeMismatch(_) | Self::Integrity(_) | Self::Transport(_) => true,
            Self::Absent(_) | Self::Fatal(_) | Self::TooLarge(_) | Self::Sources(_) => false,
            Self::Exhausted { last, .. } => last.retryable(),
        }
    }

    /// The underlying error, looking through the retry summary.
    pub fn root(&self) -> &FetchError {
        match self {
            Self::Exhausted { last, .. } => last.root(),
            other => other,
        }
    }

    /// Whether this failure is what fetching at a wrong ciphertext size looks like.
    pub fn is_size_mismatch(&self) -> bool {
        match self.root() {
            Self::SizeMismatch(_) | Self::TooLarge(_) => true,
            Self::Sources(errors) => errors.iter().any(|(_, error)| error.is_size_mismatch()),
            _ => false,
        }
    }
}

#[cfg(test)]
pub fn verify(bytes: Vec<u8>, block: &str, size: usize) -> Result<Vec<u8>, FetchError> {
    verify_any(bytes, block, &[size])
}

pub fn verify_any(bytes: Vec<u8>, block: &str, sizes: &[usize]) -> Result<Vec<u8>, FetchError> {
    if !sizes.contains(&bytes.len()) {
        let expected = match sizes {
            [only] => only.to_string(),
            many => format!("{many:?}"),
        };
        return Err(FetchError::SizeMismatch(format!(
            "Block {block} is {} bytes, expected {expected}",
            bytes.len(),
        )));
    }
    let actual = hash(&bytes);
    if actual != block {
        return Err(FetchError::Integrity(format!(
            "Block {block} SHA-1 mismatch: got {actual}"
        )));
    }
    Ok(bytes)
}

pub trait BlockSource: Send + Sync {
    /// Returns the verified ciphertext of `block` (uppercase hash), exactly `size` bytes.
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>>;

    /// Returns the verified ciphertext of `block`, accepting any length in `sizes`.
    fn fetch_any<'a>(
        &'a self,
        block: &'a str,
        sizes: &'a [usize],
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            if sizes.is_empty() {
                return Err(FetchError::Fatal("No acceptable block sizes".into()));
            }
            let mut errors = Vec::with_capacity(sizes.len());
            for &size in sizes {
                match self.fetch(block, size).await {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) => errors.push(error),
                }
            }
            let error = errors
                .iter()
                .find(|error| !error.is_size_mismatch())
                .or(errors.last())
                .cloned()
                .expect("at least one ciphertext size");
            Err(error)
        })
    }

    /// Label for this source in a `Fallback` failure list.
    fn name(&self) -> &'static str {
        "source"
    }
}

/// Tries each source in order (local pool → P2P → HTTP), returning the first verified hit.
pub struct Fallback(pub Vec<Arc<dyn BlockSource>>);

impl BlockSource for Fallback {
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move { self.fetch_any(block, &[size]).await })
    }

    fn fetch_any<'a>(
        &'a self,
        block: &'a str,
        sizes: &'a [usize],
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            let mut errors = Vec::new();
            for source in &self.0 {
                match source.fetch_any(block, sizes).await {
                    Ok(bytes) => return verify_any(bytes, block, sizes),
                    Err(error) => errors.push((source.name(), error)),
                }
            }
            Err(match errors.len() {
                0 => FetchError::Absent("No .Aran block source".into()),
                1 => errors.remove(0).1,
                _ => FetchError::Sources(errors),
            })
        })
    }

    fn name(&self) -> &'static str {
        "fallback"
    }
}

/// P2P and HTTP at the same time for every block: the first verified block wins
/// and the other request is dropped, which cancels it (spec section B). Without
/// P2P this is plain HTTP; either way the winner is counted in the P2P stats.
pub struct Race {
    pub p2p: Option<Arc<dyn BlockSource>>,
    pub http: Arc<dyn BlockSource>,
}

impl BlockSource for Race {
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move { self.fetch_any(block, &[size]).await })
    }

    fn fetch_any<'a>(
        &'a self,
        block: &'a str,
        sizes: &'a [usize],
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            let stats = super::p2p::stats();
            let http = async {
                let bytes = self.http.fetch_any(block, sizes).await?;
                verify_any(bytes, block, sizes)
            };
            let Some(p2p) = &self.p2p else {
                let bytes = http.await?;
                stats.http_won(bytes.len(), false);
                return Ok(bytes);
            };
            let p2p = async {
                let bytes = p2p.fetch_any(block, sizes).await?;
                verify_any(bytes, block, sizes)
            };
            tokio::pin!(http);
            tokio::pin!(p2p);
            tokio::select! {
                result = &mut p2p => match result {
                    Ok(bytes) => {
                        stats.p2p_won(bytes.len(), true);
                        Ok(bytes)
                    }
                    Err(p2p_error) => match http.await {
                        Ok(bytes) => {
                            stats.http_won(bytes.len(), true);
                            Ok(bytes)
                        }
                        Err(http_error) => Err(FetchError::Sources(vec![
                            ("P2P", p2p_error),
                            ("HTTP", http_error),
                        ])),
                    },
                },
                result = &mut http => match result {
                    Ok(bytes) => {
                        stats.http_won(bytes.len(), true);
                        Ok(bytes)
                    }
                    Err(http_error) => match p2p.await {
                        Ok(bytes) => {
                            stats.p2p_won(bytes.len(), true);
                            Ok(bytes)
                        }
                        Err(p2p_error) => Err(FetchError::Sources(vec![
                            ("P2P", p2p_error),
                            ("HTTP", http_error),
                        ])),
                    },
                },
            }
        })
    }

    fn name(&self) -> &'static str {
        "race"
    }
}

/// `meta/` directory beside a local manifest.
pub struct LocalPool(pub PathBuf);

impl BlockSource for LocalPool {
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move { self.fetch_any(block, &[size]).await })
    }

    fn fetch_any<'a>(
        &'a self,
        block: &'a str,
        sizes: &'a [usize],
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            let path = self.0.join(block);
            match tokio::fs::metadata(&path).await {
                Ok(metadata)
                    if metadata.is_file() && sizes.iter().any(|&s| metadata.len() == s as u64) => {}
                Ok(metadata) if !metadata.is_file() => {
                    return Err(FetchError::Integrity(format!(
                        "Local block {} is not a regular file",
                        path.display()
                    )))
                }
                Ok(metadata) => {
                    return Err(FetchError::SizeMismatch(format!(
                        "Local block {} is {} bytes, expected {:?}",
                        path.display(),
                        metadata.len(),
                        sizes
                    )))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(FetchError::Absent(format!(
                        "Block not in local pool {}",
                        self.0.display()
                    )))
                }
                Err(error) => {
                    return Err(FetchError::Absent(format!(
                        "Cannot inspect local block {}: {error}",
                        path.display()
                    )))
                }
            }
            let bytes = tokio::fs::read(&path).await.map_err(|error| {
                FetchError::Absent(format!(
                    "Cannot read local block {}: {error}",
                    path.display()
                ))
            })?;
            verify_any(bytes, block, sizes)
        })
    }

    fn name(&self) -> &'static str {
        "local"
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HttpOptions {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    /// Rounds over all mirrors.
    pub attempts: u32,
    pub retry_base: Duration,
    pub retry_max: Duration,
}

impl Default for HttpOptions {
    /// docs/platforms.md: 5 s connect, 30 s read, 8 rounds, 250 ms doubling to 8 s.
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
            attempts: 8,
            retry_base: Duration::from_millis(250),
            retry_max: Duration::from_secs(8),
        }
    }
}

impl HttpOptions {
    pub fn retry_delay(&self, round: u32) -> Duration {
        let mut delay = self.retry_base;
        for _ in 1..round.min(31) {
            delay = (delay * 2).min(self.retry_max);
        }
        delay.min(self.retry_max)
    }
}

/// A manifest URL must be http(s), without credentials, query or fragment (the
/// Android SDK's `validateHttpUrl`); secrets never travel in block URLs.
pub fn validate_url(url: &url::Url) -> anyhow::Result<()> {
    // Name the broken rule without echoing the URL, which may carry secrets.
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        ".Aran URLs must use http or https, not {}",
        url.scheme()
    );
    anyhow::ensure!(url.host_str().is_some(), ".Aran URLs need a host");
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        ".Aran URLs must not contain credentials"
    );
    anyhow::ensure!(
        url.query().is_none(),
        ".Aran URLs must not have a query string"
    );
    anyhow::ensure!(
        url.fragment().is_none(),
        ".Aran URLs must not have a fragment"
    );
    Ok(())
}

/// Only these paired origins share manifests and block pools (Android `manifestUrls`).
pub fn mirror_urls(primary: &url::Url) -> Vec<url::Url> {
    let mut urls = vec![primary.clone()];
    if primary.scheme() != "https" || primary.port().is_some_and(|p| p != 443) {
        return urls;
    }
    let mirror = match primary.host_str().map(str::to_ascii_lowercase).as_deref() {
        Some("cdn.ivjn.cn") => "cdn.ivjn.us",
        Some("cdn.ivjn.us") => "cdn.ivjn.cn",
        _ => return urls,
    };
    let mut other = primary.clone();
    if other.set_host(Some(mirror)).is_ok() {
        urls.push(other);
    }
    urls
}

/// HTTP mirrors of one manifest: blocks live at each origin's root `/meta/<SHA1>`.
pub struct HttpMirrors {
    manifests: Vec<url::Url>,
    blocks: Vec<url::Url>,
    client: reqwest::Client,
    options: HttpOptions,
    /// The mirror that last succeeded is tried first.
    preferred: AtomicUsize,
}

fn host_of(url: &url::Url) -> String {
    url.host_str().unwrap_or_default().to_owned()
}

impl HttpMirrors {
    pub fn new(manifest: &url::Url, options: HttpOptions) -> anyhow::Result<Self> {
        validate_url(manifest)?;
        Self::with_mirrors(mirror_urls(manifest), options)
    }

    /// Explicit mirror list (tests use loopback servers, which never pair).
    pub fn with_mirrors(manifests: Vec<url::Url>, options: HttpOptions) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (1..=4).contains(&manifests.len()),
            "One to four .Aran mirrors are required"
        );
        let blocks = manifests
            .iter()
            .map(|url| url.join("/meta/"))
            .collect::<Result<Vec<_>, _>>()?;
        let client = crate::types::http_client_builder()?
            .connect_timeout(options.connect_timeout)
            .read_timeout(options.read_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            manifests,
            blocks,
            client,
            options,
            preferred: AtomicUsize::new(0),
        })
    }

    /// Host, cause chain and, for timeouts, the configured limits; never the URL.
    fn transport(&self, error: reqwest::Error, host: &str) -> FetchError {
        let error = error.without_url();
        let mut message = if error.is_timeout() {
            format!(
                "{host} timed out (connect {:?} / read {:?})",
                self.options.connect_timeout, self.options.read_timeout
            )
        } else if error.is_connect() {
            format!("Cannot connect to {host}")
        } else {
            format!("Request to {host} failed")
        };
        let mut seen = Vec::new();
        let mut cause: Option<&dyn std::error::Error> = Some(&error);
        while let Some(current) = cause {
            let text = current.to_string();
            if !seen.contains(&text) {
                message.push_str(": ");
                message.push_str(&text);
                seen.push(text);
            }
            cause = current.source();
        }
        FetchError::Transport(message)
    }

    async fn get(&self, url: url::Url, limit: usize) -> Result<Vec<u8>, FetchError> {
        let host = host_of(&url);
        let mut response = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|error| self.transport(error, &host))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(FetchError::Http { status, host });
        }
        let too_large = |length: u64| {
            FetchError::TooLarge(format!(
                "HTTP body from {host} exceeds the .Aran limit ({length} > {limit} bytes)"
            ))
        };
        if let Some(length) = response.content_length().filter(|&l| l > limit as u64) {
            return Err(too_large(length));
        }
        let mut body =
            Vec::with_capacity(response.content_length().unwrap_or(0).min(limit as u64) as usize);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| self.transport(error, &host))?
        {
            if body.len() + chunk.len() > limit {
                return Err(too_large((body.len() + chunk.len()) as u64));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn head(&self, url: url::Url) -> Result<(), FetchError> {
        let host = host_of(&url);
        let response = self
            .client
            .head(url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|error| self.transport(error, &host))?;
        match response.status().as_u16() {
            200 => Ok(()),
            status => Err(FetchError::Http { status, host }),
        }
    }

    /// Tries every enabled mirror per round, backing off between rounds; a mirror
    /// that fails permanently (403/404, oversized body) is skipped from then on.
    async fn attempt<'a, T, F>(&'a self, operation: F) -> Result<T, FetchError>
    where
        F: Fn(usize) -> BoxFuture<'a, Result<T, FetchError>>,
    {
        let count = self.manifests.len();
        let start = self.preferred.load(Ordering::Relaxed) % count;
        let mut enabled = vec![true; count];
        let mut failure = FetchError::Transport("No .Aran mirror attempted".into());
        let began = Instant::now();
        let mut attempts = 0;
        for round in 1..=self.options.attempts {
            for offset in 0..count {
                let index = (start + offset) % count;
                if !enabled[index] {
                    continue;
                }
                attempts += 1;
                match operation(index).await {
                    Ok(value) => {
                        self.preferred.store(index, Ordering::Relaxed);
                        return Ok(value);
                    }
                    Err(error) => {
                        enabled[index] = error.retryable();
                        failure = error;
                    }
                }
            }
            if round == self.options.attempts || !enabled.iter().any(|on| *on) {
                break;
            }
            tokio::time::sleep(self.options.retry_delay(round)).await;
        }
        Err(FetchError::Exhausted {
            attempts,
            mirrors: count,
            seconds: began.elapsed().as_secs_f64(),
            last: Box::new(failure),
        })
    }

    pub async fn read_manifest(&self) -> Result<Vec<u8>, FetchError> {
        self.attempt(|index| Box::pin(self.get(self.manifests[index].clone(), MAX_MANIFEST_BYTES)))
            .await
    }

    /// HEAD `/meta/<SHA1>` with the same mirror order and retry budget as `fetch`.
    pub async fn warm(&self, block: &str) -> Result<(), FetchError> {
        self.attempt(|index| {
            let url = self.blocks[index].join(block);
            Box::pin(async move {
                self.head(url.map_err(|e| FetchError::Fatal(e.to_string()))?)
                    .await
            })
        })
        .await
    }
}

impl BlockSource for HttpMirrors {
    fn fetch<'a>(
        &'a self,
        block: &'a str,
        size: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        Box::pin(async move { self.fetch_any(block, &[size]).await })
    }

    fn fetch_any<'a>(
        &'a self,
        block: &'a str,
        sizes: &'a [usize],
    ) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
        let max_size = sizes.iter().copied().max().unwrap_or(0);
        Box::pin(self.attempt(move |index| {
            let url = self.blocks[index].join(block);
            Box::pin(async move {
                let url = url.map_err(|e| FetchError::Fatal(e.to_string()))?;
                verify_any(self.get(url, max_size).await?, block, sizes)
            })
        }))
    }

    fn name(&self) -> &'static str {
        "HTTP"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_paired_cdn_hosts_mirror_each_other() {
        let url = url::Url::parse("https://cdn.ivjn.cn/a/b.mp4.Aran").unwrap();
        let urls = mirror_urls(&url);
        assert_eq!(urls[1].as_str(), "https://cdn.ivjn.us/a/b.mp4.Aran");
        assert_eq!(
            mirror_urls(&url::Url::parse("https://CDN.IVJN.US/x.Aran").unwrap())[1].host_str(),
            Some("cdn.ivjn.cn")
        );
        for other in [
            "https://example.com/x.Aran",
            "http://cdn.ivjn.cn/x.Aran",
            "https://cdn.ivjn.cn:8443/x.Aran",
        ] {
            assert_eq!(
                mirror_urls(&url::Url::parse(other).unwrap()).len(),
                1,
                "{other}"
            );
        }
    }

    #[test]
    fn retry_delay_doubles_and_caps() {
        let options = HttpOptions::default();
        let delays: Vec<_> = (1..=8)
            .map(|r| options.retry_delay(r).as_millis())
            .collect();
        assert_eq!(delays, vec![250, 500, 1000, 2000, 4000, 8000, 8000, 8000]);
    }

    #[test]
    fn urls_with_secrets_query_or_fragment_are_rejected() {
        for url in [
            "https://u:p@cdn.ivjn.cn/x.Aran",
            "https://cdn.ivjn.cn/x.Aran?key=1",
            "https://cdn.ivjn.cn/x.Aran#f",
            "ftp://cdn/x.Aran",
        ] {
            assert!(
                validate_url(&url::Url::parse(url).unwrap()).is_err(),
                "{url}"
            );
        }
    }

    fn http(status: u16) -> FetchError {
        FetchError::Http {
            status,
            host: "cdn.ivjn.cn".into(),
        }
    }

    #[test]
    fn permanent_http_failures_are_not_retried() {
        assert!(http(554).retryable());
        assert!(http(503).retryable());
        assert!(!http(404).retryable());
        assert!(!http(403).retryable());
        assert!(FetchError::Integrity("X".into()).retryable());
        assert!(FetchError::SizeMismatch("X".into()).retryable());
    }

    #[test]
    fn messages_name_the_host_redirects_and_each_failed_source() {
        assert_eq!(http(404).to_string(), "HTTP status 404 from cdn.ivjn.cn");
        assert_eq!(
            http(302).to_string(),
            "HTTP status 302 from cdn.ivjn.cn (redirects are not followed)"
        );
        let exhausted = FetchError::Exhausted {
            attempts: 3,
            mirrors: 2,
            seconds: 1.5,
            last: Box::new(http(503)),
        };
        assert_eq!(
            exhausted.to_string(),
            "after 3 attempt(s) over 2 mirror(s) in 1.5s: HTTP status 503 from cdn.ivjn.cn"
        );
        assert!(matches!(
            exhausted.root(),
            FetchError::Http { status: 503, .. }
        ));
        let listed = FetchError::Sources(vec![
            ("P2P", FetchError::Absent("No P2P peer answered".into())),
            ("HTTP", exhausted),
        ]);
        let text = listed.to_string();
        assert!(
            text.starts_with("P2P: No P2P peer answered; HTTP: after 3"),
            "{text}"
        );
        assert!(!listed.is_size_mismatch());
    }

    #[test]
    fn size_and_hash_mismatches_are_reported_separately() {
        let block = hash(&[1u8; 4]);
        let short = verify(vec![1u8; 3], &block, 4).unwrap_err();
        assert!(matches!(short, FetchError::SizeMismatch(_)), "{short}");
        assert!(short.to_string().contains("3 bytes, expected 4"), "{short}");
        assert!(short.is_size_mismatch());
        let wrong = verify(vec![2u8; 4], &block, 4).unwrap_err();
        assert!(matches!(wrong, FetchError::Integrity(_)), "{wrong}");
        assert!(wrong.to_string().contains("SHA-1 mismatch"), "{wrong}");
        assert!(!wrong.is_size_mismatch());
    }

    #[test]
    fn rejected_urls_name_the_rule_without_echoing_the_url() {
        let error =
            validate_url(&url::Url::parse("https://cdn.ivjn.cn/x.Aran?key=s3cret").unwrap())
                .unwrap_err()
                .to_string();
        assert!(error.contains("query"), "{error}");
        assert!(!error.contains("s3cret"), "{error}");
    }

    /// A source that answers after `delay`: the right bytes, wrong bytes, or an error.
    struct Timed {
        delay: Duration,
        bytes: Option<Vec<u8>>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl BlockSource for Timed {
        fn fetch<'a>(&'a self, _: &'a str, _: usize) -> BoxFuture<'a, Result<Vec<u8>, FetchError>> {
            struct OnDrop(Arc<std::sync::atomic::AtomicBool>, bool);
            impl Drop for OnDrop {
                fn drop(&mut self) {
                    if !self.1 {
                        self.0.store(true, Ordering::Relaxed);
                    }
                }
            }
            Box::pin(async move {
                let mut guard = OnDrop(self.dropped.clone(), false);
                tokio::time::sleep(self.delay).await;
                guard.1 = true;
                self.bytes
                    .clone()
                    .ok_or_else(|| FetchError::Absent("nothing here".into()))
            })
        }
    }

    fn timed(ms: u64, bytes: Option<Vec<u8>>) -> (Arc<dyn BlockSource>, Arc<std::sync::atomic::AtomicBool>) {
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Arc::new(Timed {
                delay: Duration::from_millis(ms),
                bytes,
                dropped: dropped.clone(),
            }),
            dropped,
        )
    }

    #[tokio::test]
    async fn race_takes_the_first_verified_block_and_cancels_the_other() {
        let data = b"race block".to_vec();
        let block = hash(&data);
        // HTTP faster: P2P is dropped (cancelled) mid-flight.
        let (p2p, p2p_dropped) = timed(500, Some(data.clone()));
        let (http, _) = timed(20, Some(data.clone()));
        let race = Race { p2p: Some(p2p), http };
        let started = Instant::now();
        assert_eq!(race.fetch(&block, data.len()).await.unwrap(), data);
        assert!(started.elapsed() < Duration::from_millis(300));
        assert!(p2p_dropped.load(Ordering::Relaxed), "P2P was not cancelled");
        // P2P faster: HTTP is cancelled.
        let (p2p, _) = timed(20, Some(data.clone()));
        let (http, http_dropped) = timed(500, Some(data.clone()));
        let race = Race { p2p: Some(p2p), http };
        assert_eq!(race.fetch(&block, data.len()).await.unwrap(), data);
        assert!(http_dropped.load(Ordering::Relaxed), "HTTP was not cancelled");
        // Wrong bytes from the faster side do not win; the other side's do.
        let (p2p, _) = timed(10, Some(b"tampered!!".to_vec()));
        let (http, _) = timed(60, Some(data.clone()));
        let race = Race { p2p: Some(p2p), http };
        assert_eq!(race.fetch(&block, data.len()).await.unwrap(), data);
        // Both fail: one error naming both sides.
        let (p2p, _) = timed(10, None);
        let (http, _) = timed(30, None);
        let race = Race { p2p: Some(p2p), http };
        let error = race.fetch(&block, data.len()).await.unwrap_err().to_string();
        assert!(error.starts_with("P2P: nothing here; HTTP: nothing here"), "{error}");
        // Without P2P it is plain HTTP.
        let (http, _) = timed(5, Some(data.clone()));
        let race = Race { p2p: None, http };
        assert_eq!(race.fetch(&block, data.len()).await.unwrap(), data);
    }
}
