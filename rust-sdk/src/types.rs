//! Shared configuration, settings, and telemetry types for the Aran Rust SDK.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Default P2P group joined when no explicit group is configured.
pub const DEFAULT_P2P_GROUP: &str = "ivjncn";
/// Default P2P discovery endpoint for [`DEFAULT_P2P_GROUP`].
pub const DEFAULT_P2P_DISCOVERY: &str = "https://p2p.ivjn.us";

/// WAN seeding rate when enabled without an explicit limit (bytes/s).
pub const DEFAULT_P2P_SEED_WAN_LIMIT: u64 = 1024 * 1024;
/// Maximum allowed WAN seeding rate limit (10 GiB/s; 0 means unlimited).
pub const MAX_P2P_SEED_WAN_LIMIT: u64 = 10 * 1024 * 1024 * 1024;

/// P2P group parameters for a `.Aran` source or resident seeder node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pGroup {
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// Explicitly opt out of the default P2P group for this `.Aran` source.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

impl P2pGroup {
    pub fn default_group() -> Self {
        Self {
            group: DEFAULT_P2P_GROUP.into(),
            discovery: Some(DEFAULT_P2P_DISCOVERY.into()),
            ..Default::default()
        }
    }

    pub fn opted_out() -> Self {
        Self {
            group: DEFAULT_P2P_GROUP.into(),
            disabled: true,
            ..Default::default()
        }
    }
}

/// Device-wide `.Aran` P2P settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSettings {
    /// Master switch: off means no P2P fetches, no discovery registration, no seeding.
    pub enabled: bool,
    /// Serve cached blocks to WAN peers (LAN peers are always served while enabled).
    pub seed_wan: bool,
    /// WAN upload limit in bytes per second; 0 means unlimited.
    pub seed_wan_limit: u64,
    /// Direct-connection active discovery & NAT pre-warming (default false).
    #[serde(default)]
    pub active_discovery: bool,
}

impl Default for P2pSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            seed_wan: false,
            seed_wan_limit: DEFAULT_P2P_SEED_WAN_LIMIT,
            active_discovery: false,
        }
    }
}

/// Partial update for [`P2pSettings`]; absent fields keep their current value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pSettingsPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_wan: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_wan_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_discovery: Option<bool>,
}

impl P2pSettingsPatch {
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.seed_wan.is_none()
            && self.seed_wan_limit.is_none()
            && self.active_discovery.is_none()
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        match self.seed_wan_limit {
            Some(limit) if limit > MAX_P2P_SEED_WAN_LIMIT => {
                Err("P2P WAN upload limit must be at most 10 GiB/s (0 = unlimited)")
            }
            _ => Ok(()),
        }
    }

    pub fn apply(&self, target: &mut P2pSettings) {
        if let Some(enabled) = self.enabled {
            target.enabled = enabled;
        }
        if let Some(seed_wan) = self.seed_wan {
            target.seed_wan = seed_wan;
        }
        if let Some(limit) = self.seed_wan_limit {
            target.seed_wan_limit = limit;
        }
        if let Some(active) = self.active_discovery {
            target.active_discovery = active;
        }
    }
}

/// Snapshot of P2P node status, counters, and disk block cache usage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pStatus {
    pub enabled: bool,
    /// Registered with at least one discovery service.
    pub registered: bool,
    pub groups: Vec<String>,
    /// This device's server-reflexive address as seen by discovery STUN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srflx: Option<String>,
    pub peers_known: u32,
    /// Peers that answered a ping recently (hole punched or directly reachable).
    pub peers_reachable: u32,
    pub p2p_blocks: u64,
    pub p2p_bytes: u64,
    pub http_blocks: u64,
    pub http_bytes: u64,
    pub race_p2p_wins: u64,
    pub race_http_wins: u64,
    pub uploaded_lan_bytes: u64,
    pub uploaded_wan_bytes: u64,
    /// Blocks and bytes currently in the device's `.Aran` block cache.
    pub cache_blocks: u64,
    pub cache_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_peers: Vec<P2pPeerStat>,
}

/// Summary of blocks and bytes removed by clearing the disk cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pCacheCleared {
    pub blocks: u64,
    pub bytes: u64,
}

/// Per-peer transfer counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pPeerStat {
    /// First 8 characters of the peer id (or of the static address).
    pub id8: String,
    pub address: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
}

/// Result returned by [`crate::p2p_action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pActionResult {
    pub settings: P2pSettings,
    pub status: P2pStatus,
    pub cleared: Option<P2pCacheCleared>,
}

/// Custom factory for building `reqwest::ClientBuilder` instances used by HTTP
/// block mirrors and P2P discovery calls.
pub type HttpClientBuilderFn = fn() -> anyhow::Result<reqwest::ClientBuilder>;

static HTTP_CLIENT_BUILDER: OnceLock<HttpClientBuilderFn> = OnceLock::new();

/// Installs a process-wide custom `reqwest::ClientBuilder` factory (for example,
/// custom rustls root CAs or DNS resolver). Must be called before opening
/// sessions or P2P nodes; subsequent calls are ignored.
pub fn set_http_client_builder(factory: HttpClientBuilderFn) {
    let _ = HTTP_CLIENT_BUILDER.set(factory);
}

pub(crate) fn http_client_builder() -> anyhow::Result<reqwest::ClientBuilder> {
    if let Some(factory) = HTTP_CLIENT_BUILDER.get() {
        return factory();
    }
    Ok(reqwest::Client::builder().tcp_nodelay(true))
}
