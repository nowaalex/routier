use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use routier_core::facts::{GpuInfo, HostFacts, ToolStatus};

/// Bump to orphan every older cache file after an incompatible change.
const CACHE_DIR_VERSION: &str = "v2";

/// Atomic JSON write using a same-directory temporary file.
pub fn write_json_atomic<T: Serialize>(path: &Path, data: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)?;
    let bytes = serde_json::to_vec(data)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    tmp.write_all(&bytes)?;
    tmp.write_all(b"\n")?;
    tmp.flush()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Best-effort cache write that never fails the user command.
pub fn write_cache_best_effort<T: Serialize>(path: &Path, data: &T) {
    let _ = write_json_atomic(path, data);
}

pub fn read_json_best_effort<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Cached value, or the default when missing, unreadable, or bypassed by `--fresh`.
pub fn load_cache<T: DeserializeOwned + Default>(path: &Path, fresh: bool) -> T {
    let cached = (!fresh).then(|| read_json_best_effort(path)).flatten();
    cached.unwrap_or_default()
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// True when `ts` is non-zero and strictly within `ttl` seconds of `now`.
pub fn is_fresh(ts: u64, now: u64, ttl: u64) -> bool {
    ts > 0 && now.saturating_sub(ts) < ttl
}

/// Version probe result, valid while `stamp` (path, size, mtime, probe command) still matches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedVersion {
    pub stamp: String,
    pub status: ToolStatus,
    pub version: Option<String>,
    pub checked_at: u64,
}

/// Cached static GPU detection result (avoids waking sleeping dGPUs or slow OS queries).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GpuCache {
    pub gpus: Vec<GpuInfo>,
    pub collected_at: u64,
}

/// Cached custom probe value (keeps warm runs subprocess-free within its TTL).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedProbe {
    pub value: String,
    pub checked_at: u64,
}

/// Cached remote host snapshot stored locally for offline fallback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteHostCache {
    pub received_at: u64,
    pub routier_version: Option<String>,
    pub facts: HostFacts,
}

/// Negative cache entry: last failure of a host, so repeated invocations don't stall.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Unreachable {
    pub at: u64,
    pub error: String,
}

/// Cache directory layout helper.
#[derive(Debug, Clone)]
pub struct CachePaths(PathBuf);

impl CachePaths {
    pub fn new(dir: &Path) -> Self {
        Self(dir.join(CACHE_DIR_VERSION))
    }

    /// `key` is a machine ID or a validated `HostId`, so it is always filename-safe.
    pub fn file(&self, kind: &str, key: &str) -> PathBuf {
        self.0.join(format!("{kind}-{key}.json"))
    }

    pub fn unreachable(&self) -> PathBuf {
        self.0.join("unreachable.json")
    }

    /// Legacy v1 path (`<cache_dir>/remote-<host>.json`) for seamless offline upgrades.
    pub fn legacy_remote(&self, host: &str) -> Option<PathBuf> {
        Some(self.0.parent()?.join(format!("remote-{host}.json")))
    }
}
