use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use routier_core::facts::{GpuInfo, HostFacts, ToolStatus};

pub const CACHE_FORMAT_VERSION: u32 = 1;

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

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Keyed version cache entry: invalidated whenever resolved path, file size,
/// mtime (`!=`), or shim status changes (handles Nix store paths & preserved mtimes).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedVersionEntry {
    pub resolved_path: String,
    pub size: u64,
    pub mtime_ns: i128,
    pub is_shim: bool,
    #[serde(default)]
    pub cmd_sig: String,
    pub status: ToolStatus,
    pub version: Option<String>,
    pub checked_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionCache {
    pub format: u32,
    pub entries: BTreeMap<String, CachedVersionEntry>,
}

impl Default for VersionCache {
    fn default() -> Self {
        Self {
            format: CACHE_FORMAT_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

/// Cached static GPU detection result (avoids waking sleeping dGPUs or slow OS queries).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuCache {
    pub format: u32,
    pub machine_id: String,
    pub gpus: Vec<GpuInfo>,
    pub collected_at: u64,
}

/// Cached TTL results for custom probes (keeps warm runs subprocess-free).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeTtlCache {
    pub format: u32,
    pub entries: BTreeMap<String, CachedProbeEntry>,
}

impl Default for ProbeTtlCache {
    fn default() -> Self {
        Self {
            format: CACHE_FORMAT_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedProbeEntry {
    pub value: String,
    pub checked_at: u64,
}

/// Cached remote host snapshot stored locally for offline fallback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteHostCache {
    pub format: u32,
    pub received_at: u64,
    #[serde(default)]
    pub routier_version: Option<String>,
    pub facts: HostFacts,
}

/// Negative cache entry remembering both timestamp and last error reason.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnreachableEntry {
    pub at: u64,
    #[serde(default)]
    pub error: String,
}

/// Short negative cache (60s) of unreachable hosts so repeated invocations don't stall.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnreachableCache {
    pub hosts: BTreeMap<String, UnreachableEntry>,
}

/// Cache directory layout helper.
#[derive(Debug, Clone)]
pub struct CachePaths {
    pub dir: PathBuf,
}

impl CachePaths {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn versions(&self, machine_id: &str) -> PathBuf {
        self.dir.join(format!("versions-{machine_id}.json"))
    }

    pub fn gpu(&self, machine_id: &str) -> PathBuf {
        self.dir.join(format!("gpu-{machine_id}.json"))
    }

    pub fn probes(&self, machine_id: &str) -> PathBuf {
        self.dir.join(format!("probes-{machine_id}.json"))
    }

    pub fn remote(&self, host: &str) -> PathBuf {
        let safe: String = host
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("remote-{safe}.json"))
    }

    pub fn unreachable(&self) -> PathBuf {
        self.dir.join("unreachable.json")
    }
}
