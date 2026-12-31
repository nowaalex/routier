use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::model::WhenPredicate;

/// Complete observed facts collected from a host (local or remote via `_rpc`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct HostFacts {
    pub host: String,
    #[serde(default)]
    pub machine_id: String,
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub wsl: bool,
    #[serde(default)]
    pub env_tags: Vec<String>,
    pub collected_at: u64,
    pub hw: HardwareFacts,
    pub live: LiveFacts,
    /// Observed tools keyed by stable tool ID (or extra binary name).
    #[serde(default)]
    pub tools: BTreeMap<String, ToolObservation>,
    /// Extra unmanaged executables discovered in user bin dirs (e.g. `~/.cargo/bin`).
    #[serde(default)]
    pub extra_bins: Vec<String>,
    /// Evaluated local custom probe results (e.g. `layr`, `rapl`, `cargo_cfg`).
    #[serde(default)]
    pub probes: BTreeMap<String, String>,
    /// Selected sysctl values collected locally (Linux/macOS).
    #[serde(default)]
    pub sysctls: BTreeMap<String, String>,
    /// Hashes/presence of checked env vars (stored as hashes/flags, never secret leaks unless non-secret).
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
}

impl HostFacts {
    /// Observation of `id` when the tool is installed and usable on this host.
    pub fn tool(&self, id: &str) -> Option<&ToolObservation> {
        self.tools.get(id).filter(|o| o.is_available())
    }

    pub fn has(&self, id: &str) -> bool {
        self.tool(id).is_some()
    }

    /// Value of custom probe `id`; older peers may report a missing one as `""`.
    pub fn probe(&self, id: &str) -> Option<&str> {
        self.probes
            .get(id)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }
}

/// Static/semi-static hardware profile of a host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct HardwareFacts {
    pub cpu: String,
    pub threads: usize,
    #[serde(default)]
    pub march: String,
    pub mem_gib: f64,
    #[serde(default)]
    pub gpus: Vec<GpuInfo>,
}

/// GPU adapter metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct GpuInfo {
    pub name: String,
    #[serde(default)]
    pub memory_kind: GpuMemoryKind,
    #[serde(default)]
    pub total_mib: Option<u64>,
}

/// GPU memory architecture distinction (critical for Apple Silicon unified vs discrete).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GpuMemoryKind {
    Dedicated,
    Shared,
    Unified,
    #[default]
    #[serde(other)]
    Unknown,
}

/// Whether a GPU name matches a known integrated / virtual / software GPU.
pub fn looks_integrated_gpu(name: &str) -> bool {
    const IGPU: &[&str] = &[
        "iris",
        "uhd",
        "hd graphics",
        "alder lake",
        "tiger lake",
        "raptor lake",
        "meteor lake",
        "lunar lake",
        "arrow lake",
        "comet lake",
        "ice lake",
        "granite ridge",
        "raphael",
        "phoenix",
        "hawkpoint",
        "hawk point",
        "strix",
        "rembrandt",
        "cezanne",
        "renoir",
        "picasso",
        "raven",
        "610m",
        "660m",
        "680m",
        "740m",
        "760m",
        "780m",
        "880m",
        "890m",
        "apple m",
        "llvmpipe",
        "virtio",
        "vmware",
        "qxl",
        "microsoft basic",
    ];
    let lower = name.to_ascii_lowercase();
    IGPU.iter().any(|m| lower.contains(m))
}

impl GpuInfo {
    /// Whether this adapter looks like a discrete GPU (dedicated VRAM, not integrated/virtual).
    pub fn is_discrete(&self) -> bool {
        if matches!(
            self.memory_kind,
            GpuMemoryKind::Unified | GpuMemoryKind::Shared
        ) || looks_integrated_gpu(&self.name)
        {
            return false;
        }
        if self.memory_kind == GpuMemoryKind::Dedicated {
            return true;
        }
        let lower = self.name.to_ascii_lowercase();
        [
            "arc ",
            "dg1",
            "dg2",
            "battlemage",
            "rtx ",
            "gtx ",
            "quadro",
            "tesla",
            "radeon rx",
            "radeon pro",
            "instinct",
        ]
        .iter()
        .any(|m| lower.contains(m))
    }
}

/// Live telemetry snapshot of a host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct LiveFacts {
    pub load_1m: Option<f64>,
    pub free_gib: f64,
    pub power: PowerState,
}

/// Power supply state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PowerState {
    #[default]
    Ac,
    Battery {
        percent: u8,
        charging: bool,
    },
    Unknown,
}

impl PowerState {
    pub fn display_short(&self) -> String {
        match self {
            Self::Ac => "AC".to_owned(),
            Self::Battery { percent, charging } => {
                let tag = if *charging { "AC" } else { "BAT" };
                format!("{tag} {percent}%")
            }
            Self::Unknown => "?".to_owned(),
        }
    }
}

/// Observation of a single tool on a host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct ToolObservation {
    pub status: ToolStatus,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub version_source: VersionSource,
    #[serde(default)]
    pub bin_name: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub resolved_path: Option<String>,
    #[serde(default)]
    pub is_shim: bool,
}

impl ToolObservation {
    pub fn is_available(&self) -> bool {
        self.status == ToolStatus::Present
    }

    pub fn display_value(&self) -> &str {
        match self.status {
            ToolStatus::Present => self.version.as_deref().unwrap_or("yes"),
            ToolStatus::Unverified => "unverified",
            ToolStatus::Absent => "no",
            ToolStatus::Unknown => "?",
            ToolStatus::Failed => "err",
        }
    }
}

/// Tri+ state status for an observed tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ToolStatus {
    Present,
    Unverified,
    #[default]
    Absent,
    Failed,
    #[serde(other)]
    Unknown,
}

/// How the version string was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum VersionSource {
    Metadata,
    Subprocess,
    Cache,
    #[default]
    #[serde(other)]
    None,
}

/// Lightweight context about the caller's current working directory / repository.
#[derive(Debug, Clone, Default)]
pub struct RepoContext {
    pub existing_files: BTreeSet<String>,
}

/// Static host & repository part of `WhenPredicate` (safe before tools are probed).
pub fn matches_when_env(pred: &WhenPredicate, facts: &HostFacts, repo: &RepoContext) -> bool {
    pred.os
        .as_deref()
        .is_none_or(|v| v.iter().any(|o| o.to_string() == facts.os))
        && pred
            .arch
            .as_deref()
            .is_none_or(|v| v.iter().any(|a| a.to_string() == facts.arch))
        && pred.wsl.is_none_or(|want| want == facts.wsl)
        && pred
            .repo
            .as_deref()
            .is_none_or(|v| v.iter().any(|f| repo.existing_files.contains(f)))
}

/// Tool-presence part of `WhenPredicate` (`has` and `has_any`).
pub fn matches_when_tools(pred: &WhenPredicate, has: impl Fn(&str) -> bool) -> bool {
    pred.has.iter().flatten().all(|t| has(t))
        && pred
            .has_any
            .as_deref()
            .is_none_or(|v| v.iter().any(|t| has(t)))
}

/// Evaluate a `WhenPredicate` against observed host facts and repo files.
pub fn matches_when(pred: &WhenPredicate, facts: &HostFacts, repo: &RepoContext) -> bool {
    matches_when_env(pred, facts, repo) && matches_when_tools(pred, |t| facts.has(t))
}
