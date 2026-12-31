use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::types::{
    ArchKind, BinName, BuiltinProbeId, EntityId, FactKey, HostId, OsKind, PackId, SchemaV1,
};

/// Shareable pack file (`packs/*.toml` or community pack).
///
/// Packs are strictly declarative and strictly typed:
/// - Zero `untagged` unions, zero `flatten` tricks, `deny_unknown_fields` everywhere.
/// - Cannot define SSH hosts, custom probes, or arbitrary `version_cmd` executions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PackFile {
    pub schema: SchemaV1,
    pub pack: PackMeta,
    #[serde(default)]
    pub groups: IndexMap<EntityId, GroupSpec>,
    #[serde(default)]
    pub tools: IndexMap<EntityId, PackToolSpec>,
    #[serde(default)]
    pub intents: IndexMap<EntityId, IntentSpec>,
    #[serde(default)]
    pub views: IndexMap<EntityId, ViewSpec>,
}

/// Metadata header of a shareable pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PackMeta {
    pub id: PackId,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub requires: Vec<PackId>,
}

/// User-level configuration (`~/.config/routier/config.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    #[serde(default)]
    pub schema: SchemaV1,
    #[serde(default)]
    pub packs: Option<Vec<String>>,
    #[serde(default)]
    pub default_view: Option<EntityId>,
    #[serde(default)]
    pub extra_bin_dirs: Vec<String>,
    #[serde(default)]
    pub ignore_extra: Vec<BinName>,
    #[serde(default)]
    pub groups: IndexMap<EntityId, GroupSpec>,
    #[serde(default)]
    pub tools: IndexMap<EntityId, UserToolSpec>,
    #[serde(default)]
    pub intents: IndexMap<EntityId, IntentSpec>,
    #[serde(default)]
    pub views: IndexMap<EntityId, ViewSpec>,
    #[serde(default)]
    pub probes: IndexMap<EntityId, CustomProbeSpec>,
    #[serde(default)]
    pub fleet: FleetConfig,
    #[serde(default)]
    pub hosts: IndexMap<HostId, HostConfig>,
    #[serde(default)]
    pub pick: IndexMap<EntityId, PickRule>,
    #[serde(default)]
    pub doctor: IndexMap<EntityId, DoctorRule>,
}

/// Repository-local configuration (`.routier.toml`).
///
/// Untrusted by default until explicitly approved by content SHA-256 via
/// `routier trust`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    #[serde(default)]
    pub schema: SchemaV1,
    #[serde(default)]
    pub default_view: Option<EntityId>,
    #[serde(default)]
    pub groups: IndexMap<EntityId, GroupSpec>,
    #[serde(default)]
    pub tools: IndexMap<EntityId, PackToolSpec>,
    #[serde(default)]
    pub intents: IndexMap<EntityId, IntentSpec>,
    #[serde(default)]
    pub views: IndexMap<EntityId, ViewSpec>,
}

/// Group metadata or patch with optional parent pointer (`in`) and display `rank`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    #[serde(rename = "in", default)]
    pub parent: Option<EntityId>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub rank: Option<u32>,
    #[serde(default)]
    pub remove: bool,
}

/// Strictly-typed tool specification allowed in shareable packs and `.routier.toml`.
///
/// Can only reference closed `BuiltinProbeId` recipes — never arbitrary commands.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PackToolSpec {
    #[serde(rename = "in", default)]
    pub group: Option<EntityId>,
    #[serde(default)]
    pub bin: Option<Vec<BinName>>,
    #[serde(default)]
    pub aka: Option<Vec<EntityId>>,
    #[serde(default)]
    pub probe: Option<BuiltinProbeId>,
    #[serde(default)]
    pub core: Option<bool>,
    #[serde(default)]
    pub os: Option<OsToolOverrides>,
    #[serde(default)]
    pub when: Option<WhenPredicate>,
    #[serde(default)]
    pub remove: bool,
}

/// Trusted user-config tool specification: extends `PackToolSpec` with an explicit
/// `version_cmd` argument vector (e.g. `version_cmd = ["--version"]`) for local tools.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UserToolSpec {
    #[serde(rename = "in", default)]
    pub group: Option<EntityId>,
    #[serde(default)]
    pub bin: Option<Vec<BinName>>,
    #[serde(default)]
    pub aka: Option<Vec<EntityId>>,
    #[serde(default)]
    pub probe: Option<BuiltinProbeId>,
    /// Explicit version probe arguments for trusted local tools (e.g. `["--version"]`).
    #[serde(default)]
    pub version_cmd: Option<Vec<String>>,
    #[serde(default)]
    pub core: Option<bool>,
    #[serde(default)]
    pub os: Option<OsToolOverrides>,
    #[serde(default)]
    pub when: Option<WhenPredicate>,
    #[serde(default)]
    pub remove: bool,
}

impl From<&PackToolSpec> for UserToolSpec {
    fn from(s: &PackToolSpec) -> Self {
        let s = s.clone();
        Self {
            group: s.group,
            bin: s.bin,
            aka: s.aka,
            probe: s.probe,
            version_cmd: None,
            core: s.core,
            os: s.os,
            when: s.when,
            remove: s.remove,
        }
    }
}

/// Per-OS executable/path overrides for a tool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OsToolOverrides {
    #[serde(default)]
    pub linux: Option<OsToolLocator>,
    #[serde(default)]
    pub macos: Option<OsToolLocator>,
    #[serde(default)]
    pub windows: Option<OsToolLocator>,
}

/// Executable names or well-known installation paths for a specific OS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct OsToolLocator {
    #[serde(default)]
    pub bin: Option<Vec<BinName>>,
    #[serde(default)]
    pub path: Option<Vec<String>>,
}

/// Closed-vocabulary predicate evaluated after probing.
/// Keys are logical-AND combined; values inside each list are logical-OR combined.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WhenPredicate {
    #[serde(default)]
    pub os: Option<Vec<OsKind>>,
    #[serde(default)]
    pub arch: Option<Vec<ArchKind>>,
    #[serde(default)]
    pub wsl: Option<bool>,
    #[serde(default)]
    pub has: Option<Vec<EntityId>>,
    #[serde(default)]
    pub has_any: Option<Vec<EntityId>>,
    #[serde(default)]
    pub repo: Option<Vec<String>>,
}

/// Workflow intent: title, aliases, tool-keyed picks, and keyed notes/caveats.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct IntentSpec {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub aka: Option<Vec<EntityId>>,
    #[serde(default)]
    pub pick: IndexMap<EntityId, PickSpec>,
    #[serde(default)]
    pub notes: IndexMap<EntityId, NoteSpec>,
    #[serde(default)]
    pub remove: bool,
}

/// Tool recommendation inside an intent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PickSpec {
    #[serde(rename = "for", default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub run: Option<Vec<String>>,
    #[serde(default)]
    pub when: Option<WhenPredicate>,
    #[serde(default)]
    pub remove: bool,
}

/// Keyed note/caveat inside an intent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NoteSpec {
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub remove: bool,
}

/// Declarative render view ("skin") over built-in renderers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ViewSpec {
    #[serde(default)]
    pub renderer: Option<RendererKind>,
    #[serde(default)]
    pub budget_bytes: Option<usize>,
    #[serde(default)]
    pub max_tools_per_group: Option<usize>,
    #[serde(default)]
    pub roots: Option<Vec<EntityId>>,
    #[serde(default)]
    pub order: Option<Vec<EntityId>>,
    #[serde(default)]
    pub remove: bool,
}

/// Built-in output renderer style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RendererKind {
    #[default]
    Agent,
    Tree,
    Minimal,
}

/// Trusted local custom probe definition (user config only).
///
/// Internally tagged by `kind` so every probe variant accepts only its own exact fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustomProbeSpec {
    Command {
        cmd: Vec<String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        rules: Vec<ProbeMatchRule>,
        #[serde(default)]
        default: Option<String>,
        #[serde(default)]
        show_in_summary: Option<bool>,
        #[serde(default)]
        when: Option<WhenPredicate>,
    },
    FileAccess {
        path: String,
        #[serde(default)]
        show_in_summary: Option<bool>,
        #[serde(default)]
        when: Option<WhenPredicate>,
    },
    FileHash {
        path: String,
        #[serde(default)]
        show_in_summary: Option<bool>,
        #[serde(default)]
        when: Option<WhenPredicate>,
    },
    Env {
        var: String,
        #[serde(default)]
        show_in_summary: Option<bool>,
        #[serde(default)]
        when: Option<WhenPredicate>,
    },
    Sysctl {
        key: String,
        #[serde(default)]
        show_in_summary: Option<bool>,
        #[serde(default)]
        when: Option<WhenPredicate>,
    },
    DirGlobLatest {
        path: String,
        prefix: String,
        #[serde(default)]
        default: Option<String>,
        #[serde(default)]
        show_in_summary: Option<bool>,
        #[serde(default)]
        when: Option<WhenPredicate>,
    },
}

impl CustomProbeSpec {
    pub fn show_in_summary(&self) -> bool {
        let opt = match self {
            Self::Command {
                show_in_summary, ..
            }
            | Self::FileAccess {
                show_in_summary, ..
            }
            | Self::FileHash {
                show_in_summary, ..
            }
            | Self::Env {
                show_in_summary, ..
            }
            | Self::Sysctl {
                show_in_summary, ..
            }
            | Self::DirGlobLatest {
                show_in_summary, ..
            } => *show_in_summary,
        };
        opt.unwrap_or(true)
    }

    pub fn when(&self) -> Option<&WhenPredicate> {
        match self {
            Self::Command { when, .. }
            | Self::FileAccess { when, .. }
            | Self::FileHash { when, .. }
            | Self::Env { when, .. }
            | Self::Sysctl { when, .. }
            | Self::DirGlobLatest { when, .. } => when.as_ref(),
        }
    }
}

/// Output matching rule for `command` custom probes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProbeMatchRule {
    pub contains: String,
    #[serde(default)]
    pub and_contains: Option<String>,
    pub value: String,
}

/// Fleet-level metadata in user config.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    #[serde(default)]
    pub hub: Option<HostId>,
    #[serde(default)]
    pub hosts: Vec<HostId>,
}

/// Host entry in user config.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    #[serde(default)]
    pub ssh: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub tags: Vec<EntityId>,
    #[serde(default)]
    pub bin: Option<String>,
    /// Optional command template showing agents how to run commands on this host
    /// (e.g. `layr snap -m wip && layr run --on {host} -- {cmd}` or `ssh {host} -- {cmd}`).
    #[serde(default)]
    pub exec_hint: Option<String>,
    #[serde(default)]
    pub unique: Vec<String>,
    #[serde(default)]
    pub avoid: Vec<String>,
    #[serde(default)]
    pub probes: IndexMap<EntityId, String>,
}

impl HostConfig {
    pub fn role(&self) -> &str {
        self.role.as_deref().unwrap_or("dev")
    }
}

/// Declarative doctor rule: one typed `FactKey`, one required discriminated `DoctorAssert`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DoctorRule {
    pub fact: FactKey,
    pub assert: DoctorAssert,
    #[serde(default)]
    pub scope: Option<DoctorScope>,
    #[serde(default)]
    pub when: Option<WhenPredicate>,
    #[serde(default)]
    pub severity: DoctorSeverity,
    #[serde(default)]
    pub fix: Option<String>,
}

/// Discriminated assertion operator for a doctor rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DoctorAssert {
    SameFleet,
    Eq { value: String },
    Min { value: String },
    Max { value: String },
    Present { value: bool },
}

/// Host cohort selector for doctor rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DoctorScope {
    #[serde(default)]
    pub tags: Vec<EntityId>,
    #[serde(default)]
    pub hosts: Vec<HostId>,
    #[serde(default)]
    pub exclude_hosts: Vec<HostId>,
}

/// Hard GPU filter for `routier pick --gpu` and `[pick.<intent>].require_gpu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum GpuFilter {
    Any,
    Discrete,
}

/// Declarative host-selection rule for `routier pick <intent>` and `routier guide`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PickRule {
    #[serde(default)]
    pub require_tools: Vec<EntityId>,
    #[serde(default)]
    pub require_tags: Vec<EntityId>,
    #[serde(default)]
    pub require_os: Vec<OsKind>,
    #[serde(default)]
    pub require_gpu: Option<GpuFilter>,
    #[serde(default)]
    pub require_ac: Option<bool>,
    #[serde(default)]
    pub min_threads: Option<usize>,
    #[serde(default)]
    pub prefer_tags: Vec<EntityId>,
    #[serde(default)]
    pub prefer_ac: Option<bool>,
    #[serde(default)]
    pub order: Vec<PickSortKey>,
}

/// Deterministic ranking criterion for `routier pick`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum PickSortKey {
    PreferTags,
    AcPower,
    AvailableMemoryDesc,
    LowLoad,
    ThreadsDesc,
    HostId,
}

/// Finding severity level in `routier doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum DoctorSeverity {
    #[default]
    Error,
    Warn,
}
