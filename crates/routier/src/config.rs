use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use etcetera::BaseStrategy;
use thiserror::Error;

use routier_core::facts::RepoContext;
use routier_core::merge::{CompiledCatalog, LayerTrust, PackLayer, compile_catalog};
use routier_core::model::{PackFile, RepoConfig, UserConfig};

use crate::builtins::{DEFAULT_PACK_IDS, load_builtin_pack};
use crate::cache::CachePaths;
use crate::trust::TrustStore;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("could not determine base directories: {0}")]
    BaseDirs(String),

    #[error("failed to read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML in {path}:\n{message}")]
    Toml { path: PathBuf, message: String },

    #[error("unknown pack '{id}' (not a built-in pack and not an existing local TOML path)")]
    UnknownPack { id: String },

    #[error("{0}")]
    BuiltinPack(String),
}

/// Resolved filesystem paths for Routier configuration, cache, and state.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub cache_dir: PathBuf,
    pub trust_file: PathBuf,
}

impl AppPaths {
    /// Discover XDG-style directories on Unix/macOS and native `AppData` on Windows.
    pub fn discover() -> Result<Self, ConfigError> {
        // Explicit override for tests & sandboxes
        if let Ok(base) = std::env::var("ROUTIER_HOME")
            && !base.trim().is_empty()
        {
            let root = PathBuf::from(base);
            return Ok(Self {
                config_dir: root.join("config"),
                config_file: root.join("config").join("config.toml"),
                cache_dir: root.join("cache"),
                trust_file: root.join("state").join("trust.json"),
            });
        }

        #[cfg(windows)]
        let strategy =
            etcetera::choose_native_strategy().map_err(|e| ConfigError::BaseDirs(e.to_string()))?;

        #[cfg(not(windows))]
        let strategy =
            etcetera::choose_base_strategy().map_err(|e| ConfigError::BaseDirs(e.to_string()))?;

        let config_dir = strategy.config_dir().join("routier");
        let cache_dir = strategy.cache_dir().join("routier");
        let state_dir = strategy
            .state_dir()
            .unwrap_or_else(|| strategy.data_dir())
            .join("routier");

        Ok(Self {
            config_file: config_dir.join("config.toml"),
            config_dir,
            cache_dir,
            trust_file: state_dir.join("trust.json"),
        })
    }

    pub fn cache(&self) -> CachePaths {
        CachePaths::new(self.cache_dir.clone())
    }
}

/// Fully loaded application configuration + compiled catalog.
#[derive(Debug, Clone)]
pub struct LoadedEnv {
    pub paths: AppPaths,
    pub user: UserConfig,
    pub catalog: CompiledCatalog,
    pub repo_ctx: RepoContext,
    pub repo_config_path: Option<PathBuf>,
    pub repo_trusted: bool,
}

/// Load user config, resolve active packs (built-in + local paths), check
/// optional repo-local `.routier.toml` trust, and compile the catalog.
pub fn load_environment(cwd: &Path) -> Result<LoadedEnv, ConfigError> {
    let paths = AppPaths::discover()?;

    let user = if paths.config_file.is_file() {
        let raw = fs::read_to_string(&paths.config_file).map_err(|source| ConfigError::Io {
            path: paths.config_file.clone(),
            source,
        })?;
        let cfg: UserConfig = toml::from_str(&raw).map_err(|e| ConfigError::Toml {
            path: paths.config_file.clone(),
            message: e.to_string(),
        })?;
        cfg
    } else {
        UserConfig::default()
    };

    // Resolve ordered pack list
    let pack_refs: Vec<String> = user
        .packs
        .clone()
        .unwrap_or_else(|| DEFAULT_PACK_IDS.iter().map(|s| (*s).to_owned()).collect());

    let mut owned_packs: Vec<(String, LayerTrust, PackFile)> = Vec::new();
    for pref in &pack_refs {
        if let Some(res) = load_builtin_pack(pref) {
            let builtin = res.map_err(ConfigError::BuiltinPack)?;
            owned_packs.push((pref.clone(), LayerTrust::BuiltIn, builtin));
            continue;
        }
        // Local path pack (relative to config_dir or absolute)
        let candidate = expand_tilde(pref, &paths.config_dir);
        if candidate.is_file() {
            let raw = fs::read_to_string(&candidate).map_err(|source| ConfigError::Io {
                path: candidate.clone(),
                source,
            })?;
            let pack: PackFile = toml::from_str(&raw).map_err(|e| ConfigError::Toml {
                path: candidate.clone(),
                message: e.to_string(),
            })?;
            owned_packs.push((
                pack.pack.id.as_str().to_owned(),
                LayerTrust::CommunityPack,
                pack,
            ));
        } else {
            return Err(ConfigError::UnknownPack { id: pref.clone() });
        }
    }

    // Check repo-local `.routier.toml` (searching cwd upwards up to git root)
    let repo_root = find_repo_root(cwd);
    let repo_ctx = repo_root
        .as_deref()
        .map(collect_repo_context)
        .unwrap_or_default();
    let repo_file = repo_root.as_ref().map(|r| r.join(".routier.toml"));
    let mut repo_trusted = false;
    let mut repo_loaded: Option<(String, LayerTrust, RepoConfig)> = None;
    let mut repo_config_path = None;

    if let Some(repo_file) = repo_file
        && repo_file.is_file()
    {
        let bytes = fs::read(&repo_file).map_err(|source| ConfigError::Io {
            path: repo_file.clone(),
            source,
        })?;
        let raw = String::from_utf8_lossy(&bytes);
        let rcfg: RepoConfig = toml::from_str(&raw).map_err(|e| ConfigError::Toml {
            path: repo_file.clone(),
            message: e.to_string(),
        })?;
        let trust_store = TrustStore::load(&paths.trust_file);
        repo_trusted = trust_store.is_trusted(&repo_file, &bytes);
        let trust = if repo_trusted {
            LayerTrust::RepoTrusted
        } else {
            LayerTrust::RepoUntrusted
        };
        repo_config_path = Some(repo_file.clone());
        repo_loaded = Some((format!("repo:{}", repo_file.display()), trust, rcfg));
    }

    let layers: Vec<PackLayer<'_>> = owned_packs
        .iter()
        .map(|(src, trust, pack)| PackLayer {
            source: src.clone(),
            trust: *trust,
            pack,
        })
        .collect();

    let repo_ref = repo_loaded
        .as_ref()
        .map(|(src, trust, cfg)| (src.as_str(), *trust, cfg));

    let catalog = compile_catalog(&layers, &user, repo_ref);

    Ok(LoadedEnv {
        paths,
        user,
        catalog,
        repo_ctx,
        repo_config_path,
        repo_trusted,
    })
}

pub fn expand_tilde(raw: &str, relative_base: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        relative_base.join(p)
    }
}

pub fn home_dir() -> Option<PathBuf> {
    etcetera::home_dir().ok()
}

/// Walk up from `cwd` looking for `.git` or `.routier.toml` (bounded at 16 levels).
/// Returns `None` if not inside a repository (never treats `$HOME` itself as a repo).
pub fn find_repo_root(cwd: &Path) -> Option<PathBuf> {
    let home = home_dir().and_then(|h| fs::canonicalize(h).ok());
    let mut cur = cwd.to_path_buf();
    for _ in 0..16 {
        let is_home = home
            .as_ref()
            .is_some_and(|h| fs::canonicalize(&cur).ok().as_ref() == Some(h));
        if !is_home && (cur.join(".git").exists() || cur.join(".routier.toml").is_file()) {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

/// Collect a bounded set of top-level marker filenames present in `repo_root`.
pub fn collect_repo_context(repo_root: &Path) -> RepoContext {
    let mut existing_files = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(repo_root) {
        for entry in entries.flatten().take(256) {
            if let Some(name) = entry.file_name().to_str() {
                existing_files.insert(name.to_owned());
            }
        }
    }
    RepoContext { existing_files }
}
