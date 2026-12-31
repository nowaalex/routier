use std::fs;
use std::path::{Path, PathBuf};

use etcetera::BaseStrategy;
use thiserror::Error;

use routier_core::facts::RepoContext;
use routier_core::merge::{CompiledCatalog, LayerTrust, PackLayer, compile_catalog};
use routier_core::model::{PackFile, RepoConfig, UserConfig};
use routier_core::validate::{LeakScanContext, validate_pack};

use crate::builtins::{BUILTIN_PACK_SOURCES, load_builtin_pack};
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
    #[error("unsafe community pack {path}: {message}")]
    UnsafePack { path: PathBuf, message: String },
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
    pub fn discover() -> Result<Self, ConfigError> {
        if let Ok(base) = std::env::var("ROUTIER_HOME")
            && !base.trim().is_empty()
        {
            let root = PathBuf::from(base);
            return Ok(Self {
                config_file: root.join("config/config.toml"),
                config_dir: root.join("config"),
                cache_dir: root.join("cache"),
                trust_file: root.join("state/trust.json"),
            });
        }
        let s =
            etcetera::choose_base_strategy().map_err(|e| ConfigError::BaseDirs(e.to_string()))?;
        let config_dir = s.config_dir().join("routier");
        let state_dir = s
            .state_dir()
            .unwrap_or_else(|| s.data_dir())
            .join("routier");
        Ok(Self {
            config_file: config_dir.join("config.toml"),
            config_dir,
            cache_dir: s.cache_dir().join("routier"),
            trust_file: state_dir.join("trust.json"),
        })
    }

    pub fn cache(&self) -> CachePaths {
        CachePaths::new(&self.cache_dir)
    }
}

/// Fully loaded application configuration + compiled catalog.
#[derive(Debug, Clone)]
pub struct LoadedEnv {
    pub paths: AppPaths,
    pub user: UserConfig,
    pub catalog: CompiledCatalog,
    pub repo_root: Option<PathBuf>,
    pub repo_ctx: RepoContext,
    pub config_warning: Option<String>,
    pub untrusted_repo_notice: Option<String>,
}

fn read_str(path: &Path) -> Result<String, ConfigError> {
    fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Load config, packs, and the trusted repo config. `lenient` (used by `_rpc`) degrades
/// config errors to a warning so an outdated peer still answers.
pub fn load_environment(cwd: &Path, lenient: bool) -> Result<LoadedEnv, ConfigError> {
    let paths = AppPaths::discover()?;
    let mut config_warning = None;

    let user = if paths.config_file.is_file() {
        match toml::from_str::<UserConfig>(&read_str(&paths.config_file)?) {
            Ok(cfg) => cfg,
            Err(e) if lenient => {
                config_warning = Some(format!(
                    "remote config parse error (using defaults): {}",
                    e.message()
                ));
                UserConfig::default()
            }
            Err(e) => {
                return Err(ConfigError::Toml {
                    path: paths.config_file,
                    message: format!("{e}\nhint: run `routier config example` for valid syntax"),
                });
            }
        }
    } else {
        UserConfig::default()
    };

    let default_packs = BUILTIN_PACK_SOURCES.iter().map(|(id, _)| (*id).to_owned());
    let pack_refs = (user.packs.clone()).unwrap_or_else(|| default_packs.collect());
    let mut owned_packs: Vec<(String, LayerTrust, PackFile)> = Vec::new();
    for pref in &pack_refs {
        if let Some(res) = load_builtin_pack(pref) {
            owned_packs.push((
                pref.clone(),
                LayerTrust::BuiltIn,
                res.map_err(ConfigError::BuiltinPack)?,
            ));
            continue;
        }
        let cand = expand_tilde(pref, &paths.config_dir);
        if cand.is_file() {
            let pack = match read_str(&cand).and_then(|raw| {
                toml::from_str::<PackFile>(&raw).map_err(|e| ConfigError::Toml {
                    path: cand.clone(),
                    message: e.to_string(),
                })
            }) {
                Ok(p) => p,
                Err(e) if lenient => {
                    config_warning = Some(format!("remote pack '{pref}' error (skipped): {e}"));
                    continue;
                }
                Err(e) => return Err(e),
            };
            let report = validate_pack(&pack, &LeakScanContext::default());
            if let Some(bad) =
                (report.issues.iter()).find(|i| i.message.contains("disallowed control/bidi"))
            {
                if lenient {
                    config_warning = Some(format!("remote unsafe pack '{pref}' (skipped)"));
                    continue;
                }
                return Err(ConfigError::UnsafePack {
                    path: cand,
                    message: format!("{}: {}", bad.path, bad.message),
                });
            }
            owned_packs.push((
                pack.pack.id.as_str().to_owned(),
                LayerTrust::CommunityPack,
                pack,
            ));
        } else if lenient {
            config_warning = Some(format!("remote missing pack '{pref}' (skipped)"));
        } else {
            return Err(ConfigError::UnknownPack { id: pref.clone() });
        }
    }

    let repo_root = find_repo_root(cwd);
    let repo_ctx = repo_root
        .as_deref()
        .map(collect_repo_context)
        .unwrap_or_default();
    let (mut repo_loaded, mut untrusted_repo_notice) = (None, None);
    if let Some(rf) = repo_root
        .as_ref()
        .map(|r| r.join(".routier.toml"))
        .filter(|p| p.is_file())
        && let Ok(bytes) = fs::read(&rf)
    {
        if TrustStore::load(&paths.trust_file).is_trusted(&rf, &bytes) {
            let rcfg: RepoConfig =
                toml::from_str(&String::from_utf8_lossy(&bytes)).map_err(|e| {
                    ConfigError::Toml {
                        path: rf.clone(),
                        message: e.to_string(),
                    }
                })?;
            repo_loaded = Some((
                format!("repo:{}", rf.display()),
                LayerTrust::RepoTrusted,
                rcfg,
            ));
        } else {
            untrusted_repo_notice = Some(format!(
                "ignoring untrusted {} (review and run `routier trust` to enable)",
                rf.display()
            ));
        }
    }

    let layers: Vec<PackLayer<'_>> = owned_packs
        .iter()
        .map(|(src, trust, pack)| PackLayer {
            source: src.clone(),
            trust: *trust,
            pack,
        })
        .collect();
    let repo_ref = repo_loaded.as_ref().map(|(s, t, c)| (s.as_str(), *t, c));
    let catalog = compile_catalog(&layers, &user, repo_ref);
    Ok(LoadedEnv {
        paths,
        user,
        catalog,
        repo_root,
        repo_ctx,
        config_warning,
        untrusted_repo_notice,
    })
}

/// Expand a leading `~/`; other relative paths are resolved against `relative_base`.
pub fn expand_tilde(raw: &str, relative_base: &Path) -> PathBuf {
    let rest = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"));
    match (rest, home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => relative_base.join(raw),
    }
}

pub fn home_dir() -> Option<PathBuf> {
    etcetera::home_dir().ok()
}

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

pub fn collect_repo_context(repo_root: &Path) -> RepoContext {
    let names = list_dir(repo_root).map(|(name, _)| name);
    RepoContext {
        existing_files: names.take(256).collect(),
    }
}

/// UTF-8 named entries of `dir` (empty when it cannot be read).
pub fn list_dir(dir: &Path) -> impl Iterator<Item = (String, PathBuf)> + use<> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries.filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
}
