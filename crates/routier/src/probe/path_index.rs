use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};

use crate::config::{expand_tilde, home_dir, list_dir};
use crate::trust::{canonicalize, raw_canonicalize};

/// In-memory index of executables discovered across PATH and well-known toolchain directories.
#[derive(Debug, Clone)]
pub struct PathIndex {
    entries: BTreeMap<String, PathBuf>,
    pathext: Vec<String>,
    /// Names found in user-managed bin dirs (candidates for the `extra` summary line).
    pub extra_candidates: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredBin {
    pub bin_name: String,
    pub path: PathBuf,
    pub resolved_path: PathBuf,
    pub is_shim: bool,
}

impl DiscoveredBin {
    fn new(bin_name: String, path: PathBuf) -> Self {
        let resolved_path = canonicalize(&path);
        Self {
            is_shim: detect_shim(&path, &resolved_path),
            bin_name,
            path,
            resolved_path,
        }
    }

    /// Changes whenever the resolved binary is replaced (handles Nix store paths & preserved mtimes).
    pub fn stamp(&self) -> String {
        let meta = fs::metadata(&self.resolved_path).ok();
        let modified = meta.as_ref().and_then(|m| m.modified().ok());
        let len = meta.map_or(0, |m| m.len());
        format!("{}|{len}|{modified:?}", self.resolved_path.display())
    }

    /// Binaries that must never be spawned: `.cmd`/`.bat` wrappers and the macOS `/usr/bin`
    /// stubs that open a GUI installer while the Command Line Tools are missing.
    pub fn is_unsafe_to_run(&self) -> bool {
        let ext = self.path.extension().unwrap_or_default();
        if cfg!(windows) {
            return ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat");
        }
        cfg!(target_os = "macos")
            && self.path.parent() == Some(Path::new("/usr/bin"))
            && MACOS_CLT_STUBS.contains(&self.bin_name.as_str())
            && !Path::new("/Library/Developer/CommandLineTools/usr/bin/clang").exists()
            && !Path::new("/Applications/Xcode.app/Contents/Developer/usr/bin/clang").exists()
    }
}

const MACOS_CLT_STUBS: &[&str] = &[
    "git", "clang", "clang++", "gcc", "cc", "c++", "python3", "make", "lldb",
];

impl PathIndex {
    /// Build a fast single-pass executable index across PATH + well-known dirs.
    pub fn build(repo_root: Option<&Path>, extra_user_dirs: &[PathBuf], wsl: bool) -> Self {
        let mut auto_dirs = extra_user_dirs.to_vec();
        auto_dirs.extend(cargo_home_dir().map(|c| c.join("bin")));
        auto_dirs.extend(home_dir().map(|h| h.join(".local/share/pnpm/bin")));
        let pathext = windows_pathext();
        let (mut entries, mut extra_candidates) = (BTreeMap::new(), BTreeSet::new());

        for dir in collect_search_dirs(repo_root, &auto_dirs, wsl) {
            let is_auto = auto_dirs.contains(&dir);
            for (name, path) in list_dir(&dir) {
                if !is_executable_file(&path, &pathext) || is_windows_store_alias(&path) {
                    continue;
                }
                let name = normalize_bin_name(name, &pathext);
                if is_auto {
                    extra_candidates.insert(name.clone());
                }
                entries.entry(name).or_insert(path);
            }
        }
        Self {
            entries,
            pathext,
            extra_candidates,
        }
    }

    pub fn find_any<T: Deref<Target = str>>(&self, names: &[T]) -> Option<DiscoveredBin> {
        names.iter().find_map(|name| {
            let key = normalize_bin_name((**name).to_owned(), &self.pathext);
            let path = self.entries.get(&key)?.clone();
            Some(DiscoveredBin::new(key, path))
        })
    }

    pub fn check_explicit_path(raw_path: &str) -> Option<DiscoveredBin> {
        let path = expand_well_known_path(raw_path);
        let name = path.file_name()?.to_str()?.to_owned();
        (path.is_file() && !is_windows_store_alias(&path)).then(|| DiscoveredBin::new(name, path))
    }
}

fn env_or_home(var: &str, rel: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(rel)))
}

pub fn cargo_home_dir() -> Option<PathBuf> {
    env_or_home("CARGO_HOME", ".cargo")
}

fn collect_search_dirs(
    repo_root: Option<&Path>,
    extra_user_dirs: &[PathBuf],
    wsl: bool,
) -> Vec<PathBuf> {
    // Never index binaries of the current repository (e.g. `node_modules/.bin` on PATH).
    // Compare raw `fs::canonicalize` paths on both sides so Windows `\\?\` long paths stay aligned.
    let canon_repo = repo_root.map(raw_canonicalize);
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&path_var)
        .filter(|p| {
            !canon_repo
                .as_ref()
                .is_some_and(|repo| raw_canonicalize(p).starts_with(repo))
        })
        .collect();
    dirs.extend(cargo_home_dir().map(|c| c.join("bin")));
    if let Some(home) = home_dir() {
        let user_dirs = [
            ".local/bin",
            ".local/share/pnpm/bin",
            ".local/share/mise/shims",
            "go/bin",
            "scoop/shims",
        ];
        dirs.extend(user_dirs.map(|rel| home.join(rel)));
    }
    dirs.extend(rustup_toolchain_bins());
    dirs.extend(
        [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/usr/sbin",
        ]
        .map(PathBuf::from),
    );
    dirs.extend_from_slice(extra_user_dirs);

    let mut seen = HashSet::new();
    dirs.retain(|p| {
        let foreign_mount = wsl && p.starts_with("/mnt/");
        p.is_absolute() && !foreign_mount && p.is_dir() && seen.insert(raw_canonicalize(p))
    });
    dirs
}

fn rustup_toolchain_bins() -> Vec<PathBuf> {
    let Some(base) = env_or_home("RUSTUP_HOME", ".rustup") else {
        return Vec::new();
    };
    let mut bins: Vec<PathBuf> = list_dir(&base.join("toolchains"))
        .map(|(_, path)| path.join("bin"))
        .collect();
    bins.sort();
    bins
}

fn windows_pathext() -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
    let exts = raw.split(';').filter(|s| !s.is_empty());
    exts.map(str::to_ascii_lowercase).collect()
}

fn is_executable_file(path: &Path, pathext: &[String]) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    let executable = {
        use std::os::unix::fs::PermissionsExt;
        let _ = pathext;
        meta.permissions().mode() & 0o111 != 0
    };
    #[cfg(windows)]
    let executable = {
        let name = path.to_string_lossy().to_ascii_lowercase();
        pathext.iter().any(|ext| name.ends_with(ext))
    };
    meta.is_file() && executable
}

fn is_windows_store_alias(path: &Path) -> bool {
    let lower = || path.to_string_lossy().to_ascii_lowercase();
    cfg!(windows)
        && lower().contains("\\microsoft\\windowsapps\\")
        && fs::symlink_metadata(path).is_ok_and(|m| m.len() == 0)
}

/// Lookup key of an executable: case-insensitive and without its `PATHEXT` suffix on Windows.
fn normalize_bin_name(name: String, pathext: &[String]) -> String {
    if !cfg!(windows) {
        return name;
    }
    let lower = name.to_ascii_lowercase();
    let stem = pathext.iter().find_map(|ext| lower.strip_suffix(ext));
    stem.filter(|s| !s.is_empty()).unwrap_or(&lower).to_owned()
}

fn detect_shim(path: &Path, resolved: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    let is_rustup = resolved
        .file_stem()
        .is_some_and(|n| n.eq_ignore_ascii_case("rustup"));
    is_rustup || ["shims", "asdf", "mise"].iter().any(|m| s.contains(m))
}

fn expand_well_known_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("{programfiles}/") {
        let base = std::env::var_os("ProgramFiles")
            .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
        return base.join(rest);
    }
    expand_tilde(raw, Path::new(""))
}
