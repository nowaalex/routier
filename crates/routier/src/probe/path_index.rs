use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::home_dir;

/// In-memory index of executables discovered across PATH and well-known toolchain directories.
#[derive(Debug, Clone)]
pub struct PathIndex {
    entries: BTreeMap<String, DiscoveredBin>,
    pub extra_candidates: Vec<String>,
    pub macos_clt_installed: bool,
}

#[derive(Debug, Clone)]
pub struct DiscoveredBin {
    pub bin_name: String,
    pub path: PathBuf,
    pub resolved_path: PathBuf,
    pub size: u64,
    pub mtime_ns: i128,
    pub is_shim: bool,
    pub is_batch_wrapper: bool,
}

impl PathIndex {
    /// Build a fast single-pass executable index across PATH + well-known dirs.
    pub fn build(repo_root: Option<&Path>, extra_user_dirs: &[PathBuf], wsl: bool) -> Self {
        let macos_clt_installed = check_macos_clt();
        let search_dirs = collect_search_dirs(repo_root, extra_user_dirs, wsl);
        let pathext = windows_pathext();
        let mut entries: BTreeMap<String, DiscoveredBin> = BTreeMap::new();

        for dir in &search_dirs {
            let Ok(rd) = fs::read_dir(dir) else { continue };
            for entry in rd.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !is_executable_file(&path, &pathext) || is_windows_store_alias(&path) {
                    continue;
                }
                let (key, display, is_batch) = normalize_bin_name(name, &pathext);
                if entries.contains_key(&key) {
                    continue;
                }
                let resolved = simplify_resolved(&path);
                let (size, mtime_ns) = file_stat(&resolved);
                let is_shim = detect_shim(&path, &resolved);
                entries.insert(
                    key,
                    DiscoveredBin {
                        bin_name: display,
                        path,
                        resolved_path: resolved,
                        size,
                        mtime_ns,
                        is_shim,
                        is_batch_wrapper: is_batch,
                    },
                );
            }
        }

        let mut auto_dirs = extra_user_dirs.to_vec();
        if let Some(cargo_bin) = cargo_home_dir().map(|c| c.join("bin")) {
            auto_dirs.push(cargo_bin);
        }
        if let Some(home) = home_dir() {
            auto_dirs.push(home.join(".local/share/pnpm/bin"));
        }
        let mut extra_set = HashSet::new();
        for dir in auto_dirs {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for entry in rd.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && is_executable_file(&p, &pathext)
                    && !is_windows_store_alias(&p)
                {
                    extra_set.insert(normalize_bin_name(name, &pathext).1);
                }
            }
        }
        let mut extra_candidates: Vec<String> = extra_set.into_iter().collect();
        extra_candidates.sort();
        Self {
            entries,
            extra_candidates,
            macos_clt_installed,
        }
    }

    pub fn find_any(&self, candidates: &[String]) -> Option<&DiscoveredBin> {
        candidates
            .iter()
            .find_map(|name| self.entries.get(&key_for_lookup(name)))
    }

    pub fn check_explicit_path(&self, raw_path: &str) -> Option<DiscoveredBin> {
        let expanded = expand_well_known_path(raw_path)?;
        if !expanded.is_file() || is_windows_store_alias(&expanded) {
            return None;
        }
        let resolved = simplify_resolved(&expanded);
        let (size, mtime_ns) = file_stat(&resolved);
        let bin_name = expanded
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw_path)
            .to_owned();
        Some(DiscoveredBin {
            bin_name,
            path: expanded,
            resolved_path: resolved,
            size,
            mtime_ns,
            is_shim: false,
            is_batch_wrapper: false,
        })
    }

    pub fn is_macos_clt_stub(&self, bin: &DiscoveredBin) -> bool {
        #[cfg(target_os = "macos")]
        {
            !self.macos_clt_installed
                && bin.path.parent() == Some(Path::new("/usr/bin"))
                && matches!(
                    bin.bin_name.as_str(),
                    "git"
                        | "clang"
                        | "clang++"
                        | "gcc"
                        | "cc"
                        | "c++"
                        | "python3"
                        | "make"
                        | "lldb"
                )
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = bin;
            false
        }
    }
}

pub fn cargo_home_dir() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".cargo")))
}

fn simplify_resolved(path: &Path) -> PathBuf {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        dunce::simplified(&resolved).to_path_buf()
    }
    #[cfg(not(windows))]
    resolved
}

fn collect_search_dirs(
    repo_root: Option<&Path>,
    extra_user_dirs: &[PathBuf],
    wsl: bool,
) -> Vec<PathBuf> {
    let (mut dirs, mut seen) = (Vec::new(), HashSet::new());
    let canon_repo = repo_root.and_then(|r| fs::canonicalize(r).ok());

    let mut push = |p: PathBuf, check_repo: bool| {
        if !p.is_absolute() || !p.is_dir() {
            return;
        }
        if check_repo
            && let Some(ref cr) = canon_repo
            && let Ok(cp) = fs::canonicalize(&p)
            && cp.starts_with(cr)
        {
            return;
        }
        #[cfg(target_os = "linux")]
        if wsl && p.starts_with("/mnt/") {
            return;
        }
        let _ = wsl;
        if seen.insert(p.clone()) {
            dirs.push(p);
        }
    };

    if let Some(path_var) = std::env::var_os("PATH") {
        for p in std::env::split_paths(&path_var) {
            push(p, true);
        }
    }
    if let Some(cargo) = cargo_home_dir() {
        push(cargo.join("bin"), false);
    }
    if let Some(home) = home_dir() {
        for rel in [
            ".local/bin",
            ".local/share/pnpm/bin",
            ".local/share/mise/shims",
            "go/bin",
        ] {
            push(home.join(rel), false);
        }
        #[cfg(windows)]
        push(home.join("scoop/shims"), false);
        for p in rustup_toolchain_bins(&home) {
            push(p, false);
        }
    }
    #[cfg(target_os = "macos")]
    push(PathBuf::from("/opt/homebrew/bin"), false);
    #[cfg(unix)]
    for p in ["/usr/local/bin", "/usr/bin"] {
        push(PathBuf::from(p), false);
    }
    for d in extra_user_dirs {
        push(d.clone(), false);
    }
    dirs
}

fn rustup_toolchain_bins(home: &Path) -> Vec<PathBuf> {
    let base = std::env::var_os("RUSTUP_HOME")
        .filter(|v| !v.is_empty())
        .map_or_else(|| home.join(".rustup"), PathBuf::from);
    let Ok(rd) = fs::read_dir(base.join("toolchains")) else {
        return Vec::new();
    };
    let mut bins: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path().join("bin"))
        .filter(|p| p.is_dir())
        .collect();
    bins.sort();
    bins
}

fn windows_pathext() -> Vec<String> {
    #[cfg(windows)]
    {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned())
            .split(';')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .collect()
    }
    #[cfg(not(windows))]
    Vec::new()
}

fn is_executable_file(path: &Path, pathext: &[String]) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = pathext;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                pathext
                    .iter()
                    .any(|e| e == &format!(".{}", ext.to_ascii_lowercase()))
            })
    }
}

fn is_windows_store_alias(path: &Path) -> bool {
    #[cfg(windows)]
    {
        path.to_string_lossy()
            .to_ascii_lowercase()
            .contains("\\microsoft\\windowsapps\\")
            && fs::symlink_metadata(path).is_ok_and(|m| m.len() == 0)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn normalize_bin_name(file_name: &str, pathext: &[String]) -> (String, String, bool) {
    #[cfg(windows)]
    {
        let lower = file_name.to_ascii_lowercase();
        let is_batch = lower.ends_with(".cmd") || lower.ends_with(".bat");
        for ext in pathext {
            if let Some(stem) = lower.strip_suffix(ext.as_str())
                && !stem.is_empty()
            {
                return (stem.to_owned(), stem.to_owned(), is_batch);
            }
        }
        (lower, file_name.to_owned(), is_batch)
    }
    #[cfg(not(windows))]
    {
        let _ = pathext;
        (file_name.to_owned(), file_name.to_owned(), false)
    }
}

fn key_for_lookup(name: &str) -> String {
    #[cfg(windows)]
    {
        name.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    name.to_owned()
}

fn file_stat(path: &Path) -> (u64, i128) {
    let Ok(meta) = fs::metadata(path) else {
        return (0, 0);
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos().cast_signed());
    (meta.len(), mtime)
}

fn detect_shim(path: &Path, resolved: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    let rs = resolved.to_string_lossy().to_ascii_lowercase();
    s.contains("shims")
        || s.contains("asdf")
        || s.contains("mise")
        || rs.ends_with("/rustup")
        || rs.ends_with("\\rustup.exe")
}

fn expand_well_known_path(raw: &str) -> Option<PathBuf> {
    if let Some(rest) = raw.strip_prefix("{programfiles}/") {
        let base = std::env::var_os("ProgramFiles")
            .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
        return Some(base.join(rest));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return home_dir().map(|h| h.join(rest));
    }
    Some(PathBuf::from(raw))
}

fn check_macos_clt() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new("/Library/Developer/CommandLineTools/usr/bin/clang").exists()
            || Path::new("/Applications/Xcode.app/Contents/Developer/usr/bin/clang").exists()
    }
    #[cfg(not(target_os = "macos"))]
    true
}
