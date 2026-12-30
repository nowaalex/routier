use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::home_dir;

/// In-memory index of executables discovered across PATH and well-known toolchain directories.
#[derive(Debug, Clone)]
pub struct PathIndex {
    /// Maps lowercase (Windows) or exact (Unix) executable stem/name -> discovered entry.
    entries: BTreeMap<String, DiscoveredBin>,
    /// Extra unmanaged executables found in configured user bin directories.
    pub extra_candidates: Vec<String>,
    /// On macOS, whether Xcode Command Line Tools are installed (prevents GUI prompt trap).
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
    ///
    /// Safety & cross-platform guarantees:
    /// - Skips relative PATH entries and anything inside `repo_root` (`node_modules/.bin`).
    /// - Skips WSL2 `/mnt/*` 9p mounts by default.
    /// - Detects and skips Windows Store `WindowsApps` stub aliases.
    /// - Checks macOS Xcode CLT presence before ever executing `/usr/bin/{git,clang,python3}`.
    pub fn build(repo_root: Option<&Path>, extra_user_dirs: &[PathBuf], wsl: bool) -> Self {
        let macos_clt_installed = check_macos_clt();
        let search_dirs = collect_search_dirs(repo_root, extra_user_dirs, wsl);
        let pathext = windows_pathext();

        let mut entries: BTreeMap<String, DiscoveredBin> = BTreeMap::new();

        for dir in &search_dirs {
            let Ok(read_dir) = fs::read_dir(dir) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let path = entry.path();
                let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !is_executable_file(&path, &pathext) {
                    continue;
                }
                if is_windows_store_alias(&path) {
                    continue;
                }

                let (lookup_key, display_name, is_batch) = normalize_bin_name(file_name, &pathext);
                if entries.contains_key(&lookup_key) {
                    continue;
                }

                let resolved = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                #[cfg(windows)]
                let resolved = dunce::simplified(&resolved).to_path_buf();

                let (size, mtime_ns) = file_stat(&resolved);
                let is_shim = detect_shim(&path, &resolved);

                entries.insert(
                    lookup_key,
                    DiscoveredBin {
                        bin_name: display_name,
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

        // Collect extra candidates from user-managed bin dirs (~/.cargo/bin, pnpm/bin, extra_user_dirs)
        let mut auto_dirs: Vec<PathBuf> = extra_user_dirs.to_vec();
        if let Some(home) = home_dir() {
            auto_dirs.push(home.join(".cargo").join("bin"));
            auto_dirs.push(home.join(".local").join("share").join("pnpm").join("bin"));
        }
        let mut extra_set = HashSet::new();
        for dir in auto_dirs {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let p = entry.path();
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if is_executable_file(&p, &pathext) && !is_windows_store_alias(&p) {
                    let (_, clean, _) = normalize_bin_name(name, &pathext);
                    extra_set.insert(clean);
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

    /// Look up the first matching executable name from `candidates`.
    pub fn find_any(&self, candidates: &[String]) -> Option<&DiscoveredBin> {
        for name in candidates {
            let key = key_for_lookup(name);
            if let Some(found) = self.entries.get(&key) {
                return Some(found);
            }
        }
        None
    }

    /// Check an explicit OS path (expanding `{programfiles}`, `~`, etc.).
    pub fn check_explicit_path(&self, raw_path: &str) -> Option<DiscoveredBin> {
        let expanded = expand_well_known_path(raw_path)?;
        if !expanded.is_file() || is_windows_store_alias(&expanded) {
            return None;
        }
        let resolved = fs::canonicalize(&expanded).unwrap_or_else(|_| expanded.clone());
        #[cfg(windows)]
        let resolved = dunce::simplified(&resolved).to_path_buf();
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

    /// Whether executing `bin` on macOS risks triggering the Xcode CLT GUI installer popup.
    pub fn is_macos_clt_stub(&self, bin: &DiscoveredBin) -> bool {
        #[cfg(target_os = "macos")]
        {
            if self.macos_clt_installed {
                return false;
            }
            if bin.path.parent() == Some(Path::new("/usr/bin")) {
                return matches!(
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
                );
            }
            false
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = bin;
            false
        }
    }
}

fn collect_search_dirs(
    repo_root: Option<&Path>,
    extra_user_dirs: &[PathBuf],
    wsl: bool,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();

    let canon_repo = repo_root.and_then(|r| fs::canonicalize(r).ok());

    let mut push = |p: PathBuf, check_repo: bool| {
        if !p.is_absolute() || !p.is_dir() {
            return;
        }
        // Security: never search inside the current repo (e.g. node_modules/.bin)
        if check_repo
            && let Some(ref cr) = canon_repo
            && let Ok(cp) = fs::canonicalize(&p)
            && cp.starts_with(cr)
        {
            return;
        }
        // WSL2: skip slow /mnt/* 9p Windows mounts by default
        #[cfg(target_os = "linux")]
        if wsl && p.starts_with("/mnt/") {
            return;
        }
        let _ = wsl;
        if seen.insert(p.clone()) {
            dirs.push(p);
        }
    };

    // 1. User's current PATH (respecting order; filter out repo-local dirs like node_modules/.bin)
    if let Some(path_var) = std::env::var_os("PATH") {
        for p in std::env::split_paths(&path_var) {
            push(p, true);
        }
    }

    // 2. Well-known non-interactive SSH directories (macOS Homebrew, Cargo, local bin, Scoop, etc.)
    if let Some(home) = home_dir() {
        push(home.join(".local").join("bin"), false);
        push(home.join(".cargo").join("bin"), false);
        push(
            home.join(".local").join("share").join("pnpm").join("bin"),
            false,
        );
        push(
            home.join(".local").join("share").join("mise").join("shims"),
            false,
        );
        push(home.join("go").join("bin"), false);
        #[cfg(windows)]
        {
            push(home.join("scoop").join("shims"), false);
        }
        // Rustup active/nightly toolchain bins (for miri, rust-analyzer, etc.)
        for p in rustup_toolchain_bins(&home) {
            push(p, false);
        }
    }
    #[cfg(target_os = "macos")]
    {
        push(PathBuf::from("/opt/homebrew/bin"), false);
        push(PathBuf::from("/usr/local/bin"), false);
    }
    #[cfg(unix)]
    {
        push(PathBuf::from("/usr/local/bin"), false);
        push(PathBuf::from("/usr/bin"), false);
    }
    for d in extra_user_dirs {
        push(d.clone(), false);
    }

    dirs
}

fn rustup_toolchain_bins(home: &Path) -> Vec<PathBuf> {
    let tc_dir = home.join(".rustup").join("toolchains");
    let Ok(rd) = fs::read_dir(&tc_dir) else {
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
    {
        Vec::new()
    }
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
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return false;
        };
        let dotted = format!(".{}", ext.to_ascii_lowercase());
        pathext.iter().any(|e| e == &dotted)
    }
}

fn is_windows_store_alias(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy().to_ascii_lowercase();
        if s.contains("\\microsoft\\windowsapps\\") {
            // Microsoft Store execution aliases are 0-byte reparse points.
            if let Ok(meta) = fs::symlink_metadata(path)
                && meta.len() == 0
            {
                return true;
            }
        }
        false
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
    {
        name.to_owned()
    }
}

fn file_stat(path: &Path) -> (u64, i128) {
    let Ok(meta) = fs::metadata(path) else {
        return (0, 0);
    };
    let size = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos().cast_signed());
    (size, mtime_ns)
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
    {
        true
    }
}
