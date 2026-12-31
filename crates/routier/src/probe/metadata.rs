use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::config::home_dir;
use crate::probe::path_index::cargo_home_dir;

/// Zero-spawn package metadata index mapping binary/package names to installed versions.
///
/// Covers the vast majority of installed dev tools without spawning subprocesses:
/// - Cargo (`~/.cargo/.crates2.json`)
/// - Arch Linux Pacman (`/var/lib/pacman/local`)
/// - Debian/Ubuntu dpkg (`/var/lib/dpkg/status`)
/// - Homebrew Cellar (`/opt/homebrew/Cellar`, `/usr/local/Cellar`)
/// - Windows Scoop (`~/scoop/apps/*/current/manifest.json`)
#[derive(Debug, Default)]
pub struct MetadataVersions {
    /// Executable name -> version (from Cargo `.crates2.json`).
    cargo_bins: HashMap<String, String>,
    /// Package name -> version (from OS package manager DBs).
    packages: HashMap<String, String>,
}

impl MetadataVersions {
    pub fn load() -> Self {
        let mut out = Self::default();
        if let Some(cargo) = cargo_home_dir() {
            out.load_cargo(&cargo);
        }
        if let Some(home) = home_dir() {
            #[cfg(windows)]
            out.load_scoop(&home);
            let _ = home;
        }
        #[cfg(target_os = "linux")]
        {
            out.load_pacman();
            out.load_dpkg();
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            out.load_homebrew();
        }
        out
    }

    /// Look up a version without spawning any subprocess.
    pub fn lookup(&self, bin_name: &str, pkg_hints: &[&str]) -> Option<String> {
        if let Some(v) = self.cargo_bins.get(bin_name) {
            return Some(v.clone());
        }
        for hint in pkg_hints {
            if let Some(v) = self.packages.get(*hint) {
                return Some(v.clone());
            }
        }
        self.packages.get(bin_name).cloned()
    }

    fn load_cargo(&mut self, cargo_home: &Path) {
        let path = cargo_home.join(".crates2.json");
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        self.cargo_bins.extend(parse_cargo_crates2(&raw));
    }

    #[cfg(target_os = "linux")]
    fn load_pacman(&mut self) {
        let db = Path::new("/var/lib/pacman/local");
        let Ok(entries) = fs::read_dir(db) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if let Some((pkg, ver)) = parse_pacman_dirname(s) {
                self.packages.insert(pkg.to_owned(), ver);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn load_dpkg(&mut self) {
        let Ok(raw) = fs::read_to_string("/var/lib/dpkg/status") else {
            return;
        };
        for (pkg, ver) in parse_dpkg_status(&raw) {
            self.packages.entry(pkg).or_insert(ver);
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn load_homebrew(&mut self) {
        for cellar in ["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
            let Ok(pkgs) = fs::read_dir(cellar) else {
                continue;
            };
            for pkg_entry in pkgs.flatten() {
                let Some(pkg_name) = pkg_entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Ok(vers) = fs::read_dir(pkg_entry.path()) else {
                    continue;
                };
                let mut names: Vec<String> = vers
                    .flatten()
                    .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                    .collect();
                names.sort();
                if let Some(latest) = names.pop() {
                    let clean = clean_homebrew_version(&latest);
                    self.packages.entry(pkg_name).or_insert(clean);
                }
            }
        }
    }

    #[cfg(windows)]
    fn load_scoop(&mut self, home: &Path) {
        let apps = home.join("scoop").join("apps");
        let Ok(entries) = fs::read_dir(apps) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(app_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let manifest = entry.path().join("current").join("manifest.json");
            let Ok(raw) = fs::read_to_string(manifest) else {
                continue;
            };
            if let Some(v) = parse_scoop_manifest(&raw) {
                self.packages.entry(app_name).or_insert(v);
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct CargoCrates2 {
    #[serde(default)]
    installs: HashMap<String, CargoCrateMeta>,
}

#[derive(serde::Deserialize)]
struct CargoCrateMeta {
    #[serde(default)]
    bins: Vec<String>,
}

#[derive(serde::Deserialize)]
struct ScoopManifest {
    #[serde(default)]
    version: Option<String>,
}

/// Parse `~/.cargo/.crates2.json` into `(bin_name -> version)` pairs.
pub fn parse_cargo_crates2(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(parsed) = serde_json::from_str::<CargoCrates2>(raw) else {
        return out;
    };
    for (pkg_key, meta) in parsed.installs {
        let Some(ver) = pkg_key.split_whitespace().nth(1) else {
            continue;
        };
        for b in meta.bins {
            let clean = b.strip_suffix(".exe").unwrap_or(&b);
            if !clean.is_empty() {
                out.insert(clean.to_owned(), ver.to_owned());
            }
        }
    }
    out
}

/// Parse an Arch Linux `/var/lib/pacman/local/<pkg>-<ver>-<rel>` directory name.
pub fn parse_pacman_dirname(dirname: &str) -> Option<(&str, String)> {
    let without_rel = dirname.rsplit_once('-')?.0;
    let (pkg, raw_ver) = without_rel.rsplit_once('-')?;
    if pkg.is_empty() || raw_ver.is_empty() {
        return None;
    }
    let clean = strip_distro_epoch_and_rel(raw_ver);
    (!clean.is_empty()).then_some((pkg, clean))
}

/// Parse Debian/Ubuntu `/var/lib/dpkg/status` stanzas into `(package -> version)` pairs.
pub fn parse_dpkg_status(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut pkg: Option<&str> = None;
    let mut installed = false;
    let mut ver: Option<&str> = None;

    let flush = |pkg: &mut Option<&str>,
                 installed: &mut bool,
                 ver: &mut Option<&str>,
                 out: &mut HashMap<String, String>| {
        if *installed && let (Some(p), Some(v)) = (*pkg, *ver) {
            let clean = strip_distro_epoch_and_rel(v);
            if !p.is_empty() && !clean.is_empty() {
                out.entry(p.to_owned()).or_insert(clean);
            }
        }
        *pkg = None;
        *installed = false;
        *ver = None;
    };

    for line in raw.lines() {
        if line.trim().is_empty() {
            flush(&mut pkg, &mut installed, &mut ver, &mut out);
            continue;
        }
        if let Some(p) = line.strip_prefix("Package: ") {
            pkg = Some(p.trim());
        } else if let Some(st) = line.strip_prefix("Status: ") {
            installed = st.contains("install ok installed");
        } else if let Some(v) = line.strip_prefix("Version: ") {
            ver = Some(v.trim());
        }
    }
    flush(&mut pkg, &mut installed, &mut ver, &mut out);
    out
}

/// Parse a Windows Scoop `manifest.json` file for its `"version"` field.
pub fn parse_scoop_manifest(raw: &str) -> Option<String> {
    let parsed: ScoopManifest = serde_json::from_str(raw).ok()?;
    let ver = parsed.version?.trim().to_owned();
    (!ver.is_empty()).then_some(ver)
}

/// Strip Homebrew revision suffixes (e.g. `14.1.1_2` -> `14.1.1`).
pub fn clean_homebrew_version(dirname: &str) -> String {
    dirname.split('_').next().unwrap_or(dirname).to_owned()
}

/// Strip distro epoch (`1:`), Debian/RPM release (`-1ubuntu1`), and `+dfsg` build metadata.
pub fn strip_distro_epoch_and_rel(raw: &str) -> String {
    let no_epoch = raw.split_once(':').map_or(raw, |(_, rest)| rest);
    let no_rel = no_epoch.split_once('-').map_or(no_epoch, |(v, _)| v);
    no_rel.split_once('+').map_or(no_rel, |(v, _)| v).to_owned()
}
