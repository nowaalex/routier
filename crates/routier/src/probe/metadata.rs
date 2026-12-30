use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::config::home_dir;

/// Zero-spawn package metadata index mapping binary/package names to installed versions.
///
/// Covers the vast majority of installed dev tools without spawning subprocesses:
/// - Cargo (`~/.cargo/.crates2.json`)
/// - Arch Linux Pacman (`/var/lib/pacman/local/*/desc`)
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
        if let Some(home) = home_dir() {
            out.load_cargo(&home);
            #[cfg(windows)]
            out.load_scoop(&home);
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

    fn load_cargo(&mut self, home: &Path) {
        let path = home.join(".cargo").join(".crates2.json");
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return;
        };
        let Some(installs) = json.get("installs").and_then(|v| v.as_object()) else {
            return;
        };
        for (pkg_key, meta) in installs {
            // pkg_key format: "ripgrep 14.1.1 (registry+...)"
            let mut parts = pkg_key.split_whitespace();
            let _name = parts.next();
            let Some(ver) = parts.next() else { continue };
            if let Some(bins) = meta.get("bins").and_then(|v| v.as_array()) {
                for b in bins.iter().filter_map(|v| v.as_str()) {
                    let clean = b.strip_suffix(".exe").unwrap_or(b);
                    self.cargo_bins.insert(clean.to_owned(), ver.to_owned());
                }
            }
        }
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
            // Arch dir format: "<pkg>-<ver>-<rel>" (e.g. "ripgrep-14.1.1-1")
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
        let mut pkg: Option<&str> = None;
        let mut installed = false;
        let mut ver: Option<&str> = None;

        for line in raw.lines() {
            if line.is_empty() {
                if installed && let (Some(p), Some(v)) = (pkg, ver) {
                    let clean = strip_distro_epoch_and_rel(v);
                    self.packages.entry(p.to_owned()).or_insert(clean);
                }
                pkg = None;
                installed = false;
                ver = None;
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
                    let clean = latest.split('_').next().unwrap_or(&latest).to_owned();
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
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(v) = json.get("version").and_then(|v| v.as_str())
            {
                self.packages
                    .entry(app_name)
                    .or_insert_with(|| v.to_owned());
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_pacman_dirname(dirname: &str) -> Option<(&str, String)> {
    // Strip "-<rel>" then "-<ver>"
    let without_rel = dirname.rsplit_once('-')?.0;
    let (pkg, raw_ver) = without_rel.rsplit_once('-')?;
    if pkg.is_empty() || raw_ver.is_empty() {
        return None;
    }
    let clean = strip_distro_epoch_and_rel(raw_ver);
    Some((pkg, clean))
}

#[cfg(target_os = "linux")]
fn strip_distro_epoch_and_rel(raw: &str) -> String {
    let no_epoch = raw.split_once(':').map_or(raw, |(_, rest)| rest);
    let no_rel = no_epoch.split_once('-').map_or(no_epoch, |(v, _)| v);
    no_rel.split_once('+').map_or(no_rel, |(v, _)| v).to_owned()
}
