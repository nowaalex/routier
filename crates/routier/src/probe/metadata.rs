use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use routier_core::doctor::is_version_greater;

use crate::config::{home_dir, list_dir};
use crate::probe::path_index::cargo_home_dir;
use crate::trust::canonicalize;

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
    cargo_home: Option<PathBuf>,
    /// Executable name -> version (from Cargo `.crates2.json`).
    cargo_bins: HashMap<String, String>,
    /// Package name -> version (from Linux system package managers: pacman/dpkg).
    system_packages: HashMap<String, String>,
    /// Package name -> version (from Homebrew Cellar).
    brew_packages: HashMap<String, String>,
    scoop_apps: Option<PathBuf>,
    /// App name -> version (from Windows Scoop).
    scoop_packages: HashMap<String, String>,
}

impl MetadataVersions {
    pub fn load() -> Self {
        let mut out = Self::default();
        if let Some(cargo) = cargo_home_dir() {
            if let Ok(raw) = fs::read_to_string(cargo.join(".crates2.json")) {
                out.cargo_bins = parse_cargo_crates2(&raw);
            }
            out.cargo_home = Some(canonicalize(&cargo));
        }
        if cfg!(windows) {
            out.load_scoop();
        } else {
            for (dir, _) in list_dir(Path::new("/var/lib/pacman/local")) {
                if let Some((pkg, ver)) = parse_pacman_dirname(&dir) {
                    out.system_packages.insert(pkg.to_owned(), ver);
                }
            }
            if let Ok(raw) = fs::read_to_string("/var/lib/dpkg/status") {
                out.system_packages.extend(parse_dpkg_status(&raw));
            }
            out.load_homebrew();
        }
        out
    }

    /// Look up a version without spawning any subprocess, gated by `resolved_path`
    /// ownership so unrelated shims or virtualenvs never inherit distro/brew versions.
    pub fn lookup(
        &self,
        resolved_path: &Path,
        bin_name: &str,
        pkg_hints: &[&str],
    ) -> Option<String> {
        let find_pkg = |map: &HashMap<String, String>| {
            pkg_hints
                .iter()
                .copied()
                .chain([bin_name])
                .find_map(|p| map.get(p))
                .cloned()
        };
        if self
            .cargo_home
            .as_ref()
            .is_some_and(|c| resolved_path.starts_with(c))
        {
            return self.cargo_bins.get(bin_name).cloned();
        }
        if self
            .scoop_apps
            .as_ref()
            .is_some_and(|s| resolved_path.starts_with(s))
        {
            return find_pkg(&self.scoop_packages);
        }
        if resolved_path.starts_with("/opt/homebrew") || resolved_path.starts_with("/usr/local") {
            return find_pkg(&self.brew_packages);
        }
        if (resolved_path.starts_with("/usr")
            || resolved_path.starts_with("/bin")
            || resolved_path.starts_with("/sbin"))
            && !resolved_path.starts_with("/usr/local")
        {
            return find_pkg(&self.system_packages);
        }
        None
    }

    fn load_homebrew(&mut self) {
        for cellar in ["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
            for (pkg, path) in list_dir(Path::new(cellar)) {
                let mut latest: Option<String> = None;
                for (ver_dir, _) in list_dir(&path) {
                    let clean = clean_homebrew_version(&ver_dir);
                    if latest
                        .as_deref()
                        .is_none_or(|cur| is_version_greater(&clean, cur))
                    {
                        latest = Some(clean);
                    }
                }
                if let Some(version) = latest {
                    self.brew_packages.entry(pkg).or_insert(version);
                }
            }
        }
    }

    fn load_scoop(&mut self) {
        let Some(home) = home_dir() else {
            return;
        };
        let apps = home.join("scoop/apps");
        for (app, path) in list_dir(&apps) {
            let manifest = fs::read_to_string(path.join("current/manifest.json"));
            if let Some(v) = manifest.ok().and_then(|raw| parse_scoop_manifest(&raw)) {
                self.scoop_packages.insert(app, v);
            }
        }
        self.scoop_apps = Some(canonicalize(&apps));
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
    let (mut pkg, mut installed, mut ver) = (None, false, None);
    let mut flush = |pkg: &mut Option<&str>, installed: &mut bool, ver: &mut Option<&str>| {
        if *installed && let (Some(p), Some(v)) = (*pkg, *ver) {
            let clean = strip_distro_epoch_and_rel(v);
            if !p.is_empty() && !clean.is_empty() {
                out.entry(p.to_owned()).or_insert(clean);
            }
        }
        (*pkg, *installed, *ver) = (None, false, None);
    };
    for line in raw.lines() {
        if line.trim().is_empty() {
            flush(&mut pkg, &mut installed, &mut ver);
        } else if let Some(p) = line.strip_prefix("Package: ") {
            pkg = Some(p.trim());
        } else if let Some(st) = line.strip_prefix("Status: ") {
            installed = st.contains("install ok installed");
        } else if let Some(v) = line.strip_prefix("Version: ") {
            ver = Some(v.trim());
        }
    }
    flush(&mut pkg, &mut installed, &mut ver);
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
