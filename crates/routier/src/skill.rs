use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};

use routier_core::merge::CompiledCatalog;
use routier_core::model::UserConfig;

use crate::config::home_dir;
use crate::ssh::{configured_host_order, resolve_local_host_key};
use crate::trust::raw_canonicalize;

const AGENT_BASES: &[(&str, &str)] = &[
    ("agents", ".agents"),
    ("claude", ".claude"),
    ("codex", ".codex"),
    ("gemini", ".gemini/config"),
    ("opencode", ".config/opencode"),
    ("cursor", ".cursor"),
    ("windsurf", ".codeium/windsurf"),
];

/// Prefixes of additional per-account profile directories, e.g. `~/.codex-work`.
const PROFILE_PREFIXES: &[&str] = &[".claude-", ".codex-"];

/// Generate a compact, tailored `SKILL.md` reflecting active intents & fleet mode.
pub fn generate_skill_md(catalog: &CompiledCatalog, user: &UserConfig, local_host: &str) -> String {
    let intents: Vec<String> = catalog.intents.keys().map(|i| format!("`{i}`")).collect();
    let intent_list = intents.join(", ");
    let local = resolve_local_host_key(user, local_host);
    let hosts = configured_host_order(user, &local);
    let multi = hosts.len() > 1;
    let (scope, has_suffix) = if multi {
        (
            format!("plus host roles and caveats across {}", hosts.join(", ")),
            " across all configured hosts (supports aliases)",
        )
    } else {
        (
            format!("plus hardware capabilities on {local}"),
            " (supports aliases)",
        )
    };

    let mut out = format!(
        "---\nname: routier\ndescription: >-\n  Discover installed dev, build, test, profiling, debugging, and search tools {scope} via `routier`.\n---\n\n\
         # Routier Tooling & Host Inventory\n\n\
         Before probing with `which`, package managers, `lscpu`, or SSH for dev/build/profiling\n\
         tools — or before deciding which tool or host fits a task — run:\n\n\
         - `routier` — this host's CPU/RAM/GPU/power, core tool versions, and installed tools by category\n\
         - `routier for <intent>` — **which installed tool fits which job**, exact commands, and caveats ({intent_list})\n\
         - `routier ls [group]` — inspect the full hierarchical tool tree or drill into one category\n\
         - `routier has <tool...>` — live availability and versions{has_suffix}\n"
    );
    if multi {
        out.push_str(
            "- `routier pick <intent|tool>` — evidence-based host recommendation (`--need`, `--tag`, `--gpu discrete`, `--ac`, `--min-threads`)\n\
             - `routier hosts` — live status, versions, and errors of all configured hosts\n\
             - `routier guide` — human-readable fleet atlas (host strengths/caveats + task matrix)\n\
             - `routier doctor` — cross-host drift and environment checks\n",
        );
    } else {
        out.push_str("- `routier doctor` — verify configured environment and tool invariants\n");
    }
    let _ = writeln!(
        out,
        "\nPick the right tool for the actual task; do not run profilers or extra analyzers unless needed.\n\
         <!-- routier-skill v{} -->",
        env!("CARGO_PKG_VERSION")
    );
    out
}

/// Auto-detect existing coding-agent skill directories under `home`.
pub fn detect_installed_agent_dirs(home: &Path) -> Vec<PathBuf> {
    let mut profiles: Vec<PathBuf> = fs::read_dir(home)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            PROFILE_PREFIXES
                .iter()
                .any(|p| name.as_encoded_bytes().starts_with(p.as_bytes()))
                .then(|| e.path())
        })
        .collect();
    profiles.sort();
    let known = AGENT_BASES[1..].iter().map(|(_, rel)| home.join(rel));
    let present = known.chain(profiles).filter(|base| base.is_dir());
    unique_skill_dirs(std::iter::once(home.join(".agents")).chain(present))
}

/// Skill directory of every base, keeping only the first of those that symlinks make identical.
fn unique_skill_dirs(bases: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let dirs = bases.map(|base| base.join("skills").join("routier"));
    dirs.filter(|dir| seen.insert(resolve_skill_target(dir)))
        .collect()
}

/// Resolve symlinks (including dangling ones) up to a bounded depth for target deduping.
fn resolve_skill_target(path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    for _ in 0..8 {
        if let Ok(canon) = fs::canonicalize(&cur) {
            return canon;
        }
        let Some((link, dest)) = cur
            .ancestors()
            .find_map(|a| Some((a, fs::read_link(a).ok()?)))
        else {
            break;
        };
        let base = link.parent().map_or_else(PathBuf::new, raw_canonicalize);
        let tail = cur.strip_prefix(link).unwrap_or(Path::new(""));
        cur = normalize_lexical(&base.join(dest).join(tail));
    }
    cur.ancestors()
        .find_map(|a| Some(fs::canonicalize(a).ok()?.join(cur.strip_prefix(a).ok()?)))
        .unwrap_or(cur)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(out.components().next_back(), Some(Component::Normal(_))) =>
            {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve target skill directories for the selected `--agent` mode or `--dir`.
pub fn skill_target_dirs(agent: &str, custom_dir: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    if let Some(dir) = custom_dir {
        return Ok(vec![dir.to_path_buf()]);
    }
    let home = home_dir().ok_or("could not resolve home directory")?;
    let bases = match agent {
        "auto" => return Ok(detect_installed_agent_dirs(&home)),
        "all" => AGENT_BASES,
        other => {
            let one = AGENT_BASES.iter().find(|(name, _)| *name == other);
            std::slice::from_ref(one.ok_or_else(|| {
                format!("unknown agent '{other}' (expected: auto, agents, claude, codex, gemini, opencode, cursor, windsurf, all)")
            })?)
        }
    };
    Ok(unique_skill_dirs(
        bases.iter().map(|(_, rel)| home.join(rel)),
    ))
}

/// Write `SKILL.md` into every selected target directory (copy with version stamp).
pub fn install_skill(
    content: &str,
    agent: &str,
    custom_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut installed = Vec::new();
    for dir in skill_target_dirs(agent, custom_dir)? {
        let create = resolve_skill_target(&dir);
        fs::create_dir_all(&create)
            .map_err(|e| format!("failed to create {}: {e}", create.display()))?;
        let dest = dir.join("SKILL.md");
        fs::write(&dest, content)
            .map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
        installed.push(dest);
    }
    Ok(installed)
}

/// Print skill freshness rows and return `true` iff every target is up-to-date.
pub fn print_skill_check(expected: &str, agent: &str, dir: Option<&Path>) -> Result<bool, String> {
    let mut all_ok = true;
    for dir in skill_target_dirs(agent, dir)? {
        let dest = dir.join("SKILL.md");
        let label = match fs::read_to_string(&dest) {
            Ok(text) if text == expected => "ok   ",
            other => {
                all_ok = false;
                if other.is_ok() { "stale" } else { "miss " }
            }
        };
        let _ = writeln!(io::stdout(), "{label} {}", dest.display());
    }
    Ok(all_ok)
}
