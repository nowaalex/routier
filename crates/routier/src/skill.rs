use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use routier_core::merge::CompiledCatalog;
use routier_core::model::UserConfig;

use crate::config::home_dir;

const AGENT_BASES: &[(&str, &str)] = &[
    ("agents", ".agents"),
    ("claude", ".claude"),
    ("codex", ".codex"),
    ("gemini", ".gemini/config"),
    ("opencode", ".config/opencode"),
    ("cursor", ".cursor"),
    ("windsurf", ".codeium/windsurf"),
];

fn skill_dir(home: &Path, rel: &str) -> PathBuf {
    home.join(rel).join("skills").join("routier")
}

/// Generate a compact, tailored `SKILL.md` reflecting active intents & fleet mode.
pub fn generate_skill_md(catalog: &CompiledCatalog, user: &UserConfig, local_host: &str) -> String {
    let intent_list = catalog
        .intents
        .keys()
        .map(|i| format!("`{i}`"))
        .collect::<Vec<_>>()
        .join(", ");

    let mut host_names: Vec<String> = user
        .fleet
        .hosts
        .iter()
        .map(|id| id.as_str().to_owned())
        .collect();
    for k in user.hosts.keys() {
        let s = k.as_str().to_owned();
        if !host_names.contains(&s) {
            host_names.push(s);
        }
    }
    let multi = host_names.len() > 1;
    let scope = if multi {
        format!(
            "plus host roles and caveats across {}",
            host_names.join(", ")
        )
    } else {
        format!("plus hardware capabilities on {local_host}")
    };
    let has_suffix = if multi {
        " across all configured hosts (supports aliases)"
    } else {
        " (supports aliases)"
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
    let mut dirs = vec![skill_dir(home, ".agents")];
    for (_, rel) in &AGENT_BASES[1..] {
        if home.join(rel).is_dir() {
            let target = skill_dir(home, rel);
            if !dirs.contains(&target) {
                dirs.push(target);
            }
        }
    }
    if let Ok(rd) = fs::read_dir(home) {
        let mut extra: Vec<PathBuf> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                (p.is_dir() && e.file_name().to_str()?.starts_with(".claude-"))
                    .then(|| p.join("skills").join("routier"))
            })
            .collect();
        extra.sort();
        for t in extra {
            if !dirs.contains(&t) {
                dirs.push(t);
            }
        }
    }
    dirs
}

/// Resolve target skill directories for the selected `--agent` mode or `--dir`.
pub fn skill_target_dirs(agent: &str, custom_dir: Option<&Path>) -> Result<Vec<PathBuf>, String> {
    if let Some(dir) = custom_dir {
        return Ok(vec![dir.to_path_buf()]);
    }
    let home = home_dir().ok_or_else(|| "could not resolve home directory".to_owned())?;
    match agent {
        "auto" => Ok(detect_installed_agent_dirs(&home)),
        "all" => Ok(AGENT_BASES[..6].iter().map(|(_, r)| skill_dir(&home, r)).collect()),
        other => AGENT_BASES
            .iter()
            .find(|(k, _)| *k == other)
            .map(|(_, r)| vec![skill_dir(&home, r)])
            .ok_or_else(|| {
                format!("unknown agent '{other}' (expected: auto, agents, claude, codex, gemini, opencode, cursor, windsurf, all)")
            }),
    }
}

/// Write `SKILL.md` into every selected target directory (copy with version stamp).
pub fn install_skill(
    content: &str,
    agent: &str,
    custom_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut installed = Vec::new();
    for dir in skill_target_dirs(agent, custom_dir)? {
        fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        let dest = dir.join("SKILL.md");
        fs::write(&dest, content)
            .map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
        installed.push(dest);
    }
    Ok(installed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillCheckState {
    UpToDate,
    Stale,
    Missing,
}

/// Verify whether installed `SKILL.md` targets are up-to-date.
pub fn check_installed_skills(
    expected: &str,
    agent: &str,
    custom_dir: Option<&Path>,
) -> Result<Vec<(PathBuf, SkillCheckState)>, String> {
    let mut out = Vec::new();
    for dir in skill_target_dirs(agent, custom_dir)? {
        let dest = dir.join("SKILL.md");
        let st = match fs::read_to_string(&dest) {
            Ok(existing) if existing == expected => SkillCheckState::UpToDate,
            Ok(_) => SkillCheckState::Stale,
            Err(_) => SkillCheckState::Missing,
        };
        out.push((dest, st));
    }
    Ok(out)
}

/// Print skill freshness rows and return `true` iff every target is up-to-date.
pub fn print_skill_check(expected: &str, agent: &str, dir: Option<&Path>) -> Result<bool, String> {
    let mut all_ok = true;
    for (path, st) in check_installed_skills(expected, agent, dir)? {
        let label = match st {
            SkillCheckState::UpToDate => "ok   ",
            SkillCheckState::Stale => {
                all_ok = false;
                "stale"
            }
            SkillCheckState::Missing => {
                all_ok = false;
                "miss "
            }
        };
        println!("{label} {}", path.display());
    }
    Ok(all_ok)
}
