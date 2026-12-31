use std::fs;
use std::path::{Path, PathBuf};

use routier_core::merge::CompiledCatalog;
use routier_core::model::UserConfig;

use crate::config::home_dir;

/// Generate a compact, tailored `SKILL.md` reflecting the user's active intents
/// and single-host vs multi-host setup.
pub fn generate_skill_md(catalog: &CompiledCatalog, user: &UserConfig, local_host: &str) -> String {
    let intents: Vec<&str> = catalog.intents.keys().map(String::as_str).collect();
    let intent_list = intents
        .iter()
        .map(|i| format!("`{i}`"))
        .collect::<Vec<_>>()
        .join(", ");

    let host_names: Vec<String> = {
        let mut h: Vec<String> = user
            .fleet
            .hosts
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        for k in user.hosts.keys() {
            let s = k.as_str().to_owned();
            if !h.contains(&s) {
                h.push(s);
            }
        }
        h
    };
    let multi_host = host_names.len() > 1;

    let desc = if multi_host {
        format!(
            "Discover installed dev, build, test, profiling, debugging, and search tools plus host roles and caveats across {} via `routier`.",
            host_names.join(", ")
        )
    } else {
        format!(
            "Discover installed dev, build, test, profiling, debugging, and search tools plus hardware capabilities on {local_host} via `routier`."
        )
    };

    let mut out = format!(
        "<!-- routier-skill v{} -->\n\
         ---\n\
         name: routier\n\
         description: >-\n\
         \x20 {desc}\n\
         ---\n\n\
         # Routier Tooling & Host Inventory\n\n\
         Before probing with `which`, package managers, `lscpu`, or SSH for dev/build/profiling\n\
         tools — or before deciding which tool or host fits a task — run:\n\n\
         - `routier` — this host's CPU/RAM/GPU/power, core tool versions, and installed tools by category\n\
         - `routier for <intent>` — **which installed tool fits which job**, exact commands, and caveats ({intent_list})\n\
         - `routier ls [group]` — inspect the full hierarchical tool tree or drill into one category\n\
         - `routier has <tool>` — live availability and versions{}\n",
        env!("CARGO_PKG_VERSION"),
        if multi_host {
            " across all configured hosts (supports crate/package aliases)"
        } else {
            " (supports crate/package aliases)"
        }
    );

    if multi_host {
        out.push_str(
            "- `routier pick <intent>` — evidence-based host recommendation (supports `--need <tools>` and `--prefer`)\n\
             - `routier hosts` — live one-line status of all configured hosts (role, CPU/RAM, load, power, GPU, reachability)\n\
             - `routier guide` — human-readable fleet atlas (host strengths/caveats + task matrix)\n\
             - `routier doctor` — cross-host drift and environment checks\n",
        );
    } else {
        out.push_str("- `routier doctor` — verify configured environment and tool invariants\n");
    }

    out.push_str(
        "\nPick the right tool for the actual task; do not run profilers or extra analyzers unless needed.\n",
    );
    out
}

/// Auto-detect existing coding-agent skill directories under `home` without
/// creating directories for agents that are not installed.
///
/// Always includes `~/.agents/skills/routier` as the canonical cross-agent location,
/// plus any installed profile matching Claude (`~/.claude`, `~/.claude-*`), Codex,
/// Gemini/Antigravity, `OpenCode`, Cursor, or Windsurf.
pub fn detect_installed_agent_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![home.join(".agents").join("skills").join("routier")];

    // Standard single-path agent homes (install only if parent config dir exists)
    let candidates = [
        (
            home.join(".claude"),
            home.join(".claude").join("skills").join("routier"),
        ),
        (
            home.join(".codex"),
            home.join(".codex").join("skills").join("routier"),
        ),
        (
            home.join(".gemini").join("config"),
            home.join(".gemini")
                .join("config")
                .join("skills")
                .join("routier"),
        ),
        (
            home.join(".config").join("opencode"),
            home.join(".config")
                .join("opencode")
                .join("skills")
                .join("routier"),
        ),
        (
            home.join(".cursor"),
            home.join(".cursor").join("skills").join("routier"),
        ),
        (
            home.join(".codeium").join("windsurf"),
            home.join(".codeium")
                .join("windsurf")
                .join("skills")
                .join("routier"),
        ),
    ];

    for (marker, target) in candidates {
        if marker.is_dir() && !dirs.contains(&target) {
            dirs.push(target);
        }
    }

    // Multi-profile Claude directories (e.g. ~/.claude-work, ~/.claude-my-1)
    if let Ok(rd) = fs::read_dir(home) {
        let mut extra_claude: Vec<PathBuf> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_dir() {
                    return None;
                }
                let name = e.file_name().to_str()?.to_owned();
                if name.starts_with(".claude-") {
                    Some(p.join("skills").join("routier"))
                } else {
                    None
                }
            })
            .collect();
        extra_claude.sort();
        for target in extra_claude {
            if !dirs.contains(&target) {
                dirs.push(target);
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
    let Some(home) = home_dir() else {
        return Err("could not resolve home directory".to_owned());
    };

    let targets = match agent {
        "auto" => detect_installed_agent_dirs(&home),
        "agents" => vec![home.join(".agents").join("skills").join("routier")],
        "claude" => vec![home.join(".claude").join("skills").join("routier")],
        "codex" => vec![home.join(".codex").join("skills").join("routier")],
        "gemini" => vec![
            home.join(".gemini")
                .join("config")
                .join("skills")
                .join("routier"),
        ],
        "opencode" => vec![
            home.join(".config")
                .join("opencode")
                .join("skills")
                .join("routier"),
        ],
        "cursor" => vec![home.join(".cursor").join("skills").join("routier")],
        "windsurf" => vec![
            home.join(".codeium")
                .join("windsurf")
                .join("skills")
                .join("routier"),
        ],
        "all" => vec![
            home.join(".agents").join("skills").join("routier"),
            home.join(".claude").join("skills").join("routier"),
            home.join(".codex").join("skills").join("routier"),
            home.join(".gemini")
                .join("config")
                .join("skills")
                .join("routier"),
            home.join(".config")
                .join("opencode")
                .join("skills")
                .join("routier"),
            home.join(".cursor").join("skills").join("routier"),
        ],
        other => {
            return Err(format!(
                "unknown agent '{other}' (expected: auto, agents, claude, codex, gemini, opencode, cursor, windsurf, all)"
            ));
        }
    };
    Ok(targets)
}

/// Write `SKILL.md` into every selected target directory (copy with version stamp,
/// avoiding Windows symlink privilege issues).
pub fn install_skill(
    content: &str,
    agent: &str,
    custom_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let dirs = skill_target_dirs(agent, custom_dir)?;
    let mut installed = Vec::new();
    for dir in dirs {
        fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
        let dest = dir.join("SKILL.md");
        fs::write(&dest, content)
            .map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
        installed.push(dest);
    }
    Ok(installed)
}

/// Status of an installed `SKILL.md` file relative to the freshly generated content.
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
    let dirs = skill_target_dirs(agent, custom_dir)?;
    let mut out = Vec::new();
    for dir in dirs {
        let dest = dir.join("SKILL.md");
        let state = match fs::read_to_string(&dest) {
            Ok(existing) if existing == expected => SkillCheckState::UpToDate,
            Ok(_) => SkillCheckState::Stale,
            Err(_) => SkillCheckState::Missing,
        };
        out.push((dest, state));
    }
    Ok(out)
}
