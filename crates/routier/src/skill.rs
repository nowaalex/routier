use std::fs;
use std::path::PathBuf;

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
         tools — or before deciding which tool fits a task — run:\n\n\
         - `routier` — this host's CPU/RAM/GPU/power, core tool versions, and installed tools by category\n\
         - `routier for <intent>` — **which tool fits which job**, exact commands, and caveats ({intent_list})\n\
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
            "- `routier hosts` — live one-line status of all configured hosts (role, CPU/RAM, load, power, GPU, reachability)\n\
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

/// Target agent skill directories. Copies version-stamped files instead of
/// symlinking so installation works cleanly on Windows without elevated rights.
pub fn skill_target_dirs(agent: &str) -> Result<Vec<PathBuf>, String> {
    let Some(home) = home_dir() else {
        return Err("could not resolve home directory".to_owned());
    };

    let targets = match agent {
        "agents" => vec![home.join(".agents").join("skills").join("routier")],
        "claude" => vec![home.join(".claude").join("skills").join("routier")],
        "codex" => vec![home.join(".codex").join("skills").join("routier")],
        "gemini" => vec![
            home.join(".gemini")
                .join("config")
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
        ],
        other => {
            return Err(format!(
                "unknown agent '{other}' (expected: agents, claude, codex, gemini, all)"
            ));
        }
    };
    Ok(targets)
}

/// Write `SKILL.md` into every selected target directory (atomic replace via copy).
pub fn install_skill(content: &str, agent: &str) -> Result<Vec<PathBuf>, String> {
    let dirs = skill_target_dirs(agent)?;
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
