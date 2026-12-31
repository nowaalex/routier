use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use routier_core::types::HostId;

use crate::config::{AppPaths, home_dir, load_environment};
use crate::probe::exec::run_supervised;
use crate::probe::hw::hostname;
use crate::probe::path_index::PathIndex;
use crate::skill::{generate_skill_md, install_skill};

/// Candidate SSH host discovered from `~/.ssh/config` or `tailscale status --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredHost {
    pub name: String,
    pub source: &'static str,
}

/// One-command first-run onboarding:
/// 1. Creates `~/.config/routier/config.toml` if missing (optionally populating
///    candidate hosts discovered from `~/.ssh/config` and `tailscale`),
/// 2. Installs tailored `SKILL.md` into all auto-detected coding agents,
/// 3. Prints concise next steps.
pub fn run_setup(cwd: &Path, discover: bool, force: bool) -> Result<i32, String> {
    let paths = AppPaths::discover().map_err(|e| e.to_string())?;
    let local_host = hostname();

    let candidates = if discover {
        discover_candidate_hosts(&local_host)
    } else {
        Vec::new()
    };

    if !paths.config_file.exists() || force {
        if let Some(parent) = paths.config_file.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let cfg = render_starter_config(&local_host, &candidates);
        fs::write(&paths.config_file, cfg).map_err(|e| e.to_string())?;
        println!("config   -> created {}", paths.config_file.display());
    } else {
        println!(
            "config   -> kept existing {} (pass --force to overwrite)",
            paths.config_file.display()
        );
        if !candidates.is_empty() {
            let names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
            println!(
                "peers    -> discovered via ssh/tailscale: {}",
                names.join(", ")
            );
        }
    }

    let env = load_environment(cwd).map_err(|e| e.to_string())?;
    let skill_md = generate_skill_md(&env.catalog, &env.user, &local_host);
    let installed = install_skill(&skill_md, "auto", None)?;
    for p in &installed {
        println!("skill    -> installed {}", p.display());
    }

    println!();
    println!("Routier is ready! Try:");
    println!("  routier                  # compact inventory for agents");
    println!("  routier guide            # human-readable fleet & task atlas");
    println!("  routier for rust         # tool recommendations & commands");
    if !candidates.is_empty() {
        println!("  routier bootstrap <host> # install routier on a remote SSH peer");
    }
    Ok(0)
}

/// Discover candidate SSH peers from `~/.ssh/config` and `tailscale status --json`
/// (purely read-only; filters out wildcards, invalid `HostId`s, and the local host).
pub fn discover_candidate_hosts(local_host: &str) -> Vec<DiscoveredHost> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    seen.insert(local_host.to_owned());

    if let Some(home) = home_dir() {
        let ssh_cfg = home.join(".ssh").join("config");
        if let Ok(raw) = fs::read_to_string(ssh_cfg) {
            for name in parse_ssh_config_hosts(&raw) {
                if seen.insert(name.clone()) {
                    out.push(DiscoveredHost {
                        name,
                        source: "ssh_config",
                    });
                }
            }
        }
    }

    // Optional read-only `tailscale status --json` probe
    let idx = PathIndex::build(None, &[], false);
    if let Some(ts_bin) = idx.find_any(&["tailscale".to_owned()])
        && let Some(res) = run_supervised(
            &ts_bin.path,
            &["status", "--json"],
            Duration::from_millis(1500),
            false,
        )
        && res.success
    {
        for name in parse_tailscale_status_hosts(&res.stdout) {
            if seen.insert(name.clone()) {
                out.push(DiscoveredHost {
                    name,
                    source: "tailscale",
                });
            }
        }
    }

    out
}

/// Pure parser extracting concrete `Host` aliases from OpenSSH `~/.ssh/config`.
pub fn parse_ssh_config_hosts(raw: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = trimmed
            .strip_prefix("Host ")
            .or_else(|| trimmed.strip_prefix("host "))
            .or_else(|| trimmed.strip_prefix("Host\t"))
        else {
            continue;
        };
        for tok in rest.split_whitespace() {
            if tok.contains('*') || tok.contains('?') || tok.starts_with('!') {
                continue;
            }
            if HostId::parse(tok).is_ok() && !hosts.iter().any(|h| h == tok) {
                hosts.push(tok.to_owned());
            }
        }
    }
    hosts
}

/// Pure parser extracting peer hostnames from `tailscale status --json`.
pub fn parse_tailscale_status_hosts(raw: &str) -> Vec<String> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(peers) = json.get("Peer").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for peer in peers.values() {
        let Some(hn) = peer.get("HostName").and_then(|v| v.as_str()) else {
            continue;
        };
        let short = hn.split('.').next().unwrap_or(hn);
        if HostId::parse(short).is_ok() && !out.iter().any(|h| h == short) {
            out.push(short.to_owned());
        }
    }
    out.sort();
    out
}

pub fn render_starter_config(local_host: &str, peers: &[DiscoveredHost]) -> String {
    use std::fmt::Write;
    let mut out = format!(
        "#:schema https://raw.githubusercontent.com/nowaalex/routier/main/schemas/config.schema.json\n\
         # Routier user configuration\n\
         schema = 1\n\
         \n\
         packs = [\"std/base\", \"std/rust\", \"std/web\", \"std/python\", \"std/go\", \"std/profile\", \"std/debug\", \"std/desktop\"]\n\
         default_view = \"agent\"\n\
         \n\
         [hosts.{local_host}]\n\
         role = \"workstation\"\n\
         tags = [\"dev\"]\n"
    );

    if !peers.is_empty() {
        let _ = writeln!(
            out,
            "\n# Candidate SSH peers discovered (uncomment the hosts you want in your fleet):"
        );
        for p in peers {
            let _ = writeln!(
                out,
                "# [hosts.{}]  # discovered via {}\n# ssh = \"{}\"\n# bin = \".local/bin/routier\"\n# role = \"peer\"\n# tags = [\"dev\"]",
                p.name, p.source, p.name
            );
        }
    }

    out.push_str(
        "\n# Example declarative doctor check:\n\
         # [doctor.rustc-drift]\n\
         # fact = \"tool.rustc.version\"\n\
         # assert = { kind = \"same-fleet\" }\n",
    );
    out
}
