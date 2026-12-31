use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write;
use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

use routier_core::types::HostId;

use crate::config::{AppPaths, home_dir, load_environment};
use crate::probe::exec::run_supervised;
use crate::probe::hw::hostname;
use crate::probe::path_index::PathIndex;
use crate::skill::{generate_skill_md, install_skill, print_skill_check};

/// Candidate SSH host discovered from `~/.ssh/config` or `tailscale status --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredHost {
    pub name: String,
    pub source: &'static str,
}

#[derive(Deserialize)]
struct TailscaleStatus {
    #[serde(rename = "Peer", default)]
    peer: BTreeMap<String, TailscalePeer>,
}

#[derive(Deserialize)]
struct TailscalePeer {
    #[serde(rename = "HostName", default)]
    host_name: Option<String>,
}

/// One-command first-run onboarding (or `--check` status verification).
pub fn run_setup(
    cwd: &Path,
    discover: bool,
    force: bool,
    check: bool,
) -> Result<i32, Box<dyn Error>> {
    let paths = AppPaths::discover()?;
    let local_host = hostname();

    if check {
        let cfg_ok = paths.config_file.is_file();
        println!(
            "{} {}",
            if cfg_ok { "ok   " } else { "miss " },
            paths.config_file.display()
        );
        let env = load_environment(cwd)?;
        let md = generate_skill_md(&env.catalog, &env.user, &local_host);
        let skills_ok = print_skill_check(&md, "auto", None)?;
        return Ok(i32::from(!(cfg_ok && skills_ok)));
    }

    let candidates = if discover {
        discover_candidate_hosts(&local_host)
    } else {
        Vec::new()
    };
    if !paths.config_file.exists() || force {
        if let Some(p) = paths.config_file.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(
            &paths.config_file,
            render_starter_config(&local_host, &candidates),
        )?;
        println!("config   -> created {}", paths.config_file.display());
    } else {
        println!(
            "config   -> kept existing {} (pass --force to overwrite)",
            paths.config_file.display()
        );
    }
    if !candidates.is_empty() {
        let names: Vec<&str> = candidates.iter().map(|c| c.name.as_str()).collect();
        println!(
            "peers    -> discovered: {} (run `routier bootstrap <host>` to install & add)",
            names.join(", ")
        );
    }

    let env = load_environment(cwd)?;
    let md = generate_skill_md(&env.catalog, &env.user, &local_host);
    for p in install_skill(&md, "auto", None)? {
        println!("skill    -> installed {}", p.display());
    }
    println!(
        "ready    -> try `routier`, `routier for <intent>`, `routier guide`, `routier config example`"
    );
    Ok(0)
}

/// Discover candidate SSH peers from `~/.ssh/config` and `tailscale status --json`.
pub fn discover_candidate_hosts(local_host: &str) -> Vec<DiscoveredHost> {
    let (mut out, mut seen) = (Vec::new(), BTreeSet::from([local_host.to_owned()]));
    let mut push = |names: Vec<String>, source: &'static str| {
        for name in names {
            if seen.insert(name.clone()) {
                out.push(DiscoveredHost { name, source });
            }
        }
    };
    if let Some(raw) = home_dir().and_then(|h| fs::read_to_string(h.join(".ssh/config")).ok()) {
        push(parse_ssh_config_hosts(&raw), "ssh_config");
    }
    let idx = PathIndex::build(None, &[], false);
    if let Some(ts) = idx.find_any(&["tailscale".to_owned()])
        && let Some(res) = run_supervised(
            &ts.path,
            &["status", "--json"],
            Duration::from_millis(1500),
            false,
        )
        && res.success
    {
        push(parse_tailscale_status_hosts(&res.stdout), "tailscale");
    }
    out
}

/// Extract concrete `Host` aliases from OpenSSH `~/.ssh/config`, deduplicating FQDN aliases.
pub fn parse_ssh_config_hosts(raw: &str) -> Vec<String> {
    let (mut hosts, mut seen_short) = (Vec::new(), BTreeSet::new());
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
            let short = tok.split('.').next().unwrap_or(tok);
            if !tok.contains(['*', '?'])
                && !tok.starts_with('!')
                && HostId::parse(tok).is_ok()
                && seen_short.insert(short.to_owned())
            {
                hosts.push(tok.to_owned());
            }
        }
    }
    hosts
}

/// Extract peer hostnames from `tailscale status --json` (strictly typed).
pub fn parse_tailscale_status_hosts(raw: &str) -> Vec<String> {
    let Ok(status) = serde_json::from_str::<TailscaleStatus>(raw) else {
        return Vec::new();
    };
    let mut set = BTreeSet::new();
    for peer in status.peer.values() {
        if let Some(hn) = peer.host_name.as_deref() {
            let short = hn.split('.').next().unwrap_or(hn);
            if HostId::parse(short).is_ok() {
                set.insert(short.to_owned());
            }
        }
    }
    set.into_iter().collect()
}

pub fn render_starter_config(local_host: &str, peers: &[DiscoveredHost]) -> String {
    let mut out = format!(
        "#:schema https://raw.githubusercontent.com/nowaalex/routier/main/schemas/config.schema.json\n\
         schema = 1\n\
         packs = [\"std/base\", \"std/rust\", \"std/web\", \"std/python\", \"std/go\", \"std/profile\", \"std/debug\", \"std/desktop\"]\n\n\
         [hosts.{local_host}]\nrole = \"workstation\"\ntags = [\"dev\"]\n"
    );
    if !peers.is_empty() {
        let _ = writeln!(
            out,
            "\n# Discovered SSH peers (run `routier bootstrap <host>` to install & activate):"
        );
        for p in peers {
            let _ = writeln!(
                out,
                "# [hosts.\"{}\"]  # via {}\n# ssh = \"{}\"\n# role = \"peer\"",
                p.name, p.source, p.name
            );
        }
    }
    out
}

/// Check config validity (including catalog warnings like group cycles) or print example/path.
pub fn run_config(cwd: &Path, mode: &str) -> Result<i32, Box<dyn Error>> {
    let paths = AppPaths::discover()?;
    match mode {
        "example" => print!("{CONFIG_EXAMPLE}"),
        "path" => println!("{}", paths.config_file.display()),
        _ => {
            let env = load_environment(cwd)?;
            for w in &env.catalog.warnings {
                eprintln!("warning: {w}");
            }
            let ok = env.catalog.warnings.is_empty();
            if paths.config_file.is_file() {
                println!(
                    "{} {} ({} packs, {} hosts)",
                    if ok { "ok  " } else { "warn" },
                    paths.config_file.display(),
                    env.catalog.packs.len(),
                    env.user.hosts.len()
                );
            } else {
                println!("none {} (built-in defaults)", paths.config_file.display());
            }
            return Ok(i32::from(!ok));
        }
    }
    Ok(0)
}

/// Concise annotated TOML cheat sheet printed by `routier config example`.
pub const CONFIG_EXAMPLE: &str = r#"#:schema https://raw.githubusercontent.com/nowaalex/routier/main/schemas/config.schema.json
schema = 1
packs = ["std/base", "std/rust", "std/web", "std/python", "std/go", "std/profile", "std/debug", "std/desktop"] # or local file paths

# Custom group & tool overrides (move, hide via remove = true, or register a local CLI)
[groups.favorites]
title = "Favorites"
rank = 1

[tools.rg]
in = "favorites"

[tools.cargo]
remove = true

[tools.my-cli]
in = "core"
bin = ["my-cli"]
version_cmd = ["--version"]

# Custom intent
[intents.deploy]
title = "Deploy service"
aka = ["ship"]
[intents.deploy.pick.git]
for = "check repo state"
run = ["git status"]
[intents.deploy.notes.branch]
text = "Verify branch before deploy."

# Custom probes: kind = "command" | "file_access" | "file_hash" | "env" | "sysctl" | "dir_glob_latest"
[probes.hostname_file]
kind = "file_access"
path = "/etc/hostname"

# [probes.sdk_rev]
# kind = "dir_glob_latest"
# path = "~/sdks"
# prefix = "rev-"

# [probes.demo]
# kind = "command"
# cmd = ["sh", "-c", "echo READY fast"]
# default = "down"
# ttl_secs = 30
# rules = [{ contains = "READY", and_contains = "fast", value = "ready-fast" }]

# Fleet hosts & routing rules (`routier pick <intent>`)
[hosts.worker]
ssh = "worker"
bin = ".local/bin/routier"
role = "build worker"
tags = ["linux", "docker"]
exec_hint = "ssh {host} -- {cmd}"

[pick.build]
require_tools = ["cargo"]
prefer_tags = ["hub"]
prefer_ac = true
order = ["prefer-tags", "ac-power", "threads-desc", "available-memory-desc", "low-load"]

# Declarative doctor rules: assert.kind = "same-fleet" | "eq" | "min" | "max" | "present"
# Facts: "tool.<id>.version" | "probe.<id>" | "sysctl.<key>" | "env.<VAR>"
[doctor.rustc]
fact = "tool.rustc.version"
assert = { kind = "same-fleet" }

# [doctor.perf]
# fact = "sysctl.kernel.perf_event_paranoid"
# assert = { kind = "max", value = "4" }
# when = { os = ["linux"] }
# fix = "sudo sysctl kernel.perf_event_paranoid=1"

# [doctor.token]
# fact = "env.MY_TOKEN"
# assert = { kind = "eq", value = "expected" }
"#;
