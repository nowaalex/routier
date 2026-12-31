use std::fmt::Write;
use std::fs;
use std::time::Duration;

use clap::Args;

use routier_core::doctor::is_version_greater;
use routier_core::model::UserConfig;
use routier_core::types::HostId;

use crate::builtins::load_builtin_pack;
use crate::config::{AppPaths, expand_tilde};
use crate::probe::hw::hostname;
use crate::setup::write_starter_config;
use crate::ssh::{
    clear_unreachable, is_safe_remote_bin, is_safe_remote_path, normalize_remote_bin,
    resolve_local_host_key, ssh_exec,
};

const INSTALL_SH_URL: &str = "https://raw.githubusercontent.com/nowaalex/routier/main/install.sh";
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Args)]
pub struct BootstrapArgs {
    #[arg(conflicts_with = "all")]
    host: Option<String>,
    #[arg(long)]
    all: bool,
    #[arg(long, conflicts_with = "all")]
    ssh: Option<String>,
    #[arg(long)]
    bin: Option<String>,
    /// Also sync `config.toml`, local packs, and agent skills
    #[arg(long)]
    copy_config: bool,
    /// Also refresh agent skills on the peer
    #[arg(long)]
    sync_skills: bool,
    #[arg(long)]
    force: bool,
}

/// Run `routier bootstrap` for one host or, with `--all`, for every configured one.
pub fn run_bootstrap(
    args: &BootstrapArgs,
    user: &UserConfig,
    paths: &AppPaths,
) -> Result<i32, String> {
    match &args.host {
        _ if args.all => bootstrap_all(args, user, paths),
        Some(host) => bootstrap_host(host, args, user, paths).map(|()| 0),
        None => Err("specify `<host>` or `--all`".to_owned()),
    }
}

/// Upgrade/bootstrap all configured remote hosts in `[hosts.*]`.
fn bootstrap_all(opts: &BootstrapArgs, user: &UserConfig, paths: &AppPaths) -> Result<i32, String> {
    let local = resolve_local_host_key(user, &hostname());
    let remotes: Vec<&HostId> = user.hosts.keys().filter(|h| ***h != *local).collect();
    if remotes.is_empty() {
        return Err("no remote hosts configured (pass `<host>`)".to_owned());
    }
    let mut code = 0;
    for host in remotes {
        if let Err(e) = bootstrap_host(host, opts, user, paths) {
            eprintln!("error    -> {host}: {e}");
            code = 1;
        }
    }
    Ok(code)
}

/// Install or upgrade `routier` onto a remote SSH peer, register it in local
/// `config.toml`, optionally sync config and skills, and verify via `--version`.
fn bootstrap_host(
    host: &str,
    opts: &BootstrapArgs,
    user: &UserConfig,
    paths: &AppPaths,
) -> Result<(), String> {
    HostId::parse(host).map_err(|e| format!("invalid host id: {e}"))?;
    let hc = user.hosts.get(host).cloned().unwrap_or_default();
    let ssh = opts.ssh.clone().or(hc.ssh);
    let target = ssh.as_deref().unwrap_or(host);
    let bin = opts.bin.clone().or(hc.bin);
    let remote_bin = normalize_remote_bin(bin.as_deref().unwrap_or(".local/bin/routier"));
    if !is_safe_remote_bin(remote_bin) {
        return Err(format!("unsafe bin path '{remote_bin}' for '{host}'"));
    }

    println!("probing  -> {host} ({target})...");
    let probe = remote_run(
        target,
        &format!(
            "echo ROUTIER_UNAME \"$(uname -sm)\"; \
             echo ROUTIER_VER \"$({remote_bin} --version 2>/dev/null || true)\""
        ),
        &[],
        PROBE_TIMEOUT,
    )?;
    let (remote_os, remote_arch) = parse_uname_sm(&probe);
    let prior_ver = extract_routier_version(&probe);
    let local_ver = env!("CARGO_PKG_VERSION");

    if let Some(pv) =
        (prior_ver.as_deref()).filter(|pv| !opts.force && is_version_greater(pv, local_ver))
    {
        println!(
            "kept     -> {host} already runs newer routier {pv} > local {local_ver} (--force to downgrade)"
        );
    } else if (remote_os, remote_arch) == (std::env::consts::OS, std::env::consts::ARCH) {
        let bytes = std::env::current_exe()
            .and_then(fs::read)
            .map_err(|e| format!("cannot read own executable: {e}"))?;
        println!(
            "upload   -> streaming {:.1} MiB ({remote_os}/{remote_arch}) to {host}:{remote_bin}",
            bytes.len() as f64 / 1_048_576.0
        );
        remote_atomic_write(target, remote_bin, &bytes, "0755", TRANSFER_TIMEOUT)?;
    } else {
        println!("install  -> {host} is {remote_os}/{remote_arch}; running install.sh...");
        let install_cmd = if remote_bin == ".local/bin/routier" {
            format!("curl -fsSL {INSTALL_SH_URL} | sh")
        } else {
            format!(
                "set -e; d=\"$(dirname '{remote_bin}')\"; mkdir -p \"$d\"; \
                 curl -fsSL {INSTALL_SH_URL} | ROUTIER_INSTALL_DIR=\"$d\" sh; \
                 [ \"$d/routier\" = '{remote_bin}' ] || mv -f \"$d/routier\" '{remote_bin}'"
            )
        };
        remote_run(target, &install_cmd, &[], TRANSFER_TIMEOUT)?;
    }

    if ensure_host_registered(paths, host, target, remote_bin, remote_os)
        .map_err(|e| format!("cannot update {}: {e}", paths.config_file.display()))?
    {
        println!(
            "register -> added [hosts.{host}] to {}",
            paths.config_file.display()
        );
    }
    if opts.copy_config {
        copy_config(target, user, paths)?;
        println!("config   -> synced ~/.config/routier/config.toml to {host}");
    }

    let out = remote_run(
        target,
        &format!("echo ROUTIER_VER \"$({remote_bin} --version)\""),
        &[],
        PROBE_TIMEOUT,
    )?;
    let new_ver = extract_routier_version(&out)
        .ok_or_else(|| format!("unexpected `{remote_bin} --version` output: {}", out.trim()))?;
    clear_unreachable(&paths.cache(), host);

    // A copied config changes the generated skill, so both travel together.
    let sync_skills = opts.copy_config || opts.sync_skills;
    if sync_skills {
        remote_run(
            target,
            &format!("{remote_bin} skill install >/dev/null"),
            &[],
            PROBE_TIMEOUT,
        )
        .map_err(|e| format!("verified routier {new_ver}, but remote skill refresh failed: {e}"))?;
    }
    let from = prior_ver.map_or_else(String::new, |old| format!("{old} -> "));
    let skills = if sync_skills {
        " (skills refreshed)"
    } else {
        ""
    };
    println!("verified -> {host}: routier {from}{new_ver}{skills}");
    Ok(())
}

/// Map a local non-builtin pack reference from `config.toml` to a POSIX remote path.
pub fn remote_pack_dest(pack: &str) -> Option<String> {
    let norm = pack.replace('\\', "/");
    if let Some(rest) = norm.strip_prefix("~/") {
        return (!rest.is_empty()).then(|| rest.to_owned());
    }
    if norm.is_empty() || norm.as_bytes().get(1) == Some(&b':') {
        return None;
    }
    Some(if norm.starts_with('/') {
        norm
    } else {
        format!(".config/routier/{norm}")
    })
}

/// Copy every referenced local pack first, then `config.toml`, using mode `0600`.
fn copy_config(target: &str, user: &UserConfig, paths: &AppPaths) -> Result<(), String> {
    let mut uploads: Vec<(String, Vec<u8>)> = Vec::new();
    for pack in user.packs.iter().flatten() {
        if load_builtin_pack(pack).is_none() {
            let dest = remote_pack_dest(pack).ok_or_else(|| {
                format!("cannot copy non-portable pack path '{pack}' to remote peer")
            })?;
            if !is_safe_remote_path(&dest) {
                return Err(format!("unsafe remote pack path '{dest}'"));
            }
            let local = expand_tilde(pack, &paths.config_dir);
            let bytes =
                fs::read(&local).map_err(|e| format!("cannot read {}: {e}", local.display()))?;
            uploads.push((dest, bytes));
        }
    }
    let cfg_bytes = fs::read(&paths.config_file)
        .map_err(|e| format!("cannot read {}: {e}", paths.config_file.display()))?;
    for (dest, bytes) in &uploads {
        remote_atomic_write(target, dest, bytes, "0600", PROBE_TIMEOUT)?;
    }
    remote_atomic_write(
        target,
        ".config/routier/config.toml",
        &cfg_bytes,
        "0600",
        PROBE_TIMEOUT,
    )
}

fn remote_atomic_write(
    target: &str,
    dest: &str,
    bytes: &[u8],
    mode: &str,
    timeout: Duration,
) -> Result<(), String> {
    if !is_safe_remote_path(dest) {
        return Err(format!("unsafe remote path '{dest}'"));
    }
    let expected = bytes.len();
    let cmd = format!(
        "set -e; t='{dest}.tmp.'$$; trap 'rm -f \"$t\"' EXIT; \
         mkdir -p \"$(dirname '{dest}')\"; cat > \"$t\"; \
         [ \"$(wc -c < \"$t\" | tr -d ' \\t\\r\\n')\" -eq {expected} ]; \
         chmod {mode} \"$t\"; mv -f \"$t\" '{dest}'"
    );
    remote_run(target, &cmd, bytes, timeout).map(drop)
}

fn remote_run(
    target: &str,
    remote_cmd: &str,
    input: &[u8],
    timeout: Duration,
) -> Result<String, String> {
    let out = ssh_exec(target, remote_cmd, input, timeout, 6, false)?;
    if out.success {
        Ok(out.stdout)
    } else {
        Err(format!("ssh failed on {target}: {}", out.stderr.trim()))
    }
}

/// Append a `[hosts.<host>]` entry (never rewriting existing text or comments).
fn ensure_host_registered(
    paths: &AppPaths,
    host: &str,
    target: &str,
    remote_bin: &str,
    remote_os: &str,
) -> std::io::Result<bool> {
    if !paths.config_file.is_file() {
        write_starter_config(paths, &hostname(), &[])?;
    }
    let mut cfg = fs::read_to_string(&paths.config_file)?;
    if toml::from_str::<UserConfig>(&cfg).is_ok_and(|c| c.hosts.contains_key(host)) {
        return Ok(false);
    }
    if !cfg.is_empty() {
        if !cfg.ends_with('\n') {
            cfg.push('\n');
        }
        if !cfg.ends_with("\n\n") {
            cfg.push('\n');
        }
    }
    let _ = write!(
        cfg,
        "[hosts.\"{host}\"]\nssh = '{target}'\nbin = '{remote_bin}'\nrole = \"peer\"\n"
    );
    if remote_os != "unknown" {
        let _ = writeln!(cfg, "tags = [\"{remote_os}\"]");
    }
    fs::write(&paths.config_file, cfg)?;
    Ok(true)
}

pub fn extract_routier_version(raw: &str) -> Option<String> {
    let parse_line = |s: &str| {
        s.rsplit_once("routier ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .filter(|w| w.starts_with(|c: char| c.is_ascii_digit()))
            .map(str::to_owned)
    };
    raw.lines()
        .rev()
        .filter_map(|l| l.rsplit_once("ROUTIER_VER ").map(|(_, rest)| rest))
        .find_map(parse_line)
        .or_else(|| raw.lines().rev().find_map(parse_line))
}

/// Normalize `uname -sm` output (scanning every line so MOTD/OSC banners are ignored).
pub fn parse_uname_sm(raw: &str) -> (&'static str, &'static str) {
    for line in raw.lines() {
        let uname = line
            .split_once("ROUTIER_UNAME ")
            .map_or(line, |(_, rest)| rest);
        let mut p = uname.split_whitespace();
        let os = match p.next().unwrap_or("") {
            "Linux" => "linux",
            "Darwin" => "macos",
            _ => continue,
        };
        let arch = match p.next().unwrap_or("") {
            "x86_64" | "amd64" => "x86_64",
            "aarch64" | "arm64" => "aarch64",
            _ => continue,
        };
        return (os, arch);
    }
    ("unknown", "unknown")
}
