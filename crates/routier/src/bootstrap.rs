use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use routier_core::doctor::is_version_greater;
use routier_core::model::UserConfig;
use routier_core::types::HostId;

use crate::builtins::load_builtin_pack;
use crate::config::{AppPaths, expand_tilde};
use crate::probe::hw::hostname;
use crate::setup::render_starter_config;
use crate::ssh::{
    clear_unreachable, is_safe_remote_target, normalize_remote_bin, resolve_local_host_key,
};

const INSTALL_SH_URL: &str = "https://raw.githubusercontent.com/nowaalex/routier/main/install.sh";

#[derive(Debug, Clone, Default)]
pub struct BootstrapOptions {
    pub ssh_override: Option<String>,
    pub bin_override: Option<String>,
    pub copy_config: bool,
    pub force: bool,
}

/// Upgrade/bootstrap all configured remote hosts in `[hosts.*]`.
pub fn run_bootstrap_all(
    opts: &BootstrapOptions,
    user: &UserConfig,
    paths: &AppPaths,
) -> Result<i32, String> {
    let local = resolve_local_host_key(user, &hostname());
    let remotes: Vec<&str> = user
        .hosts
        .keys()
        .map(HostId::as_str)
        .filter(|h| *h != local)
        .collect();
    if remotes.is_empty() {
        return Err("no remote hosts configured (pass `<host>`)".to_owned());
    }
    let mut failed = false;
    for host in remotes {
        if let Err(e) = run_bootstrap(host, opts, user, paths) {
            eprintln!("error    -> {host}: {e}");
            failed = true;
        }
    }
    Ok(i32::from(failed))
}

/// Install or upgrade `routier` onto a remote SSH peer, register it in local
/// `config.toml`, clear its negative-cache entry, and verify via `--version`.
pub fn run_bootstrap(
    host: &str,
    opts: &BootstrapOptions,
    user: &UserConfig,
    paths: &AppPaths,
) -> Result<i32, String> {
    HostId::parse(host).map_err(|e| format!("invalid host id: {e}"))?;
    let hc = user.hosts.get(host);
    let ssh_target = opts
        .ssh_override
        .as_deref()
        .or_else(|| hc.and_then(|h| h.ssh.as_deref()))
        .unwrap_or(host);
    let raw_bin = opts
        .bin_override
        .as_deref()
        .or_else(|| hc.and_then(|h| h.bin.as_deref()))
        .unwrap_or(".local/bin/routier");
    if !is_safe_remote_target(ssh_target) || !is_safe_remote_target(raw_bin) {
        return Err(format!("unsafe ssh target or bin path for '{host}'"));
    }
    let remote_bin = normalize_remote_bin(raw_bin);

    println!("probing  -> {host} ({ssh_target})...");
    let probe_out = ssh_exec(
        ssh_target,
        &format!(
            "echo ROUTIER_UNAME \"$(uname -sm)\"; ({remote_bin} --version 2>/dev/null || true)"
        ),
        None,
    )?;
    let (remote_os, remote_arch) = parse_uname_sm(&probe_out);
    let prior_ver = extract_routier_version(&probe_out);
    let local_ver = env!("CARGO_PKG_VERSION");

    if let Some(pv) = prior_ver
        .as_deref()
        .filter(|pv| !opts.force && is_version_greater(pv, local_ver))
    {
        println!(
            "kept     -> {host} already runs newer routier {pv} > local {local_ver} (--force to downgrade)"
        );
    } else if remote_os == std::env::consts::OS && remote_arch == std::env::consts::ARCH {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let bytes = fs::read(&exe).map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
        println!(
            "upload   -> streaming {:.1} MiB ({remote_os}/{remote_arch}) to {host}:{remote_bin}",
            bytes.len() as f64 / 1_048_576.0
        );
        remote_atomic_write(ssh_target, remote_bin, &bytes, true)?;
    } else {
        println!("install  -> {host} is {remote_os}/{remote_arch}; running install.sh...");
        ssh_exec(
            ssh_target,
            &format!("curl -fsSL {INSTALL_SH_URL} | sh"),
            None,
        )?;
    }

    if ensure_host_registered(paths, host, ssh_target, remote_bin, remote_os)? {
        println!(
            "register -> added [hosts.{host}] to {}",
            paths.config_file.display()
        );
    }

    if opts.copy_config {
        let cfg = fs::read(&paths.config_file)
            .map_err(|e| format!("cannot read {}: {e}", paths.config_file.display()))?;
        remote_atomic_write(ssh_target, ".config/routier/config.toml", &cfg, false)?;
        for pref in user.packs.iter().flatten() {
            let p = expand_tilde(pref, &paths.config_dir);
            if load_builtin_pack(pref).is_none()
                && p.is_file()
                && let Some(fname) = p.file_name().and_then(|n| n.to_str())
                && is_safe_remote_target(fname)
                && let Ok(bytes) = fs::read(&p)
            {
                remote_atomic_write(
                    ssh_target,
                    &format!(".config/routier/{fname}"),
                    &bytes,
                    false,
                )?;
            }
        }
        println!("config   -> synced ~/.config/routier/config.toml to {host}");
    }

    let vout = ssh_exec(ssh_target, &format!("{remote_bin} --version"), None)?;
    let new_ver = extract_routier_version(&vout)
        .unwrap_or_else(|| vout.lines().last().unwrap_or("").trim().to_owned());
    clear_unreachable(&paths.cache(), host);
    match prior_ver {
        Some(old) => println!("verified -> {host}: routier {old} -> {new_ver}"),
        None => println!("verified -> {host}: routier {new_ver}"),
    }
    Ok(0)
}

fn remote_atomic_write(target: &str, dest: &str, bytes: &[u8], exec: bool) -> Result<(), String> {
    let chmod = if exec {
        format!("chmod 0755 '{dest}.tmp.$$'; ")
    } else {
        String::new()
    };
    let cmd = format!(
        "set -e; mkdir -p \"$(dirname '{dest}')\"; cat > '{dest}.tmp.$$'; {chmod}mv -f '{dest}.tmp.$$' '{dest}'"
    );
    ssh_exec(target, &cmd, Some(bytes))?;
    Ok(())
}

fn ssh_exec(
    ssh_target: &str,
    remote_cmd: &str,
    stdin_bytes: Option<&[u8]>,
) -> Result<String, String> {
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=6",
        "--",
        ssh_target,
        remote_cmd,
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|e| format!("failed to run ssh: {e}"))?;
    if let (Some(bytes), Some(mut stdin)) = (stdin_bytes, child.stdin.take()) {
        stdin
            .write_all(bytes)
            .map_err(|e| format!("ssh stdin write failed: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("ssh wait failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ssh failed on {ssh_target}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn ensure_host_registered(
    paths: &AppPaths,
    host: &str,
    ssh_target: &str,
    remote_bin: &str,
    remote_os: &str,
) -> Result<bool, String> {
    if !paths.config_file.is_file() {
        if let Some(p) = paths.config_file.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        fs::write(&paths.config_file, render_starter_config(&hostname(), &[]))
            .map_err(|e| e.to_string())?;
    }
    let mut cfg = fs::read_to_string(&paths.config_file).map_err(|e| e.to_string())?;
    if toml::from_str::<UserConfig>(&cfg).is_ok_and(|c| c.hosts.contains_key(host)) {
        return Ok(false);
    }
    let key = if host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        host.to_owned()
    } else {
        format!("\"{host}\"")
    };
    if !cfg.ends_with('\n') {
        cfg.push('\n');
    }
    let _ = write!(
        cfg,
        "\n[hosts.{key}]\nssh = \"{ssh_target}\"\nbin = \"{remote_bin}\"\nrole = \"peer\"\n"
    );
    if remote_os != "unknown" {
        let _ = writeln!(cfg, "tags = [\"{remote_os}\"]");
    }
    fs::write(&paths.config_file, cfg).map_err(|e| e.to_string())?;
    Ok(true)
}

fn extract_routier_version(raw: &str) -> Option<String> {
    raw.lines().find_map(|line| {
        let idx = line.find("routier ")?;
        let ver = line[idx + 8..].split_whitespace().next()?;
        ver.starts_with(|c: char| c.is_ascii_digit())
            .then(|| ver.to_owned())
    })
}

/// Normalize `uname -sm` output (scanning every line so MOTD/OSC banners are ignored).
pub fn parse_uname_sm(raw: &str) -> (&'static str, &'static str) {
    for line in raw.lines() {
        let t = line.trim();
        let slice = t
            .find("ROUTIER_UNAME ")
            .map_or(t, |i| &t[i + "ROUTIER_UNAME ".len()..]);
        let mut p = slice.split_whitespace();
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
