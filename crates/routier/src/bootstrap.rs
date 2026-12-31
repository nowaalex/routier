use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use routier_core::model::UserConfig;
use routier_core::types::HostId;

use crate::config::AppPaths;
use crate::ssh::is_safe_remote_target;

const INSTALL_SH_URL: &str = "https://raw.githubusercontent.com/nowaalex/routier/main/install.sh";

/// Install `routier` onto a remote SSH peer in one command:
/// - Probes remote OS/arch via `uname -sm`.
/// - If remote matches local OS/arch, streams the local `routier` binary directly
///   over SSH stdin into `~/.local/bin/routier` (works offline & with dev builds).
/// - Otherwise runs `install.sh` on the remote POSIX host.
/// - Optionally copies local `~/.config/routier/config.toml` when `copy_config` is set.
pub fn run_bootstrap(
    host: &str,
    remote_bin_override: Option<&str>,
    copy_config: bool,
    user: &UserConfig,
    paths: &AppPaths,
) -> Result<i32, String> {
    HostId::parse(host).map_err(|e| format!("invalid host id: {e}"))?;

    let ssh_target = user
        .hosts
        .get(host)
        .and_then(|h| h.ssh.as_deref())
        .unwrap_or(host);
    if !is_safe_remote_target(ssh_target) {
        return Err(format!("unsafe ssh target '{ssh_target}'"));
    }

    let remote_bin = remote_bin_override
        .or_else(|| user.hosts.get(host).and_then(|h| h.bin.as_deref()))
        .unwrap_or(".local/bin/routier");
    if !is_safe_remote_target(remote_bin) {
        return Err(format!("unsafe remote binary path '{remote_bin}'"));
    }

    println!("probing  -> {host} ({ssh_target})...");
    let probe = Command::new("ssh")
        .args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "--",
            ssh_target,
            "uname -sm",
        ])
        .output()
        .map_err(|e| format!("failed to run ssh: {e}"))?;

    if !probe.status.success() {
        let err = String::from_utf8_lossy(&probe.stderr);
        return Err(format!("ssh probe failed on {host}: {}", err.trim()));
    }

    let uname = String::from_utf8_lossy(&probe.stdout).trim().to_owned();
    let (remote_os, remote_arch) = parse_uname_sm(&uname);
    let same_platform = remote_os == std::env::consts::OS && remote_arch == std::env::consts::ARCH;

    if same_platform {
        let exe = std::env::current_exe()
            .map_err(|e| format!("cannot locate local routier binary: {e}"))?;
        let bytes = fs::read(&exe).map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
        println!(
            "upload   -> streaming local binary ({:.1} MiB, {remote_os}/{remote_arch}) to {host}:{remote_bin}",
            bytes.len() as f64 / 1_048_576.0
        );

        let remote_cmd = format!(
            "set -e; mkdir -p \"$(dirname '{remote_bin}')\"; cat > '{remote_bin}.tmp'; chmod 0755 '{remote_bin}.tmp'; mv -f '{remote_bin}.tmp' '{remote_bin}'"
        );
        let mut child = Command::new("ssh")
            .args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "--",
                ssh_target,
                &remote_cmd,
            ])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to start ssh upload: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&bytes)
                .map_err(|e| format!("failed streaming binary to {host}: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("ssh upload failed: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "remote binary install failed on {host}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    } else {
        println!(
            "install  -> remote is {remote_os}/{remote_arch}; running install.sh on {host}..."
        );
        let remote_cmd = format!("curl -fsSL {INSTALL_SH_URL} | sh");
        let status = Command::new("ssh")
            .args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "--",
                ssh_target,
                &remote_cmd,
            ])
            .status()
            .map_err(|e| format!("failed to run remote installer: {e}"))?;
        if !status.success() {
            return Err(format!("remote install.sh failed on {host}"));
        }
    }

    if copy_config {
        if !paths.config_file.is_file() {
            return Err(format!(
                "local config {} does not exist (run `routier setup` first)",
                paths.config_file.display()
            ));
        }
        let cfg_bytes = fs::read(&paths.config_file)
            .map_err(|e| format!("failed reading local config: {e}"))?;
        let mut child = Command::new("ssh")
            .args([
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "--",
                ssh_target,
                "set -e; mkdir -p ~/.config/routier; cat > ~/.config/routier/config.toml.tmp; mv -f ~/.config/routier/config.toml.tmp ~/.config/routier/config.toml",
            ])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed uploading config: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&cfg_bytes)
                .map_err(|e| format!("failed streaming config: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("config upload failed: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "remote config write failed on {host}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        println!("config   -> synced ~/.config/routier/config.toml to {host}");
    }

    let verify = Command::new("ssh")
        .args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "--",
            ssh_target,
            &format!("{remote_bin} --version"),
        ])
        .output()
        .map_err(|e| format!("failed to verify remote binary: {e}"))?;
    if !verify.status.success() {
        return Err(format!(
            "verification `{remote_bin} --version` failed on {host}: {}",
            String::from_utf8_lossy(&verify.stderr).trim()
        ));
    }

    println!(
        "verified -> {host}: {}",
        String::from_utf8_lossy(&verify.stdout).trim()
    );

    if !user.hosts.contains_key(host) {
        println!("\nAdd this host to {}:", paths.config_file.display());
        println!("[hosts.{host}]");
        println!("ssh = \"{ssh_target}\"");
        println!("bin = \"{remote_bin}\"");
        println!("role = \"peer\"");
        println!("tags = [\"{remote_os}\"]");
    }

    Ok(0)
}

/// Normalize `uname -sm` (e.g. `Linux x86_64`, `Darwin arm64`) to Rust `OS`/`ARCH` strings.
pub fn parse_uname_sm(raw: &str) -> (&'static str, &'static str) {
    let mut parts = raw.split_whitespace();
    let os = match parts.next().unwrap_or("") {
        "Linux" => "linux",
        "Darwin" => "macos",
        _ => "unknown",
    };
    let arch = match parts.next().unwrap_or("") {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        _ => "unknown",
    };
    (os, arch)
}
