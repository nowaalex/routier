#[cfg(target_os = "linux")]
use std::fs;
use std::path::Path;

use sysinfo::{Gpus, MemoryRefreshKind, RefreshKind, System};

use routier_core::facts::{GpuInfo, GpuMemoryKind, HardwareFacts, LiveFacts, PowerState};

use crate::cache::{
    CACHE_FORMAT_VERSION, CachePaths, GpuCache, now_unix, read_json_best_effort,
    write_cache_best_effort,
};
use crate::trust::sha256_short;

const GPU_CACHE_TTL_SECS: u64 = 6 * 3600;

/// Detect local hostname (short form without domain suffix).
pub fn hostname() -> String {
    let raw = System::host_name().unwrap_or_else(|_| "localhost".to_owned());
    raw.split('.').next().unwrap_or(&raw).to_owned()
}

/// Stable host machine ID (immune to hostname changes/collisions).
pub fn machine_id(host: &str) -> String {
    #[cfg(target_os = "linux")]
    {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = fs::read_to_string(p) {
                let t = s.trim();
                if !t.is_empty() {
                    return t.chars().take(16).collect();
                }
            }
        }
    }
    sha256_short(format!("{host}:{}:{}", std::env::consts::OS, std::env::consts::ARCH).as_bytes())
}

/// Detect whether running inside WSL2.
pub fn is_wsl() -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WSL_DISTRO_NAME").is_some()
            || std::env::var_os("WSL_INTEROP").is_some()
        {
            return true;
        }
        if let Ok(ver) = fs::read_to_string("/proc/version") {
            let lower = ver.to_ascii_lowercase();
            return lower.contains("microsoft") || lower.contains("wsl");
        }
    }
    false
}

/// Detect lightweight runtime context tags (`wsl2`, `container`, `nix-shell`, `ssh`).
pub fn detect_env_tags(wsl: bool) -> Vec<String> {
    let mut tags = Vec::new();
    if wsl {
        tags.push("wsl2".to_owned());
    }
    if Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::env::var_os("container").is_some()
    {
        tags.push("container".to_owned());
    }
    if std::env::var_os("IN_NIX_SHELL").is_some() {
        tags.push("nix-shell".to_owned());
    }
    if std::env::var_os("SSH_CONNECTION").is_some() {
        tags.push("ssh".to_owned());
    }
    if std::env::var_os("REMOTE_CONTAINERS").is_some() || std::env::var_os("CODESPACES").is_some() {
        tags.push("devcontainer".to_owned());
    }
    tags
}

/// Collect hardware + live telemetry using `sysinfo` and `starship-battery`
/// (zero external subprocesses).
pub fn collect_hw_and_live(
    cache: &CachePaths,
    machine_id: &str,
    fresh: bool,
) -> (HardwareFacts, LiveFacts) {
    let (cpu_brand, sys_cpus, total_bytes, avail_bytes) = match System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(sysinfo::CpuRefreshKind::nothing())
            .with_memory(MemoryRefreshKind::nothing().with_ram()),
    ) {
        Ok(mut sys) => {
            sys.refresh_cpu_list(sysinfo::CpuRefreshKind::nothing());
            sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
            let brand = sys
                .cpus()
                .first()
                .map(|c| c.brand().trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| std::env::consts::ARCH.to_owned());
            (
                brand,
                sys.cpus().len().max(1),
                sys.total_memory(),
                sys.available_memory(),
            )
        }
        Err(_) => (std::env::consts::ARCH.to_owned(), 1, 0, 0),
    };

    // Prefer cgroup-aware `available_parallelism` in containers.
    let threads =
        std::thread::available_parallelism().map_or(sys_cpus, std::num::NonZeroUsize::get);

    let mem_gib = round1(total_bytes as f64 / 1_073_741_824.0);
    let free_gib = round1(avail_bytes as f64 / 1_073_741_824.0);

    let load_1m = System::load_average()
        .ok()
        .map(|la| (la.one * 100.0).round() / 100.0);

    let power = probe_power();
    let gpus = collect_gpus_cached(cache, machine_id, fresh);
    let march = detect_march();

    let hw = HardwareFacts {
        cpu: cpu_brand,
        threads,
        march,
        mem_gib,
        gpus,
    };

    let live = LiveFacts {
        load_1m,
        free_gib,
        power,
    };

    (hw, live)
}

fn collect_gpus_cached(cache: &CachePaths, machine_id: &str, fresh: bool) -> Vec<GpuInfo> {
    let gpu_path = cache.gpu(machine_id);
    let now = now_unix();
    if !fresh
        && let Some(cached) = read_json_best_effort::<GpuCache>(&gpu_path)
        && cached.format == CACHE_FORMAT_VERSION
        && cached.machine_id == machine_id
        && now.saturating_sub(cached.collected_at) < GPU_CACHE_TTL_SECS
    {
        return cached.gpus;
    }

    let gpus = probe_gpus_native();
    write_cache_best_effort(
        &gpu_path,
        &GpuCache {
            format: CACHE_FORMAT_VERSION,
            machine_id: machine_id.to_owned(),
            gpus: gpus.clone(),
            collected_at: now,
        },
    );
    gpus
}

fn probe_gpus_native() -> Vec<GpuInfo> {
    let Ok(gpus) = Gpus::new_with_refreshed_list() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for gpu in &gpus {
        let raw_name = match (gpu.vendor(), gpu.model()) {
            (Some(v), Some(m)) if !m.contains(v) => format!("{v} {m}"),
            (_, Some(m)) => m.to_owned(),
            (Some(v), None) => v.to_owned(),
            (None, None) => continue,
        };
        let name = clean_gpu_name(&raw_name);
        if name.is_empty() {
            continue;
        }
        let is_apple_unified = cfg!(target_os = "macos")
            && (std::env::consts::ARCH == "aarch64"
                || gpu.pci().to_string() == "ffffffff:ff:ff.255");

        let (memory_kind, total_mib) = if is_apple_unified {
            (GpuMemoryKind::Unified, None)
        } else {
            // Note: on Windows, never infer machine-wide free VRAM from DXGI CurrentUsage.
            let total = gpu.total_memory().map(|b| b / (1024 * 1024));
            let kind = if total.is_some_and(|m| m > 0) {
                GpuMemoryKind::Dedicated
            } else {
                GpuMemoryKind::Unknown
            };
            (kind, total.filter(|&m| m > 0))
        };

        out.push(GpuInfo {
            name,
            memory_kind,
            total_mib,
        });
    }
    out
}

fn clean_gpu_name(raw: &str) -> String {
    let mut s = raw.trim().to_owned();
    for prefix in [
        "Advanced Micro Devices, Inc. [AMD/ATI] ",
        "Advanced Micro Devices, Inc. ",
        "NVIDIA Corporation ",
        "Intel Corporation ",
        "AMD ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_owned();
        }
    }
    s.replace(" Graphics", "").trim().to_owned()
}

fn probe_power() -> PowerState {
    let Ok(manager) = starship_battery::Manager::new() else {
        return PowerState::Ac;
    };
    let Ok(mut batteries) = manager.batteries() else {
        return PowerState::Ac;
    };
    if let Some(Ok(bat)) = batteries.next() {
        let pct = (bat.state_of_charge().value * 100.0)
            .round()
            .clamp(0.0, 100.0) as u8;
        let discharging = matches!(bat.state(), starship_battery::State::Discharging);
        return PowerState::Battery {
            percent: pct,
            charging: !discharging,
        };
    }
    PowerState::Ac
}

fn detect_march() -> String {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
        {
            return "x86_64-v4".to_owned();
        }
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("bmi2")
            && std::arch::is_x86_feature_detected!("fma")
        {
            return "x86_64-v3".to_owned();
        }
        if std::arch::is_x86_feature_detected!("sse4.2")
            && std::arch::is_x86_feature_detected!("popcnt")
        {
            return "x86_64-v2".to_owned();
        }
        "x86_64".to_owned()
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        std::env::consts::ARCH.to_owned()
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}
