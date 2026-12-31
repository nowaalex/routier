#[cfg(target_os = "linux")]
use std::fs;
use std::path::Path;

use sysinfo::{CpuRefreshKind, Gpus, MemoryRefreshKind, RefreshKind, System};

use routier_core::facts::{GpuInfo, GpuMemoryKind, HardwareFacts, LiveFacts, PowerState};

use crate::cache::{
    CACHE_FORMAT_VERSION, CachePaths, GpuCache, now_unix, read_json_best_effort,
    write_cache_best_effort,
};
use crate::trust::sha256_short;

const GPU_CACHE_TTL_SECS: u64 = 6 * 3600;

pub fn hostname() -> String {
    let raw = System::host_name().unwrap_or_else(|_| "localhost".to_owned());
    raw.split('.').next().unwrap_or(&raw).to_owned()
}

pub fn machine_id(host: &str) -> String {
    #[cfg(target_os = "linux")]
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(s) = fs::read_to_string(p) {
            let t = s.trim();
            if !t.is_empty() {
                return t.chars().take(16).collect();
            }
        }
    }
    sha256_short(format!("{host}:{}:{}", std::env::consts::OS, std::env::consts::ARCH).as_bytes())
}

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

pub fn detect_env_tags(wsl: bool) -> Vec<String> {
    let mut tags = Vec::new();
    let has = |k: &str| std::env::var_os(k).is_some();
    if wsl {
        tags.push("wsl2".to_owned());
    }
    if Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || has("container")
    {
        tags.push("container".to_owned());
    }
    if has("IN_NIX_SHELL") {
        tags.push("nix-shell".to_owned());
    }
    if has("SSH_CONNECTION") {
        tags.push("ssh".to_owned());
    }
    if has("REMOTE_CONTAINERS") || has("CODESPACES") {
        tags.push("devcontainer".to_owned());
    }
    tags
}

pub fn collect_hw_and_live(
    cache: &CachePaths,
    machine_id: &str,
    fresh: bool,
) -> (HardwareFacts, LiveFacts) {
    let (cpu, sys_cpus, total_b, avail_b) = match System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing())
            .with_memory(MemoryRefreshKind::nothing().with_ram()),
    ) {
        Ok(mut sys) => {
            sys.refresh_cpu_list(CpuRefreshKind::nothing());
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
    let threads =
        std::thread::available_parallelism().map_or(sys_cpus, std::num::NonZeroUsize::get);
    let gib = |b: u64| ((b as f64 / 1_073_741_824.0) * 10.0).round() / 10.0;
    let hw = HardwareFacts {
        cpu,
        threads,
        march: detect_march(),
        mem_gib: gib(total_b),
        gpus: collect_gpus_cached(cache, machine_id, fresh),
    };
    let live = LiveFacts {
        load_1m: System::load_average()
            .ok()
            .map(|la| (la.one * 100.0).round() / 100.0),
        free_gib: gib(avail_b),
        power: probe_power(),
    };
    (hw, live)
}

fn collect_gpus_cached(cache: &CachePaths, machine_id: &str, fresh: bool) -> Vec<GpuInfo> {
    let path = cache.gpu(machine_id);
    let now = now_unix();
    if !fresh
        && let Some(c) = read_json_best_effort::<GpuCache>(&path)
        && c.format == CACHE_FORMAT_VERSION
        && c.machine_id == machine_id
        && now.saturating_sub(c.collected_at) < GPU_CACHE_TTL_SECS
    {
        return c.gpus;
    }
    let gpus = probe_gpus_native();
    write_cache_best_effort(
        &path,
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
        let raw = match (gpu.vendor(), gpu.model()) {
            (Some(v), Some(m)) if !m.contains(v) => format!("{v} {m}"),
            (_, Some(m)) => m.to_owned(),
            (Some(v), None) => v.to_owned(),
            (None, None) => continue,
        };
        let name = clean_gpu_name(&raw);
        if name.is_empty() {
            continue;
        }
        let unified = cfg!(target_os = "macos")
            && (std::env::consts::ARCH == "aarch64"
                || gpu.pci().to_string() == "ffffffff:ff:ff.255");
        let (memory_kind, total_mib) = if unified {
            (GpuMemoryKind::Unified, None)
        } else if routier_core::facts::looks_integrated_gpu(&name) {
            (GpuMemoryKind::Shared, None)
        } else {
            let total = gpu
                .total_memory()
                .map(|b| b / (1024 * 1024))
                .filter(|&m| m > 0);
            (
                if total.is_some() {
                    GpuMemoryKind::Dedicated
                } else {
                    GpuMemoryKind::Unknown
                },
                total,
            )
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
    let mut s = raw.trim();
    for prefix in [
        "Advanced Micro Devices, Inc. [AMD/ATI] ",
        "Advanced Micro Devices, Inc. ",
        "NVIDIA Corporation ",
        "Intel Corporation ",
        "AMD ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
        }
    }
    s.replace(" Graphics", "").trim().to_owned()
}

fn probe_power() -> PowerState {
    let Some(Ok(bat)) = starship_battery::Manager::new()
        .ok()
        .and_then(|m| m.batteries().ok())
        .and_then(|mut it| it.next())
    else {
        return PowerState::Ac;
    };
    let percent = (bat.state_of_charge().value * 100.0)
        .round()
        .clamp(0.0, 100.0) as u8;
    PowerState::Battery {
        percent,
        charging: !matches!(bat.state(), starship_battery::State::Discharging),
    }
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
    std::env::consts::ARCH.to_owned()
}
