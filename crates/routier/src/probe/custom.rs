use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use indexmap::IndexMap;

use routier_core::facts::{HostFacts, RepoContext, matches_when};
use routier_core::model::CustomProbeSpec;
use routier_core::types::EntityId;

use crate::cache::{
    CACHE_FORMAT_VERSION, CachePaths, CachedProbeEntry, ProbeTtlCache, now_unix,
    read_json_best_effort, write_cache_best_effort,
};
use crate::config::home_dir;
use crate::probe::exec::run_supervised;
use crate::probe::path_index::PathIndex;
use crate::trust::sha256_short;

/// Evaluate trusted local custom probes declared in user config (`[probes.*]`).
pub fn evaluate_custom_probes(
    specs: &IndexMap<EntityId, CustomProbeSpec>,
    facts: &HostFacts,
    repo: &RepoContext,
    path_index: &PathIndex,
    cache: &CachePaths,
    machine_id: &str,
    fresh: bool,
) -> BTreeMap<String, String> {
    if specs.is_empty() {
        return BTreeMap::new();
    }
    let cache_path = cache.probes(machine_id);
    let mut ttl_cache = if fresh {
        ProbeTtlCache::default()
    } else {
        read_json_best_effort::<ProbeTtlCache>(&cache_path)
            .filter(|c| c.format == CACHE_FORMAT_VERSION)
            .unwrap_or_default()
    };
    let (now, mut dirty, mut out) = (now_unix(), false, BTreeMap::new());

    for (name_id, spec) in specs {
        let name = name_id.as_str();
        if spec.when().is_some_and(|w| !matches_when(w, facts, repo)) {
            continue;
        }
        let ttl = match spec {
            CustomProbeSpec::Command { ttl_secs, .. } => ttl_secs.unwrap_or(15),
            _ => 0,
        };
        if !fresh
            && ttl > 0
            && let Some(c) = ttl_cache.entries.get(name)
            && now.saturating_sub(c.checked_at) < ttl
        {
            out.insert(name.to_owned(), c.value.clone());
            continue;
        }
        let value = run_single_probe(spec, path_index);
        if ttl > 0 {
            ttl_cache.entries.insert(
                name.to_owned(),
                CachedProbeEntry {
                    value: value.clone(),
                    checked_at: now,
                },
            );
            dirty = true;
        }
        out.insert(name.to_owned(), value);
    }
    if dirty {
        write_cache_best_effort(&cache_path, &ttl_cache);
    }
    out
}

fn run_single_probe(spec: &CustomProbeSpec, path_index: &PathIndex) -> String {
    match spec {
        CustomProbeSpec::Command {
            cmd,
            timeout_ms,
            rules,
            default,
            ..
        } => {
            let fallback = default.clone().unwrap_or_else(|| "none".to_owned());
            let Some(prog_name) = cmd.first() else {
                return fallback;
            };
            let prog_path = if Path::new(prog_name).is_absolute() {
                PathBuf::from(prog_name)
            } else if let Some(f) = path_index.find_any(std::slice::from_ref(prog_name)) {
                f.path.clone()
            } else {
                return fallback;
            };
            let args: Vec<&str> = cmd.iter().skip(1).map(String::as_str).collect();
            let Some(res) = run_supervised(
                &prog_path,
                &args,
                Duration::from_millis(timeout_ms.unwrap_or(2000)),
                true,
            ) else {
                return fallback;
            };
            let combined = format!("{}\n{}", res.stdout, res.stderr);
            for rule in rules {
                if combined.contains(&rule.contains)
                    && rule
                        .and_contains
                        .as_deref()
                        .is_none_or(|s| combined.contains(s))
                {
                    return rule.value.clone();
                }
            }
            if rules.is_empty() && res.success {
                return res
                    .stdout
                    .lines()
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map_or(fallback, str::to_owned);
            }
            fallback
        }
        CustomProbeSpec::FileAccess { path, .. } => {
            let p = expand_home(path);
            if !p.exists() {
                "none"
            } else if fs::File::open(&p).is_ok() {
                "ok"
            } else {
                "root-only"
            }
            .to_owned()
        }
        CustomProbeSpec::FileHash { path, .. } => {
            fs::read(expand_home(path)).map_or_else(|_| String::new(), |b| sha256_short(&b))
        }
        CustomProbeSpec::Env { var, .. } => {
            std::env::var(var).unwrap_or_default().trim().to_owned()
        }
        CustomProbeSpec::Sysctl { key, .. } => read_sysctl(key).unwrap_or_default(),
        CustomProbeSpec::DirGlobLatest {
            path,
            prefix,
            default,
            ..
        } => {
            let fallback = default.clone().unwrap_or_else(|| "none".to_owned());
            let Ok(rd) = fs::read_dir(expand_home(path)) else {
                return fallback;
            };
            let mut names: Vec<String> = rd
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                .filter(|n| n.starts_with(prefix.as_str()))
                .collect();
            names.sort_by_key(|n| {
                n.rsplit_once('-')
                    .and_then(|(_, num)| num.parse::<u64>().ok())
                    .unwrap_or(0)
            });
            names.pop().unwrap_or(fallback)
        }
    }
}

/// Read a kernel sysctl value natively on Linux (`/proc/sys/...`) or via `sysctl -n` on macOS.
pub fn read_sysctl(key: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string(Path::new("/proc/sys").join(key.replace('.', "/")))
            .ok()
            .map(|s| s.trim().to_owned())
    }
    #[cfg(target_os = "macos")]
    {
        run_supervised(
            Path::new("/usr/sbin/sysctl"),
            &["-n", key],
            Duration::from_millis(1000),
            false,
        )
        .filter(|r| r.success)
        .map(|r| r.stdout.trim().to_owned())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = key;
        None
    }
}

fn expand_home(raw: &str) -> PathBuf {
    raw.strip_prefix("~/")
        .or_else(|| raw.strip_prefix("~\\"))
        .and_then(|rest| home_dir().map(|h| h.join(rest)))
        .unwrap_or_else(|| PathBuf::from(raw))
}
