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

    let now = now_unix();
    let mut dirty = false;
    let mut out = BTreeMap::new();

    for (name_id, spec) in specs {
        let name = name_id.as_str();
        if let Some(when) = spec.when()
            && !matches_when(when, facts, repo)
        {
            continue;
        }

        let ttl = match spec {
            CustomProbeSpec::Command { ttl_secs, .. } => ttl_secs.unwrap_or(15),
            _ => 0,
        };

        if !fresh
            && ttl > 0
            && let Some(cached) = ttl_cache.entries.get(name)
            && now.saturating_sub(cached.checked_at) < ttl
        {
            out.insert(name.to_owned(), cached.value.clone());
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
            } else if let Some(found) = path_index.find_any(std::slice::from_ref(prog_name)) {
                found.path.clone()
            } else {
                return fallback;
            };
            let args: Vec<&str> = cmd.iter().skip(1).map(String::as_str).collect();
            let timeout = Duration::from_millis(timeout_ms.unwrap_or(2000));
            let Some(res) = run_supervised(&prog_path, &args, timeout, true) else {
                return fallback;
            };
            let combined = format!("{}\n{}", res.stdout, res.stderr);
            for rule in rules {
                let first_ok = combined.contains(&rule.contains);
                let second_ok = rule
                    .and_contains
                    .as_deref()
                    .is_none_or(|s| combined.contains(s));
                if first_ok && second_ok {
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
                return "none".to_owned();
            }
            if fs::File::open(&p).is_ok() {
                "ok".to_owned()
            } else {
                "root-only".to_owned()
            }
        }
        CustomProbeSpec::FileHash { path, .. } => {
            let p = expand_home(path);
            fs::read(&p).map_or_else(|_| String::new(), |b| sha256_short(&b))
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
            let p = expand_home(path);
            let Ok(rd) = fs::read_dir(&p) else {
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
        let rel = key.replace('.', "/");
        let path = Path::new("/proc/sys").join(rel);
        fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
    }
    #[cfg(target_os = "macos")]
    {
        let res = run_supervised(
            Path::new("/usr/sbin/sysctl"),
            &["-n", key],
            Duration::from_millis(1000),
            false,
        )?;
        res.success.then(|| res.stdout.trim().to_owned())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = key;
        None
    }
}

fn expand_home(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}
