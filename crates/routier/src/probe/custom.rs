use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use indexmap::IndexMap;

use routier_core::facts::{HostFacts, RepoContext, matches_when};
use routier_core::model::CustomProbeSpec;
use routier_core::types::EntityId;

use crate::cache::{
    CachePaths, CachedProbe, is_fresh, load_cache, now_unix, write_cache_best_effort,
};
use crate::config::{expand_tilde, list_dir};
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
    let cache_path = cache.file("probes", machine_id);
    let mut ttl_cache: BTreeMap<String, CachedProbe> = load_cache(&cache_path, fresh);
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
        if let Some(c) = ttl_cache.get(name)
            && is_fresh(c.checked_at, now, ttl)
        {
            out.insert(name.to_owned(), c.value.clone());
            continue;
        }
        let value = run_single_probe(spec, path_index);
        if ttl > 0 {
            let entry = CachedProbe {
                value: value.clone(),
                checked_at: now,
            };
            ttl_cache.insert(name.to_owned(), entry);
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
            } else if let Some(f) = path_index.find_any(std::slice::from_ref(prog_name))
                && !f.is_unsafe_to_run()
            {
                f.path
            } else {
                return fallback;
            };
            let args: Vec<&str> = cmd.iter().skip(1).map(String::as_str).collect();
            let Some(res) = run_supervised(
                &prog_path,
                &args,
                Duration::from_millis(timeout_ms.unwrap_or(2000)),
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
            fs::read(expand_home(path)).map_or_else(|_| String::new(), |b| sha256_short(&b, 12))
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
            let revision = |n: &String| -> u64 {
                let suffix = n.rsplit_once('-');
                suffix.and_then(|(_, num)| num.parse().ok()).unwrap_or(0)
            };
            let names = list_dir(&expand_home(path)).map(|(name, _)| name);
            names
                .filter(|n| n.starts_with(prefix.as_str()))
                .max_by_key(revision)
                .or_else(|| default.clone())
                .unwrap_or_else(|| "none".to_owned())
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
    expand_tilde(raw, Path::new(""))
}
