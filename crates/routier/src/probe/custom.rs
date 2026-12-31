use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use indexmap::IndexMap;

use routier_core::facts::{HostFacts, RepoContext, matches_when};
use routier_core::model::{CustomProbeSpec, ProbeMatchRule};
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

    for (name, spec) in specs {
        if spec.when().is_some_and(|w| !matches_when(w, facts, repo)) {
            continue;
        }
        let ttl = match spec {
            CustomProbeSpec::Command { ttl_secs, .. } => ttl_secs.unwrap_or(15),
            _ => 0,
        };
        let cached = ttl_cache.get(name.as_str());
        if let Some(c) = cached.filter(|c| is_fresh(c.checked_at, now, ttl)) {
            out.insert(name.to_string(), c.value.clone());
            continue;
        }
        let value = run_single_probe(spec, path_index).unwrap_or_default();
        if ttl > 0 {
            let entry = CachedProbe {
                value: value.clone(),
                checked_at: now,
            };
            ttl_cache.insert(name.to_string(), entry);
            dirty = true;
        }
        out.insert(name.to_string(), value);
    }
    if dirty {
        write_cache_best_effort(&cache_path, &ttl_cache);
    }
    // A missing file, variable, or sysctl is an absent fact, never an empty one.
    out.retain(|_, value| !value.is_empty());
    out
}

/// Probe value, or `None` when the probed thing does not exist and the spec declares no default.
fn run_single_probe(spec: &CustomProbeSpec, path_index: &PathIndex) -> Option<String> {
    let or_none = |d: &Option<String>| Some(d.as_deref().unwrap_or("none").to_owned());
    match spec {
        CustomProbeSpec::Command {
            cmd,
            timeout_ms,
            rules,
            default,
            ..
        } => {
            let timeout = Duration::from_millis(timeout_ms.unwrap_or(2000));
            run_command_probe(cmd, timeout, rules, path_index).or_else(|| or_none(default))
        }
        CustomProbeSpec::FileAccess { path, .. } => {
            let p = expand_home(path);
            let state = if !p.exists() {
                "none"
            } else if fs::File::open(&p).is_ok() {
                "ok"
            } else {
                "root-only"
            };
            Some(state.to_owned())
        }
        CustomProbeSpec::FileHash { path, .. } => {
            let bytes = fs::read(expand_home(path)).ok()?;
            Some(sha256_short(&bytes, 12))
        }
        CustomProbeSpec::Env { var, .. } => Some(std::env::var(var).ok()?.trim().to_owned()),
        CustomProbeSpec::Sysctl { key, .. } => read_sysctl(key),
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
                .or_else(|| or_none(default))
        }
    }
}

/// Value of the first matching rule, or the first stdout line when there are no rules.
fn run_command_probe(
    cmd: &[String],
    timeout: Duration,
    rules: &[ProbeMatchRule],
    path_index: &PathIndex,
) -> Option<String> {
    let (program, args) = cmd.split_first()?;
    let path = if Path::new(program).is_absolute() {
        PathBuf::from(program)
    } else {
        let found = path_index.find_any(std::slice::from_ref(program));
        found.filter(|f| !f.is_unsafe_to_run())?.path
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = run_supervised(&path, &args, timeout)?;
    if rules.is_empty() {
        let line = res.stdout.lines().next().filter(|_| res.success)?.trim();
        return (!line.is_empty()).then(|| line.to_owned());
    }
    let output = format!("{}\n{}", res.stdout, res.stderr);
    let has = |s: &String| output.contains(s);
    let hit = rules
        .iter()
        .find(|r| has(&r.contains) && r.and_contains.as_ref().is_none_or(has))?;
    Some(hit.value.clone())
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
