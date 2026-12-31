use std::cmp::Ordering;
use std::collections::BTreeMap;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use versions::Versioning;

use crate::facts::{HostFacts, RepoContext, matches_when};
use crate::model::{DoctorAssert, DoctorRule, DoctorSeverity};
use crate::snapshot::HostSnapshot;
use crate::types::EntityId;

/// Single diagnostic finding from `routier doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorFinding {
    pub rule: String,
    pub severity: DoctorSeverity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// Result of running `routier doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks_run: usize,
    pub online: Vec<String>,
    pub offline: Vec<String>,
    pub findings: Vec<DoctorFinding>,
}

/// Evaluate all declarative doctor rules across the fleet snapshots.
pub fn evaluate_doctor(
    rules: &IndexMap<EntityId, DoctorRule>,
    hosts: &[HostSnapshot],
    repo: &RepoContext,
) -> DoctorReport {
    let (mut offline, mut findings, mut checks_run) = (Vec::new(), Vec::new(), 0usize);
    let mut up: Vec<(&HostSnapshot, &HostFacts)> = Vec::new();
    let mut error = |rule: String, message: String| {
        findings.push(DoctorFinding {
            rule,
            severity: DoctorSeverity::Error,
            message,
            fix: None,
        });
    };

    for snap in hosts {
        let host = &snap.host;
        let Some(facts) = snap.facts.as_ref().filter(|_| snap.online) else {
            offline.push(host.clone());
            error("reachability".to_owned(), format!("offline: {host}"));
            continue;
        };
        up.push((snap, facts));
        for (probe, want) in &snap.config.probes {
            checks_run += 1;
            let got = facts.probes.get(&**probe).map_or("unset", String::as_str);
            if got != want {
                error(
                    format!("host.{host}.probe.{probe}"),
                    format!("probe {probe} on {host}={got} (want {want})"),
                );
            }
        }
    }

    for (rule_id, rule) in rules {
        let fact = rule.fact.as_str();
        let values: BTreeMap<&str, Option<String>> = up
            .iter()
            .filter(|(s, f)| in_scope(rule, s, f, repo))
            .map(|(s, f)| (s.host.as_str(), extract_fact(f, fact)))
            .collect();
        if values.is_empty() {
            continue;
        }
        checks_run += 1;
        let secret = fact.starts_with("env.");
        let is_tool = fact.starts_with("tool.");
        let mut add = |message: String| {
            findings.push(DoctorFinding {
                rule: rule_id.to_string(),
                severity: rule.severity,
                message,
                fix: rule.fix.clone(),
            });
        };
        if rule.assert == DoctorAssert::SameFleet {
            if values.values().all(Option::is_none) {
                add(format!(
                    "fact '{fact}' is unset on all hosts (check for typo or missing tool/probe)"
                ));
            } else if let Some(detail) = drift(&values) {
                let detail = if secret {
                    "values differ across hosts"
                } else {
                    &detail
                };
                add(format!("drift {fact}: {detail}"));
            }
            continue;
        }
        for (host, val) in &values {
            let got = val.as_deref().unwrap_or("");
            let shown = if got.is_empty() { "unset" } else { got };
            let cmp = |bound: &str| {
                let v = val.as_deref()?;
                if is_tool {
                    compare_versions(v, bound)
                } else {
                    compare_numbers(v, bound)
                }
            };
            match &rule.assert {
                DoctorAssert::SameFleet => {}
                DoctorAssert::Present { value: want } => {
                    if *want == (got.is_empty() || got == "no") {
                        let prefix = if *want { "missing" } else { "unexpected" };
                        add(format!("{prefix} {fact} on {host}"));
                    }
                }
                DoctorAssert::Eq { value: want } => {
                    if got != want {
                        add(if secret {
                            let state = if got.is_empty() { "unset" } else { "differs" };
                            format!("env {fact} mismatch on {host} ({state})")
                        } else {
                            format!("{fact} on {host}={shown} (want {want})")
                        });
                    }
                }
                DoctorAssert::Min { value } => {
                    if !cmp(value).is_some_and(Ordering::is_ge) {
                        add(format!("{fact} on {host}={shown} (want >= {value})"));
                    }
                }
                DoctorAssert::Max { value } => {
                    if !cmp(value).is_some_and(Ordering::is_le) {
                        add(format!("{fact} on {host}={shown} (want <= {value})"));
                    }
                }
            }
        }
    }

    // When no explicit [doctor.*] rules are configured on a multi-host fleet, surface
    // advisory drift warnings for core language toolchains so agents never mistake
    // "0 rules" for "all toolchains in sync".
    if rules.is_empty() {
        for tool in ["rustc", "cargo", "go", "node", "python3"] {
            let fact = format!("tool.{tool}.version");
            let values = up
                .iter()
                .map(|(s, f)| (s.host.as_str(), extract_fact(f, &fact)))
                .filter(|(_, v)| v.is_some())
                .collect();
            findings.extend(drift(&values).map(|detail| DoctorFinding {
                rule: "advisory.core-drift".to_owned(),
                severity: DoctorSeverity::Warn,
                message: format!("drift {fact}: {detail}"),
                fix: None,
            }));
        }
    }

    DoctorReport {
        ok: !findings.iter().any(|f| f.severity == DoctorSeverity::Error),
        checks_run,
        online: up.iter().map(|(s, _)| s.host.clone()).collect(),
        offline,
        findings,
    }
}

/// `host=value | ...` listing when at least two hosts disagree.
fn drift(values: &BTreeMap<&str, Option<String>>) -> Option<String> {
    let first = values.values().next()?;
    values.values().any(|v| v != first).then(|| {
        let pairs = values
            .iter()
            .map(|(h, v)| format!("{h}={}", v.as_deref().unwrap_or("unset")));
        pairs.collect::<Vec<_>>().join(" | ")
    })
}

fn in_scope(rule: &DoctorRule, snap: &HostSnapshot, facts: &HostFacts, repo: &RepoContext) -> bool {
    rule.scope.as_ref().is_none_or(|sc| {
        (sc.hosts.is_empty() || sc.hosts.iter().any(|h| **h == *snap.host))
            && !sc.exclude_hosts.iter().any(|h| **h == *snap.host)
            && sc.tags.iter().all(|t| snap.has_tag(t))
    }) && rule
        .when
        .as_ref()
        .is_none_or(|w| matches_when(w, facts, repo))
}

/// Extract a named fact string from `HostFacts`.
pub fn extract_fact(facts: &HostFacts, fact_key: &str) -> Option<String> {
    let (kind, key) = fact_key.split_once('.')?;
    match (kind, key) {
        ("probe", _) => facts.probes.get(key).cloned(),
        ("sysctl", _) => facts.sysctls.get(key).cloned(),
        ("env", _) => facts.env_vars.get(key).cloned(),
        ("tool", _) => match key.rsplit_once('.')? {
            (id, "version") => facts.tool(id).and_then(|o| o.version.clone()),
            (id, "present") => Some(if facts.has(id) { "yes" } else { "no" }.to_owned()),
            _ => None,
        },
        ("hw", "os") => Some(facts.os.clone()),
        ("hw", "arch") => Some(facts.arch.clone()),
        ("hw", "threads") => Some(facts.hw.threads.to_string()),
        ("hw", "mem_gib") => Some(format!("{:.1}", facts.hw.mem_gib)),
        _ => None,
    }
}

/// Return true when version `a` is strictly greater than version `b`.
pub fn is_version_greater(a: &str, b: &str) -> bool {
    compare_versions(a, b).is_some_and(Ordering::is_gt)
}

fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    fn norm(s: &str) -> Option<&str> {
        let tok = s.split_whitespace().next()?;
        Some(
            tok.strip_prefix('v')
                .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
                .unwrap_or(tok),
        )
    }
    Some(Versioning::new(norm(a)?)?.cmp(&Versioning::new(norm(b)?)?))
}

fn compare_numbers(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (a.trim(), b.trim());
    if let (Ok(ai), Ok(bi)) = (a.parse::<i64>(), b.parse::<i64>()) {
        return Some(ai.cmp(&bi));
    }
    if let (Ok(af), Ok(bf)) = (a.parse::<f64>(), b.parse::<f64>()) {
        return af.partial_cmp(&bf);
    }
    compare_versions(a, b)
}
