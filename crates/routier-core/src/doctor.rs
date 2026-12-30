use std::collections::BTreeMap;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use versions::Versioning;

use crate::facts::{HostFacts, RepoContext, ToolObservation, matches_when};
use crate::model::{DoctorAssert, DoctorRule, DoctorSeverity, HostConfig};
use crate::types::EntityId;

/// Snapshot of a host (online/offline) passed into the pure doctor evaluator.
#[derive(Debug, Clone)]
pub struct HostDoctorSnapshot {
    pub host: String,
    pub online: bool,
    pub facts: Option<HostFacts>,
    pub config: HostConfig,
}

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
    pub online: Vec<String>,
    pub offline: Vec<String>,
    pub findings: Vec<DoctorFinding>,
}

/// Evaluate all declarative doctor rules across the fleet snapshots.
pub fn evaluate_doctor(
    rules: &IndexMap<EntityId, DoctorRule>,
    hosts: &[HostDoctorSnapshot],
    repo: &RepoContext,
) -> DoctorReport {
    let mut online = Vec::new();
    let mut offline = Vec::new();
    let mut findings = Vec::new();

    for snap in hosts {
        if snap.online && snap.facts.is_some() {
            online.push(snap.host.clone());
        } else {
            offline.push(snap.host.clone());
            findings.push(DoctorFinding {
                rule: "reachability".to_owned(),
                severity: DoctorSeverity::Error,
                message: format!("offline: {}", snap.host),
                fix: None,
            });
        }
    }

    // Check per-host expected custom probe states declared in [hosts.<h>.probes]
    for snap in hosts {
        let Some(facts) = &snap.facts else { continue };
        if !snap.online {
            continue;
        }
        for (probe_name, want) in &snap.config.probes {
            let got = facts
                .probes
                .get(probe_name.as_str())
                .map_or("unset", String::as_str);
            if got != want {
                findings.push(DoctorFinding {
                    rule: format!("host.{}.probe.{probe_name}", snap.host),
                    severity: DoctorSeverity::Error,
                    message: format!("probe {probe_name} on {}={got} (want {want})", snap.host),
                    fix: None,
                });
            }
        }
    }

    for (rule_id, rule) in rules {
        let applicable: Vec<&HostDoctorSnapshot> = hosts
            .iter()
            .filter(|s| s.online && s.facts.is_some() && matches_scope(rule, s, repo))
            .collect();

        if applicable.is_empty() {
            continue;
        }

        let fact_str = rule.fact.as_str();
        let rule_name = rule_id.as_str().to_owned();

        match &rule.assert {
            DoctorAssert::SameFleet => {
                let mut vals: BTreeMap<String, String> = BTreeMap::new();
                for snap in &applicable {
                    let facts = snap.facts.as_ref().expect("filtered");
                    let v = extract_fact(facts, fact_str).unwrap_or_else(|| "unset".to_owned());
                    vals.insert(snap.host.clone(), v);
                }
                let unique: std::collections::BTreeSet<&str> =
                    vals.values().map(String::as_str).collect();
                if unique.len() > 1 {
                    let detail = if fact_str.starts_with("env.") {
                        "values differ across hosts".to_owned()
                    } else {
                        vals.iter()
                            .map(|(h, v)| format!("{h}={v}"))
                            .collect::<Vec<_>>()
                            .join(" | ")
                    };
                    findings.push(DoctorFinding {
                        rule: rule_name,
                        severity: rule.severity,
                        message: format!("drift {fact_str}: {detail}"),
                        fix: rule.fix.clone(),
                    });
                }
            }
            DoctorAssert::Present { value: want } => {
                for snap in &applicable {
                    let facts = snap.facts.as_ref().expect("filtered");
                    let val = extract_fact(facts, fact_str);
                    let is_present = val.as_deref().is_some_and(|v| !v.is_empty() && v != "no");
                    if *want && !is_present {
                        findings.push(DoctorFinding {
                            rule: rule_name.clone(),
                            severity: rule.severity,
                            message: format!("missing {fact_str} on {}", snap.host),
                            fix: rule.fix.clone(),
                        });
                    } else if !*want && is_present {
                        findings.push(DoctorFinding {
                            rule: rule_name.clone(),
                            severity: rule.severity,
                            message: format!("unexpected {fact_str} present on {}", snap.host),
                            fix: rule.fix.clone(),
                        });
                    }
                }
            }
            DoctorAssert::Eq { value: want_eq } => {
                for snap in &applicable {
                    let facts = snap.facts.as_ref().expect("filtered");
                    let val = extract_fact(facts, fact_str);
                    let got = val.as_deref().unwrap_or("");
                    if got != want_eq {
                        let msg = if fact_str.starts_with("env.") {
                            format!(
                                "env {fact_str} mismatch on {} ({})",
                                snap.host,
                                if got.is_empty() { "unset" } else { "differs" }
                            )
                        } else {
                            format!(
                                "{fact_str} on {}={} (want {want_eq})",
                                snap.host,
                                if got.is_empty() { "unset" } else { got }
                            )
                        };
                        findings.push(DoctorFinding {
                            rule: rule_name.clone(),
                            severity: rule.severity,
                            message: msg,
                            fix: rule.fix.clone(),
                        });
                    }
                }
            }
            DoctorAssert::Min { value: want_min } => {
                for snap in &applicable {
                    let facts = snap.facts.as_ref().expect("filtered");
                    let val = extract_fact(facts, fact_str);
                    match val.as_deref() {
                        Some(got)
                            if compare_values(got, want_min)
                                .is_some_and(std::cmp::Ordering::is_ge) => {}
                        got => {
                            findings.push(DoctorFinding {
                                rule: rule_name.clone(),
                                severity: rule.severity,
                                message: format!(
                                    "{fact_str} on {}={} (want >= {want_min})",
                                    snap.host,
                                    got.unwrap_or("unset")
                                ),
                                fix: rule.fix.clone(),
                            });
                        }
                    }
                }
            }
            DoctorAssert::Max { value: want_max } => {
                for snap in &applicable {
                    let facts = snap.facts.as_ref().expect("filtered");
                    let val = extract_fact(facts, fact_str);
                    match val.as_deref() {
                        Some(got)
                            if compare_values(got, want_max)
                                .is_some_and(std::cmp::Ordering::is_le) => {}
                        got => {
                            findings.push(DoctorFinding {
                                rule: rule_name.clone(),
                                severity: rule.severity,
                                message: format!(
                                    "{fact_str} on {}={} (want <= {want_max})",
                                    snap.host,
                                    got.unwrap_or("unset")
                                ),
                                fix: rule.fix.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    let has_error = findings.iter().any(|f| f.severity == DoctorSeverity::Error);
    DoctorReport {
        ok: !has_error,
        online,
        offline,
        findings,
    }
}

fn matches_scope(rule: &DoctorRule, snap: &HostDoctorSnapshot, repo: &RepoContext) -> bool {
    if let Some(scope) = &rule.scope {
        if !scope.hosts.is_empty() && !scope.hosts.iter().any(|h| h.as_str() == snap.host) {
            return false;
        }
        if scope.exclude_hosts.iter().any(|h| h.as_str() == snap.host) {
            return false;
        }
        if !scope.tags.is_empty()
            && !scope
                .tags
                .iter()
                .all(|t| snap.config.tags.iter().any(|ht| ht == t))
        {
            return false;
        }
    }
    if let Some(when) = &rule.when {
        let Some(facts) = &snap.facts else {
            return false;
        };
        if !matches_when(when, facts, repo) {
            return false;
        }
    }
    true
}

/// Extract a named fact string from `HostFacts`.
pub fn extract_fact(facts: &HostFacts, fact_key: &str) -> Option<String> {
    if let Some(rest) = fact_key.strip_prefix("tool.") {
        if let Some(id) = rest.strip_suffix(".version") {
            return facts
                .tools
                .get(id)
                .filter(|o| o.is_available())
                .map(|o| o.version.clone().unwrap_or_else(|| "yes".to_owned()));
        }
        if let Some(id) = rest.strip_suffix(".present") {
            let ok = facts
                .tools
                .get(id)
                .is_some_and(ToolObservation::is_available);
            return Some(if ok { "yes" } else { "no" }.to_owned());
        }
    }
    if let Some(name) = fact_key.strip_prefix("probe.") {
        return facts.probes.get(name).cloned();
    }
    if let Some(key) = fact_key.strip_prefix("sysctl.") {
        return facts.sysctls.get(key).cloned();
    }
    if let Some(var) = fact_key.strip_prefix("env.") {
        return facts.env_vars.get(var).cloned();
    }
    match fact_key {
        "hw.os" => Some(facts.os.clone()),
        "hw.arch" => Some(facts.arch.clone()),
        "hw.threads" => Some(facts.hw.threads.to_string()),
        "hw.mem_gib" => Some(format!("{:.1}", facts.hw.mem_gib)),
        _ => None,
    }
}

fn compare_values(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    if let (Ok(ai), Ok(bi)) = (a.trim().parse::<i64>(), b.trim().parse::<i64>()) {
        return Some(ai.cmp(&bi));
    }
    if let (Ok(af), Ok(bf)) = (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
        return af.partial_cmp(&bf);
    }
    let av = Versioning::new(a.trim())?;
    let bv = Versioning::new(b.trim())?;
    Some(av.cmp(&bv))
}
