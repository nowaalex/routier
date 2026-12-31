use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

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
    pub checks_run: usize,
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
    let (mut online, mut offline, mut findings, mut checks_run) =
        (Vec::new(), Vec::new(), Vec::new(), 0usize);

    for snap in hosts {
        if let Some(facts) = snap.facts.as_ref().filter(|_| snap.online) {
            online.push(snap.host.clone());
            for (probe, want) in &snap.config.probes {
                checks_run += 1;
                let got = facts
                    .probes
                    .get(probe.as_str())
                    .map_or("unset", String::as_str);
                if got != want {
                    findings.push(DoctorFinding {
                        rule: format!("host.{}.probe.{probe}", snap.host),
                        severity: DoctorSeverity::Error,
                        message: format!("probe {probe} on {}={got} (want {want})", snap.host),
                        fix: None,
                    });
                }
            }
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

    for (rule_id, rule) in rules {
        let applicable: Vec<(&HostDoctorSnapshot, &HostFacts)> = hosts
            .iter()
            .filter_map(|s| {
                (s.online && matches_scope(rule, s, repo))
                    .then(|| s.facts.as_ref().map(|f| (s, f)))
                    .flatten()
            })
            .collect();
        if applicable.is_empty() {
            continue;
        }
        checks_run += 1;
        let fact_str = rule.fact.as_str();
        let mut add = |msg: String| {
            findings.push(DoctorFinding {
                rule: rule_id.as_str().to_owned(),
                severity: rule.severity,
                message: msg,
                fix: rule.fix.clone(),
            });
        };

        match &rule.assert {
            DoctorAssert::SameFleet => {
                let vals: BTreeMap<&str, String> = applicable
                    .iter()
                    .map(|(s, f)| {
                        (
                            s.host.as_str(),
                            extract_fact(f, fact_str).unwrap_or_else(|| "unset".to_owned()),
                        )
                    })
                    .collect();
                let uniq: BTreeSet<&str> = vals.values().map(String::as_str).collect();
                if uniq.len() == 1 && uniq.contains("unset") {
                    add(format!(
                        "fact '{fact_str}' is unset on all hosts (check for typo or missing tool/probe)"
                    ));
                } else if uniq.len() > 1 {
                    let detail = if fact_str.starts_with("env.") {
                        "values differ across hosts".to_owned()
                    } else {
                        vals.iter()
                            .map(|(h, v)| format!("{h}={v}"))
                            .collect::<Vec<_>>()
                            .join(" | ")
                    };
                    add(format!("drift {fact_str}: {detail}"));
                }
            }
            DoctorAssert::Present { value: want } => {
                for (s, f) in &applicable {
                    let present = extract_fact(f, fact_str)
                        .as_deref()
                        .is_some_and(|v| !v.is_empty() && v != "no");
                    if *want != present {
                        let prefix = if *want { "missing" } else { "unexpected" };
                        add(format!("{prefix} {fact_str} on {}", s.host));
                    }
                }
            }
            DoctorAssert::Eq { value: want } => {
                for (s, f) in &applicable {
                    let val = extract_fact(f, fact_str);
                    let got = val.as_deref().unwrap_or("");
                    if got != want {
                        let disp = if got.is_empty() { "unset" } else { got };
                        let msg = if fact_str.starts_with("env.") {
                            format!(
                                "env {fact_str} mismatch on {} ({})",
                                s.host,
                                if got.is_empty() { "unset" } else { "differs" }
                            )
                        } else {
                            format!("{fact_str} on {}={disp} (want {want})", s.host)
                        };
                        add(msg);
                    }
                }
            }
            DoctorAssert::Min { value: bound } | DoctorAssert::Max { value: bound } => {
                let is_min = matches!(rule.assert, DoctorAssert::Min { .. });
                let op = if is_min { ">=" } else { "<=" };
                for (s, f) in &applicable {
                    let val = extract_fact(f, fact_str);
                    let ok = val.as_deref().is_some_and(|g| {
                        compare_values(g, bound)
                            .is_some_and(|o| if is_min { o.is_ge() } else { o.is_le() })
                    });
                    if !ok {
                        add(format!(
                            "{fact_str} on {}={} (want {op} {bound})",
                            s.host,
                            val.as_deref().unwrap_or("unset")
                        ));
                    }
                }
            }
        }
    }

    // When no explicit [doctor.*] rules are configured on a multi-host fleet, surface
    // advisory drift warnings for core language toolchains so agents never mistake
    // "0 rules" for "all toolchains in sync".
    if rules.is_empty() && online.len() > 1 {
        for tool in ["rustc", "cargo", "go", "node", "python3"] {
            let fact = format!("tool.{tool}.version");
            let vals: BTreeMap<&str, String> = hosts
                .iter()
                .filter_map(|s| {
                    let f = s.facts.as_ref().filter(|_| s.online)?;
                    extract_fact(f, &fact).map(|v| (s.host.as_str(), v))
                })
                .collect();
            let uniq: BTreeSet<&str> = vals.values().map(String::as_str).collect();
            if vals.len() > 1 && uniq.len() > 1 {
                let detail = vals
                    .iter()
                    .map(|(h, v)| format!("{h}={v}"))
                    .collect::<Vec<_>>()
                    .join(" | ");
                findings.push(DoctorFinding {
                    rule: "advisory.core-drift".to_owned(),
                    severity: DoctorSeverity::Warn,
                    message: format!("drift {fact}: {detail}"),
                    fix: None,
                });
            }
        }
    }

    DoctorReport {
        ok: !findings.iter().any(|f| f.severity == DoctorSeverity::Error),
        checks_run,
        online,
        offline,
        findings,
    }
}

fn matches_scope(rule: &DoctorRule, snap: &HostDoctorSnapshot, repo: &RepoContext) -> bool {
    if let Some(sc) = &rule.scope
        && ((!sc.hosts.is_empty() && !sc.hosts.iter().any(|h| h.as_str() == snap.host))
            || sc.exclude_hosts.iter().any(|h| h.as_str() == snap.host)
            || !sc.tags.iter().all(|t| snap.config.tags.contains(t)))
    {
        return false;
    }
    rule.when.as_ref().is_none_or(|w| {
        snap.facts
            .as_ref()
            .is_some_and(|f| matches_when(w, f, repo))
    })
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
    if let Some(k) = fact_key.strip_prefix("probe.") {
        return facts.probes.get(k).cloned();
    }
    if let Some(k) = fact_key.strip_prefix("sysctl.") {
        return facts.sysctls.get(k).cloned();
    }
    if let Some(k) = fact_key.strip_prefix("env.") {
        return facts.env_vars.get(k).cloned();
    }
    match fact_key {
        "hw.os" => Some(facts.os.clone()),
        "hw.arch" => Some(facts.arch.clone()),
        "hw.threads" => Some(facts.hw.threads.to_string()),
        "hw.mem_gib" => Some(format!("{:.1}", facts.hw.mem_gib)),
        _ => None,
    }
}

/// Return true when version `a` is strictly greater than version `b`.
pub fn is_version_greater(a: &str, b: &str) -> bool {
    compare_values(a, b).is_some_and(Ordering::is_gt)
}

fn compare_values(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (a.trim(), b.trim());
    if let (Ok(ai), Ok(bi)) = (a.parse::<i64>(), b.parse::<i64>()) {
        return Some(ai.cmp(&bi));
    }
    if let (Ok(af), Ok(bf)) = (a.parse::<f64>(), b.parse::<f64>()) {
        return af.partial_cmp(&bf);
    }
    Some(Versioning::new(a)?.cmp(&Versioning::new(b)?))
}
