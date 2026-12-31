use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::facts::{HostFacts, PowerState, ToolObservation};
use crate::merge::CompiledCatalog;
use crate::model::{HostConfig, PickRule, PickSortKey};
use crate::types::OsKind;

/// Host candidate snapshot passed to the pure host-selection evaluator.
#[derive(Debug, Clone)]
pub struct HostPickCandidate {
    pub host: String,
    pub is_local: bool,
    pub online: bool,
    pub facts: Option<HostFacts>,
    pub config: HostConfig,
}

/// Extra CLI constraints/preferences layered over a configured `PickRule`.
#[derive(Debug, Clone, Default)]
pub struct PickRequest {
    pub intent: Option<String>,
    pub require_tools: Vec<String>,
    pub require_tags: Vec<String>,
    pub require_os: Vec<OsKind>,
    pub prefer_override: Option<PickSortKey>,
    pub allow_offline: bool,
}

/// Single ranked host candidate with explanation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedHost {
    pub host: String,
    pub is_local: bool,
    pub online: bool,
    pub role: String,
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_hint: Option<String>,
}

/// Host rejected by one or more hard constraints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedHost {
    pub host: String,
    pub reasons: Vec<String>,
}

/// Deterministic, evidence-based host recommendation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PickReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winner: Option<RankedHost>,
    pub candidates: Vec<RankedHost>,
    pub rejected: Vec<RejectedHost>,
}

/// Default deterministic ranking order when a `PickRule` does not specify `order`.
pub const DEFAULT_PICK_ORDER: &[PickSortKey] = &[
    PickSortKey::PreferTags,
    PickSortKey::AcPower,
    PickSortKey::AvailableMemoryDesc,
    PickSortKey::LowLoad,
    PickSortKey::ThreadsDesc,
    PickSortKey::HostId,
];

/// Filter candidates by hard constraints, rank deterministically, and explain
/// both the winning host and every rejected host.
pub fn evaluate_pick(
    catalog: &CompiledCatalog,
    rule: Option<&PickRule>,
    req: &PickRequest,
    hosts: &[HostPickCandidate],
) -> PickReport {
    let mut req_tools: Vec<String> = rule
        .map(|r| {
            r.require_tools
                .iter()
                .map(|t| t.as_str().to_owned())
                .collect()
        })
        .unwrap_or_default();
    for t in &req.require_tools {
        let canon = catalog.resolve_tool_id(t).to_owned();
        if !req_tools.contains(&canon) {
            req_tools.push(canon);
        }
    }

    let mut req_tags: Vec<String> = rule
        .map(|r| {
            r.require_tags
                .iter()
                .map(|t| t.as_str().to_owned())
                .collect()
        })
        .unwrap_or_default();
    for t in &req.require_tags {
        if !req_tags.contains(t) {
            req_tags.push(t.clone());
        }
    }

    let mut req_os: Vec<OsKind> = rule.map(|r| r.require_os.clone()).unwrap_or_default();
    for o in &req.require_os {
        if !req_os.contains(o) {
            req_os.push(*o);
        }
    }

    let prefer_tags: Vec<String> = rule
        .map(|r| {
            r.prefer_tags
                .iter()
                .map(|t| t.as_str().to_owned())
                .collect()
        })
        .unwrap_or_default();
    let prefer_ac = rule.and_then(|r| r.prefer_ac).unwrap_or(true);

    let mut order: Vec<PickSortKey> = if let Some(r) = rule
        && !r.order.is_empty()
    {
        r.order.clone()
    } else {
        DEFAULT_PICK_ORDER.to_vec()
    };
    if let Some(first) = req.prefer_override {
        order.retain(|k| *k != first);
        order.insert(0, first);
    }

    let mut eligible: Vec<(&HostPickCandidate, &HostFacts)> = Vec::new();
    let mut rejected: Vec<RejectedHost> = Vec::new();

    for cand in hosts {
        let mut fail_reasons = Vec::new();
        if !cand.online && !req.allow_offline {
            fail_reasons.push("offline".to_owned());
        }
        let Some(facts) = &cand.facts else {
            if fail_reasons.is_empty() {
                fail_reasons.push("no cached facts".to_owned());
            }
            rejected.push(RejectedHost {
                host: cand.host.clone(),
                reasons: fail_reasons,
            });
            continue;
        };

        if !req_os.is_empty() && !req_os.iter().any(|o| o.matches_str(&facts.os)) {
            fail_reasons.push(format!("os={} not allowed", facts.os));
        }

        for tag in &req_tags {
            if !cand.config.tags.iter().any(|t| t.as_str() == tag) {
                fail_reasons.push(format!("missing tag '{tag}'"));
            }
        }

        let missing_tools: Vec<&str> = req_tools
            .iter()
            .filter(|t| {
                !facts
                    .tools
                    .get(t.as_str())
                    .is_some_and(ToolObservation::is_available)
            })
            .map(String::as_str)
            .collect();
        if !missing_tools.is_empty() {
            fail_reasons.push(format!("missing {}", missing_tools.join(", ")));
        }

        if fail_reasons.is_empty() {
            eligible.push((cand, facts));
        } else {
            rejected.push(RejectedHost {
                host: cand.host.clone(),
                reasons: fail_reasons,
            });
        }
    }

    eligible.sort_by(|(ca, fa), (cb, fb)| {
        for key in &order {
            let ord = match key {
                PickSortKey::PreferTags => {
                    let sa = count_matching_tags(ca, &prefer_tags);
                    let sb = count_matching_tags(cb, &prefer_tags);
                    sb.cmp(&sa)
                }
                PickSortKey::AcPower => {
                    if prefer_ac {
                        let ac_a = is_ac_power(&fa.live.power);
                        let ac_b = is_ac_power(&fb.live.power);
                        ac_b.cmp(&ac_a)
                    } else {
                        Ordering::Equal
                    }
                }
                PickSortKey::AvailableMemoryDesc => fb
                    .live
                    .free_gib
                    .partial_cmp(&fa.live.free_gib)
                    .unwrap_or(Ordering::Equal),
                PickSortKey::LowLoad => {
                    let la = normalized_load(fa);
                    let lb = normalized_load(fb);
                    la.partial_cmp(&lb).unwrap_or(Ordering::Equal)
                }
                PickSortKey::ThreadsDesc => fb.hw.threads.cmp(&fa.hw.threads),
                PickSortKey::HostId => ca.host.cmp(&cb.host),
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        ca.host.cmp(&cb.host)
    });

    let candidates: Vec<RankedHost> = eligible
        .into_iter()
        .map(|(cand, facts)| {
            let mut reasons = Vec::new();
            let matched_tags: Vec<&str> = prefer_tags
                .iter()
                .filter(|pt| cand.config.tags.iter().any(|t| t.as_str() == pt.as_str()))
                .map(String::as_str)
                .collect();
            if !matched_tags.is_empty() {
                reasons.push(format!("tags=[{}]", matched_tags.join(",")));
            }
            reasons.push(facts.live.power.display_short());
            reasons.push(format!("{:.1}G free", facts.live.free_gib));
            reasons.push(format!("{}t", facts.hw.threads));
            if let Some(load) = facts.live.load_1m {
                reasons.push(format!("load {load:.2}"));
            }
            if !cand.online {
                reasons.push("cached/offline".to_owned());
            }

            let exec_hint = if cand.is_local {
                Some("local (run directly)".to_owned())
            } else {
                cand.config
                    .exec_hint
                    .as_deref()
                    .map(|tpl| tpl.replace("{host}", &cand.host))
                    .or_else(|| {
                        let ssh = cand.config.ssh.as_deref().unwrap_or(&cand.host);
                        Some(format!("ssh {ssh} -- <cmd>"))
                    })
            };

            RankedHost {
                host: cand.host.clone(),
                is_local: cand.is_local,
                online: cand.online,
                role: cand.config.role.clone().unwrap_or_else(|| "dev".to_owned()),
                reasons,
                exec_hint,
            }
        })
        .collect();

    let winner = candidates.first().cloned();
    PickReport {
        intent: req.intent.clone(),
        winner,
        candidates,
        rejected,
    }
}

fn count_matching_tags(cand: &HostPickCandidate, prefer: &[String]) -> usize {
    prefer
        .iter()
        .filter(|pt| cand.config.tags.iter().any(|t| t.as_str() == pt.as_str()))
        .count()
}

fn is_ac_power(power: &PowerState) -> bool {
    match power {
        PowerState::Ac | PowerState::Unknown => true,
        PowerState::Battery { charging, .. } => *charging,
    }
}

fn normalized_load(facts: &HostFacts) -> f64 {
    let threads = facts.hw.threads.max(1) as f64;
    facts.live.load_1m.unwrap_or(0.0) / threads
}
