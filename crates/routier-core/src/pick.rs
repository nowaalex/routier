use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::facts::{GpuInfo, HostFacts, PowerState, ToolObservation};
use crate::merge::CompiledCatalog;
use crate::model::{GpuFilter, HostConfig, PickRule, PickSortKey};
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
    pub require_any_tools: Vec<String>,
    pub require_tags: Vec<String>,
    pub require_os: Vec<OsKind>,
    pub require_gpu: Option<GpuFilter>,
    pub require_ac: bool,
    pub min_threads: Option<usize>,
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

fn push_unique<T: PartialEq>(dst: &mut Vec<T>, items: impl IntoIterator<Item = T>) {
    for item in items {
        if !dst.contains(&item) {
            dst.push(item);
        }
    }
}

/// Filter candidates by hard constraints, rank deterministically, and explain
/// both the winning host and every rejected host.
pub fn evaluate_pick(
    catalog: &CompiledCatalog,
    rule: Option<&PickRule>,
    req: &PickRequest,
    hosts: &[HostPickCandidate],
) -> PickReport {
    let mut req_tools = Vec::new();
    let mut req_tags = Vec::new();
    let mut req_os = Vec::new();
    let mut prefer_tags = Vec::new();
    if let Some(r) = rule {
        push_unique(
            &mut req_tools,
            r.require_tools.iter().map(|t| t.as_str().to_owned()),
        );
        push_unique(
            &mut req_tags,
            r.require_tags.iter().map(|t| t.as_str().to_owned()),
        );
        push_unique(&mut req_os, r.require_os.iter().copied());
        push_unique(
            &mut prefer_tags,
            r.prefer_tags.iter().map(|t| t.as_str().to_owned()),
        );
    }
    push_unique(
        &mut req_tools,
        req.require_tools
            .iter()
            .map(|t| catalog.resolve_tool_id(t).to_owned()),
    );
    push_unique(&mut req_tags, req.require_tags.iter().cloned());
    push_unique(&mut req_os, req.require_os.iter().copied());

    let req_gpu = req.require_gpu.or_else(|| rule.and_then(|r| r.require_gpu));
    let req_ac = req.require_ac || rule.and_then(|r| r.require_ac).unwrap_or(false);
    let min_threads = req.min_threads.or_else(|| rule.and_then(|r| r.min_threads));
    let prefer_ac = rule.and_then(|r| r.prefer_ac).unwrap_or(true);

    let mut order = rule
        .filter(|r| !r.order.is_empty())
        .map_or_else(|| DEFAULT_PICK_ORDER.to_vec(), |r| r.order.clone());
    if let Some(first) = req.prefer_override {
        order.retain(|k| *k != first);
        order.insert(0, first);
    }

    let (mut eligible, mut rejected) = (Vec::new(), Vec::new());

    for cand in hosts {
        let mut fails = Vec::new();
        if !cand.online && !req.allow_offline {
            fails.push("offline".to_owned());
        }
        let Some(facts) = &cand.facts else {
            if fails.is_empty() {
                fails.push("no cached facts".to_owned());
            }
            rejected.push(RejectedHost {
                host: cand.host.clone(),
                reasons: fails,
            });
            continue;
        };

        if !req_os.is_empty() && !req_os.iter().any(|o| o.matches_str(&facts.os)) {
            fails.push(format!("os={} not allowed", facts.os));
        }
        for tag in &req_tags {
            if !cand.config.tags.iter().any(|t| t.as_str() == tag) {
                fails.push(format!("missing tag '{tag}'"));
            }
        }
        let missing: Vec<&str> = req_tools
            .iter()
            .filter(|t| !has_tool(facts, t))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            fails.push(format!("missing {}", missing.join(", ")));
        }
        if !req.require_any_tools.is_empty()
            && !req
                .require_any_tools
                .iter()
                .any(|t| has_tool(facts, catalog.resolve_tool_id(t)))
        {
            fails.push(format!(
                "missing any of: {}",
                req.require_any_tools.join(", ")
            ));
        }
        if let Some(g) = req_gpu {
            let ok = match g {
                GpuFilter::Any => !facts.hw.gpus.is_empty(),
                GpuFilter::Discrete => facts.hw.gpus.iter().any(GpuInfo::is_discrete),
            };
            if !ok {
                fails.push(
                    if g == GpuFilter::Discrete {
                        "no discrete GPU"
                    } else {
                        "no GPU"
                    }
                    .to_owned(),
                );
            }
        }
        if req_ac && !is_ac_power(&facts.live.power) {
            fails.push(format!("on battery ({})", facts.live.power.display_short()));
        }
        if let Some(min_t) = min_threads
            && facts.hw.threads < min_t
        {
            fails.push(format!("{}t < {min_t}t required", facts.hw.threads));
        }

        if fails.is_empty() {
            eligible.push((cand, facts));
        } else {
            rejected.push(RejectedHost {
                host: cand.host.clone(),
                reasons: fails,
            });
        }
    }

    eligible.sort_by(|(ca, fa), (cb, fb)| {
        for key in &order {
            let ord = match key {
                PickSortKey::PreferTags => {
                    count_tags(cb, &prefer_tags).cmp(&count_tags(ca, &prefer_tags))
                }
                PickSortKey::AcPower if prefer_ac => {
                    is_ac_power(&fb.live.power).cmp(&is_ac_power(&fa.live.power))
                }
                PickSortKey::AcPower => Ordering::Equal,
                PickSortKey::AvailableMemoryDesc => fb.live.free_gib.total_cmp(&fa.live.free_gib),
                PickSortKey::LowLoad => norm_load(fa).total_cmp(&norm_load(fb)),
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
            let matched: Vec<&str> = prefer_tags
                .iter()
                .filter(|pt| cand.config.tags.iter().any(|t| t.as_str() == pt.as_str()))
                .map(String::as_str)
                .collect();
            if !matched.is_empty() {
                reasons.push(format!("tags=[{}]", matched.join(",")));
            }
            reasons.extend([
                facts.live.power.display_short(),
                format!("{:.1}G free", facts.live.free_gib),
                format!("{}t", facts.hw.threads),
            ]);
            if let Some(load) = facts.live.load_1m {
                reasons.push(format!("load {load:.2}"));
            }
            if let Some(g) = req_gpu {
                let gpus: Vec<&str> = facts
                    .hw
                    .gpus
                    .iter()
                    .filter(|info| g != GpuFilter::Discrete || info.is_discrete())
                    .map(|info| info.name.as_str())
                    .collect();
                if !gpus.is_empty() {
                    reasons.push(format!("gpu={}", gpus.join("+")));
                }
            }
            if !cand.online {
                reasons.push("cached/offline".to_owned());
            }
            let exec_hint = if cand.is_local {
                "local (run directly)".to_owned()
            } else if let Some(tpl) = cand.config.exec_hint.as_deref() {
                tpl.replace("{host}", &cand.host)
            } else {
                format!(
                    "ssh {} -- <cmd>",
                    cand.config.ssh.as_deref().unwrap_or(&cand.host)
                )
            };
            RankedHost {
                host: cand.host.clone(),
                is_local: cand.is_local,
                online: cand.online,
                role: cand.config.role.clone().unwrap_or_else(|| "dev".to_owned()),
                reasons,
                exec_hint: Some(exec_hint),
            }
        })
        .collect();

    PickReport {
        intent: req.intent.clone(),
        winner: candidates.first().cloned(),
        candidates,
        rejected,
    }
}

fn has_tool(facts: &HostFacts, id: &str) -> bool {
    facts
        .tools
        .get(id)
        .is_some_and(ToolObservation::is_available)
}

fn count_tags(cand: &HostPickCandidate, prefer: &[String]) -> usize {
    prefer
        .iter()
        .filter(|pt| cand.config.tags.iter().any(|t| t.as_str() == pt.as_str()))
        .count()
}

fn is_ac_power(power: &PowerState) -> bool {
    matches!(
        power,
        PowerState::Ac | PowerState::Unknown | PowerState::Battery { charging: true, .. }
    )
}

fn norm_load(facts: &HostFacts) -> f64 {
    facts.live.load_1m.unwrap_or(0.0) / facts.hw.threads.max(1) as f64
}
