use std::cmp::Ordering;

use indexmap::IndexSet;
use serde::{Deserialize, Serialize};

use crate::facts::{GpuInfo, HostFacts, PowerState};
use crate::merge::CompiledCatalog;
use crate::model::{GpuFilter, PickRule, PickSortKey};
use crate::snapshot::HostSnapshot;
use crate::types::OsKind;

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

/// Filter candidates by hard constraints, rank deterministically, and explain
/// both the winning host and every rejected host.
pub fn evaluate_pick(
    catalog: &CompiledCatalog,
    rule: Option<&PickRule>,
    req: &PickRequest,
    hosts: &[HostSnapshot],
) -> PickReport {
    let fallback = PickRule::default();
    let rule = rule.unwrap_or(&fallback);
    let req_gpu = req.require_gpu.or(rule.require_gpu);
    let req_ac = req.require_ac || rule.require_ac.unwrap_or(false);
    let min_threads = req.min_threads.or(rule.min_threads).unwrap_or(0);

    let mut order = if rule.order.is_empty() {
        DEFAULT_PICK_ORDER.to_vec()
    } else {
        rule.order.clone()
    };
    if let Some(first) = req.prefer_override {
        order.insert(0, first);
    }

    let (mut eligible, mut rejected) = (Vec::new(), Vec::new());
    for cand in hosts {
        let mut fails = Vec::new();
        if !cand.online && !req.allow_offline {
            fails.push("offline".to_owned());
        }
        if let Some(facts) = &cand.facts {
            let mut allowed = rule.require_os.iter().chain(&req.require_os).peekable();
            if allowed.peek().is_some() && !allowed.any(|o| o.to_string() == facts.os) {
                fails.push(format!("os={} not allowed", facts.os));
            }
            let tags = rule
                .require_tags
                .iter()
                .map(|t| &**t)
                .chain(req.require_tags.iter().map(String::as_str));
            for tag in tags.filter(|t| !cand.has_tag(t)).collect::<IndexSet<_>>() {
                fails.push(format!("missing tag '{tag}'"));
            }
            let missing: IndexSet<&str> = rule
                .require_tools
                .iter()
                .map(|t| catalog.resolve_tool_id(t))
                .chain(req.require_tools.iter().map(|t| catalog.resolve_tool_id(t)))
                .filter(|t| !facts.has(t))
                .collect();
            if !missing.is_empty() {
                let missing: Vec<&str> = missing.into_iter().collect();
                fails.push(format!("missing {}", missing.join(", ")));
            }
            let any = &req.require_any_tools;
            if !any.is_empty() && !any.iter().any(|t| facts.has(catalog.resolve_tool_id(t))) {
                fails.push(format!("missing any of: {}", any.join(", ")));
            }
            match req_gpu {
                Some(GpuFilter::Any) if facts.hw.gpus.is_empty() => fails.push("no GPU".to_owned()),
                Some(GpuFilter::Discrete) if !facts.hw.gpus.iter().any(GpuInfo::is_discrete) => {
                    fails.push("no discrete GPU".to_owned());
                }
                _ => {}
            }
            if req_ac && !is_ac_power(&facts.live.power) {
                fails.push(format!("on battery ({})", facts.live.power.display_short()));
            }
            if facts.hw.threads < min_threads {
                fails.push(format!("{}t < {min_threads}t required", facts.hw.threads));
            }
            if fails.is_empty() {
                eligible.push((cand, facts));
                continue;
            }
        } else if fails.is_empty() {
            fails.push("no cached facts".to_owned());
        }
        rejected.push(RejectedHost {
            host: cand.host.clone(),
            reasons: fails,
        });
    }

    let prefer_tags: IndexSet<&str> = rule.prefer_tags.iter().map(|t| &**t).collect();
    let preferred = |cand: &HostSnapshot| -> Vec<&str> {
        prefer_tags
            .iter()
            .copied()
            .filter(|t| cand.has_tag(t))
            .collect()
    };
    let compare = |(ca, fa): &(&HostSnapshot, &HostFacts),
                   (cb, fb): &(&HostSnapshot, &HostFacts)| {
        order
            .iter()
            .chain([&PickSortKey::HostId])
            .map(|key| match key {
                PickSortKey::PreferTags => preferred(cb).len().cmp(&preferred(ca).len()),
                PickSortKey::AcPower if rule.prefer_ac == Some(false) => Ordering::Equal,
                PickSortKey::AcPower => {
                    is_ac_power(&fb.live.power).cmp(&is_ac_power(&fa.live.power))
                }
                PickSortKey::AvailableMemoryDesc => fb.live.free_gib.total_cmp(&fa.live.free_gib),
                PickSortKey::LowLoad => norm_load(fa).total_cmp(&norm_load(fb)),
                PickSortKey::ThreadsDesc => fb.hw.threads.cmp(&fa.hw.threads),
                PickSortKey::HostId => ca.host.cmp(&cb.host),
            })
            .find(|ord| ord.is_ne())
            .unwrap_or(Ordering::Equal)
    };
    eligible.sort_by(compare);

    let candidates: Vec<RankedHost> = eligible
        .into_iter()
        .map(|(cand, facts)| {
            let mut reasons = Vec::new();
            let matched = preferred(cand);
            if !matched.is_empty() {
                reasons.push(format!("tags=[{}]", matched.join(",")));
            }
            reasons.extend([
                facts.live.power.display_short(),
                format!("{:.1}G free", facts.live.free_gib),
                format!("{}t", facts.hw.threads),
            ]);
            reasons.extend(facts.live.load_1m.map(|load| format!("load {load:.2}")));
            if let Some(g) = req_gpu {
                let gpus = facts.hw.gpus.iter();
                let gpus = gpus.filter(|i| g == GpuFilter::Any || i.is_discrete());
                let names: Vec<&str> = gpus.map(|i| i.name.as_str()).collect();
                reasons.push(format!("gpu={}", names.join("+")));
            }
            if !cand.online {
                reasons.push("cached/offline".to_owned());
            }
            let exec_hint = if cand.is_local {
                "local (run directly)".to_owned()
            } else if let Some(tpl) = &cand.config.exec_hint {
                tpl.replace("{host}", &cand.host)
            } else {
                let target = cand.config.ssh.as_deref().unwrap_or(&cand.host);
                format!("ssh {target} -- <cmd>")
            };
            RankedHost {
                host: cand.host.clone(),
                is_local: cand.is_local,
                online: cand.online,
                role: cand.role().to_owned(),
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

fn is_ac_power(power: &PowerState) -> bool {
    !matches!(
        power,
        PowerState::Battery {
            charging: false,
            ..
        }
    )
}

fn norm_load(facts: &HostFacts) -> f64 {
    facts.live.load_1m.unwrap_or(0.0) / facts.hw.threads.max(1) as f64
}
