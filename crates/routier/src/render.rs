use std::collections::BTreeMap;
use std::fmt::Write;

use routier_core::doctor::DoctorReport;
use routier_core::facts::{GpuInfo, GpuMemoryKind, HostFacts, ToolStatus};
use routier_core::intent::EvaluatedIntent;
use routier_core::merge::{CompiledCatalog, ResolvedView};
use routier_core::model::{DoctorSeverity, RendererKind, UserConfig};
use routier_core::validate::{PackValidationReport, ValidationSeverity};

use crate::ssh::{HostFetchResult, configured_host_order, format_age};

/// Render the primary summary (`routier` / `routier refresh`) according to the active view.
pub fn render_summary(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    facts: &HostFacts,
    view: &ResolvedView,
    all: bool,
) -> String {
    match view.renderer {
        RendererKind::Tree => render_tree_view(catalog, user, facts, None),
        RendererKind::Minimal => render_minimal(catalog, user, facts, view),
        RendererKind::Agent => render_agent(catalog, user, facts, view, all),
    }
}

fn render_agent(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    facts: &HostFacts,
    view: &ResolvedView,
    all: bool,
) -> String {
    let mut out = String::new();
    let hm = user.hosts.get(facts.host.as_str());
    let role = hm.and_then(|h| h.role.as_deref()).unwrap_or("dev");

    let arch_tag = if facts.hw.march.is_empty() {
        facts.arch.as_str()
    } else {
        facts.hw.march.as_str()
    };
    let load_str = facts
        .live
        .load_1m
        .map_or_else(String::new, |l| format!(" | load {l:.2}"));
    let env_tag_str = if facts.env_tags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", facts.env_tags.join(","))
    };

    let _ = writeln!(
        out,
        "host:   {} ({role}) | {}t {} ({arch_tag}) | {:.1}G ({:.1}G free) | {}{load_str}{env_tag_str}",
        facts.host,
        facts.hw.threads,
        facts.hw.cpu,
        facts.hw.mem_gib,
        facts.live.free_gib,
        facts.live.power.display_short(),
    );

    // GPU + summary custom probes line
    let gpu_text = format_gpus(&facts.hw.gpus);
    let mut second_parts = vec![format!("gpu:    {gpu_text}")];
    for (pname, pval) in &facts.probes {
        let show = user
            .probes
            .get(pname.as_str())
            .is_none_or(routier_core::model::CustomProbeSpec::show_in_summary);
        if show && !pval.is_empty() {
            second_parts.push(format!("{pname}={pval}"));
        }
    }
    let _ = writeln!(out, "{}", second_parts.join(" | "));

    // Core line with versions for core-flagged tools
    let mut core_vers = Vec::new();
    let mut core_plain = Vec::new();
    for (id, tool) in &catalog.tools {
        let Some(obs) = facts.tools.get(id) else {
            continue;
        };
        if !obs.is_available() {
            continue;
        }
        if tool.core {
            if let Some(v) = &obs.version {
                core_vers.push(format!("{id}={v}"));
            } else {
                core_plain.push(id.as_str());
            }
        } else if catalog.root_group_of(&tool.group) == "core" {
            core_plain.push(id.as_str());
        }
    }
    if !core_vers.is_empty() || !core_plain.is_empty() {
        let mut line = String::from("core:   ");
        line.push_str(&core_vers.join(" | "));
        if !core_plain.is_empty() {
            if !core_vers.is_empty() {
                line.push_str(" | ");
            }
            line.push_str(&core_plain.join(", "));
        }
        let _ = writeln!(out, "{line}");
    }

    // Group installed tools by root group, ordered by view.order -> group.rank
    let grouped = group_installed_by_root(catalog, facts, view);
    let budget = if all { usize::MAX } else { view.budget_bytes };

    for (root_id, items) in grouped {
        if root_id == "core" || items.is_empty() {
            continue;
        }
        let label = format!("{root_id:<7}");
        let limit = if all {
            items.len()
        } else {
            view.max_tools_per_group
        };

        let full_line = if items.len() <= limit {
            format!("{label} {}", items.join(", "))
        } else {
            let shown = &items[..limit];
            let rem = items.len() - limit;
            format!(
                "{label} {}, +{rem} -> `routier ls {root_id}`",
                shown.join(", ")
            )
        };

        if !all && out.len() + full_line.len() + 180 > budget {
            // Budgeted collapse: show top 3 + count + drill-down command
            let head = &items[..items.len().min(3)];
            let rem = items.len().saturating_sub(head.len());
            if rem > 0 {
                let _ = writeln!(
                    out,
                    "{label} {} (+{rem} -> `routier ls {root_id}`)",
                    head.join(", ")
                );
            } else {
                let _ = writeln!(out, "{label} {}", head.join(", "));
            }
        } else {
            let _ = writeln!(out, "{full_line}");
        }
    }

    if !facts.extra_bins.is_empty() {
        let cap = if all { facts.extra_bins.len() } else { 12 };
        let shown = &facts.extra_bins[..facts.extra_bins.len().min(cap)];
        let rem = facts.extra_bins.len().saturating_sub(shown.len());
        if rem > 0 {
            let _ = writeln!(out, "extra   {}, +{rem}", shown.join(", "));
        } else {
            let _ = writeln!(out, "extra   {}", shown.join(", "));
        }
    }

    if let Some(h) = hm
        && !h.avoid.is_empty()
    {
        let _ = writeln!(out, "notes:  {}", h.avoid.join("; "));
    }

    let peers: Vec<String> = configured_host_order(user, &facts.host)
        .into_iter()
        .filter(|h| h != &facts.host)
        .filter_map(|h| {
            let pc = user.hosts.get(h.as_str())?;
            let r = pc.role.as_deref().unwrap_or("peer");
            let u: Vec<&str> = pc.unique.iter().take(3).map(String::as_str).collect();
            if u.is_empty() {
                Some(format!("{h} ({r})"))
            } else {
                Some(format!("{h} ({r}: {})", u.join(", ")))
            }
        })
        .collect();
    if !peers.is_empty() {
        let _ = writeln!(out, "peers:  {}", peers.join(" | "));
    }

    let intents: Vec<&str> = catalog.intents.keys().map(String::as_str).collect();
    let _ = writeln!(
        out,
        "more:   `routier for <{}>` | `routier ls` | `routier has <tool>` | `routier hosts` | `routier doctor`",
        intents.join("|")
    );

    out
}

fn render_minimal(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    facts: &HostFacts,
    view: &ResolvedView,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {}/{} {}t {:.1}GiB ({:.1}G free) {}",
        facts.host,
        facts.os,
        facts.arch,
        facts.hw.threads,
        facts.hw.mem_gib,
        facts.live.free_gib,
        facts.live.power.display_short(),
    );

    let grouped = group_installed_by_root(catalog, facts, view);
    for (root_id, items) in grouped {
        if items.is_empty() {
            continue;
        }
        let head = &items[..items.len().min(5)];
        let rem = items.len().saturating_sub(head.len());
        if rem > 0 {
            let _ = writeln!(out, "{root_id:<8} {} +{rem}", head.join(" "));
        } else {
            let _ = writeln!(out, "{root_id:<8} {}", head.join(" "));
        }
    }

    if let Some(hm) = user.hosts.get(facts.host.as_str()) {
        for note in &hm.avoid {
            let _ = writeln!(out, "! {note}");
        }
    }
    out
}

/// Render the full multi-level tool hierarchy (`routier ls [group]`).
pub fn render_tree_view(
    catalog: &CompiledCatalog,
    _user: &UserConfig,
    facts: &HostFacts,
    filter_group: Option<&str>,
) -> String {
    let mut out = String::new();

    // Map group_id -> installed tools directly in that group
    let mut direct_tools: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (id, tool) in &catalog.tools {
        if let Some(obs) = facts.tools.get(id)
            && obs.is_available()
        {
            let label = match &obs.version {
                Some(v) => format!("{id}={v}"),
                None => id.clone(),
            };
            direct_tools
                .entry(tool.group.as_str())
                .or_default()
                .push(label);
        }
    }

    // Build children adjacency list sorted by rank
    let mut children: BTreeMap<Option<&str>, Vec<&str>> = BTreeMap::new();
    for g in catalog.groups.values() {
        children
            .entry(g.parent.as_deref())
            .or_default()
            .push(g.id.as_str());
    }
    for list in children.values_mut() {
        list.sort_by_key(|id| catalog.groups.get(*id).map_or(999, |g| g.rank));
    }

    let roots: Vec<&str> = if let Some(fg) = filter_group {
        if catalog.groups.contains_key(fg) {
            vec![fg]
        } else {
            let _ = writeln!(out, "Unknown group '{fg}'.");
            return out;
        }
    } else {
        children.get(&None).cloned().unwrap_or_default()
    };

    for root in roots {
        render_group_node(catalog, &children, &direct_tools, root, 0, &mut out);
    }
    out
}

fn render_group_node(
    catalog: &CompiledCatalog,
    children: &BTreeMap<Option<&str>, Vec<&str>>,
    direct_tools: &BTreeMap<&str, Vec<String>>,
    group_id: &str,
    depth: usize,
    out: &mut String,
) {
    let sub = children.get(&Some(group_id)).map_or(&[][..], Vec::as_slice);
    let own = direct_tools.get(group_id).map_or(&[][..], Vec::as_slice);

    if own.is_empty() && !subtree_has_tools(children, direct_tools, group_id) {
        return;
    }

    let indent = "  ".repeat(depth);
    let title = catalog
        .groups
        .get(group_id)
        .map_or(group_id, |g| g.title.as_str());

    if sub.is_empty() {
        let _ = writeln!(out, "{indent}{group_id} ({title}): {}", own.join(", "));
    } else {
        let _ = writeln!(out, "{indent}{group_id} ({title})");
        if !own.is_empty() {
            let _ = writeln!(out, "{indent}  {}", own.join(", "));
        }
        for child in sub {
            render_group_node(catalog, children, direct_tools, child, depth + 1, out);
        }
    }
}

fn subtree_has_tools(
    children: &BTreeMap<Option<&str>, Vec<&str>>,
    direct_tools: &BTreeMap<&str, Vec<String>>,
    group_id: &str,
) -> bool {
    if direct_tools.get(group_id).is_some_and(|v| !v.is_empty()) {
        return true;
    }
    children.get(&Some(group_id)).is_some_and(|subs| {
        subs.iter()
            .any(|c| subtree_has_tools(children, direct_tools, c))
    })
}

fn group_installed_by_root(
    catalog: &CompiledCatalog,
    facts: &HostFacts,
    view: &ResolvedView,
) -> Vec<(String, Vec<String>)> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, tool) in &catalog.tools {
        if let Some(obs) = facts.tools.get(id)
            && obs.is_available()
        {
            let root = catalog.root_group_of(&tool.group).to_owned();
            if !view.roots.is_empty() && !view.roots.iter().any(|r| r == &root) {
                continue;
            }
            map.entry(root).or_default().push(id.clone());
        }
    }

    let mut pairs: Vec<(String, Vec<String>)> = map.into_iter().collect();
    pairs.sort_by_key(|(id, _)| {
        let custom_pos = view
            .order
            .iter()
            .position(|o| o == id)
            .unwrap_or(usize::MAX);
        let rank = catalog.groups.get(id).map_or(999, |g| g.rank);
        (custom_pos, rank, id.clone())
    });
    pairs
}

/// Render `routier for <intent>`.
pub fn render_intent(eval: &EvaluatedIntent) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[{}] {}", eval.id, eval.title);
    let _ = writeln!(
        out,
        "here: {}",
        if eval.available_here.is_empty() {
            "none".to_owned()
        } else {
            eval.available_here.join(", ")
        }
    );

    for p in &eval.picks {
        let tag = if p.third_party {
            format!(" [{}]", p.source)
        } else {
            String::new()
        };
        let ver = p
            .version
            .as_deref()
            .map_or_else(String::new, |v| format!(" ({v})"));
        if !p.reason.is_empty() {
            let _ = writeln!(out, "  * {}{ver}: {}{tag}", p.tool_id, p.reason);
        }
        for run in &p.run {
            let _ = writeln!(out, "    $ {run}");
        }
    }

    for n in &eval.notes {
        let tag = if n.third_party {
            format!(" [{}]", n.source)
        } else {
            String::new()
        };
        let _ = writeln!(out, "  ! {}{tag}", n.text);
    }

    for m in &eval.missing_with_peers {
        let _ = writeln!(
            out,
            "  ~ {} not here (available on: {})",
            m.tool_id,
            m.peers.join(", ")
        );
    }

    out
}

/// Render `routier has <tools...>`.
pub fn render_has(
    catalog: &CompiledCatalog,
    queries: &[String],
    results: &[HostFetchResult],
) -> String {
    let mut out = String::new();
    for raw in queries {
        let canon = catalog.resolve_tool_id(raw);
        let label = if canon == raw {
            raw.clone()
        } else {
            format!("{raw}->{canon}")
        };
        let mut parts = Vec::new();
        for hr in results {
            let txt = if hr.online {
                if let Some(obs) = hr.which.get(raw) {
                    obs.display_value().to_owned()
                } else if let Some(obs) = hr.facts.as_ref().and_then(|f| f.tools.get(canon)) {
                    obs.display_value().to_owned()
                } else {
                    "no".to_owned()
                }
            } else if let Some(facts) = &hr.facts {
                let age = hr.received_at.map_or_else(|| "?".to_owned(), format_age);
                if let Some(obs) = facts.tools.get(canon)
                    && obs.status == ToolStatus::Present
                {
                    format!("{} [cached {age}]", obs.display_value())
                } else if catalog.tools.contains_key(canon) {
                    format!("no [cached {age}]")
                } else {
                    format!("?(untracked) [cached {age}]")
                }
            } else {
                "?(offline)".to_owned()
            };
            parts.push(format!("{}: {txt}", hr.host));
        }
        let _ = writeln!(out, "{label:<22} {}", parts.join(" | "));
    }
    out
}

/// Render `routier hosts`.
pub fn render_hosts(user: &UserConfig, local_host: &str, results: &[HostFetchResult]) -> String {
    let mut out = String::new();
    for hr in results {
        let mark = if hr.host == local_host { "*" } else { " " };
        let role = user
            .hosts
            .get(hr.host.as_str())
            .and_then(|h| h.role.as_deref())
            .unwrap_or("dev");
        let Some(f) = &hr.facts else {
            let _ = writeln!(out, "{mark} {:<18} {role:<22} OFFLINE", hr.host);
            continue;
        };
        let load = f
            .live
            .load_1m
            .map_or_else(|| "-".to_owned(), |l| format!("{l:.2}"));
        let status = if hr.online {
            "up".to_owned()
        } else {
            let age = hr.received_at.map_or_else(|| "?".to_owned(), format_age);
            format!("offline ({age})")
        };
        let probe_bits: Vec<String> = f
            .probes
            .iter()
            .filter(|(k, v)| {
                !v.is_empty()
                    && user
                        .probes
                        .get(k.as_str())
                        .is_none_or(routier_core::model::CustomProbeSpec::show_in_summary)
            })
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let probes_str = if probe_bits.is_empty() {
            String::new()
        } else {
            format!(" {}", probe_bits.join(" "))
        };
        let _ = writeln!(
            out,
            "{mark} {:<18} {role:<22} {}t/{:.1}G free={:.1}G load={load} {:<8}{probes_str} gpu={} [{status}]",
            hr.host,
            f.hw.threads,
            f.hw.mem_gib,
            f.live.free_gib,
            f.live.power.display_short(),
            format_gpus(&f.hw.gpus),
        );
    }
    out
}

/// Render `routier doctor`.
pub fn render_doctor(report: &DoctorReport) -> String {
    let mut out = String::new();
    let total = report.online.len() + report.offline.len();
    if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "ok ({}/{total} hosts up; all configured checks aligned)",
            report.online.len()
        );
        return out;
    }
    for f in &report.findings {
        let marker = match f.severity {
            DoctorSeverity::Error => "!",
            DoctorSeverity::Warn => "~",
        };
        let _ = writeln!(out, "{marker} [{}] {}", f.rule, f.message);
        if let Some(fix) = &f.fix {
            let _ = writeln!(out, "    fix: {fix}");
        }
    }
    out
}

/// Render `routier why <tool>`.
pub fn render_why(catalog: &CompiledCatalog, facts: &HostFacts, query: &str) -> String {
    let mut out = String::new();
    let canon = catalog.resolve_tool_id(query);
    if let Some(tool) = catalog.tools.get(canon) {
        let _ = writeln!(out, "tool:       {} (group: {})", tool.id, tool.group);
        let _ = writeln!(out, "bins:       {}", tool.bins.join(", "));
        if !tool.aka.is_empty() {
            let _ = writeln!(out, "aliases:    {}", tool.aka.join(", "));
        }
        if let Some(p) = &tool.probe {
            match p {
                routier_core::merge::ResolvedToolProbe::Builtin { id } => {
                    let _ = writeln!(out, "probe:      {id}");
                }
                routier_core::merge::ResolvedToolProbe::UserCmd { args } => {
                    let _ = writeln!(out, "probe:      user-cmd ({})", args.join(" "));
                }
            }
        }
        let _ = writeln!(out, "provenance:");
        for rec in &tool.provenance {
            let _ = writeln!(out, "  - {} ({:?}): {}", rec.source, rec.trust, rec.action);
        }
    } else {
        let _ = writeln!(out, "tool:       {query} (not in active catalog)");
    }

    if let Some(obs) = facts.tools.get(canon) {
        let _ = writeln!(out, "observed:   {:?}", obs.status);
        if let Some(v) = &obs.version {
            let _ = writeln!(out, "version:    {v} (via {:?})", obs.version_source);
        }
        if let Some(p) = &obs.path {
            let _ = writeln!(out, "path:       {p}");
        }
        if let Some(rp) = &obs.resolved_path
            && Some(rp) != obs.path.as_ref()
        {
            let _ = writeln!(out, "resolved:   {rp}");
        }
        if obs.is_shim {
            let _ = writeln!(out, "shim:       yes");
        }
    } else {
        let _ = writeln!(out, "observed:   absent");
    }

    out
}

/// Render `routier pack check`.
pub fn render_pack_validation(reports: &[PackValidationReport]) -> String {
    let mut out = String::new();
    for r in reports {
        if r.ok && r.issues.is_empty() {
            let _ = writeln!(out, "ok   {}", r.pack_id);
        } else {
            let _ = writeln!(out, "FAIL {}", r.pack_id);
            for issue in &r.issues {
                let tag = match issue.severity {
                    ValidationSeverity::Error => "error",
                    ValidationSeverity::Warn => "warn",
                };
                let _ = writeln!(out, "  {tag} [{}]: {}", issue.path, issue.message);
            }
        }
    }
    out
}

fn format_gpus(gpus: &[GpuInfo]) -> String {
    if gpus.is_empty() {
        return "none".to_owned();
    }
    gpus.iter()
        .map(|g| match (g.memory_kind, g.total_mib) {
            (GpuMemoryKind::Unified, _) => format!("{} (unified)", g.name),
            (_, Some(mib)) if mib >= 1024 => {
                format!("{} ({:.1}G)", g.name, mib as f64 / 1024.0)
            }
            _ => g.name.clone(),
        })
        .collect::<Vec<_>>()
        .join("+")
}
