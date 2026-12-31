use std::collections::BTreeMap;
use std::fmt::Write;

use routier_core::doctor::DoctorReport;
use routier_core::facts::{GpuInfo, GpuMemoryKind, HostFacts, ToolObservation, ToolStatus};
use routier_core::intent::EvaluatedIntent;
use routier_core::merge::{CompiledCatalog, ResolvedToolProbe, ResolvedView};
use routier_core::model::{CustomProbeSpec, DoctorSeverity, RendererKind, UserConfig};
use routier_core::validate::{PackValidationReport, ValidationSeverity};

use crate::ssh::{HostFetchResult, configured_host_order, format_age};

/// Render the primary summary (`routier`) according to the active view.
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

fn join_truncated(items: &[String], cap: usize, sep: &str, more_suffix: &str) -> String {
    let shown = &items[..items.len().min(cap)];
    let rem = items.len().saturating_sub(shown.len());
    if rem > 0 {
        format!("{}{sep}+{rem}{more_suffix}", shown.join(sep))
    } else {
        shown.join(sep)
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

    let mut second = vec![format!("gpu:    {}", format_gpus(&facts.hw.gpus))];
    second.extend(visible_probes(user, facts));
    let _ = writeln!(out, "{}", second.join(" | "));

    let (mut core_vers, mut core_plain) = (Vec::new(), Vec::new());
    for (id, tool) in &catalog.tools {
        let Some(obs) = facts.tools.get(id).filter(|o| o.is_available()) else {
            continue;
        };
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
    let mut core_segs = Vec::new();
    if !core_vers.is_empty() {
        core_segs.push(core_vers.join(" | "));
    }
    if !core_plain.is_empty() {
        core_segs.push(core_plain.join(", "));
    }
    if !core_segs.is_empty() {
        let _ = writeln!(out, "core:   {}", core_segs.join(" | "));
    }

    let budget = if all { usize::MAX } else { view.budget_bytes };
    for (root_id, items) in group_installed_by_root(catalog, facts, view) {
        if root_id == "core" || items.is_empty() {
            continue;
        }
        let lim = if all {
            items.len()
        } else {
            view.max_tools_per_group
        };
        let tail = format!(" -> `routier ls {root_id}`");
        let line = format!("{root_id:<7} {}", join_truncated(&items, lim, ", ", &tail));
        if !all && out.len() + line.len() + 180 > budget {
            let head = &items[..items.len().min(3)];
            let rem = items.len().saturating_sub(head.len());
            if rem > 0 {
                let _ = writeln!(out, "{root_id:<7} {} (+{rem}{tail})", head.join(", "));
            } else {
                let _ = writeln!(out, "{root_id:<7} {}", head.join(", "));
            }
        } else {
            let _ = writeln!(out, "{line}");
        }
    }

    if !facts.extra_bins.is_empty() {
        let cap = if all { facts.extra_bins.len() } else { 12 };
        let _ = writeln!(
            out,
            "extra   {}",
            join_truncated(&facts.extra_bins, cap, ", ", "")
        );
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
            Some(if u.is_empty() {
                format!("{h} ({r})")
            } else {
                format!("{h} ({r}: {})", u.join(", "))
            })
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
    for (root_id, items) in group_installed_by_root(catalog, facts, view) {
        if !items.is_empty() {
            let _ = writeln!(out, "{root_id:<8} {}", join_truncated(&items, 5, " ", ""));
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
    let mut direct: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (id, tool) in &catalog.tools {
        if let Some(obs) = facts.tools.get(id).filter(|o| o.is_available()) {
            let label = obs
                .version
                .as_deref()
                .map_or_else(|| id.clone(), |v| format!("{id}={v}"));
            direct.entry(tool.group.as_str()).or_default().push(label);
        }
    }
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

    let roots = match filter_group {
        Some(fg) if catalog.groups.contains_key(fg) => vec![fg],
        Some(fg) => {
            let _ = writeln!(out, "Unknown group '{fg}'.");
            return out;
        }
        None => children.get(&None).cloned().unwrap_or_default(),
    };
    for root in roots {
        render_group_node(catalog, &children, &direct, root, 0, &mut out);
    }
    out
}

fn render_group_node(
    catalog: &CompiledCatalog,
    children: &BTreeMap<Option<&str>, Vec<&str>>,
    direct: &BTreeMap<&str, Vec<String>>,
    gid: &str,
    depth: usize,
    out: &mut String,
) {
    let sub = children.get(&Some(gid)).map_or(&[][..], Vec::as_slice);
    let own = direct.get(gid).map_or(&[][..], Vec::as_slice);
    if own.is_empty() && !subtree_has_tools(children, direct, gid) {
        return;
    }
    let indent = "  ".repeat(depth);
    let title = catalog.groups.get(gid).map_or(gid, |g| g.title.as_str());
    if sub.is_empty() {
        let _ = writeln!(out, "{indent}{gid} ({title}): {}", own.join(", "));
    } else {
        let _ = writeln!(out, "{indent}{gid} ({title})");
        if !own.is_empty() {
            let _ = writeln!(out, "{indent}  {}", own.join(", "));
        }
        for child in sub {
            render_group_node(catalog, children, direct, child, depth + 1, out);
        }
    }
}

fn subtree_has_tools(
    children: &BTreeMap<Option<&str>, Vec<&str>>,
    direct: &BTreeMap<&str, Vec<String>>,
    gid: &str,
) -> bool {
    direct.get(gid).is_some_and(|v| !v.is_empty())
        || children
            .get(&Some(gid))
            .is_some_and(|s| s.iter().any(|c| subtree_has_tools(children, direct, c)))
}

fn group_installed_by_root(
    catalog: &CompiledCatalog,
    facts: &HostFacts,
    view: &ResolvedView,
) -> Vec<(String, Vec<String>)> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, tool) in &catalog.tools {
        if facts
            .tools
            .get(id)
            .is_some_and(ToolObservation::is_available)
        {
            let root = catalog.root_group_of(&tool.group).to_owned();
            if view.roots.is_empty() || view.roots.contains(&root) {
                map.entry(root).or_default().push(id.clone());
            }
        }
    }
    let mut pairs: Vec<(String, Vec<String>)> = map.into_iter().collect();
    pairs.sort_by_key(|(id, _)| {
        let pos = view
            .order
            .iter()
            .position(|o| o == id)
            .unwrap_or(usize::MAX);
        (
            pos,
            catalog.groups.get(id).map_or(999, |g| g.rank),
            id.clone(),
        )
    });
    pairs
}

/// Render `routier for <intent>`.
pub fn render_intent(eval: &EvaluatedIntent) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "[{}] {}", eval.id, eval.title);
    let here = if eval.available_here.is_empty() {
        "none".to_owned()
    } else {
        eval.available_here.join(", ")
    };
    let _ = writeln!(out, "here: {here}");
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
            let _ = writeln!(out, "    $ {run}{tag}");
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
        let parts: Vec<String> = results
            .iter()
            .map(|hr| {
                let txt = if hr.online {
                    hr.which
                        .get(raw)
                        .or_else(|| hr.facts.as_ref().and_then(|f| f.tools.get(canon)))
                        .map_or_else(|| "no".to_owned(), |o| o.display_value().to_owned())
                } else if let Some(facts) = &hr.facts {
                    let age = hr.received_at.map_or_else(|| "?".to_owned(), format_age);
                    if let Some(obs) = facts
                        .tools
                        .get(canon)
                        .filter(|o| o.status == ToolStatus::Present)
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
                format!("{}: {txt}", hr.host)
            })
            .collect();
        let _ = writeln!(out, "{label:<22} {}", parts.join(" | "));
    }
    out
}

/// Render `routier hosts`.
pub fn render_hosts(user: &UserConfig, local_host: &str, results: &[HostFetchResult]) -> String {
    let mut out = String::new();
    let local_ver = env!("CARGO_PKG_VERSION");
    for hr in results {
        let mark = if hr.host == local_host { "*" } else { " " };
        let role = user
            .hosts
            .get(hr.host.as_str())
            .and_then(|h| h.role.as_deref())
            .unwrap_or("dev");
        let tags_str = user
            .hosts
            .get(hr.host.as_str())
            .filter(|h| !h.tags.is_empty())
            .map_or_else(String::new, |h| {
                format!(
                    " tags=[{}]",
                    h.tags
                        .iter()
                        .map(routier_core::types::EntityId::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            });
        let Some(f) = &hr.facts else {
            let reason = hr
                .error
                .as_deref()
                .map_or_else(String::new, |e| format!(" ({e})"));
            let _ = writeln!(out, "{mark} {:<18} {role:<22} OFFLINE{reason}", hr.host);
            continue;
        };
        let load = f
            .live
            .load_1m
            .map_or_else(|| "-".to_owned(), |l| format!("{l:.2}"));
        let status = if hr.online {
            match hr.routier_version.as_deref() {
                Some(v) if v != local_ver => format!("up v{v} != local {local_ver}"),
                Some(v) => format!("up v{v}"),
                None => "up".to_owned(),
            }
        } else {
            let age = hr.received_at.map_or_else(|| "?".to_owned(), format_age);
            let reason = hr
                .error
                .as_deref()
                .map_or_else(String::new, |e| format!(": {e}"));
            format!("offline {age}{reason}")
        };
        let probes = visible_probes(user, f);
        let pstr = if probes.is_empty() {
            String::new()
        } else {
            format!(" {}", probes.join(" "))
        };
        let wstr = hr
            .config_warning
            .as_deref()
            .map_or_else(String::new, |w| format!(" [! {w}]"));
        let _ = writeln!(
            out,
            "{mark} {:<18} {role:<22} {}t/{:.1}G free={:.1}G load={load} {:<8}{pstr}{tags_str} gpu={} [{status}]{wstr}",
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
        if report.checks_run == 0 {
            let _ = writeln!(
                out,
                "no doctor checks configured ({}/{total} hosts up; add [doctor.*] rules in config.toml or run `routier has <tool>`)",
                report.online.len()
            );
        } else {
            let _ = writeln!(
                out,
                "ok ({}/{total} hosts up; {} checks passed)",
                report.online.len(),
                report.checks_run
            );
        }
        return out;
    }
    for f in &report.findings {
        let marker = if f.severity == DoctorSeverity::Error {
            "!"
        } else {
            "~"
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
                ResolvedToolProbe::Builtin { id } => {
                    let _ = writeln!(out, "probe:      {id}");
                }
                ResolvedToolProbe::UserCmd { args } => {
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
                let tag = if issue.severity == ValidationSeverity::Error {
                    "error"
                } else {
                    "warn"
                };
                let _ = writeln!(out, "  {tag} [{}]: {}", issue.path, issue.message);
            }
        }
    }
    out
}

pub fn visible_probes(user: &UserConfig, facts: &HostFacts) -> Vec<String> {
    facts
        .probes
        .iter()
        .filter(|(k, v)| {
            !v.is_empty()
                && user
                    .probes
                    .get(k.as_str())
                    .is_none_or(CustomProbeSpec::show_in_summary)
        })
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

pub fn format_gpus(gpus: &[GpuInfo]) -> String {
    if gpus.is_empty() {
        return "none".to_owned();
    }
    gpus.iter()
        .map(|g| match (g.memory_kind, g.total_mib) {
            (GpuMemoryKind::Unified, _) => format!("{} (unified)", g.name),
            (_, Some(mib)) if mib >= 1024 => format!("{} ({:.1}G)", g.name, mib as f64 / 1024.0),
            _ => g.name.clone(),
        })
        .collect::<Vec<_>>()
        .join("+")
}
