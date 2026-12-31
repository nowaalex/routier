use std::collections::BTreeMap;
use std::fmt::Write;

use serde::Serialize;

use routier_core::doctor::DoctorReport;
use routier_core::facts::{GpuInfo, GpuMemoryKind, HostFacts, ToolObservation};
use routier_core::intent::EvaluatedIntent;
use routier_core::merge::{
    CompiledCatalog, ResolvedGroup, ResolvedTool, ResolvedToolProbe, ResolvedView,
};
use routier_core::model::{CustomProbeSpec, DoctorSeverity, HostConfig, RendererKind, UserConfig};
use routier_core::snapshot::HostSnapshot;
use routier_core::validate::PackValidationReport;

use crate::ssh::{configured_host_order, format_age, resolve_local_host_key};

/// JSON payload for `routier why --json <tool>`.
#[derive(Serialize, Debug)]
pub struct WhyJson<'a> {
    pub query: &'a str,
    pub canonical: &'a str,
    pub spec: Option<&'a ResolvedTool>,
    pub observed: Option<&'a ToolObservation>,
}

/// Render the primary summary (`routier`) according to the active view.
pub fn render_summary(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    facts: &HostFacts,
    view: &ResolvedView,
    all: bool,
) -> String {
    match view.renderer {
        RendererKind::Tree => render_tree_view(catalog, facts, None),
        RendererKind::Minimal => render_minimal(catalog, user, facts, view),
        RendererKind::Agent => render_agent(catalog, user, facts, view, all),
    }
}

fn join_truncated(items: &[String], cap: usize, sep: &str, more_suffix: &str) -> String {
    match items.split_at_checked(cap) {
        Some((shown, rest)) if !rest.is_empty() => {
            format!("{}{sep}+{}{more_suffix}", shown.join(sep), rest.len())
        }
        _ => items.join(sep),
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
    let local = resolve_local_host_key(user, &facts.host);
    let hm = user.hosts.get(local.as_str());
    let role = hm.map_or("dev", HostConfig::role);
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

    let (mut core, mut core_plain) = (Vec::new(), Vec::new());
    for (id, tool) in &catalog.tools {
        match facts.tool(id) {
            Some(obs) if tool.core && obs.version.is_some() => core.push(versioned(id, obs)),
            Some(_) if tool.core || catalog.root_group_of(&tool.group) == "core" => {
                core_plain.push(id.as_str());
            }
            _ => {}
        }
    }
    if !core_plain.is_empty() {
        core.push(core_plain.join(", "));
    }
    if !core.is_empty() {
        let _ = writeln!(out, "core:   {}", core.join(" | "));
    }

    let cap = |limit: usize| if all { usize::MAX } else { limit };
    for (root, items) in group_installed_by_root(catalog, facts, view) {
        if root == "core" {
            continue;
        }
        let tail = format!(" -> `routier ls {root}`");
        let line = |cap| format!("{root:<7} {}", join_truncated(&items, cap, ", ", &tail));
        let mut text = line(cap(view.max_tools_per_group));
        if out.len() + text.len() + 180 > cap(view.budget_bytes) {
            text = line(3);
        }
        let _ = writeln!(out, "{text}");
    }

    if !facts.extra_bins.is_empty() {
        let extra = join_truncated(&facts.extra_bins, cap(12), ", ", "");
        let _ = writeln!(out, "extra   {extra}");
    }
    if let Some(h) = hm
        && !h.avoid.is_empty()
    {
        let _ = writeln!(out, "notes:  {}", h.avoid.join("; "));
    }

    let peers: Vec<String> = configured_host_order(user, &local)
        .into_iter()
        .filter(|h| h != &local)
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
    for (root, items) in group_installed_by_root(catalog, facts, view) {
        let _ = writeln!(out, "{root:<8} {}", join_truncated(&items, 5, " ", ""));
    }
    let local = resolve_local_host_key(user, &facts.host);
    if let Some(hm) = user.hosts.get(local.as_str()) {
        for note in &hm.avoid {
            let _ = writeln!(out, "! {note}");
        }
    }
    out
}

/// Render the full multi-level tool hierarchy (`routier ls [group]`).
pub fn render_tree_view(
    catalog: &CompiledCatalog,
    facts: &HostFacts,
    filter_group: Option<&str>,
) -> String {
    let mut tree = Tree::default();
    for (id, tool) in &catalog.tools {
        if let Some(obs) = facts.tool(id) {
            (tree.tools.entry(&tool.group).or_default()).push(versioned(id, obs));
        }
    }
    for g in catalog.groups.values() {
        (tree.children.entry(g.parent.as_deref()).or_default()).push(g);
    }
    for siblings in tree.children.values_mut() {
        siblings.sort_by_key(|g| g.rank);
    }
    let Some(id) = filter_group else {
        return tree.render_children(None, 0);
    };
    let group = catalog.groups.get(id);
    group.map_or_else(|| format!("Unknown group '{id}'.\n"), |g| tree.render(g, 0))
}

#[derive(Default)]
struct Tree<'a> {
    children: BTreeMap<Option<&'a str>, Vec<&'a ResolvedGroup>>,
    tools: BTreeMap<&'a str, Vec<String>>,
}

impl Tree<'_> {
    fn render_children(&self, parent: Option<&str>, depth: usize) -> String {
        let children = self.children.get(&parent).into_iter().flatten();
        children
            .map(|g| self.render(g, depth))
            .collect::<Vec<_>>()
            .concat()
    }

    /// Render `group` and its descendants, or nothing when none of them has an installed tool.
    fn render(&self, group: &ResolvedGroup, depth: usize) -> String {
        let (indent, id, title) = ("  ".repeat(depth), &group.id, &group.title);
        let own = self.tools.get(id.as_str()).map(|t| t.join(", "));
        if !self.children.contains_key(&Some(id)) {
            return own.map_or_else(String::new, |t| format!("{indent}{id} ({title}): {t}\n"));
        }
        let nested = self.render_children(Some(id), depth + 1);
        if own.is_none() && nested.is_empty() {
            return nested;
        }
        let own = own.map_or_else(String::new, |t| format!("{indent}  {t}\n"));
        format!("{indent}{id} ({title})\n{own}{nested}")
    }
}

/// `id=version`, or just `id` when the version is unknown.
fn versioned(id: &str, obs: &ToolObservation) -> String {
    let version = obs.version.as_deref();
    version.map_or_else(|| id.to_owned(), |v| format!("{id}={v}"))
}

fn group_installed_by_root(
    catalog: &CompiledCatalog,
    facts: &HostFacts,
    view: &ResolvedView,
) -> Vec<(String, Vec<String>)> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, tool) in catalog.tools.iter().filter(|(id, _)| facts.has(id)) {
        let root = catalog.root_group_of(&tool.group).to_owned();
        if view.roots.is_empty() || view.roots.contains(&root) {
            map.entry(root).or_default().push(id.clone());
        }
    }
    let mut pairs: Vec<_> = map.into_iter().collect();
    pairs.sort_by_key(|(id, _)| {
        let position = view.order.iter().position(|o| o == id);
        let rank = catalog.groups.get(id).map_or(999, |g| g.rank);
        (position.unwrap_or(usize::MAX), rank)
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
        let tag = source_tag(p.third_party, &p.source);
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
        let tag = source_tag(n.third_party, &n.source);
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

/// Attribution suffix for prose that did not come from a built-in pack or the user.
fn source_tag(third_party: bool, source: &str) -> String {
    if third_party {
        format!(" [{source}]")
    } else {
        String::new()
    }
}

/// Best observation of query `raw` on a host: its ad-hoc check, else the collected facts.
pub fn observed<'a>(h: &'a HostSnapshot, raw: &str, canon: &str) -> Option<&'a ToolObservation> {
    (h.which.get(raw)).or_else(|| h.facts.as_ref()?.tools.get(canon))
}

fn age(h: &HostSnapshot) -> String {
    h.received_at.map_or_else(|| "?".to_owned(), format_age)
}

fn error_suffix(h: &HostSnapshot) -> String {
    let error = h.error.as_deref();
    error.map_or_else(String::new, |e| format!(": {e}"))
}

/// Render `routier has <tools...>`.
pub fn render_has(catalog: &CompiledCatalog, queries: &[String], hosts: &[HostSnapshot]) -> String {
    let mut out = String::new();
    for raw in queries {
        let canon = catalog.resolve_tool_id(raw);
        let label = if canon == raw {
            raw.clone()
        } else {
            format!("{raw}->{canon}")
        };
        let cell = |h: &HostSnapshot| {
            let known = h.online || catalog.tools.contains_key(canon);
            let value = match observed(h, raw, canon) {
                Some(obs) => obs.display_value(),
                None if !h.online && h.facts.is_none() => {
                    return format!("{}: ?(offline)", h.host);
                }
                None if known => "no",
                None => "?(untracked)",
            };
            let cached = if h.online {
                String::new()
            } else {
                format!(" [cached {}]", age(h))
            };
            format!("{}: {value}{cached}", h.host)
        };
        let cells: Vec<String> = hosts.iter().map(cell).collect();
        let _ = writeln!(out, "{label:<22} {}", cells.join(" | "));
    }
    out
}

/// Render `routier hosts`.
pub fn render_hosts(user: &UserConfig, hosts: &[HostSnapshot]) -> String {
    let mut out = String::new();
    let local_ver = env!("CARGO_PKG_VERSION");
    for h in hosts {
        let mark = if h.is_local { "*" } else { " " };
        let error = error_suffix(h);
        let _ = write!(out, "{mark} {:<18} {:<22} ", h.host, h.role());
        let Some(f) = &h.facts else {
            let _ = writeln!(out, "OFFLINE{error}");
            continue;
        };
        let status = match h.routier_version.as_deref() {
            _ if !h.online => format!("offline {}{error}", age(h)),
            Some(v) if v != local_ver => format!("up v{v} != local {local_ver}"),
            Some(v) => format!("up v{v}"),
            None => "up".to_owned(),
        };
        let (threads, mem, free) = (f.hw.threads, f.hw.mem_gib, f.live.free_gib);
        let (load, power) = (format_load(f), f.live.power.display_short());
        let _ = write!(
            out,
            "{threads}t/{mem:.1}G free={free:.1}G load={load} {power:<8}"
        );
        for probe in visible_probes(user, f) {
            let _ = write!(out, " {probe}");
        }
        if !h.config.tags.is_empty() {
            let _ = write!(out, " tags=[{}]", h.config.tags.join(","));
        }
        let _ = write!(out, " gpu={} [{status}]", format_gpus(&f.hw.gpus));
        if let Some(w) = &h.config_warning {
            let _ = write!(out, " [! {w}]");
        }
        out.push('\n');
    }
    out
}

pub fn format_load(f: &HostFacts) -> String {
    let load = f.live.load_1m;
    load.map_or_else(|| "-".to_owned(), |l| format!("{l:.2}"))
}

/// Render `routier doctor`.
pub fn render_doctor(report: &DoctorReport) -> String {
    let (up, checks) = (report.online.len(), report.checks_run);
    let total = up + report.offline.len();
    if report.findings.is_empty() && checks == 0 {
        return format!(
            "no doctor checks configured ({up}/{total} hosts up; add [doctor.*] rules in config.toml or run `routier has <tool>`)\n"
        );
    }
    if report.findings.is_empty() {
        return format!("ok ({up}/{total} hosts up; {checks} checks passed)\n");
    }
    let mut out = String::new();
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
pub fn render_why(why: &WhyJson<'_>) -> String {
    let mut out = String::new();
    let mut row = |label: &str, value: &str| {
        let _ = writeln!(out, "{label:<11} {value}");
    };
    if let Some(tool) = why.spec {
        row("tool:", &format!("{} (group: {})", tool.id, tool.group));
        row("bins:", &tool.bins.join(", "));
        if !tool.aka.is_empty() {
            row("aliases:", &tool.aka.join(", "));
        }
        match &tool.probe {
            Some(ResolvedToolProbe::Builtin { id }) => row("probe:", &id.to_string()),
            Some(ResolvedToolProbe::UserCmd { args }) => {
                row("probe:", &format!("user-cmd ({})", args.join(" ")));
            }
            None => {}
        }
        for rec in &tool.provenance {
            let origin = format!("{} ({:?})", rec.source, rec.trust);
            row("provenance:", &format!("{origin}: {}", rec.action));
        }
    } else {
        row("tool:", &format!("{} (not in active catalog)", why.query));
    }

    let Some(obs) = why.observed else {
        row("observed:", "absent");
        return out;
    };
    row("observed:", &format!("{:?}", obs.status));
    if let Some(v) = &obs.version {
        row("version:", &format!("{v} (via {:?})", obs.version_source));
    }
    if let Some(p) = &obs.path {
        row("path:", p);
    }
    if let Some(p) = obs
        .resolved_path
        .as_ref()
        .filter(|p| obs.path.as_ref() != Some(p))
    {
        row("resolved:", p);
    }
    if obs.is_shim {
        row("shim:", "yes");
    }
    out
}

/// Render `routier pack check`.
pub fn render_pack_validation(reports: &[PackValidationReport]) -> String {
    let mut out = String::new();
    for r in reports {
        let _ = writeln!(out, "{} {}", if r.ok { "ok  " } else { "FAIL" }, r.pack_id);
        for issue in &r.issues {
            let _ = writeln!(out, "  error [{}]: {}", issue.path, issue.message);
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
