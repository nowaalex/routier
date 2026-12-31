use std::fmt::Write;

use anstyle::{AnsiColor, Style};
use indexmap::IndexMap;

use routier_core::merge::CompiledCatalog;
use routier_core::model::UserConfig;
use routier_core::pick::{PickReport, PickRequest, evaluate_pick};
use routier_core::snapshot::HostSnapshot;

use crate::render::{format_gpus, format_load, visible_probes};
use crate::ssh::format_age;

struct Palette {
    bold: Style,
    dim: Style,
    cyan: Style,
    green: Style,
    yellow: Style,
    red: Style,
}

impl Palette {
    fn new(styled: bool) -> Self {
        let on = |style: Style| if styled { style } else { Style::new() };
        Self {
            bold: on(Style::new().bold()),
            dim: on(Style::new().dimmed()),
            cyan: on(AnsiColor::Cyan.on_default().bold()),
            green: on(AnsiColor::Green.on_default()),
            yellow: on(AnsiColor::Yellow.on_default()),
            red: on(AnsiColor::Red.on_default()),
        }
    }
}

/// Evaluate every catalog intent against the live fleet candidate pool.
pub fn build_guide_tasks(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    hosts: &[HostSnapshot],
    allow_offline: bool,
) -> IndexMap<String, PickReport> {
    catalog
        .intents
        .iter()
        .map(|(id, intent)| {
            let rule = user.pick.get(id.as_str());
            let req = PickRequest {
                intent: Some(id.clone()),
                require_any_tools: if rule.is_some_and(|r| !r.require_tools.is_empty()) {
                    Vec::new()
                } else {
                    intent.picks.keys().cloned().collect()
                },
                allow_offline,
                ..PickRequest::default()
            };
            (id.clone(), evaluate_pick(catalog, rule, &req, hosts))
        })
        .collect()
}

/// Render `routier pick` output.
pub fn render_pick(report: &PickReport, styled: bool) -> String {
    let Palette {
        bold,
        dim,
        green,
        red,
        ..
    } = Palette::new(styled);
    let mut out = String::new();
    let header = report.intent.as_deref().unwrap_or("general");

    if let Some(w) = &report.winner {
        let local = if w.is_local { " [local]" } else { "" };
        let _ = writeln!(
            out,
            "{bold}pick [{header}]:{bold:#} {green}{}{green:#} ({}){local}",
            w.host, w.role
        );
        let _ = writeln!(out, "  why:    {}", w.reasons.join(" | "));
        if let Some(hint) = &w.exec_hint {
            let _ = writeln!(out, "  run:    {hint}");
        }
        if report.candidates.len() > 1 {
            let alts: Vec<String> = report.candidates[1..]
                .iter()
                .map(|c| format!("{} ({})", c.host, c.reasons.join(", ")))
                .collect();
            let _ = writeln!(out, "  {dim}other:  {}{dim:#}", alts.join(" | "));
        }
    } else {
        let _ = writeln!(
            out,
            "{red}pick [{header}]: no eligible host matched all constraints{red:#}"
        );
    }
    for rej in &report.rejected {
        let (host, why) = (&rej.host, rej.reasons.join("; "));
        let _ = writeln!(out, "  {dim}skip:   {host} — {why}{dim:#}");
    }
    out
}

/// Render the human-readable fleet atlas (`routier guide`).
pub fn render_guide(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    hosts: &[HostSnapshot],
    tasks: &IndexMap<String, PickReport>,
    styled: bool,
) -> String {
    let Palette {
        bold,
        dim,
        cyan,
        green,
        yellow,
        red,
    } = Palette::new(styled);
    let mut out = String::new();
    let _ = writeln!(out, "{cyan}== Fleet Hosts =={cyan:#}");

    for h in hosts {
        let mark = if h.is_local { "*" } else { " " };
        let badge = match (h.online, &h.routier_version, h.received_at) {
            (true, Some(v), _) => format!("{green}up v{v}{green:#}"),
            (true, None, _) => format!("{green}up{green:#}"),
            (false, _, Some(ts)) => format!("{yellow}offline ({}){yellow:#}", format_age(ts)),
            (false, _, None) => {
                let error = h.error.as_deref().unwrap_or("no cached facts");
                format!("{red}OFFLINE: {error}{red:#}")
            }
        };
        let (host, role) = (&h.host, h.role());
        let _ = writeln!(out, "{mark} {bold}{host}{bold:#} — {role} [{badge}]");

        if let Some(f) = &h.facts {
            let (hw, live) = (&f.hw, &f.live);
            let _ = writeln!(
                out,
                "    hw:      {}t {} | {:.1}G ({:.1}G free) | load {} | {} | gpu={}",
                hw.threads,
                hw.cpu,
                hw.mem_gib,
                live.free_gib,
                format_load(f),
                live.power.display_short(),
                format_gpus(&hw.gpus),
            );
            let probes = visible_probes(user, f);
            if !probes.is_empty() {
                let _ = writeln!(out, "    probes:  {}", probes.join(" | "));
            }
        }
        let hc = &h.config;
        if !hc.tags.is_empty() {
            let _ = writeln!(out, "    tags:    {}", hc.tags.join(", "));
        }
        if !hc.unique.is_empty() {
            let _ = writeln!(out, "    use for: {}", hc.unique.join(" · "));
        }
        if !hc.avoid.is_empty() {
            let avoid = hc.avoid.join("; ");
            let _ = writeln!(out, "    {yellow}avoid:{yellow:#}   {avoid}");
        }
        if let Some(hint) = &hc.exec_hint {
            let hint = hint.replace("{host}", &h.host);
            let _ = writeln!(out, "    {dim}run via: {hint}{dim:#}");
        }
    }

    let _ = writeln!(out, "\n{cyan}== Tasks & Recommended Hosts =={cyan:#}");
    for (intent_id, intent) in &catalog.intents {
        let winner = tasks.get(intent_id).and_then(|r| r.winner.as_ref());
        let (best, best_style) = winner.map_or(("none", dim), |w| (w.host.as_str(), green));
        let _ = writeln!(
            out,
            "  {bold}{intent_id:<10}{bold:#} -> {best_style}{best:<18}{best_style:#} {}",
            intent.title
        );
        let shown = winner
            .and_then(|w| hosts.iter().find(|h| h.host == w.host))
            .or_else(|| hosts.iter().find(|h| h.is_local));
        if let Some(facts) = shown.and_then(|h| h.facts.as_ref()) {
            let installed = intent.picks.keys().filter(|id| facts.has(id));
            let tools: Vec<&str> = installed.take(5).map(String::as_str).collect();
            if !tools.is_empty() {
                let tools = tools.join(", ");
                let _ = writeln!(out, "             {dim}tools: {tools}{dim:#}");
            }
        }
        if let Some(note) = intent.notes.values().next() {
            let text = &note.text;
            let _ = writeln!(out, "             {yellow}! {text}{yellow:#}");
        }
    }
    let _ = writeln!(
        out,
        "\n{dim}Tip: run `routier for <intent>` for exact commands, or `routier pick <intent> --need <tool>` for live host routing.{dim:#}"
    );
    out
}
