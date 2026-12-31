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
        if !styled {
            return Self {
                bold: Style::new(),
                dim: Style::new(),
                cyan: Style::new(),
                green: Style::new(),
                yellow: Style::new(),
                red: Style::new(),
            };
        }
        Self {
            bold: Style::new().bold(),
            dim: Style::new().dimmed(),
            cyan: AnsiColor::Cyan.on_default().bold(),
            green: AnsiColor::Green.on_default(),
            yellow: AnsiColor::Yellow.on_default(),
            red: AnsiColor::Red.on_default(),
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
    let p = Palette::new(styled);
    let mut out = String::new();
    let header = report.intent.as_deref().unwrap_or("general");

    if let Some(w) = &report.winner {
        let local = if w.is_local { " [local]" } else { "" };
        let _ = writeln!(
            out,
            "{}pick [{header}]:{:#} {}{}{:#} ({}){local}",
            p.bold, p.bold, p.green, w.host, p.green, w.role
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
            let _ = writeln!(out, "  {}other:  {}{:#}", p.dim, alts.join(" | "), p.dim);
        }
    } else {
        let _ = writeln!(
            out,
            "{}pick [{header}]: no eligible host matched all constraints{:#}",
            p.red, p.red
        );
    }
    for rej in &report.rejected {
        let _ = writeln!(
            out,
            "  {}skip:   {} — {}{:#}",
            p.dim,
            rej.host,
            rej.reasons.join("; "),
            p.dim
        );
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
    let p = Palette::new(styled);
    let mut out = String::new();
    let _ = writeln!(out, "{}== Fleet Hosts =={:#}", p.cyan, p.cyan);

    for h in hosts {
        let mark = if h.is_local { "*" } else { " " };
        let badge = match (h.online, &h.routier_version, h.received_at) {
            (true, Some(v), _) => format!("{}up v{v}{:#}", p.green, p.green),
            (true, None, _) => format!("{}up{:#}", p.green, p.green),
            (false, _, Some(ts)) => {
                format!("{}offline ({}){:#}", p.yellow, format_age(ts), p.yellow)
            }
            (false, _, None) => {
                let error = h.error.as_deref().unwrap_or("no cached facts");
                format!("{}OFFLINE: {error}{:#}", p.red, p.red)
            }
        };
        let _ = writeln!(
            out,
            "{mark} {}{}{:#} — {} [{badge}]",
            p.bold,
            h.host,
            p.bold,
            h.role()
        );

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
            let _ = writeln!(
                out,
                "    {}avoid:{:#}   {}",
                p.yellow,
                p.yellow,
                hc.avoid.join("; ")
            );
        }
        if let Some(hint) = &hc.exec_hint {
            let hint = hint.replace("{host}", &h.host);
            let _ = writeln!(out, "    {}run via: {hint}{:#}", p.dim, p.dim);
        }
    }

    let _ = writeln!(
        out,
        "\n{}== Tasks & Recommended Hosts =={:#}",
        p.cyan, p.cyan
    );
    for (intent_id, intent) in &catalog.intents {
        let winner = tasks.get(intent_id).and_then(|r| r.winner.as_ref());
        let (best, best_style) = winner.map_or(("none", p.dim), |w| (w.host.as_str(), p.green));
        let _ = writeln!(
            out,
            "  {}{intent_id:<10}{:#} -> {}{best:<18}{:#} {}",
            p.bold, p.bold, best_style, best_style, intent.title
        );
        let shown = winner
            .and_then(|w| hosts.iter().find(|h| h.host == w.host))
            .or_else(|| hosts.iter().find(|h| h.is_local));
        if let Some(facts) = shown.and_then(|h| h.facts.as_ref()) {
            let installed = intent.picks.keys().filter(|id| facts.has(id));
            let tools: Vec<&str> = installed.take(5).map(String::as_str).collect();
            if !tools.is_empty() {
                let _ = writeln!(
                    out,
                    "             {}tools: {}{:#}",
                    p.dim,
                    tools.join(", "),
                    p.dim
                );
            }
        }
        if let Some(note) = intent.notes.values().next() {
            let _ = writeln!(
                out,
                "             {}! {}{:#}",
                p.yellow, note.text, p.yellow
            );
        }
    }
    let _ = writeln!(
        out,
        "\n{}Tip: run `routier for <intent>` for exact commands, or `routier pick <intent> --need <tool>` for live host routing.{:#}",
        p.dim, p.dim
    );
    out
}
