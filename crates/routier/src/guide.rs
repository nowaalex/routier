use std::fmt::Write;

use anstyle::{AnsiColor, Effects, Style};
use indexmap::IndexMap;

use routier_core::facts::ToolObservation;
use routier_core::merge::CompiledCatalog;
use routier_core::model::UserConfig;
use routier_core::pick::{HostPickCandidate, PickReport, PickRequest, evaluate_pick};

use crate::render::{format_gpus, visible_probes};
use crate::ssh::{HostFetchResult, format_age};

/// Build `HostPickCandidate` snapshots from fetched fleet results and user config.
pub fn build_pick_candidates(
    user: &UserConfig,
    local_host: &str,
    results: &[HostFetchResult],
) -> Vec<HostPickCandidate> {
    results
        .iter()
        .map(|hr| HostPickCandidate {
            is_local: hr.host == local_host,
            online: hr.online,
            facts: hr.facts.clone(),
            config: user
                .hosts
                .get(hr.host.as_str())
                .cloned()
                .unwrap_or_default(),
            host: hr.host.clone(),
        })
        .collect()
}

/// Evaluate every catalog intent against the live fleet candidate pool.
pub fn build_guide_tasks(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    candidates: &[HostPickCandidate],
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
            (id.clone(), evaluate_pick(catalog, rule, &req, candidates))
        })
        .collect()
}

fn fg(styled: bool, c: AnsiColor) -> Style {
    if styled {
        Style::new().fg_color(Some(c.into()))
    } else {
        Style::new()
    }
}

fn eff(styled: bool, e: Effects) -> Style {
    if styled {
        Style::new().effects(e)
    } else {
        Style::new()
    }
}

/// Render `routier pick` output (styled on TTY, plain text when piped).
pub fn render_pick(report: &PickReport, styled: bool) -> String {
    let (bold, green, red, dim) = (
        eff(styled, Effects::BOLD),
        fg(styled, AnsiColor::Green),
        fg(styled, AnsiColor::Red),
        eff(styled, Effects::DIMMED),
    );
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
        let _ = writeln!(
            out,
            "  {dim}skip:   {} — {}{dim:#}",
            rej.host,
            rej.reasons.join("; ")
        );
    }
    out
}

/// Render the human-readable fleet atlas (`routier guide`).
pub fn render_guide(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    local_host: &str,
    results: &[HostFetchResult],
    allow_offline: bool,
    styled: bool,
) -> String {
    let (bold, dim) = (eff(styled, Effects::BOLD), eff(styled, Effects::DIMMED));
    let cyan = if styled {
        fg(true, AnsiColor::Cyan).bold()
    } else {
        Style::new()
    };
    let (green, yellow, red) = (
        fg(styled, AnsiColor::Green),
        fg(styled, AnsiColor::Yellow),
        fg(styled, AnsiColor::Red),
    );

    let mut out = String::new();
    let _ = writeln!(out, "{cyan}== Fleet Hosts =={cyan:#}");

    for hr in results {
        let hc = user.hosts.get(hr.host.as_str());
        let role = hc.and_then(|h| h.role.as_deref()).unwrap_or("dev");
        let mark = if hr.host == local_host { "*" } else { " " };
        let badge = if hr.online {
            let ver = hr
                .routier_version
                .as_deref()
                .map_or_else(String::new, |v| format!(" v{v}"));
            format!("{green}up{ver}{green:#}")
        } else if let Some(ts) = hr.received_at {
            format!("{yellow}offline ({}){yellow:#}", format_age(ts))
        } else {
            let err = hr
                .error
                .as_deref()
                .map_or_else(String::new, |e| format!(": {e}"));
            format!("{red}OFFLINE{err}{red:#}")
        };
        let _ = writeln!(out, "{mark} {bold}{}{bold:#} — {role} [{badge}]", hr.host);

        if let Some(f) = &hr.facts {
            let load = f
                .live
                .load_1m
                .map_or_else(|| "-".to_owned(), |l| format!("{l:.2}"));
            let _ = writeln!(
                out,
                "    hw:      {}t {} | {:.1}G ({:.1}G free) | load {load} | {} | gpu={}",
                f.hw.threads,
                f.hw.cpu,
                f.hw.mem_gib,
                f.live.free_gib,
                f.live.power.display_short(),
                format_gpus(&f.hw.gpus),
            );
            let probes = visible_probes(user, f);
            if !probes.is_empty() {
                let _ = writeln!(out, "    probes:  {}", probes.join(" | "));
            }
        }
        if let Some(h) = hc {
            if !h.tags.is_empty() {
                let ts: Vec<&str> = h
                    .tags
                    .iter()
                    .map(routier_core::types::EntityId::as_str)
                    .collect();
                let _ = writeln!(out, "    tags:    {}", ts.join(", "));
            }
            if !h.unique.is_empty() {
                let _ = writeln!(out, "    use for: {}", h.unique.join(" · "));
            }
            if !h.avoid.is_empty() {
                let _ = writeln!(out, "    {yellow}avoid:{yellow:#}   {}", h.avoid.join("; "));
            }
            if let Some(hint) = &h.exec_hint {
                let _ = writeln!(
                    out,
                    "    {dim}run via: {}{dim:#}",
                    hint.replace("{host}", &hr.host)
                );
            }
        }
    }

    let candidates = build_pick_candidates(user, local_host, results);
    let tasks = build_guide_tasks(catalog, user, &candidates, allow_offline);
    let _ = writeln!(out, "\n{cyan}== Tasks & Recommended Hosts =={cyan:#}");

    for (intent_id, intent) in &catalog.intents {
        let report = tasks.get(intent_id);
        let best = report
            .and_then(|r| r.winner.as_ref())
            .map_or("none", |w| w.host.as_str());
        let ref_facts = report
            .and_then(|r| r.winner.as_ref())
            .and_then(|w| results.iter().find(|r| r.host == w.host))
            .or_else(|| results.iter().find(|r| r.host == local_host))
            .and_then(|r| r.facts.as_ref());
        let tools_preview: Vec<&str> = intent
            .picks
            .keys()
            .filter(|tid| {
                ref_facts.is_some_and(|f| {
                    f.tools
                        .get(tid.as_str())
                        .is_some_and(ToolObservation::is_available)
                })
            })
            .take(5)
            .map(String::as_str)
            .collect();
        let _ = writeln!(
            out,
            "  {bold}{intent_id:<10}{bold:#} -> {green}{best:<18}{green:#} {}",
            intent.title
        );
        if !tools_preview.is_empty() {
            let _ = writeln!(
                out,
                "             {dim}tools: {}{dim:#}",
                tools_preview.join(", ")
            );
        }
        if let Some(note) = intent.notes.values().next() {
            let _ = writeln!(out, "             {yellow}! {}{yellow:#}", note.text);
        }
    }
    let _ = writeln!(
        out,
        "\n{dim}Tip: run `routier for <intent>` for exact commands, or `routier pick <intent> --need <tool>` for live host routing.{dim:#}"
    );
    out
}
