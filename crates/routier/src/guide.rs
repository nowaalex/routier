use std::fmt::Write;

use anstyle::{AnsiColor, Effects, Style};

use routier_core::facts::{GpuInfo, GpuMemoryKind, ToolObservation};
use routier_core::merge::CompiledCatalog;
use routier_core::model::UserConfig;
use routier_core::pick::{HostPickCandidate, PickReport, PickRequest, evaluate_pick};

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

/// Render `routier pick` output (styled on TTY, plain text when piped).
pub fn render_pick(report: &PickReport, styled: bool) -> String {
    let bold = style_if(styled, Style::new().effects(Effects::BOLD));
    let green = style_if(styled, Style::new().fg_color(Some(AnsiColor::Green.into())));
    let red = style_if(styled, Style::new().fg_color(Some(AnsiColor::Red.into())));
    let dim = style_if(styled, Style::new().effects(Effects::DIMMED));

    let mut out = String::new();
    let header = report.intent.as_deref().unwrap_or("general");

    if let Some(winner) = &report.winner {
        let local_tag = if winner.is_local { " [local]" } else { "" };
        let _ = writeln!(
            out,
            "{bold}pick [{header}]:{bold:#} {green}{}{green:#} ({}){local_tag}",
            winner.host, winner.role
        );
        let _ = writeln!(out, "  why:    {}", winner.reasons.join(" | "));
        if let Some(hint) = &winner.exec_hint {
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

/// Render the human-readable fleet atlas (`routier guide`):
/// 1. What each machine is for (`unique` / `avoid` / live status / `exec_hint`),
/// 2. Task matrix showing which host fits each intent right now + key tools + caveats.
pub fn render_guide(
    catalog: &CompiledCatalog,
    user: &UserConfig,
    local_host: &str,
    results: &[HostFetchResult],
    allow_offline: bool,
    styled: bool,
) -> String {
    let bold = style_if(styled, Style::new().effects(Effects::BOLD));
    let cyan = style_if(
        styled,
        Style::new()
            .fg_color(Some(AnsiColor::Cyan.into()))
            .effects(Effects::BOLD),
    );
    let green = style_if(styled, Style::new().fg_color(Some(AnsiColor::Green.into())));
    let yellow = style_if(
        styled,
        Style::new().fg_color(Some(AnsiColor::Yellow.into())),
    );
    let red = style_if(styled, Style::new().fg_color(Some(AnsiColor::Red.into())));
    let dim = style_if(styled, Style::new().effects(Effects::DIMMED));

    let mut out = String::new();
    let _ = writeln!(out, "{cyan}== Fleet Hosts =={cyan:#}");

    for hr in results {
        let hc = user.hosts.get(hr.host.as_str());
        let role = hc.and_then(|h| h.role.as_deref()).unwrap_or("dev");
        let mark = if hr.host == local_host { "*" } else { " " };
        let status_badge = if hr.online {
            format!("{green}up{green:#}")
        } else if let Some(ts) = hr.received_at {
            format!("{yellow}offline ({}){yellow:#}", format_age(ts))
        } else {
            format!("{red}OFFLINE{red:#}")
        };

        let _ = writeln!(
            out,
            "{mark} {bold}{}{bold:#} — {role} [{status_badge}]",
            hr.host
        );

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
                format_gpus_short(&f.hw.gpus),
            );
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
            if !probe_bits.is_empty() {
                let _ = writeln!(out, "    probes:  {}", probe_bits.join(" | "));
            }
        }

        if let Some(h) = hc {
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
    let _ = writeln!(out, "\n{cyan}== Tasks & Recommended Hosts =={cyan:#}");

    for (intent_id, intent) in &catalog.intents {
        let rule = user.pick.get(intent_id.as_str());
        let req = PickRequest {
            intent: Some(intent_id.clone()),
            allow_offline,
            ..PickRequest::default()
        };
        let report = evaluate_pick(catalog, rule, &req, &candidates);
        let best = report
            .winner
            .as_ref()
            .map_or_else(|| "none".to_owned(), |w| w.host.clone());

        // List up to 5 installed tools for this intent on the winning host (or local)
        let ref_facts = report
            .winner
            .as_ref()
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
        if let Some(first_note) = intent.notes.values().next() {
            let _ = writeln!(out, "             {yellow}! {}{yellow:#}", first_note.text);
        }
    }

    let _ = writeln!(
        out,
        "\n{dim}Tip: run `routier for <intent>` for exact commands, or `routier pick <intent> --need <tool>` for live host routing.{dim:#}"
    );
    out
}

fn style_if(enabled: bool, s: Style) -> Style {
    if enabled { s } else { Style::new() }
}

fn format_gpus_short(gpus: &[GpuInfo]) -> String {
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
