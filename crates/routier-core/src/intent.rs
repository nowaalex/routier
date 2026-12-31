use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::facts::{HostFacts, RepoContext, matches_when};
use crate::merge::{CompiledCatalog, ResolvedIntent, ResolvedNote};

/// Resolved intent view evaluated against a specific host's facts and repo context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluatedIntent {
    pub id: String,
    pub title: String,
    pub available_here: Vec<String>,
    pub picks: Vec<EvaluatedPick>,
    pub notes: Vec<ResolvedNote>,
    /// Picks defined in the intent that are NOT installed locally (optional peer hints).
    pub missing_with_peers: Vec<MissingPickHint>,
}

/// Installed pick ready to show to an agent or user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluatedPick {
    pub tool_id: String,
    pub bin_name: String,
    pub version: Option<String>,
    pub reason: String,
    pub run: Vec<String>,
    pub source: String,
    pub third_party: bool,
}

/// Hint for a tool missing locally that exists on another fleet host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingPickHint {
    pub tool_id: String,
    pub peers: Vec<String>,
}

/// Resolve an intent query by exact intent ID, intent alias, exact tool ID/alias,
/// or whole-word token match (never substring guessing like `car**go**` -> `go`).
pub fn resolve_intent<'a>(
    catalog: &'a CompiledCatalog,
    query: &str,
) -> Result<&'a ResolvedIntent, CoreError> {
    let q = query.trim().to_ascii_lowercase();
    if let Some(intent) = catalog.intents.get(&q) {
        return Ok(intent);
    }
    let canon = catalog.resolve_tool_id(&q);
    if let Some(intent) = catalog
        .intents
        .values()
        .find(|i| i.aka.iter().any(|a| a.eq_ignore_ascii_case(&q)))
        .or_else(|| {
            catalog
                .intents
                .values()
                .find(|i| i.picks.contains_key(canon))
        })
    {
        return Ok(intent);
    }

    let tokens: Vec<&str> = query_words(&q)
        .filter(|t| t.len() >= 2)
        .map(normalize_word)
        .collect();
    let (mut best, mut tied) = (None::<(&ResolvedIntent, usize)>, false);
    for intent in catalog.intents.values() {
        let score: usize = tokens
            .iter()
            .map(|tok| {
                if intent.id.eq_ignore_ascii_case(tok)
                    || intent.aka.iter().any(|a| a.eq_ignore_ascii_case(tok))
                {
                    4
                } else {
                    usize::from(intent.picks.contains_key(catalog.resolve_tool_id(tok)))
                }
            })
            .sum();
        if score == 0 {
            continue;
        }
        match best {
            Some((_, bs)) if score > bs => {
                best = Some((intent, score));
                tied = false;
            }
            Some((_, bs)) if score == bs => tied = true,
            None => best = Some((intent, score)),
            _ => {}
        }
    }
    if let Some((intent, score)) = best
        && (score >= 4 || !tied)
    {
        return Ok(intent);
    }

    let mut names: Vec<&str> = catalog.intents.keys().map(String::as_str).collect();
    names.sort_unstable();
    Err(CoreError::UnknownIntent {
        query: query.to_owned(),
        available: names.join(", "),
    })
}

/// Split a query into identifier-like tokens (ignoring punctuation and whitespace).
pub fn query_words(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
}

fn normalize_word(w: &str) -> &str {
    match w {
        "tests" | "testing" => "test",
        "builds" | "building" | "compile" | "compiling" => "build",
        "profiling" | "profiler" | "profilers" | "hotspot" | "hotspots" => "profile",
        "benchmark" | "benchmarks" | "benchmarking" => "bench",
        "debugging" | "debugger" | "debuggers" => "debug",
        "searching" | "grep" => "search",
        "gui" | "screenshot" | "screenshots" | "browser" => "desktop",
        "hosts" | "ssh" | "fleet" => "remote",
        other => other,
    }
}

/// Evaluate a resolved intent against local host facts, repo context, and
/// optional cached peer observations.
pub fn evaluate_intent(
    intent: &ResolvedIntent,
    local: &HostFacts,
    repo: &RepoContext,
    peers: &BTreeMap<String, HostFacts>,
) -> EvaluatedIntent {
    let (mut available_here, mut picks, mut missing_with_peers) =
        (Vec::new(), Vec::new(), Vec::new());

    for pick in intent.picks.values() {
        if pick
            .when
            .as_ref()
            .is_some_and(|w| !matches_when(w, local, repo))
        {
            continue;
        }
        if let Some(obs) = local.tool(&pick.tool_id) {
            let bin_name = obs.bin_name.clone().unwrap_or_else(|| pick.tool_id.clone());
            available_here.push(pick.tool_id.clone());
            picks.push(EvaluatedPick {
                tool_id: pick.tool_id.clone(),
                run: pick
                    .run
                    .iter()
                    .map(|r| r.replace("{bin}", &bin_name))
                    .collect(),
                bin_name,
                version: obs.version.clone(),
                reason: pick.reason.clone(),
                source: pick.source.clone(),
                third_party: pick.third_party,
            });
        } else {
            let peer_hosts: Vec<String> = peers
                .iter()
                .filter(|(h, pf)| *h != &local.host && pf.has(&pick.tool_id))
                .map(|(h, _)| h.clone())
                .collect();
            if !peer_hosts.is_empty() {
                missing_with_peers.push(MissingPickHint {
                    tool_id: pick.tool_id.clone(),
                    peers: peer_hosts,
                });
            }
        }
    }

    EvaluatedIntent {
        id: intent.id.clone(),
        title: intent.title.clone(),
        available_here,
        picks,
        notes: intent.notes.values().cloned().collect(),
        missing_with_peers,
    }
}
