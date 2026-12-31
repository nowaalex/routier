use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use indexmap::IndexMap;
use serde::Serialize;

use routier_core::doctor::{HostDoctorSnapshot, evaluate_doctor};
use routier_core::facts::{GpuInfo, HostFacts, ToolObservation};
use routier_core::intent::{evaluate_intent, resolve_intent};
use routier_core::merge::ResolvedTool;
use routier_core::model::{DoctorAssert, GpuFilter, HostConfig, PackFile, PickSortKey};
use routier_core::pick::{PickReport, PickRequest, evaluate_pick};
use routier_core::types::{EntityId, SCHEMA_VERSION};
use routier_core::validate::{LeakScanContext, validate_pack};
use routier_core::wire::{
    MAX_RPC_REQUEST_BYTES, PROTOCOL_VERSION, RpcOp, RpcRequest, RpcResponse, RpcToolSpec,
    encode_response,
};

use crate::bootstrap::{BootstrapOptions, run_bootstrap, run_bootstrap_all};
use crate::builtins::all_builtin_packs;
use crate::config::{LoadedEnv, find_repo_root, load_environment, load_environment_lenient};
use crate::guide::{build_guide_tasks, build_pick_candidates, render_guide, render_pick};
use crate::probe::{ProbeOptions, check_specific_tools, collect_local_facts, hash_env_value};
use crate::render::{
    render_doctor, render_has, render_hosts, render_intent, render_pack_validation, render_summary,
    render_tree_view, render_why,
};
use crate::setup::{run_config, run_setup};
use crate::skill::{generate_skill_md, install_skill, print_skill_check};
use crate::ssh::{
    FetchOptions, HostFetchResult, fetch_fleet, load_cached_peers, resolve_local_host_key,
};
use crate::trust::TrustStore;

type CliRes<T = i32> = Result<T, Box<dyn Error>>;

/// Live hardware, toolchain, and multi-host capability registry for coding agents.
#[derive(Debug, Parser)]
#[command(name = "routier", version, about)]
pub struct Cli {
    /// Emit compact JSON output
    #[arg(long, global = true)]
    pub json: bool,
    /// Bypass version/GPU/probe caches and probe fresh
    #[arg(long, global = true, hide_short_help = true)]
    pub fresh: bool,
    /// Never open SSH connections; use local cache only
    #[arg(long, global = true, hide_short_help = true)]
    pub offline: bool,
    /// Render view name (`agent`, `tree`, `minimal`)
    #[arg(long)]
    pub view: Option<String>,
    /// Show all tools without collapsing under byte budget
    #[arg(long)]
    pub all: bool,
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Show hierarchical tool tree (optionally filtered to one group)
    #[command(alias = "list")]
    Ls {
        group: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Recommended tools, commands, and caveats (`build|test|rust|web|python|go|search|profile|bench|debug|desktop|remote`)
    For {
        #[arg(num_args = 0..)]
        intent: Vec<String>,
    },
    /// Human-readable fleet atlas: host roles, caveats, and task matrix
    Guide {
        #[arg(long)]
        full: bool,
    },
    /// Pick best host for a tool or task (e.g. `pick docker`, `pick --gpu discrete`, `pick --need cargo`)
    Pick {
        #[arg(num_args = 0..)]
        intent: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        need: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        tag: Vec<String>,
        #[arg(long)]
        gpu: Option<String>,
        #[arg(long)]
        ac: bool,
        #[arg(long)]
        min_threads: Option<usize>,
        #[arg(long)]
        prefer: Option<String>,
    },
    /// Check live availability and versions of tools across hosts
    Has {
        #[arg(required = true)]
        tools: Vec<String>,
    },
    /// Live status, versions, hardware, and errors of configured hosts
    #[command(visible_alias = "fleet", alias = "host")]
    Hosts {
        #[arg(long)]
        full: bool,
    },
    /// Evaluate cross-host drift and environment checks
    Doctor,
    /// Explain tool provenance, aliases, and detection path
    Why { tool: String },
    /// Manage and validate shareable tool packs
    Pack {
        #[command(subcommand)]
        action: PackCmd,
    },
    /// Trust or revoke a repo-local `.routier.toml` by SHA-256
    Trust {
        path: Option<PathBuf>,
        #[arg(long)]
        revoke: bool,
        #[arg(long)]
        list: bool,
    },
    /// Generate, check, or install `SKILL.md` for coding agents
    #[command(alias = "skills")]
    Skill {
        #[command(subcommand)]
        action: SkillCmd,
    },
    /// First-run onboarding: create config, discover peers, and install/check skills
    #[command(alias = "init")]
    Setup {
        #[arg(long)]
        discover: bool,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        check: bool,
    },
    /// Install or upgrade `routier` on SSH peer(s) and register them in config
    #[command(visible_alias = "upgrade")]
    Bootstrap {
        host: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        ssh: Option<String>,
        #[arg(long)]
        bin: Option<String>,
        #[arg(long)]
        copy_config: bool,
        #[arg(long)]
        force: bool,
    },
    /// Show config cheat sheet (`example`), validate (`check`), or print `path`
    Config {
        #[command(subcommand)]
        action: Option<ConfigCmd>,
    },
    /// Generate shell completions
    Completions { shell: Shell },
    /// Print or write JSON Schemas (`config`, `pack`, `repo`, `rpc-request`, `rpc-response`)
    #[cfg(feature = "schema")]
    Schema {
        target: Option<String>,
        #[arg(long)]
        write_dir: Option<PathBuf>,
    },
    #[command(name = "_rpc", hide = true)]
    Rpc,
}

#[derive(Debug, Subcommand)]
pub enum PackCmd {
    List,
    #[command(alias = "validate")]
    Check {
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SkillCmd {
    Print,
    Check {
        #[arg(long, default_value = "auto")]
        agent: String,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    Install {
        #[arg(long, default_value = "auto")]
        agent: String,
        #[arg(long)]
        dir: Option<PathBuf>,
        #[arg(long)]
        check: bool,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    Example,
    Check,
    Path,
}

#[derive(Serialize)]
struct SummaryJson<'a> {
    schema: u32,
    host: &'a str,
    meta: Option<&'a HostConfig>,
    facts: &'a HostFacts,
    warnings: &'a [String],
}

#[derive(Serialize)]
struct HostLiveJson<'a> {
    threads: usize,
    mem_gib: f64,
    free_gib: f64,
    load_1m: Option<f64>,
    power: String,
    gpus: &'a [GpuInfo],
    probes: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
struct HostSummaryJson<'a> {
    host: &'a str,
    online: bool,
    routier_version: Option<&'a str>,
    role: &'a str,
    tags: &'a [EntityId],
    received_at: Option<u64>,
    live: Option<HostLiveJson<'a>>,
    error: Option<&'a str>,
    config_warning: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    facts: Option<&'a HostFacts>,
}

#[derive(Serialize)]
struct GuideJson<'a> {
    hosts: Vec<HostSummaryJson<'a>>,
    tasks: IndexMap<String, PickReport>,
}

#[derive(Serialize)]
struct WhyJson<'a> {
    query: &'a str,
    canonical: &'a str,
    spec: Option<&'a ResolvedTool>,
    observed: Option<&'a ToolObservation>,
}

/// Entrypoint returning POSIX exit code: `0` ok, `1` findings, `2` error.
pub fn run() -> i32 {
    match execute(Cli::parse()) {
        Ok(code) => code,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            2
        }
    }
}

fn execute(mut cli: Cli) -> CliRes {
    let cwd = std::env::current_dir()?;
    let repo_root = find_repo_root(&cwd);
    let rr = repo_root.as_deref();

    let cmd = match cli.command.take() {
        Some(Commands::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "routier", &mut io::stdout());
            return Ok(0);
        }
        #[cfg(feature = "schema")]
        Some(Commands::Schema { target, write_dir }) => {
            return cmd_schema(target.as_deref(), write_dir.as_deref());
        }
        Some(Commands::Setup {
            discover,
            force,
            check,
        }) => return run_setup(&cwd, discover, force, check),
        Some(Commands::Config { action }) => {
            let mode = match action.unwrap_or(ConfigCmd::Example) {
                ConfigCmd::Example => "example",
                ConfigCmd::Check => "check",
                ConfigCmd::Path => "path",
            };
            return run_config(&cwd, mode);
        }
        Some(Commands::Rpc) => return cmd_rpc(&cwd, rr),
        other => other,
    };

    let env = load_environment(&cwd)?;
    if let Some(n) = &env.untrusted_repo_notice {
        let _ = writeln!(io::stderr(), "note: {n}");
    }
    for w in &env.catalog.warnings {
        let _ = writeln!(io::stderr(), "warning: {w}");
    }
    let styled = !cli.json && io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();

    match cmd {
        Some(Commands::Pack { action }) => cmd_pack(&env, action, cli.json),
        Some(Commands::Trust { path, revoke, list }) => cmd_trust(
            &env.paths.trust_file,
            rr.unwrap_or(&cwd),
            path,
            revoke,
            list,
        ),
        Some(Commands::Bootstrap {
            host,
            all,
            ssh,
            bin,
            copy_config,
            force,
        }) => {
            let opts = BootstrapOptions {
                ssh_override: ssh,
                bin_override: bin,
                copy_config,
                force,
            };
            if all {
                Ok(run_bootstrap_all(&opts, &env.user, &env.paths)?)
            } else if let Some(h) = host {
                Ok(run_bootstrap(&h, &opts, &env.user, &env.paths)?)
            } else {
                Err("specify `<host>` or `--all`".into())
            }
        }
        Some(Commands::Skill { action }) => cmd_skill(&env, action),
        Some(Commands::For { intent }) => {
            let joined = intent.join(" ");
            let q = (!joined.trim().is_empty()).then_some(joined.as_str());
            cmd_for(&env, rr, &cli, q)
        }
        Some(Commands::Guide { full }) => cmd_guide(&env, rr, &cli, full, styled),
        Some(Commands::Pick {
            intent,
            need,
            tag,
            gpu,
            ac,
            min_threads,
            prefer,
        }) => {
            let joined = intent.join(" ");
            let q = (!joined.trim().is_empty()).then_some(joined.as_str());
            let mut req = resolve_pick_query(&env, q)?;
            req.require_tools.extend(need);
            req.require_tags.extend(tag);
            if let Some(g) = gpu.as_deref() {
                req.require_gpu = Some(parse_gpu_filter(g)?);
            }
            req.require_ac |= ac;
            req.min_threads = min_threads;
            req.prefer_override = prefer.as_deref().map(parse_prefer_key).transpose()?;
            req.allow_offline = cli.offline;
            let (local, results) = collect_fleet(&env, rr, &cli, &[]);
            let rule = req.intent.as_deref().and_then(|i| env.user.pick.get(i));
            let report = evaluate_pick(
                &env.catalog,
                rule,
                &req,
                &build_pick_candidates(&env.user, &local, &results),
            );
            emit(cli.json, &report, || render_pick(&report, styled), styled)?;
            Ok(i32::from(report.winner.is_none()))
        }
        Some(Commands::Ls { group, .. }) => {
            let facts = probe_local(&env, rr, cli.fresh);
            emit(
                cli.json,
                &facts,
                || render_tree_view(&env.catalog, &env.user, &facts, group.as_deref()),
                false,
            )?;
            Ok(0)
        }
        Some(Commands::Why { tool }) => {
            let facts = probe_local(&env, rr, cli.fresh);
            let canon = env.catalog.resolve_tool_id(&tool);
            let payload = WhyJson {
                query: &tool,
                canonical: canon,
                spec: env.catalog.tools.get(canon),
                observed: facts.tools.get(canon),
            };
            emit(
                cli.json,
                &payload,
                || render_why(&env.catalog, &facts, &tool),
                false,
            )?;
            Ok(0)
        }
        Some(Commands::Has { tools }) => {
            let (_, results) = collect_fleet(&env, rr, &cli, &tools);
            if cli.json {
                let out: IndexMap<&str, IndexMap<&str, Option<&ToolObservation>>> = tools
                    .iter()
                    .map(|raw| {
                        let canon = env.catalog.resolve_tool_id(raw);
                        let row = results
                            .iter()
                            .map(|hr| {
                                (
                                    hr.host.as_str(),
                                    hr.which.get(raw).or_else(|| {
                                        hr.facts.as_ref().and_then(|f| f.tools.get(canon))
                                    }),
                                )
                            })
                            .collect();
                        (raw.as_str(), row)
                    })
                    .collect();
                write_json(&out)?;
            } else {
                write_out(&render_has(&env.catalog, &tools, &results), false)?;
            }
            Ok(0)
        }
        Some(Commands::Hosts { full }) => {
            let (local, results) = collect_fleet(&env, rr, &cli, &[]);
            if cli.json {
                let map: IndexMap<&str, HostSummaryJson<'_>> = results
                    .iter()
                    .map(|hr| (hr.host.as_str(), summarize_host_json(hr, &env.user, full)))
                    .collect();
                write_json(&map)?;
            } else {
                write_out(&render_hosts(&env.user, &local, &results), false)?;
            }
            Ok(0)
        }
        Some(Commands::Doctor) => cmd_doctor(&env, rr, &cli),
        None => {
            let facts = probe_local(&env, rr, cli.fresh);
            let dv = (cli.view.is_none()
                && env.user.default_view.is_none()
                && !io::stdout().is_terminal())
            .then_some("agent")
            .or(cli.view.as_deref());
            let payload = SummaryJson {
                schema: SCHEMA_VERSION,
                host: &facts.host,
                meta: env.user.hosts.get(facts.host.as_str()),
                facts: &facts,
                warnings: &env.catalog.warnings,
            };
            emit(
                cli.json,
                &payload,
                || {
                    render_summary(
                        &env.catalog,
                        &env.user,
                        &facts,
                        &env.catalog.view(dv),
                        cli.all,
                    )
                },
                false,
            )?;
            Ok(0)
        }
        _ => Ok(0),
    }
}

fn cmd_guide(env: &LoadedEnv, rr: Option<&Path>, cli: &Cli, full: bool, styled: bool) -> CliRes {
    let (local, results) = collect_fleet(env, rr, cli, &[]);
    if cli.json {
        let cands = build_pick_candidates(&env.user, &local, &results);
        write_json(&GuideJson {
            hosts: results
                .iter()
                .map(|r| summarize_host_json(r, &env.user, full))
                .collect(),
            tasks: build_guide_tasks(&env.catalog, &env.user, &cands, cli.offline),
        })?;
    } else {
        write_out(
            &render_guide(
                &env.catalog,
                &env.user,
                &local,
                &results,
                cli.offline,
                styled,
            ),
            styled,
        )?;
    }
    Ok(0)
}

fn probe_local(env: &LoadedEnv, rr: Option<&Path>, fresh: bool) -> HostFacts {
    collect_local_facts(
        &env.catalog,
        &env.user,
        &env.repo_ctx,
        rr,
        &env.paths.cache(),
        &ProbeOptions {
            fresh,
            ..ProbeOptions::default()
        },
    )
}

fn collect_fleet(
    env: &LoadedEnv,
    rr: Option<&Path>,
    cli: &Cli,
    tools: &[String],
) -> (String, Vec<HostFetchResult>) {
    let facts = probe_local(env, rr, cli.fresh);
    let local_key = resolve_local_host_key(&env.user, &facts.host);
    let extra_tools = rpc_extra_tools(env);
    let local_which = if tools.is_empty() {
        BTreeMap::new()
    } else {
        check_specific_tools(tools, &extra_tools, &env.catalog, &facts, rr)
    };
    let results = fetch_fleet(
        &env.user,
        facts,
        local_which,
        &env.paths.cache(),
        &FetchOptions {
            fresh: cli.fresh,
            offline: cli.offline,
            tools: tools.to_vec(),
            extra_tools,
            ..FetchOptions::default()
        },
    );
    (local_key, results)
}

fn rpc_extra_tools(env: &LoadedEnv) -> Vec<RpcToolSpec> {
    env.user
        .tools
        .keys()
        .filter_map(|id| env.catalog.tools.get(id.as_str()))
        .filter(|t| !t.defined_in_builtin)
        .map(|t| RpcToolSpec {
            id: t.id.clone(),
            bins: t.bins.clone(),
            aka: t.aka.clone(),
        })
        .collect()
}

fn summarize_host_json<'a>(
    hr: &'a HostFetchResult,
    user: &'a routier_core::model::UserConfig,
    full: bool,
) -> HostSummaryJson<'a> {
    let hc = user.hosts.get(hr.host.as_str());
    HostSummaryJson {
        host: &hr.host,
        online: hr.online,
        routier_version: hr.routier_version.as_deref(),
        role: hc.and_then(|h| h.role.as_deref()).unwrap_or("dev"),
        tags: hc.map_or(&[][..], |h| h.tags.as_slice()),
        received_at: hr.received_at,
        live: hr.facts.as_ref().map(|f| HostLiveJson {
            threads: f.hw.threads,
            mem_gib: f.hw.mem_gib,
            free_gib: f.live.free_gib,
            load_1m: f.live.load_1m,
            power: f.live.power.display_short(),
            gpus: &f.hw.gpus,
            probes: &f.probes,
        }),
        error: hr.error.as_deref(),
        config_warning: hr.config_warning.as_deref(),
        facts: full.then_some(hr.facts.as_ref()).flatten(),
    }
}

fn resolve_pick_query(env: &LoadedEnv, query: Option<&str>) -> CliRes<PickRequest> {
    let mut req = PickRequest::default();
    let Some(raw) = query.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(req);
    };
    let lower = raw.to_ascii_lowercase();
    if env.user.pick.contains_key(lower.as_str()) {
        req.intent = Some(lower);
        return Ok(req);
    }
    let canon = env.catalog.resolve_tool_id(&lower);
    if env.catalog.tools.contains_key(canon) {
        req.intent = Some(canon.to_owned());
        req.require_tools.push(canon.to_owned());
        return Ok(req);
    }
    let toks: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .collect();
    if toks.iter().any(|t| matches!(*t, "gpu" | "dgpu")) {
        let discrete = toks
            .iter()
            .any(|t| matches!(*t, "discrete" | "dgpu" | "dedicated"));
        req.intent = Some(raw.to_owned());
        req.require_gpu = Some(if discrete {
            GpuFilter::Discrete
        } else {
            GpuFilter::Any
        });
        return Ok(req);
    }
    let has_tag = |tok: &str| {
        env.user
            .hosts
            .values()
            .any(|h| h.tags.iter().any(|t| t.eq_ignore_ascii_case(tok)))
    };
    if toks.len() > 1 || has_tag(&lower) {
        for tok in toks.into_iter().filter(|t| t.len() >= 2) {
            let ct = env.catalog.resolve_tool_id(tok);
            if env.catalog.tools.contains_key(ct) && !req.require_tools.iter().any(|t| t == ct) {
                req.require_tools.push(ct.to_owned());
            } else if has_tag(tok) && !req.require_tags.iter().any(|t| t == tok) {
                req.require_tags.push(tok.to_owned());
            }
        }
        if !req.require_tools.is_empty() || !req.require_tags.is_empty() {
            req.intent = Some(raw.to_owned());
            return Ok(req);
        }
    }
    if let Ok(intent) = resolve_intent(&env.catalog, raw) {
        req.intent = Some(intent.id.clone());
        req.require_any_tools = intent.picks.keys().cloned().collect();
        return Ok(req);
    }
    let mut valid: Vec<&str> = env.catalog.intents.keys().map(String::as_str).collect();
    valid.sort_unstable();
    Err(format!(
        "unknown pick target '{raw}' (valid intents: {}; or pass `--need <tool>`)",
        valid.join(", ")
    )
    .into())
}

fn parse_gpu_filter(raw: &str) -> CliRes<GpuFilter> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "any" => Ok(GpuFilter::Any),
        "discrete" | "dgpu" | "dedicated" => Ok(GpuFilter::Discrete),
        other => Err(format!("unknown --gpu '{other}' (expected: any, discrete)").into()),
    }
}

fn parse_prefer_key(raw: &str) -> CliRes<PickSortKey> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tags" | "prefer-tags" => Ok(PickSortKey::PreferTags),
        "ac" | "ac-power" => Ok(PickSortKey::AcPower),
        "ram" | "free-ram" | "available-memory-desc" => Ok(PickSortKey::AvailableMemoryDesc),
        "load" | "low-load" => Ok(PickSortKey::LowLoad),
        "threads" | "threads-desc" => Ok(PickSortKey::ThreadsDesc),
        "host" | "host-id" => Ok(PickSortKey::HostId),
        other => Err(format!(
            "unknown --prefer '{other}' (expected: tags, ac, ram, load, threads)"
        )
        .into()),
    }
}

fn emit<T: Serialize>(
    json: bool,
    val: &T,
    text: impl FnOnce() -> String,
    styled: bool,
) -> CliRes<()> {
    if json {
        write_json(val)
    } else {
        write_out(&text(), styled)
    }
}

fn write_out(text: &str, styled: bool) -> CliRes<()> {
    let res = if styled {
        let mut out = anstream::stdout().lock();
        out.write_all(text.as_bytes()).and_then(|()| out.flush())
    } else {
        io::stdout().lock().write_all(text.as_bytes())
    };
    match res {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn write_json<T: Serialize>(value: &T) -> CliRes<()> {
    let mut txt = serde_json::to_string(value)?;
    txt.push('\n');
    write_out(&txt, false)
}

fn cmd_skill(env: &LoadedEnv, action: SkillCmd) -> CliRes {
    let md = generate_skill_md(&env.catalog, &env.user, &crate::probe::hw::hostname());
    match action {
        SkillCmd::Print => {
            write_out(&md, false)?;
            Ok(0)
        }
        SkillCmd::Check { agent, dir }
        | SkillCmd::Install {
            agent,
            dir,
            check: true,
            ..
        } => Ok(i32::from(!print_skill_check(&md, &agent, dir.as_deref())?)),
        SkillCmd::Install {
            agent,
            dir,
            check: false,
            ..
        } => {
            for p in install_skill(&md, &agent, dir.as_deref())? {
                write_out(&format!("installed -> {}\n", p.display()), false)?;
            }
            Ok(0)
        }
    }
}

fn cmd_for(env: &LoadedEnv, rr: Option<&Path>, cli: &Cli, intent: Option<&str>) -> CliRes {
    let facts = probe_local(env, rr, cli.fresh);
    let q = intent.unwrap_or("list");
    if q.eq_ignore_ascii_case("list") {
        if cli.json {
            let map: IndexMap<&str, &str> = env
                .catalog
                .intents
                .iter()
                .map(|(k, v)| (k.as_str(), v.title.as_str()))
                .collect();
            write_json(&map)?;
        } else {
            let mut buf = String::new();
            for (k, v) in &env.catalog.intents {
                let _ = writeln!(buf, "{k:<12} {}", v.title);
            }
            write_out(&buf, false)?;
        }
        return Ok(0);
    }
    let resolved = resolve_intent(&env.catalog, q)?;
    let peers = load_cached_peers(
        &env.user,
        &resolve_local_host_key(&env.user, &facts.host),
        &env.paths.cache(),
    );
    let eval = evaluate_intent(resolved, &facts, &env.repo_ctx, &peers);
    emit(cli.json, &eval, || render_intent(&eval), false)?;
    Ok(0)
}

fn cmd_doctor(env: &LoadedEnv, rr: Option<&Path>, cli: &Cli) -> CliRes {
    let (mut sysctls, mut env_vars, mut rules) = (Vec::new(), Vec::new(), env.user.doctor.clone());
    for rule in rules.values_mut() {
        if let Some(k) = rule.fact.strip_prefix("sysctl.") {
            sysctls.push(k.to_owned());
        } else if let Some(k) = rule.fact.strip_prefix("env.") {
            env_vars.push(k.to_owned());
            if let DoctorAssert::Eq { value } = &mut rule.assert {
                *value = hash_env_value(value.trim());
            }
        }
    }
    let facts = collect_local_facts(
        &env.catalog,
        &env.user,
        &env.repo_ctx,
        rr,
        &env.paths.cache(),
        &ProbeOptions {
            fresh: true,
            extra_tools: Vec::new(),
            extra_sysctls: sysctls.clone(),
            extra_env_vars: env_vars.clone(),
        },
    );
    let fetched = fetch_fleet(
        &env.user,
        facts,
        BTreeMap::default(),
        &env.paths.cache(),
        &FetchOptions {
            fresh: true,
            offline: cli.offline,
            extra_tools: rpc_extra_tools(env),
            sysctls,
            env_vars,
            ..FetchOptions::default()
        },
    );
    let snaps: Vec<HostDoctorSnapshot> = fetched
        .into_iter()
        .map(|hr| HostDoctorSnapshot {
            config: env
                .user
                .hosts
                .get(hr.host.as_str())
                .cloned()
                .unwrap_or_default(),
            host: hr.host,
            online: hr.online,
            facts: hr.facts,
        })
        .collect();
    let report = evaluate_doctor(&rules, &snaps, &env.repo_ctx);
    emit(cli.json, &report, || render_doctor(&report), false)?;
    Ok(i32::from(!report.ok))
}

fn cmd_rpc(cwd: &Path, rr: Option<&Path>) -> CliRes {
    let env = load_environment_lenient(cwd)?;
    let mut line = String::new();
    let bytes = io::stdin().lock().read_line(&mut line)?;
    if bytes == 0 || bytes > MAX_RPC_REQUEST_BYTES {
        return Err("invalid or oversized rpc request".into());
    }
    let req: RpcRequest = serde_json::from_str(line.trim())?;
    let mut resp = RpcResponse {
        protocol: PROTOCOL_VERSION,
        id: req.id,
        routier_version: env!("CARGO_PKG_VERSION").to_owned(),
        ok: req.protocol == PROTOCOL_VERSION,
        error: (req.protocol != PROTOCOL_VERSION)
            .then(|| format!("unsupported protocol {}", req.protocol)),
        config_warning: env.config_warning,
        facts: None,
        which: BTreeMap::default(),
    };
    if resp.ok {
        let facts = collect_local_facts(
            &env.catalog,
            &env.user,
            &env.repo_ctx,
            rr,
            &env.paths.cache(),
            &ProbeOptions {
                fresh: req.fresh,
                extra_tools: req.extra_tools.clone(),
                extra_sysctls: req.sysctls,
                extra_env_vars: req.env_vars,
            },
        );
        if req.op == RpcOp::Has {
            resp.which =
                check_specific_tools(&req.tools, &req.extra_tools, &env.catalog, &facts, rr);
        }
        resp.facts = Some(facts);
    }
    write_out(&format!("{}\n", encode_response(&resp)?), false)?;
    Ok(0)
}

fn cmd_pack(env: &LoadedEnv, action: PackCmd, as_json: bool) -> CliRes {
    match action {
        PackCmd::List => {
            if as_json {
                write_json(&env.catalog.packs)?;
            } else {
                let mut buf = String::new();
                for p in &env.catalog.packs {
                    let _ = writeln!(
                        buf,
                        "{:<18} {:<8} ({:?})  {}",
                        p.id, p.version, p.trust, p.description
                    );
                }
                write_out(&buf, false)?;
            }
            Ok(0)
        }
        PackCmd::Check { path } => {
            let mut hostnames: Vec<String> = env
                .user
                .hosts
                .keys()
                .map(|h| h.as_str().to_owned())
                .collect();
            hostnames.push(crate::probe::hw::hostname());
            let leak_ctx = LeakScanContext {
                local_hostnames: hostnames,
                local_username: std::env::var("USER")
                    .or_else(|_| std::env::var("USERNAME"))
                    .ok(),
            };
            let packs: Vec<PackFile> = if let Some(p) = path {
                vec![toml::from_str(&fs::read_to_string(&p)?)?]
            } else {
                all_builtin_packs()?
            };
            let reports: Vec<_> = packs.iter().map(|p| validate_pack(p, &leak_ctx)).collect();
            let all_ok = reports.iter().all(|r| r.ok);
            emit(
                as_json,
                &reports,
                || render_pack_validation(&reports),
                false,
            )?;
            Ok(i32::from(!all_ok))
        }
    }
}

fn cmd_trust(
    trust_file: &Path,
    repo_root: &Path,
    path: Option<PathBuf>,
    revoke: bool,
    list: bool,
) -> CliRes {
    let mut store = TrustStore::load(trust_file);
    if list {
        if store.files.is_empty() {
            write_out("no trusted repo configs\n", false)?;
        } else {
            for (k, v) in &store.files {
                write_out(&format!("{v:.12}  {k}\n"), false)?;
            }
        }
        return Ok(0);
    }
    let target = path.unwrap_or_else(|| repo_root.join(".routier.toml"));
    if revoke {
        let msg = if store.revoke_file(&target) {
            "revoked trust ->"
        } else {
            "not trusted:"
        };
        store.save(trust_file)?;
        write_out(&format!("{msg} {}\n", target.display()), false)?;
        return Ok(0);
    }
    let bytes = fs::read(&target)?;
    let rcfg: routier_core::model::RepoConfig = toml::from_str(&String::from_utf8_lossy(&bytes))?;
    let (key, digest) = store.trust_file(&target, &bytes);
    store.save(trust_file)?;
    write_out(
        &format!(
            "trusted {key} (sha256:{}, {} tools, {} intents)\n",
            &digest[..12],
            rcfg.tools.len(),
            rcfg.intents.len()
        ),
        false,
    )?;
    Ok(0)
}

#[cfg(feature = "schema")]
fn cmd_schema(target: Option<&str>, write_dir: Option<&Path>) -> CliRes {
    use routier_core::model::{PackFile, RepoConfig, UserConfig};
    use routier_core::wire::{RpcRequest, RpcResponse};

    let schemas = [
        ("config", schemars::schema_for!(UserConfig)),
        ("pack", schemars::schema_for!(PackFile)),
        ("repo", schemars::schema_for!(RepoConfig)),
        ("rpc-request", schemars::schema_for!(RpcRequest)),
        ("rpc-response", schemars::schema_for!(RpcResponse)),
    ];
    if let Some(dir) = write_dir {
        fs::create_dir_all(dir)?;
        for (k, s) in schemas {
            fs::write(
                dir.join(format!("{k}.schema.json")),
                format!("{}\n", serde_json::to_string_pretty(&s)?),
            )?;
        }
        write_out(
            &format!("wrote JSON schemas into {}\n", dir.display()),
            false,
        )?;
    } else {
        let want = target.unwrap_or("config").to_ascii_lowercase();
        let (_, s) = schemas
            .into_iter()
            .find(|(k, _)| *k == want)
            .ok_or_else(|| format!("unknown schema '{want}' (expected: config, pack, repo, rpc-request, rpc-response)"))?;
        write_out(&format!("{}\n", serde_json::to_string_pretty(&s)?), false)?;
    }
    Ok(0)
}
