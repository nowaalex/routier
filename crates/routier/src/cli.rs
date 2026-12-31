use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use indexmap::IndexMap;
use serde::Serialize;

use routier_core::doctor::evaluate_doctor;
use routier_core::facts::{GpuInfo, HostFacts};
use routier_core::intent::{evaluate_intent, query_words, resolve_intent};
use routier_core::model::{DoctorAssert, GpuFilter, HostConfig, PackFile, PickSortKey, RepoConfig};
use routier_core::pick::{PickReport, PickRequest, evaluate_pick};
use routier_core::snapshot::HostSnapshot;
use routier_core::types::{EntityId, FactRef, SCHEMA_VERSION};
use routier_core::validate::{LeakScanContext, validate_pack};
use routier_core::wire::{
    MAX_RPC_REQUEST_BYTES, PROTOCOL_VERSION, RpcOp, RpcRequest, RpcResponse, RpcToolSpec,
    encode_response,
};

use crate::bootstrap::{BootstrapArgs, run_bootstrap};
use crate::builtins::all_builtin_packs;
use crate::config::{LoadedEnv, load_environment};
use crate::guide::{build_guide_tasks, render_guide, render_pick};
use crate::probe::path_index::PathIndex;
use crate::probe::{
    ProbeOptions, check_specific_tools, collect_local_facts, doctor_keys, hash_env_value,
};
use crate::render::{
    WhyJson, observed, render_doctor, render_has, render_hosts, render_intent,
    render_pack_validation, render_summary, render_tree_view, render_why,
};
use crate::setup::{ConfigCmd, run_config, run_setup};
use crate::skill::{generate_skill_md, install_skill, print_skill_check};
use crate::ssh::{fetch_fleet, load_cached_peers, resolve_local_host_key};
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
    Pick(PickArgs),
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
    Bootstrap(BootstrapArgs),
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

#[derive(Debug, Args)]
pub struct PickArgs {
    #[arg(num_args = 0..)]
    intent: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    need: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    tag: Vec<String>,
    #[arg(long, value_parser = parse_gpu_filter)]
    gpu: Option<GpuFilter>,
    #[arg(long)]
    ac: bool,
    #[arg(long)]
    min_threads: Option<usize>,
    #[arg(long, value_parser = parse_prefer_key)]
    prefer: Option<PickSortKey>,
}

#[derive(Debug, Subcommand)]
pub enum PackCmd {
    List,
    #[command(alias = "validate")]
    Check {
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct SkillTargetArgs {
    #[arg(long, default_value = "auto")]
    agent: String,
    #[arg(long)]
    dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum SkillCmd {
    Print,
    Check {
        #[command(flatten)]
        target: SkillTargetArgs,
    },
    Install {
        #[command(flatten)]
        target: SkillTargetArgs,
        #[arg(long)]
        check: bool,
        #[arg(long)]
        force: bool,
    },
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
    let cmd = match cli.command.take() {
        Some(Commands::Completions { shell }) => {
            let mut buf = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "routier", &mut buf);
            write_raw(&buf)?;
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
            return run_config(&cwd, &action.unwrap_or(ConfigCmd::Example));
        }
        Some(Commands::Rpc) => return cmd_rpc(&cwd),
        other => other,
    };

    let env = load_environment(&cwd, false)?;
    if let Some(n) = &env.untrusted_repo_notice {
        let _ = writeln!(io::stderr(), "note: {n}");
    }
    for w in &env.catalog.warnings {
        let _ = writeln!(io::stderr(), "warning: {w}");
    }

    match cmd {
        Some(Commands::Pack { action }) => return cmd_pack(&env, action, cli.json),
        Some(Commands::Trust { path, revoke, list }) => {
            let root = env.repo_root.as_deref().unwrap_or(&cwd);
            let target = path.unwrap_or_else(|| root.join(".routier.toml"));
            cmd_trust(&env.paths.trust_file, &target, revoke, list)?;
        }
        Some(Commands::Bootstrap(args)) => {
            if cli.offline {
                return Err("cannot run bootstrap in --offline mode".into());
            }
            return Ok(run_bootstrap(&args, &env.user, &env.paths)?);
        }
        Some(Commands::Skill { action }) => return cmd_skill(&env, action),
        Some(Commands::For { intent }) => cmd_for(&env, &cli, intent.join(" ").trim())?,
        Some(Commands::Guide { full }) => {
            let hosts = collect_fleet(&env, &cli, &[], false);
            let tasks = build_guide_tasks(&env.catalog, &env.user, &hosts, cli.offline);
            let payload = GuideJson {
                hosts: hosts.iter().map(|h| summarize_host(h, full)).collect(),
                tasks,
            };
            emit(cli.json, &payload, || {
                render_guide(
                    &env.catalog,
                    &env.user,
                    &hosts,
                    &payload.tasks,
                    stdout_styled(),
                )
            })?;
        }
        Some(Commands::Pick(args)) => {
            let mut req = resolve_pick_query(&env, args.intent.join(" ").trim())?;
            req.require_tools.extend(args.need);
            req.require_tags.extend(args.tag);
            req.require_gpu = args.gpu.or(req.require_gpu);
            req.require_ac = args.ac;
            req.min_threads = args.min_threads;
            req.prefer_override = args.prefer;
            req.allow_offline = cli.offline;
            let hosts = collect_fleet(&env, &cli, &[], false);
            let rule = req.intent.as_deref().and_then(|i| env.user.pick.get(i));
            let report = evaluate_pick(&env.catalog, rule, &req, &hosts);
            emit(cli.json, &report, || render_pick(&report, stdout_styled()))?;
            return Ok(i32::from(report.winner.is_none()));
        }
        Some(Commands::Ls { group, .. }) => {
            let (facts, _) = probe_local(&env, cli.fresh);
            emit(cli.json, &facts, || {
                render_tree_view(&env.catalog, &facts, group.as_deref())
            })?;
        }
        Some(Commands::Why { tool }) => {
            let (facts, _) = probe_local(&env, cli.fresh);
            let canon = env.catalog.resolve_tool_id(&tool);
            let payload = WhyJson {
                query: &tool,
                canonical: canon,
                spec: env.catalog.tools.get(canon),
                observed: facts.tools.get(canon),
            };
            emit(cli.json, &payload, || render_why(&payload))?;
        }
        Some(Commands::Has { tools }) => {
            let hosts = collect_fleet(&env, &cli, &tools, false);
            let matrix: IndexMap<_, IndexMap<_, _>> = tools
                .iter()
                .map(|raw| {
                    let canon = env.catalog.resolve_tool_id(raw);
                    let row = hosts
                        .iter()
                        .map(|h| (h.host.as_str(), observed(h, raw, canon)))
                        .collect();
                    (raw.as_str(), row)
                })
                .collect();
            emit(cli.json, &matrix, || {
                render_has(&env.catalog, &tools, &hosts)
            })?;
        }
        Some(Commands::Hosts { full }) => {
            let hosts = collect_fleet(&env, &cli, &[], false);
            let summary: IndexMap<_, _> = hosts
                .iter()
                .map(|h| (h.host.as_str(), summarize_host(h, full)))
                .collect();
            emit(cli.json, &summary, || render_hosts(&env.user, &hosts))?;
        }
        Some(Commands::Doctor) => return cmd_doctor(&env, cli),
        None => {
            let (facts, _) = probe_local(&env, cli.fresh);
            let local = resolve_local_host_key(&env.user, &facts.host);
            let piped_default = env.user.default_view.is_none() && !io::stdout().is_terminal();
            let view = cli.view.as_deref().or(piped_default.then_some("agent"));
            let payload = SummaryJson {
                schema: SCHEMA_VERSION,
                host: &facts.host,
                meta: env.user.hosts.get(local.as_str()),
                facts: &facts,
                warnings: &env.catalog.warnings,
            };
            emit(cli.json, &payload, || {
                let view = env.catalog.view(view);
                render_summary(&env.catalog, &env.user, &facts, &view, cli.all)
            })?;
        }
        _ => {}
    }
    Ok(0)
}

fn probe_local(env: &LoadedEnv, fresh: bool) -> (HostFacts, PathIndex) {
    let opts = ProbeOptions {
        fresh,
        ..ProbeOptions::default()
    };
    collect_local_facts(env, &opts)
}

/// Live snapshots of the whole configured fleet, plus ad-hoc checks of `tools`.
fn collect_fleet(
    env: &LoadedEnv,
    cli: &Cli,
    tools: &[String],
    include_doctor_keys: bool,
) -> Vec<HostSnapshot> {
    let (facts, index) = probe_local(env, cli.fresh);
    let extra_tools = rpc_extra_tools(env);
    let which = check_specific_tools(tools, &extra_tools, &env.catalog, &facts, &index);
    let (sysctls, env_vars) = if include_doctor_keys {
        doctor_keys(&env.user)
    } else {
        Default::default()
    };
    // Request template; `query_remote_ssh` stamps a per-host `id` before sending.
    let request = RpcRequest {
        protocol: PROTOCOL_VERSION,
        id: String::new(),
        op: if tools.is_empty() {
            RpcOp::Facts
        } else {
            RpcOp::Has
        },
        fresh: cli.fresh,
        tools: tools.to_vec(),
        extra_tools,
        sysctls: sysctls.into_iter().collect(),
        env_vars: env_vars.into_iter().collect(),
    };
    let cache = env.paths.cache();
    fetch_fleet(&env.user, facts, which, &cache, &request, cli.offline)
}

fn rpc_extra_tools(env: &LoadedEnv) -> Vec<RpcToolSpec> {
    env.user
        .tools
        .keys()
        .filter_map(|id| env.catalog.tools.get(id.as_str()))
        .map(|t| RpcToolSpec {
            id: t.id.clone(),
            bins: t.bins.clone(),
            aka: t.aka.clone(),
        })
        .collect()
}

fn summarize_host(h: &HostSnapshot, full: bool) -> HostSummaryJson<'_> {
    HostSummaryJson {
        host: &h.host,
        online: h.online,
        routier_version: h.routier_version.as_deref(),
        role: h.role(),
        tags: &h.config.tags,
        received_at: h.received_at,
        live: h.facts.as_ref().map(|f| HostLiveJson {
            threads: f.hw.threads,
            mem_gib: f.hw.mem_gib,
            free_gib: f.live.free_gib,
            load_1m: f.live.load_1m,
            power: f.live.power.display_short(),
            gpus: &f.hw.gpus,
            probes: &f.probes,
        }),
        error: h.error.as_deref(),
        config_warning: h.config_warning.as_deref(),
        facts: h.facts.as_ref().filter(|_| full),
    }
}

fn resolve_pick_query(env: &LoadedEnv, raw: &str) -> CliRes<PickRequest> {
    let mut req = PickRequest::default();
    if raw.is_empty() {
        return Ok(req);
    }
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
    let toks: Vec<&str> = query_words(&lower).collect();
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
        let push_unique = |vec: &mut Vec<String>, val: &str| {
            if !vec.iter().any(|x| x == val) {
                vec.push(val.to_owned());
            }
        };
        for tok in toks.into_iter().filter(|t| t.len() >= 2) {
            let ct = env.catalog.resolve_tool_id(tok);
            if env.catalog.tools.contains_key(ct) {
                push_unique(&mut req.require_tools, ct);
            } else if has_tag(tok) {
                push_unique(&mut req.require_tags, tok);
            }
        }
        if !req.require_tools.is_empty() || !req.require_tags.is_empty() {
            req.intent = Some(raw.to_owned());
            return Ok(req);
        }
    }
    let intent =
        resolve_intent(&env.catalog, raw).map_err(|e| format!("{e} (or pass `--need <tool>`)"))?;
    req.intent = Some(intent.id.clone());
    req.require_any_tools = intent.picks.keys().cloned().collect();
    Ok(req)
}

fn parse_gpu_filter(raw: &str) -> Result<GpuFilter, &'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "any" => Ok(GpuFilter::Any),
        "discrete" | "dgpu" | "dedicated" => Ok(GpuFilter::Discrete),
        _ => Err("expected: any, discrete"),
    }
}

fn parse_prefer_key(raw: &str) -> Result<PickSortKey, &'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tags" | "prefer-tags" => Ok(PickSortKey::PreferTags),
        "ac" | "ac-power" => Ok(PickSortKey::AcPower),
        "ram" | "free-ram" | "available-memory-desc" => Ok(PickSortKey::AvailableMemoryDesc),
        "load" | "low-load" => Ok(PickSortKey::LowLoad),
        "threads" | "threads-desc" => Ok(PickSortKey::ThreadsDesc),
        "host" | "host-id" => Ok(PickSortKey::HostId),
        _ => Err("expected: tags, ac, ram, load, threads"),
    }
}

fn emit<T: Serialize>(json: bool, val: &T, text: impl FnOnce() -> String) -> CliRes<()> {
    if json {
        write_json(val)
    } else {
        write_out(&text())
    }
}

fn stdout_styled() -> bool {
    io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

/// Print styled human text (`anstream` enables Windows VT and respects pipe/color state).
fn write_out(text: &str) -> CliRes<()> {
    write_all(anstream::stdout().lock(), text.as_bytes())
}

/// Print byte-exact output (JSON, RPC, completions) without ANSI stream filtering.
fn write_raw(bytes: &[u8]) -> CliRes<()> {
    write_all(io::stdout().lock(), bytes)
}

/// Write everything; a reader that closed the pipe early is not an error.
fn write_all(mut out: impl Write, bytes: &[u8]) -> CliRes<()> {
    match out.write_all(bytes).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

fn write_json<T: Serialize>(value: &T) -> CliRes<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    write_raw(&bytes)
}

fn cmd_skill(env: &LoadedEnv, action: SkillCmd) -> CliRes {
    let md = generate_skill_md(&env.catalog, &env.user, &crate::probe::hw::hostname());
    match action {
        SkillCmd::Print => {
            write_out(&md)?;
            Ok(0)
        }
        SkillCmd::Check { target }
        | SkillCmd::Install {
            target,
            check: true,
            ..
        } => Ok(i32::from(!print_skill_check(
            &md,
            &target.agent,
            target.dir.as_deref(),
        )?)),
        SkillCmd::Install {
            target,
            check: false,
            ..
        } => {
            for p in install_skill(&md, &target.agent, target.dir.as_deref())? {
                write_out(&format!("installed -> {}\n", p.display()))?;
            }
            Ok(0)
        }
    }
}

fn cmd_for(env: &LoadedEnv, cli: &Cli, query: &str) -> CliRes<()> {
    if query.is_empty() || query.eq_ignore_ascii_case("list") {
        let titles: IndexMap<&str, &str> = (env.catalog.intents.iter())
            .map(|(id, intent)| (id.as_str(), intent.title.as_str()))
            .collect();
        return emit(cli.json, &titles, || {
            let mut out = String::new();
            for (id, title) in &titles {
                let _ = writeln!(out, "{id:<12} {title}");
            }
            out
        });
    }
    let intent = resolve_intent(&env.catalog, query)?;
    let (facts, _) = probe_local(env, cli.fresh);
    let local = resolve_local_host_key(&env.user, &facts.host);
    let peers = load_cached_peers(&env.user, &local, &env.paths.cache());
    let eval = evaluate_intent(intent, &facts, &env.repo_ctx, &peers);
    emit(cli.json, &eval, || render_intent(&eval))
}

fn cmd_doctor(env: &LoadedEnv, mut cli: Cli) -> CliRes {
    let mut rules = env.user.doctor.clone();
    for rule in rules.values_mut() {
        if matches!(rule.fact.parsed(), Some(FactRef::Env(_)))
            && let DoctorAssert::Eq { value } = &mut rule.assert
        {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                value.clear();
            } else {
                *value = hash_env_value(trimmed);
            }
        }
    }
    cli.fresh = true;
    let report = evaluate_doctor(&rules, &collect_fleet(env, &cli, &[], true), &env.repo_ctx);
    emit(cli.json, &report, || render_doctor(&report))?;
    Ok(i32::from(!report.ok))
}

fn cmd_rpc(cwd: &Path) -> CliRes {
    let env = load_environment(cwd, true)?;
    let mut raw = Vec::new();
    let limit = (MAX_RPC_REQUEST_BYTES + 1) as u64;
    io::stdin().lock().take(limit).read_until(b'\n', &mut raw)?;
    if raw.is_empty() || raw.len() > MAX_RPC_REQUEST_BYTES {
        return Err("invalid or oversized rpc request".into());
    }
    let line = std::str::from_utf8(&raw)?;
    let req: RpcRequest = serde_json::from_str(line.trim())?;
    let ok = req.protocol == PROTOCOL_VERSION;
    let mut resp = RpcResponse {
        protocol: PROTOCOL_VERSION,
        id: req.id,
        routier_version: env!("CARGO_PKG_VERSION").to_owned(),
        ok,
        error: (!ok).then(|| format!("unsupported protocol {}", req.protocol)),
        config_warning: env.config_warning.clone(),
        facts: None,
        which: BTreeMap::new(),
    };
    if ok {
        let opts = ProbeOptions {
            fresh: req.fresh,
            extra_tools: req.extra_tools,
            extra_sysctls: req.sysctls,
            extra_env_vars: req.env_vars,
        };
        let (facts, index) = collect_local_facts(&env, &opts);
        if req.op == RpcOp::Has {
            resp.which =
                check_specific_tools(&req.tools, &opts.extra_tools, &env.catalog, &facts, &index);
        }
        resp.facts = Some(facts);
    }
    let encoded = encode_response(&resp)? + "\n";
    write_raw(encoded.as_bytes())?;
    Ok(0)
}

fn cmd_pack(env: &LoadedEnv, action: PackCmd, as_json: bool) -> CliRes {
    match action {
        PackCmd::List => {
            let packs = &env.catalog.packs;
            emit(as_json, packs, || {
                let mut out = String::new();
                for p in packs {
                    let _ = writeln!(
                        out,
                        "{:<18} {:<8} ({:?})  {}",
                        p.id, p.version, p.trust, p.description
                    );
                }
                out
            })?;
            Ok(0)
        }
        PackCmd::Check { path } => {
            let mut hostnames = vec![crate::probe::hw::hostname()];
            hostnames.extend(env.user.hosts.keys().map(ToString::to_string));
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
            emit(as_json, &reports, || render_pack_validation(&reports))?;
            Ok(i32::from(!all_ok))
        }
    }
}

fn cmd_trust(trust_file: &Path, target: &Path, revoke: bool, list: bool) -> CliRes<()> {
    let mut store = TrustStore::load(trust_file);
    if list {
        let mut rows = String::new();
        for (k, v) in &store.files {
            let _ = writeln!(rows, "{v:.12}  {k}");
        }
        return write_out(if rows.is_empty() {
            "no trusted repo configs\n"
        } else {
            &rows
        });
    }
    let msg = if revoke {
        let msg = if store.revoke_file(target) {
            "revoked trust ->"
        } else {
            "not trusted:"
        };
        format!("{msg} {}\n", target.display())
    } else {
        let bytes = fs::read(target)?;
        let cfg: RepoConfig = toml::from_str(&String::from_utf8_lossy(&bytes))?;
        let (key, digest) = store.trust_file(target, &bytes);
        let (tools, intents) = (cfg.tools.len(), cfg.intents.len());
        format!("trusted {key} (sha256:{digest:.12}, {tools} tools, {intents} intents)\n")
    };
    store.save(trust_file)?;
    write_out(&msg)
}

#[cfg(feature = "schema")]
fn cmd_schema(target: Option<&str>, write_dir: Option<&Path>) -> CliRes {
    use routier_core::model::UserConfig;

    let schemas = [
        ("config", schemars::schema_for!(UserConfig)),
        ("pack", schemars::schema_for!(PackFile)),
        ("repo", schemars::schema_for!(RepoConfig)),
        ("rpc-request", schemars::schema_for!(RpcRequest)),
        ("rpc-response", schemars::schema_for!(RpcResponse)),
    ];
    let pretty = |s: &schemars::Schema| serde_json::to_string_pretty(s).map(|j| j + "\n");
    if let Some(dir) = write_dir {
        fs::create_dir_all(dir)?;
        for (k, s) in schemas {
            fs::write(dir.join(format!("{k}.schema.json")), pretty(&s)?)?;
        }
        write_out(&format!("wrote JSON schemas into {}\n", dir.display()))?;
    } else {
        let want = target.unwrap_or("config").to_ascii_lowercase();
        let (_, s) = schemas
            .into_iter()
            .find(|(k, _)| *k == want)
            .ok_or_else(|| format!("unknown schema '{want}' (expected: config, pack, repo, rpc-request, rpc-response)"))?;
        write_raw(pretty(&s)?.as_bytes())?;
    }
    Ok(0)
}
