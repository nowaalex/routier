use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

use routier_core::doctor::{HostDoctorSnapshot, evaluate_doctor};
use routier_core::intent::{evaluate_intent, resolve_intent};
use routier_core::model::PackFile;
use routier_core::types::SCHEMA_VERSION;
use routier_core::validate::{LeakScanContext, validate_pack};
use routier_core::wire::{
    MAX_RPC_REQUEST_BYTES, PROTOCOL_VERSION, RpcOp, RpcRequest, RpcResponse, encode_response,
};

use crate::builtins::all_builtin_packs;
use crate::config::{find_repo_root, load_environment};
use crate::probe::{ProbeOptions, check_specific_tools, collect_local_facts};
use crate::render::{
    render_doctor, render_has, render_hosts, render_intent, render_pack_validation, render_summary,
    render_tree_view, render_why,
};
use crate::skill::{generate_skill_md, install_skill};
use crate::ssh::{FetchOptions, fetch_fleet, load_cached_peers};
use crate::trust::TrustStore;

/// Routier — live hardware, toolchain, and multi-host capability registry for coding agents.
#[derive(Debug, Parser)]
#[command(name = "routier", version, about)]
pub struct Cli {
    /// Emit versioned JSON output
    #[arg(long, global = true)]
    pub json: bool,

    /// Bypass version/GPU/probe caches and probe fresh
    #[arg(long, global = true)]
    pub fresh: bool,

    /// Never open SSH connections; use local cache only
    #[arg(long, global = true)]
    pub offline: bool,

    /// Render view / skin name (e.g. agent, tree, minimal)
    #[arg(long, global = true)]
    pub view: Option<String>,

    /// Show all tools without collapsing under byte budget
    #[arg(long, global = true)]
    pub all: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Show full hierarchical tool tree (optionally filtered to one group)
    Ls {
        /// Optional group ID to inspect
        group: Option<String>,
    },

    /// Recommend tools, exact commands, and caveats for a workflow intent
    For {
        /// Intent ID, alias, or tool ID (omit or pass `list` to list intents)
        intent: Option<String>,
    },

    /// Check live availability and versions of one or more tools across hosts
    Has {
        /// Tool IDs, aliases, or executable names
        #[arg(required = true)]
        tools: Vec<String>,
    },

    /// Live one-line status of all configured hosts
    Hosts,

    /// Evaluate declarative cross-host drift and environment checks
    Doctor,

    /// Explain where a tool definition came from and how it was detected
    Why {
        /// Tool ID or alias
        tool: String,
    },

    /// Rebuild local version and GPU caches and print fresh summary
    Refresh,

    /// Manage and validate shareable tool packs
    Pack {
        #[command(subcommand)]
        action: PackCmd,
    },

    /// Trust or revoke a repo-local `.routier.toml` file by SHA-256 digest
    Trust {
        /// Path to `.routier.toml` (defaults to current repo)
        path: Option<PathBuf>,
        /// Revoke trust for the file
        #[arg(long)]
        revoke: bool,
        /// List all trusted files
        #[arg(long)]
        list: bool,
    },

    /// Generate or install a tailored SKILL.md for coding agents
    Skill {
        #[command(subcommand)]
        action: SkillCmd,
    },

    /// Write a starter `~/.config/routier/config.toml`
    Init {
        /// Overwrite an existing config file
        #[arg(long)]
        force: bool,
    },

    /// Generate shell completion script
    Completions { shell: Shell },

    /// Print or write JSON Schemas for packs, config, and wire protocol
    #[cfg(feature = "schema")]
    Schema {
        /// Write `pack.schema.json`, `config.schema.json`, `repo.schema.json` into directory
        #[arg(long)]
        write_dir: Option<PathBuf>,
    },

    /// Internal SSH wire RPC endpoint (reads JSON from stdin, writes `ROUTIER1 ` line)
    #[command(name = "_rpc", hide = true)]
    Rpc,
}

#[derive(Debug, Subcommand)]
pub enum PackCmd {
    /// List active packs in priority order
    List,
    /// Validate built-in packs or a specific pack TOML file (including leak checks)
    Check {
        /// Optional path to a pack TOML file to validate
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SkillCmd {
    /// Print generated SKILL.md to stdout
    Print,
    /// Install SKILL.md into agent skill directory (copy with version stamp)
    Install {
        /// Target agent: agents | claude | codex | gemini | all
        #[arg(long, default_value = "agents")]
        agent: String,
    },
}

/// Entrypoint returning POSIX exit code: `0` ok, `1` findings, `2` error.
pub fn run() -> i32 {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            2
        }
    }
}

fn execute(cli: Cli) -> Result<i32, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("failed to get cwd: {e}"))?;
    let repo_root = find_repo_root(&cwd);

    // Commands that don't require loading config/probing
    match cli.command {
        Some(Commands::Completions { shell }) => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "routier", &mut io::stdout());
            Ok(0)
        }
        #[cfg(feature = "schema")]
        Some(Commands::Schema { write_dir }) => cmd_schema(write_dir.as_deref()),
        Some(Commands::Init { force }) => cmd_init(force),
        other => execute_with_env(
            Cli {
                command: other,
                ..cli
            },
            &cwd,
            repo_root.as_deref(),
        ),
    }
}

fn execute_with_env(cli: Cli, cwd: &Path, repo_root: Option<&Path>) -> Result<i32, String> {
    let env = load_environment(cwd).map_err(|e| e.to_string())?;
    let cache = env.paths.cache();

    match cli.command {
        Some(Commands::Rpc) => cmd_rpc(&env, repo_root),
        Some(Commands::Pack { action }) => cmd_pack(&env, action, cli.json),
        Some(Commands::Trust { path, revoke, list }) => cmd_trust(
            &env.paths.trust_file,
            repo_root.unwrap_or(cwd),
            path,
            revoke,
            list,
        ),
        Some(Commands::Skill { action }) => {
            let host = crate::probe::hw::hostname();
            let md = generate_skill_md(&env.catalog, &env.user, &host);
            match action {
                SkillCmd::Print => {
                    print!("{md}");
                    Ok(0)
                }
                SkillCmd::Install { agent } => {
                    let installed = install_skill(&md, &agent)?;
                    for p in installed {
                        println!("installed -> {}", p.display());
                    }
                    Ok(0)
                }
            }
        }
        Some(Commands::For { intent }) => {
            let facts = collect_local_facts(
                &env.catalog,
                &env.user,
                &env.repo_ctx,
                repo_root,
                &cache,
                &ProbeOptions {
                    fresh: cli.fresh,
                    ..ProbeOptions::default()
                },
            );
            let q = intent.as_deref().unwrap_or("list");
            if q.eq_ignore_ascii_case("list") {
                if cli.json {
                    let map: indexmap::IndexMap<&str, &str> = env
                        .catalog
                        .intents
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.title.as_str()))
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?
                    );
                } else {
                    for (k, v) in &env.catalog.intents {
                        println!("{k:<12} {}", v.title);
                    }
                }
                return Ok(0);
            }
            let resolved = resolve_intent(&env.catalog, q).map_err(|e| e.to_string())?;
            let peers = load_cached_peers(&env.user, &facts.host, &cache);
            let eval = evaluate_intent(resolved, &facts, &env.repo_ctx, &peers);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&eval).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_intent(&eval));
            }
            Ok(0)
        }
        Some(Commands::Ls { group }) => {
            let facts = collect_local_facts(
                &env.catalog,
                &env.user,
                &env.repo_ctx,
                repo_root,
                &cache,
                &ProbeOptions {
                    fresh: cli.fresh,
                    ..ProbeOptions::default()
                },
            );
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&facts).map_err(|e| e.to_string())?
                );
            } else {
                print!(
                    "{}",
                    render_tree_view(&env.catalog, &env.user, &facts, group.as_deref())
                );
            }
            Ok(0)
        }
        Some(Commands::Why { tool }) => {
            let facts = collect_local_facts(
                &env.catalog,
                &env.user,
                &env.repo_ctx,
                repo_root,
                &cache,
                &ProbeOptions {
                    fresh: cli.fresh,
                    ..ProbeOptions::default()
                },
            );
            if cli.json {
                let canon = env.catalog.resolve_tool_id(&tool);
                let payload = serde_json::json!({
                    "query": tool,
                    "canonical": canon,
                    "spec": env.catalog.tools.get(canon),
                    "observed": facts.tools.get(canon),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_why(&env.catalog, &facts, &tool));
            }
            Ok(0)
        }
        Some(Commands::Has { tools }) => {
            let facts = collect_local_facts(
                &env.catalog,
                &env.user,
                &env.repo_ctx,
                repo_root,
                &cache,
                &ProbeOptions {
                    fresh: cli.fresh,
                    ..ProbeOptions::default()
                },
            );
            let local_which = check_specific_tools(&tools, &env.catalog, &facts, repo_root);
            let results = fetch_fleet(
                &env.user,
                facts,
                local_which,
                &cache,
                &FetchOptions {
                    fresh: cli.fresh,
                    offline: cli.offline,
                    tools: tools.clone(),
                    ..FetchOptions::default()
                },
            );
            if cli.json {
                let mut out = serde_json::Map::new();
                for raw in &tools {
                    let canon = env.catalog.resolve_tool_id(raw);
                    let mut per_host = serde_json::Map::new();
                    for hr in &results {
                        let obs = hr
                            .which
                            .get(raw)
                            .or_else(|| hr.facts.as_ref().and_then(|f| f.tools.get(canon)));
                        per_host.insert(
                            hr.host.clone(),
                            serde_json::to_value(obs).unwrap_or(serde_json::Value::Null),
                        );
                    }
                    out.insert(raw.clone(), serde_json::Value::Object(per_host));
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_has(&env.catalog, &tools, &results));
            }
            Ok(0)
        }
        Some(Commands::Hosts) => {
            let facts = collect_local_facts(
                &env.catalog,
                &env.user,
                &env.repo_ctx,
                repo_root,
                &cache,
                &ProbeOptions {
                    fresh: cli.fresh,
                    ..ProbeOptions::default()
                },
            );
            let local_host = facts.host.clone();
            let results = fetch_fleet(
                &env.user,
                facts,
                BTreeMap::default(),
                &cache,
                &FetchOptions {
                    fresh: cli.fresh,
                    offline: cli.offline,
                    ..FetchOptions::default()
                },
            );
            if cli.json {
                let map: serde_json::Map<String, serde_json::Value> = results
                    .iter()
                    .map(|hr| {
                        (
                            hr.host.clone(),
                            serde_json::json!({
                                "online": hr.online,
                                "received_at": hr.received_at,
                                "facts": hr.facts,
                                "error": hr.error,
                            }),
                        )
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_hosts(&env.user, &local_host, &results));
            }
            Ok(0)
        }
        Some(Commands::Doctor) => {
            let mut sysctls = Vec::new();
            let mut env_vars = Vec::new();
            for rule in env.user.doctor.values() {
                if let Some(k) = rule.fact.strip_prefix("sysctl.") {
                    sysctls.push(k.to_owned());
                } else if let Some(k) = rule.fact.strip_prefix("env.") {
                    env_vars.push(k.to_owned());
                }
            }
            let facts = collect_local_facts(
                &env.catalog,
                &env.user,
                &env.repo_ctx,
                repo_root,
                &cache,
                &ProbeOptions {
                    fresh: true,
                    extra_sysctls: sysctls.clone(),
                    extra_env_vars: env_vars.clone(),
                },
            );
            let fetched = fetch_fleet(
                &env.user,
                facts,
                BTreeMap::default(),
                &cache,
                &FetchOptions {
                    fresh: true,
                    offline: cli.offline,
                    sysctls,
                    env_vars,
                    ..FetchOptions::default()
                },
            );
            let snapshots: Vec<HostDoctorSnapshot> = fetched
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
            let report = evaluate_doctor(&env.user.doctor, &snapshots, &env.repo_ctx);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_doctor(&report));
            }
            Ok(i32::from(!report.ok))
        }
        None | Some(Commands::Refresh) => {
            let fresh = cli.fresh || matches!(cli.command, Some(Commands::Refresh));
            let facts = collect_local_facts(
                &env.catalog,
                &env.user,
                &env.repo_ctx,
                repo_root,
                &cache,
                &ProbeOptions {
                    fresh,
                    ..ProbeOptions::default()
                },
            );
            if cli.json {
                let payload = serde_json::json!({
                    "schema": SCHEMA_VERSION,
                    "host": facts.host,
                    "meta": env.user.hosts.get(facts.host.as_str()),
                    "facts": facts,
                    "warnings": env.catalog.warnings,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                let default_view = if cli.view.is_none()
                    && env.user.default_view.is_none()
                    && !io::stdout().is_terminal()
                {
                    Some("agent")
                } else {
                    cli.view.as_deref()
                };
                let view = env.catalog.view(default_view);
                print!(
                    "{}",
                    render_summary(&env.catalog, &env.user, &facts, &view, cli.all)
                );
            }
            Ok(0)
        }
        Some(Commands::Completions { .. } | Commands::Init { .. }) => Ok(0),
        #[cfg(feature = "schema")]
        Some(Commands::Schema { .. }) => Ok(0),
    }
}

fn cmd_rpc(env: &crate::config::LoadedEnv, repo_root: Option<&Path>) -> Result<i32, String> {
    let stdin = io::stdin();
    let mut line = String::new();
    let mut handle = stdin.lock();
    let bytes = handle
        .read_line(&mut line)
        .map_err(|e| format!("failed reading rpc stdin: {e}"))?;
    if bytes == 0 || bytes > MAX_RPC_REQUEST_BYTES {
        return Err("invalid or oversized rpc request".to_owned());
    }

    let req: RpcRequest =
        serde_json::from_str(line.trim()).map_err(|e| format!("invalid rpc json: {e}"))?;

    if req.protocol != PROTOCOL_VERSION {
        let resp = RpcResponse {
            protocol: PROTOCOL_VERSION,
            id: req.id,
            routier_version: env!("CARGO_PKG_VERSION").to_owned(),
            ok: false,
            error: Some(format!("unsupported protocol {}", req.protocol)),
            facts: None,
            which: BTreeMap::default(),
        };
        println!("{}", encode_response(&resp).map_err(|e| e.to_string())?);
        return Ok(0);
    }

    let facts = collect_local_facts(
        &env.catalog,
        &env.user,
        &env.repo_ctx,
        repo_root,
        &env.paths.cache(),
        &ProbeOptions {
            fresh: req.fresh,
            extra_sysctls: req.sysctls,
            extra_env_vars: req.env_vars,
        },
    );

    let which = match req.op {
        RpcOp::Has => check_specific_tools(&req.tools, &env.catalog, &facts, repo_root),
        RpcOp::Facts => BTreeMap::default(),
    };

    let resp = RpcResponse {
        protocol: PROTOCOL_VERSION,
        id: req.id,
        routier_version: env!("CARGO_PKG_VERSION").to_owned(),
        ok: true,
        error: None,
        facts: Some(facts),
        which,
    };

    let frame = encode_response(&resp).map_err(|e| e.to_string())?;
    let mut out = io::stdout().lock();
    writeln!(out, "{frame}").map_err(|e| e.to_string())?;
    let _ = out.flush();
    Ok(0)
}

fn cmd_pack(env: &crate::config::LoadedEnv, action: PackCmd, as_json: bool) -> Result<i32, String> {
    match action {
        PackCmd::List => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&env.catalog.packs).map_err(|e| e.to_string())?
                );
            } else {
                for p in &env.catalog.packs {
                    println!(
                        "{:<18} {:<8} ({:?})  {}",
                        p.id, p.version, p.trust, p.description
                    );
                }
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
                let raw = fs::read_to_string(&p)
                    .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
                let parsed: PackFile = toml::from_str(&raw)
                    .map_err(|e| format!("TOML error in {}:\n{e}", p.display()))?;
                vec![parsed]
            } else {
                all_builtin_packs()?
            };

            let reports: Vec<_> = packs.iter().map(|p| validate_pack(p, &leak_ctx)).collect();
            let all_ok = reports.iter().all(|r| r.ok);

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&reports).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_pack_validation(&reports));
            }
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
) -> Result<i32, String> {
    let mut store = TrustStore::load(trust_file);
    if list {
        if store.files.is_empty() {
            println!("no trusted repo configs");
        } else {
            for (k, v) in &store.files {
                println!("{v:.12}  {k}");
            }
        }
        return Ok(0);
    }

    let target = path.unwrap_or_else(|| repo_root.join(".routier.toml"));
    if revoke {
        let removed = store.revoke_file(&target);
        store.save(trust_file).map_err(|e| e.to_string())?;
        if removed {
            println!("revoked trust -> {}", target.display());
        } else {
            println!("not trusted: {}", target.display());
        }
        return Ok(0);
    }

    let bytes = fs::read(&target).map_err(|e| format!("cannot read {}: {e}", target.display()))?;
    // Verify valid RepoConfig before trusting
    let raw = String::from_utf8_lossy(&bytes);
    let _: routier_core::model::RepoConfig =
        toml::from_str(&raw).map_err(|e| format!("invalid .routier.toml:\n{e}"))?;
    let (key, digest) = store.trust_file(&target, &bytes);
    store.save(trust_file).map_err(|e| e.to_string())?;
    println!("trusted {key} (sha256:{})", &digest[..12]);
    Ok(0)
}

fn cmd_init(force: bool) -> Result<i32, String> {
    let paths = crate::config::AppPaths::discover().map_err(|e| e.to_string())?;
    if paths.config_file.exists() && !force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            paths.config_file.display()
        ));
    }
    if let Some(parent) = paths.config_file.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let host = crate::probe::hw::hostname();
    let template = format!(
        "#:schema https://raw.githubusercontent.com/nowaalex/routier/main/schemas/config.schema.json\n\
         # Routier user configuration\n\
         schema = 1\n\
         \n\
         # Active packs in low-to-high priority order (built-ins + optional local .toml files)\n\
         packs = [\"std/base\", \"std/rust\", \"std/web\", \"std/python\", \"std/go\", \"std/profile\", \"std/debug\", \"std/desktop\"]\n\
         default_view = \"agent\"\n\
         \n\
         # Local host metadata (add more [hosts.<name>] entries for an SSH fleet)\n\
         [hosts.{host}]\n\
         role = \"workstation\"\n\
         tags = [\"dev\"]\n\
         \n\
         # Example: move a tool to a personal group or hide an unwanted tool\n\
         # [groups.favourites]\n\
         # title = \"Favourites\"\n\
         # rank = 1\n\
         # [tools.rg]\n\
         # in = \"favourites\"\n\
         # [tools.sccache]\n\
         # remove = true\n\
         \n\
         # Example: declarative doctor check\n\
         # [doctor.rustc-drift]\n\
         # fact = \"tool.rustc.version\"\n\
         # assert = {{ kind = \"same-fleet\" }}\n"
    );
    fs::write(&paths.config_file, template).map_err(|e| e.to_string())?;
    println!("created {}", paths.config_file.display());
    Ok(0)
}

#[cfg(feature = "schema")]
fn cmd_schema(write_dir: Option<&Path>) -> Result<i32, String> {
    use routier_core::model::{PackFile, RepoConfig, UserConfig};
    use routier_core::wire::{RpcRequest, RpcResponse};

    let schemas = [
        ("pack.schema.json", schemars::schema_for!(PackFile)),
        ("config.schema.json", schemars::schema_for!(UserConfig)),
        ("repo.schema.json", schemars::schema_for!(RepoConfig)),
        ("rpc-request.schema.json", schemars::schema_for!(RpcRequest)),
        (
            "rpc-response.schema.json",
            schemars::schema_for!(RpcResponse),
        ),
    ];

    if let Some(dir) = write_dir {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        for (name, schema) in schemas {
            let mut txt = serde_json::to_string_pretty(&schema).map_err(|e| e.to_string())?;
            txt.push('\n');
            fs::write(dir.join(name), txt).map_err(|e| e.to_string())?;
        }
        println!("wrote JSON schemas into {}", dir.display());
    } else {
        let txt = serde_json::to_string_pretty(&schemas[0].1).map_err(|e| e.to_string())?;
        println!("{txt}");
    }
    Ok(0)
}
