<div align="center">

<img src="assets/icon.svg" width="96" height="96" alt="Routier">

# routier

**Live hardware, toolchain, and multi-host capability registry for coding agents (and humans).**

[![CI](https://github.com/nowaalex/routier/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nowaalex/routier/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nowaalex/routier)](https://github.com/nowaalex/routier/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

<p>
  <img src="assets/hero.webp" width="840" alt="Routier — maritime navigator's chart linking a laptop outpost, a build-hub lighthouse, and a container and GPU shipyard">
</p>

</div>

Named after the maritime *routier* (*rutter*) — a navigator's compact handbook of every port, its provisions, and its hazards — `routier` gives coding agents an instant (~10 ms), token-efficient snapshot of what is installed locally and across an SSH fleet, which tool fits a task, and where hosts have drifted.

---

## Install

### macOS & Linux

```sh
curl -fsSL https://raw.githubusercontent.com/nowaalex/routier/main/install.sh | sh
```

### Windows (PowerShell)

```powershell
irm https://raw.githubusercontent.com/nowaalex/routier/main/install.ps1 | iex
```

### From Source (Cargo)

```sh
cargo install --git https://github.com/nowaalex/routier routier
```

Prebuilt archives (`tar.gz` / `zip`) and `SHA256SUMS.txt` are available on [GitHub Releases](https://github.com/nowaalex/routier/releases).

---

## Quick Start

Zero config required on a single machine:

```sh
# One-command onboarding: creates config + installs skills into detected coding agents
routier setup --discover

# Compact host summary for coding agents
routier

# Human-readable fleet atlas (what each host is for + task matrix)
routier guide

# Live evidence-based host recommendation for a task
routier pick build --need cargo
```

You can also install the agent skill via the [Agent Skills](https://skills.sh) ecosystem:

```sh
npx skills add nowaalex/routier
```

To onboard a remote Linux/macOS SSH peer in one command:

```sh
routier bootstrap <host> --copy-config
```

---

## Commands

| Command | Purpose |
|---|---|
| `routier` | Compact host hardware/GPU/power summary and categorized tools (`--view agent\|tree\|minimal`, `--all`) |
| `routier ls [group]` | Full hierarchical tool tree (or drill into one branch like `routier ls rust`) |
| `routier for <intent>` | Installed tool picks, exact commands, caveats, and peer hints (`routier for list`, natural phrases supported) |
| `routier guide` | Human-readable fleet atlas: host strengths/caveats + task-to-host matrix |
| `routier pick [intent\|tool]` | Evidence-based host recommendation (`--need`, `--tag`, `--gpu any\|discrete`, `--ac`, `--min-threads`, `--prefer`) |
| `routier has <tool...>` | Live availability and versions across local + fleet hosts (supports package/crate aliases) |
| `routier hosts` (alias: `fleet`) | Parallel live status, versions, hardware, and offline causes of configured SSH hosts (`--full` for full JSON facts) |
| `routier doctor` | Declarative cross-host drift, sysctl, env (SHA-256 redacted), and custom service checks |
| `routier why <tool>` | Provenance chain and detection details (`Metadata` vs `Subprocess` vs `Cache`) |
| `routier config [example\|check\|path]` | Print annotated TOML cheat sheet, validate active config, or show config path |
| `routier pack list\|check [file]` | List active packs or validate & leak-scan a shareable pack (`validate` alias) |
| `routier trust [path]` | Approve or revoke a repo-local `.routier.toml` by SHA-256 digest |
| `routier setup [--discover\|--check]` | One-command onboarding: starter config (with SSH/Tailscale discovery) + agent skills |
| `routier bootstrap <host>\|--all` (alias: `upgrade`) | Install/upgrade `routier` on remote SSH peer(s), register them in config, and optionally `--copy-config` (syncs config, local packs, and skills) or `--sync-skills` |
| `routier skill install\|check\|print` | Auto-detect installed coding agents and install/check tailored `SKILL.md` (`--agent auto`) |

Pass `--json` to any read command for machine-readable output, `--fresh` to bypass caches, or `--offline` to skip SSH.

---

## Shareable Packs & Strictly-Typed TOML

Routier separates **stable tool identity** from **hierarchy placement** (`in = "<group>"`), uses strictly-typed TOML (`deny_unknown_fields`, validated IDs/binary names, closed OS/arch/probe enums, discriminated assertions), and publishes JSON Schemas in [`schemas/`](schemas/) so editors like VS Code, Zed, and Neovim give full autocomplete and type checking via `#:schema`:

```toml
#:schema https://raw.githubusercontent.com/nowaalex/routier/main/schemas/pack.schema.json
schema = 1

[pack]
id = "acme/rust-perf"
version = "0.1.0"
description = "Curated Rust performance and profiling hierarchy"
requires = ["std/rust"]

[groups.perf-cpu]
in = "profile"
title = "CPU Sampling"
rank = 51

[tools.samply]
in = "perf-cpu"

[intents.profile.pick.samply]
for = "low-overhead CPU sampling (Firefox Profiler UI)"
run = ["samply record --save-only -o profile.json.gz -- <cmd>"]
```

Validate any pack before sharing (checks strict schema, prohibited Unicode bidi/control chars, and accidental hostname/IP/home-path leaks):

```sh
routier pack check ./my-pack.toml
```

See [`examples/multi-host-rust-fleet.toml`](examples/multi-host-rust-fleet.toml) for a complete multi-host fleet config with custom probes and `doctor` rules.

---

## Security Model

- **Shareable packs are strictly data-only:** packs cannot define SSH hosts, custom probes, or `version_cmd` executions; they may only reference built-in audited `builtin:*` probe recipes and cannot override detection fields on built-in tools.
- **Repo `.routier.toml` files are untrusted by default:** untrusted repo files cannot add tools or inject prose into agent output until explicitly approved by SHA-256 via `routier trust` (automatically invalidated on edit).
- **Safe probing:** never indexes or executes binaries inside the current repository (`node_modules/.bin`), skips WSL2 `/mnt/*` mounts and Windows Store stub aliases, guards against macOS Xcode CLT GUI prompts, and kills timed-out subprocess trees (`ProcessGroup` / `JobObject`).
- **No `sync` needed:** remote peers return raw facts over a quoting-free stdin JSON RPC (`routier _rpc` → `ROUTIER1 ...`); your local client evaluates all packs, intents, and views.

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
