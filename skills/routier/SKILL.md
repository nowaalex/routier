---
name: routier
description: >-
  Discover installed build, test, search, profiling, debugging, and desktop tools
  plus live hardware, host routing, and cross-host drift via `routier`.
---

# Routier Tooling & Host Inventory

Before probing with `which`, package managers, `lscpu`, or SSH for dev tools — or
before deciding which tool or host fits a task — run:

- `routier` — this host's CPU/RAM/GPU/power, core versions, and installed tools
- `routier for <intent>` — recommended installed tools, exact commands, and caveats (`build`, `test`, `rust`, `web`, `python`, `go`, `search`, `profile`, `bench`, `debug`, `desktop`, `remote`)
- `routier pick <intent|tool>` — live evidence-based host recommendation (`--need`, `--tag`, `--gpu discrete`, `--ac`, `--min-threads`)
- `routier has <tool...>` — live availability and versions across configured hosts
- `routier hosts` — live status, versions, and errors of all configured hosts
- `routier guide` — human-readable fleet atlas (host roles, caveats, and task matrix)
- `routier doctor` — cross-host drift and environment checks
- `routier config example` — concise TOML reference for customizing tools, probes, hosts, and rules

Pick the right tool for the actual task; do not run profilers or extra analyzers unless needed.
