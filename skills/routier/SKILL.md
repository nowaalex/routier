---
name: routier
description: >-
  Discover installed build, test, profiling, debugging, desktop, and code-search
  tools plus hardware capabilities, host roles, and caveats locally or across an
  SSH fleet via `routier`.
---

# Routier Tooling & Host Inventory

Before probing with `which`, package managers, `lscpu`, or SSH for dev/build/profiling
tools — or before deciding which tool or host fits a task — run:

- `routier` — compact summary of this host's CPU/RAM/GPU/power, core tool versions, and installed tools by category
- `routier for <intent>` — **which installed tool fits which job**, exact commands, and caveats (`routier for list` lists all intents)
- `routier pick <intent>` — evidence-based host recommendation across the fleet (supports `--need <tools>` and `--prefer`)
- `routier guide` — human-readable fleet atlas (host strengths/caveats + task matrix)
- `routier ls [group]` — inspect the full hierarchical tool tree or drill into one category
- `routier has <tool>` — live availability and versions across all configured hosts (supports crate/package aliases)
- `routier hosts` — live one-line status of all configured hosts (role, CPU/RAM, load, power, GPU, reachability)
- `routier doctor` — declarative cross-host drift and environment checks

Pick the right tool for the actual task; do not run profilers or extra analyzers unless needed.
