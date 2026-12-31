# Agent rules for routier

- Work in a Layr line, not a Git worktree. From the `main` line:
  1. `layr -p routier fork <task> --from main --mount all`, then work in the folder it prints.
  2. Commit with `layr snap -m "<title>"`. Layr tracks edits itself; there is no add step.
  3. Before opening a pull request or landing: `layr pull origin --fetch-only`, then `layr git rebase origin/main`.
  4. Publish with `layr push origin --branch <task>` (or `layr land` into `main` + `layr push origin`).
  5. After merge: `layr pull origin` in `main`, then `layr close <task>`.
- Always pass `just check` before committing/pushing (`fmt-check`, strict `clippy -D warnings`, `nextest`, `schemas-check`, `pack-check`, `cargo-deny`, `cargo-shear`, `taplo check`, `shellcheck`, and AST production token budgets).
- Production code under `crates/*/src/` is strictly panic-free and safe: `unsafe_code = "forbid"`, and `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, `dbg_macro` are all `deny`.
- Keep `crates/routier-core` 100% pure (zero `std::fs`, `std::process`, `std::env`, or `std::net` imports — enforced by `token_budget_guard`).
- Keep TOML schemas strictly typed (`deny_unknown_fields`, zero `#[serde(untagged)]`, zero `#[serde(flatten)]`). Regenerate `schemas/*.json` via `just schemas` whenever schema-backed types change.
- Write everything in this repository in English. Use Conventional Commits (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`, `ci:`).
