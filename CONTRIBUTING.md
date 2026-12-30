# Contributing to Routier

## Development

Run the full local quality gate via [`just`](https://github.com/casey/just):

```sh
just check       # fmt, strict clippy, nextest, schemas, pack-check, cargo-deny, cargo-shear, taplo, shellcheck
just proptest    # 512 random property-test cases per invariant
just fmt         # format Rust (rustfmt.toml) and TOML (taplo)
```

Or without `just`:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo deny check
```

After changing any schema-backed types in `routier-core`, regenerate the JSON Schemas:

```sh
cargo run --features schema -- schema --write-dir schemas
```

## Authoring a Shareable Pack

1. Create a `.toml` file following `schemas/pack.schema.json` (see `crates/routier/packs/*.toml` for examples).
2. Keep packs strictly declarative: use flat stable tool IDs with `in = "<group>"` pointers, reference only built-in `probe = "builtin:*"` recipes, and avoid personal hostnames, IPs, or home paths in notes.
3. Validate your pack locally before sharing:

```sh
routier pack check ./my-pack.toml
```

## Workspace Structure

- `crates/routier-core` — 100% pure core (no filesystem, process, env, or network I/O): models, layered pack merging with provenance & trust guards, intent resolver, doctor engine, wire framing.
- `crates/routier` — cross-platform probers (`sysinfo`, `starship-battery`, metadata version readers, supervised subprocesses via `process-wrap`), caching, SSH `_rpc`, render views, and CLI.
- `crates/routier/packs` — embedded official standard packs.
- `schemas` — generated JSON Schemas validated in CI.
