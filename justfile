# Routier developer recipes (`just --list`)
set shell := ["bash", "-euo", "pipefail", "-c"]

# Default recipe: run full local quality gate
default: check

# Full verification gate (format, strict clippy, tests, token budgets, schemas, packs, deny, shear, toml, shellcheck)
check: fmt-check clippy test token-budget schemas-check pack-check deny shear toml-check shellcheck

# Format Rust and TOML sources
fmt:
    cargo fmt --all
    taplo fmt

# Check Rust formatting without modifying files
fmt-check:
    cargo fmt --all -- --check

# Maximum-strictness Clippy across all targets & features (no unwrap/expect/panic/unsafe)
clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Run tests with cargo-nextest (fast parallel runner)
test:
    cargo nextest run --workspace --all-features

# Run tests with standard cargo test (includes doc-tests)
test-all:
    cargo test --workspace --all-features

# Run extended Layer 1 property tests (512 random cases per property)
proptest:
    PROPTEST_CASES=512 cargo nextest run --workspace --all-features --test proptest_core --test metadata_tests

# Run AST production token-budget & core purity guard (with per-file report)
token-budget:
    cargo test --test token_budget_guard -- --nocapture

# Regenerate JSON Schemas from Rust types
schemas:
    cargo run --features schema -- schema --write-dir schemas

# Verify committed JSON Schemas match current Rust types
schemas-check:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cargo run --features schema -- schema --write-dir "$tmp"
    diff -ru schemas "$tmp"

# Validate all embedded packs (strict schema + leak scanner)
pack-check:
    cargo run -- pack check

# Audit dependency licenses, advisories, bans, and sources
deny:
    cargo deny check

# Detect unused Rust dependencies (Rust counterpart to knip)
shear:
    cargo shear

# Validate TOML formatting and syntax
toml-check:
    taplo check

# Lint POSIX installer script
shellcheck:
    shellcheck install.sh

# Cross-check macOS ARM64 target locally
cross-macos:
    cargo check --target aarch64-apple-darwin --workspace --all-features

# Build optimized release binary
build:
    cargo build --release

# Build and install release binary into ~/.local/bin/routier
install: build
    mkdir -p "$HOME/.local/bin"
    cp target/release/routier "$HOME/.local/bin/routier"
    chmod 0755 "$HOME/.local/bin/routier"
    "$HOME/.local/bin/routier" --version

# Benchmark release binary locally with hyperfine
bench: build
    target/release/routier > /dev/null
    hyperfine --warmup 5 'target/release/routier' 'target/release/routier --json'
