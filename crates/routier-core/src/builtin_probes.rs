use regex_lite::Regex;

use crate::types::BuiltinProbeId;

/// Built-in audited version & identity probe recipe.
///
/// Only binaries backed by a reviewed built-in recipe (or explicitly authorized
/// via `version_cmd` in trusted local user config) are ever executed for version probing.
#[derive(Debug, Clone)]
pub struct BuiltinProbeRecipe {
    pub id: BuiltinProbeId,
    pub args: &'static [&'static str],
    pub capture_stderr: bool,
    /// If present, output must match this regex to verify the executable's
    /// identity (prevents e.g. shadow-utils `/usr/bin/sg` masquerading as `ast-grep`).
    pub identity_regex: Option<&'static str>,
    /// Extracts the clean version string (capture group 1 if present, else full match).
    pub version_regex: &'static str,
    /// Optional Cargo crate name for zero-spawn metadata resolution.
    pub cargo_crate: Option<&'static str>,
    /// Optional Pacman / dpkg / Homebrew package names for zero-spawn metadata resolution.
    pub pkg_names: &'static [&'static str],
}

/// Outcome of parsing a built-in version/identity probe's stdout/stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeParseOutcome {
    /// Executable identity verified (or not required); optional extracted version.
    Verified(Option<String>),
    /// Executable output did not match the expected identity regex (e.g. shadow-utils `sg`).
    IdentityMismatch,
}

impl BuiltinProbeRecipe {
    /// Parse raw command output using this recipe's identity and version regexes.
    pub fn parse_output(&self, raw: &str) -> ProbeParseOutcome {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return if self.identity_regex.is_some() {
                ProbeParseOutcome::IdentityMismatch
            } else {
                ProbeParseOutcome::Verified(None)
            };
        }
        if let Some(id_re) = self.identity_regex
            && let Ok(re) = Regex::new(id_re)
            && !re.is_match(trimmed)
        {
            return ProbeParseOutcome::IdentityMismatch;
        }
        if let Ok(ver_re) = Regex::new(self.version_regex)
            && let Some(caps) = ver_re.captures(trimmed)
        {
            let val = caps
                .get(1)
                .or_else(|| caps.get(0))
                .map(|m| m.as_str().trim().to_owned());
            return ProbeParseOutcome::Verified(val);
        }
        let first = trimmed.lines().next().unwrap_or("").trim();
        let cut = first
            .split(" (")
            .next()
            .unwrap_or(first)
            .split(" Copyright")
            .next()
            .unwrap_or(first);
        ProbeParseOutcome::Verified(Some(cut.chars().take(40).collect()))
    }
}

/// All audited built-in probe recipes.
pub const BUILTIN_PROBES: &[BuiltinProbeRecipe] = &[
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Rustc,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^rustc "),
        version_regex: r"^rustc\s+(\S+)",
        cargo_crate: None,
        pkg_names: &[],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Cargo,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^cargo "),
        version_regex: r"^cargo\s+(\S+)",
        cargo_crate: None,
        pkg_names: &[],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::CargoNextest,
        args: &["-V"],
        capture_stderr: false,
        identity_regex: Some(r"^cargo-nextest "),
        version_regex: r"^cargo-nextest\s+(\S+)",
        cargo_crate: Some("cargo-nextest"),
        pkg_names: &["cargo-nextest"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Just,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^just "),
        version_regex: r"^just\s+(\S+)",
        cargo_crate: Some("just"),
        pkg_names: &["just"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Node,
        args: &["-v"],
        capture_stderr: false,
        identity_regex: Some(r"^v\d+\."),
        version_regex: r"^v(\S+)",
        cargo_crate: None,
        pkg_names: &["nodejs", "node"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Pnpm,
        args: &["-v"],
        capture_stderr: false,
        identity_regex: Some(r"^\d+\.\d+"),
        version_regex: r"^(\S+)",
        cargo_crate: None,
        pkg_names: &["pnpm"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Bun,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^\d+\.\d+"),
        version_regex: r"^(\S+)",
        cargo_crate: None,
        pkg_names: &["bun"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Deno,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^deno "),
        version_regex: r"^deno\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["deno"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Clang,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"(?i)clang"),
        version_regex: r"(?i)clang version\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["clang"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Gcc,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"(?i)gcc"),
        version_regex: r"(\d+\.\d+\.\d+)",
        cargo_crate: None,
        pkg_names: &["gcc"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Mold,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^mold "),
        version_regex: r"^mold\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["mold"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::LdLld,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"(?i)LLD"),
        version_regex: r"(?i)LLD\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["lld"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Python3,
        args: &["-V"],
        capture_stderr: true,
        identity_regex: Some(r"^Python "),
        version_regex: r"^Python\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["python", "python3"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Uv,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^uv "),
        version_regex: r"^uv\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["uv"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Ruff,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^ruff "),
        version_regex: r"^ruff\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["ruff"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Zig,
        args: &["version"],
        capture_stderr: false,
        identity_regex: Some(r"^\d+\.\d+"),
        version_regex: r"^(\S+)",
        cargo_crate: None,
        pkg_names: &["zig"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Go,
        args: &["version"],
        capture_stderr: false,
        identity_regex: Some(r"^go version "),
        version_regex: r"^go version go(\S+)",
        cargo_crate: None,
        pkg_names: &["go"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Git,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^git version "),
        version_regex: r"^git version\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["git"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Docker,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"(?i)Docker version"),
        version_regex: r"(?i)Docker version\s+([^,\s]+)",
        cargo_crate: None,
        pkg_names: &["docker"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Podman,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"(?i)podman version"),
        version_regex: r"(?i)podman version\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["podman"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::WasmPack,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^wasm-pack "),
        version_regex: r"^wasm-pack\s+(\S+)",
        cargo_crate: Some("wasm-pack"),
        pkg_names: &["wasm-pack"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::RustAnalyzer,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^rust-analyzer "),
        version_regex: r"^rust-analyzer\s+(\S+)",
        cargo_crate: None,
        pkg_names: &["rust-analyzer"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::CargoFuzz,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^cargo-fuzz "),
        version_regex: r"^cargo-fuzz\s+(\S+)",
        cargo_crate: Some("cargo-fuzz"),
        pkg_names: &["cargo-fuzz"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Rg,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^ripgrep "),
        version_regex: r"^ripgrep\s+(\S+)",
        cargo_crate: Some("ripgrep"),
        pkg_names: &["ripgrep"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Fd,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^fd "),
        version_regex: r"^fd\s+(\S+)",
        cargo_crate: Some("fd-find"),
        pkg_names: &["fd", "fd-find"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::AstGrep,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"^(?:ast-grep|sg)\s+\d+\."),
        version_regex: r"^(?:ast-grep|sg)\s+(\S+)",
        cargo_crate: Some("ast-grep"),
        pkg_names: &["ast-grep"],
    },
    BuiltinProbeRecipe {
        id: BuiltinProbeId::Yq,
        args: &["--version"],
        capture_stderr: false,
        identity_regex: Some(r"(?i)yq"),
        version_regex: r"v?(\d+\.\d+\.\d+\S*)",
        cargo_crate: None,
        pkg_names: &["yq", "go-yq"],
    },
];

/// Look up an audited built-in probe recipe by its closed enum ID.
///
/// Exhaustive match guarantees at compile time that every `BuiltinProbeId`
/// maps to a valid static recipe without panicking or bounds checks.
pub fn lookup_builtin_probe(id: BuiltinProbeId) -> &'static BuiltinProbeRecipe {
    let idx = match id {
        BuiltinProbeId::Rustc => 0,
        BuiltinProbeId::Cargo => 1,
        BuiltinProbeId::CargoNextest => 2,
        BuiltinProbeId::Just => 3,
        BuiltinProbeId::Node => 4,
        BuiltinProbeId::Pnpm => 5,
        BuiltinProbeId::Bun => 6,
        BuiltinProbeId::Deno => 7,
        BuiltinProbeId::Clang => 8,
        BuiltinProbeId::Gcc => 9,
        BuiltinProbeId::Mold => 10,
        BuiltinProbeId::LdLld => 11,
        BuiltinProbeId::Python3 => 12,
        BuiltinProbeId::Uv => 13,
        BuiltinProbeId::Ruff => 14,
        BuiltinProbeId::Zig => 15,
        BuiltinProbeId::Go => 16,
        BuiltinProbeId::Git => 17,
        BuiltinProbeId::Docker => 18,
        BuiltinProbeId::Podman => 19,
        BuiltinProbeId::WasmPack => 20,
        BuiltinProbeId::RustAnalyzer => 21,
        BuiltinProbeId::CargoFuzz => 22,
        BuiltinProbeId::Rg => 23,
        BuiltinProbeId::Fd => 24,
        BuiltinProbeId::AstGrep => 25,
        BuiltinProbeId::Yq => 26,
    };
    &BUILTIN_PROBES[idx]
}
