use regex_lite::Regex;

use crate::types::BuiltinProbeId;
use BuiltinProbeId::{
    AstGrep, Bun, Cargo, CargoFuzz, CargoNextest, Clang, Deno, Docker, Fd, Gcc, Git, Go, Just,
    LdLld, Mold, Node, Pnpm, Podman, Python3, Rg, Ruff, RustAnalyzer, Rustc, Uv, WasmPack, Yq, Zig,
};

/// Built-in audited version & identity probe recipe.
#[derive(Debug, Clone)]
pub struct BuiltinProbeRecipe {
    pub id: BuiltinProbeId,
    pub args: &'static [&'static str],
    pub capture_stderr: bool,
    pub identity_regex: Option<&'static str>,
    pub version_regex: &'static str,
    pub pkg_names: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeParseOutcome {
    Verified(Option<String>),
    IdentityMismatch,
}

impl BuiltinProbeRecipe {
    pub fn parse_output(&self, raw: &str) -> ProbeParseOutcome {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return if self.identity_regex.is_some() {
                ProbeParseOutcome::IdentityMismatch
            } else {
                ProbeParseOutcome::Verified(None)
            };
        }
        if self.id == Yq {
            return parse_yq_output(trimmed);
        }
        if self
            .identity_regex
            .is_some_and(|re| Regex::new(re).is_ok_and(|r| !r.is_match(trimmed)))
        {
            return ProbeParseOutcome::IdentityMismatch;
        }
        if let Ok(re) = Regex::new(self.version_regex)
            && let Some(caps) = re.captures(trimmed)
        {
            return ProbeParseOutcome::Verified(
                caps.get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str().trim().to_owned()),
            );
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

fn parse_yq_output(trimmed: &str) -> ProbeParseOutcome {
    let lower = trimmed.to_ascii_lowercase();
    if !lower.contains("yq") {
        return ProbeParseOutcome::IdentityMismatch;
    }
    let ver = Regex::new(r"v?(\d+\.\d+\.\d+\S*)")
        .ok()
        .and_then(|re| re.captures(trimmed))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str());
    let flavor = if lower.contains("mikefarah") {
        "mikefarah/go"
    } else if Regex::new(r"^yq\s+\d+\.\d+").is_ok_and(|re| re.is_match(trimmed)) {
        "python-jq"
    } else {
        return ProbeParseOutcome::IdentityMismatch;
    };
    ProbeParseOutcome::Verified(Some(
        ver.map_or_else(|| flavor.to_owned(), |v| format!("{v} ({flavor})")),
    ))
}

const fn p(
    id: BuiltinProbeId,
    args: &'static [&'static str],
    id_re: &'static str,
    ver_re: &'static str,
    pkg_names: &'static [&'static str],
) -> BuiltinProbeRecipe {
    BuiltinProbeRecipe {
        id,
        args,
        capture_stderr: false,
        identity_regex: Some(id_re),
        version_regex: ver_re,
        pkg_names,
    }
}

const VER: &[&str] = &["--version"];

/// All audited built-in probe recipes (indexed directly by `BuiltinProbeId as usize`).
pub const BUILTIN_PROBES: &[BuiltinProbeRecipe] = &[
    p(Rustc, VER, r"^rustc ", r"^rustc\s+(\S+)", &[]),
    p(Cargo, VER, r"^cargo ", r"^cargo\s+(\S+)", &[]),
    p(
        CargoNextest,
        &["-V"],
        r"^cargo-nextest ",
        r"^cargo-nextest\s+(\S+)",
        &["cargo-nextest"],
    ),
    p(Just, VER, r"^just ", r"^just\s+(\S+)", &["just"]),
    p(Node, &["-v"], r"^v\d+\.", r"^v(\S+)", &["nodejs", "node"]),
    p(Pnpm, &["-v"], r"^\d+\.\d+", r"^(\S+)", &["pnpm"]),
    p(Bun, VER, r"^\d+\.\d+", r"^(\S+)", &["bun"]),
    p(Deno, VER, r"^deno ", r"^deno\s+(\S+)", &["deno"]),
    p(
        Clang,
        VER,
        r"(?i)clang",
        r"(?i)clang version\s+(\S+)",
        &["clang"],
    ),
    p(Gcc, VER, r"(?i)gcc", r"(\d+\.\d+\.\d+)", &["gcc"]),
    p(Mold, VER, r"^mold ", r"^mold\s+(\S+)", &["mold"]),
    p(LdLld, VER, r"(?i)LLD", r"(?i)LLD\s+(\S+)", &["lld"]),
    BuiltinProbeRecipe {
        capture_stderr: true,
        ..p(
            Python3,
            &["-V"],
            r"^Python ",
            r"^Python\s+(\S+)",
            &["python", "python3"],
        )
    },
    p(Uv, VER, r"^uv ", r"^uv\s+(\S+)", &["uv"]),
    p(Ruff, VER, r"^ruff ", r"^ruff\s+(\S+)", &["ruff"]),
    p(Zig, &["version"], r"^\d+\.\d+", r"^(\S+)", &["zig"]),
    p(
        Go,
        &["version"],
        r"^go version ",
        r"^go version go(\S+)",
        &["go"],
    ),
    p(
        Git,
        VER,
        r"^git version ",
        r"^git version\s+(\S+)",
        &["git"],
    ),
    p(
        Docker,
        VER,
        r"(?i)Docker version",
        r"(?i)Docker version\s+([^,\s]+)",
        &["docker"],
    ),
    p(
        Podman,
        VER,
        r"(?i)podman version",
        r"(?i)podman version\s+(\S+)",
        &["podman"],
    ),
    p(
        WasmPack,
        VER,
        r"^wasm-pack ",
        r"^wasm-pack\s+(\S+)",
        &["wasm-pack"],
    ),
    p(
        RustAnalyzer,
        VER,
        r"^rust-analyzer ",
        r"^rust-analyzer\s+(\S+)",
        &["rust-analyzer"],
    ),
    p(
        CargoFuzz,
        VER,
        r"^cargo-fuzz ",
        r"^cargo-fuzz\s+(\S+)",
        &["cargo-fuzz"],
    ),
    p(Rg, VER, r"^ripgrep ", r"^ripgrep\s+(\S+)", &["ripgrep"]),
    p(Fd, VER, r"^fd ", r"^fd\s+(\S+)", &["fd", "fd-find"]),
    p(
        AstGrep,
        VER,
        r"^(?:ast-grep|sg)\s+\d+\.",
        r"^(?:ast-grep|sg)\s+(\S+)",
        &["ast-grep"],
    ),
    p(
        Yq,
        VER,
        r"(?i)yq",
        r"v?(\d+\.\d+\.\d+\S*)",
        &["yq", "go-yq"],
    ),
];

const _: () = assert!(BUILTIN_PROBES.len() == Yq as usize + 1);

/// Look up an audited built-in probe recipe by its closed enum ID.
pub const fn lookup_builtin_probe(id: BuiltinProbeId) -> &'static BuiltinProbeRecipe {
    &BUILTIN_PROBES[id as usize]
}
