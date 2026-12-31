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
    /// Identity check and version capture (group 1) in one: no match means a different program.
    pub pattern: &'static str,
    /// OS package names that differ from the executable name.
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
        if self.id == Yq {
            if trimmed.to_ascii_lowercase().contains("mikefarah") {
                let ver = Regex::new(r"(?i)\bversion\s+v?(\S+)")
                    .ok()
                    .and_then(|re| re.captures(trimmed))
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str());
                let label = match ver {
                    Some(v) if v.starts_with(|c: char| c.is_ascii_digit()) => {
                        format!("{v} (mikefarah/go)")
                    }
                    _ => "mikefarah/go".to_owned(),
                };
                return ProbeParseOutcome::Verified(Some(label));
            }
            let Some(ver) = Regex::new(r"^yq[ \t]+(\d+\.\d+\S*)")
                .ok()
                .and_then(|re| re.captures(trimmed))
                .and_then(|c| c.get(1))
            else {
                return ProbeParseOutcome::IdentityMismatch;
            };
            return ProbeParseOutcome::Verified(Some(format!("{} (python-jq)", ver.as_str())));
        }
        let Some(caps) = Regex::new(self.pattern)
            .ok()
            .and_then(|re| re.captures(trimmed))
        else {
            return ProbeParseOutcome::IdentityMismatch;
        };
        ProbeParseOutcome::Verified(caps.get(1).map(|m| m.as_str().to_owned()))
    }
}

/// First line of free-form `--version` output without its `<name>` / `version` prefix or trailing notes.
pub fn short_version(raw: &str, name: &str) -> Option<String> {
    let mut s = raw
        .trim()
        .lines()
        .next()?
        .split(" Copyright")
        .next()?
        .trim();
    let stem = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"))
        .unwrap_or(name);
    if !stem.is_empty()
        && s.len() >= stem.len()
        && s.is_char_boundary(stem.len())
        && s[..stem.len()].eq_ignore_ascii_case(stem)
    {
        let rest = &s[stem.len()..];
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            s = rest.trim_start();
            // Skip a leading parenthetical package tag like `grep (GNU grep) 3.12`.
            if let Some(after_open) = s.strip_prefix('(')
                && let Some((_, after_close)) = after_open.split_once(')')
            {
                s = after_close.trim_start();
            }
        }
    }
    s = s.split(" (").next()?.trim();
    if s.len() >= 8
        && s.is_char_boundary(8)
        && s[..7].eq_ignore_ascii_case("version")
        && s.as_bytes()[7].is_ascii_whitespace()
    {
        s = s[8..].trim_start();
    }
    (!s.is_empty()).then(|| s.chars().take(40).collect())
}

const fn p(
    id: BuiltinProbeId,
    args: &'static [&'static str],
    pattern: &'static str,
    pkg_names: &'static [&'static str],
) -> BuiltinProbeRecipe {
    BuiltinProbeRecipe {
        id,
        args,
        pattern,
        pkg_names,
    }
}

const VER: &[&str] = &["--version"];

/// All audited built-in probe recipes (indexed directly by `BuiltinProbeId as usize`).
pub const BUILTIN_PROBES: &[BuiltinProbeRecipe] = &[
    p(Rustc, VER, r"^rustc\s+(\S+)", &[]),
    p(Cargo, VER, r"^cargo\s+(\S+)", &[]),
    p(CargoNextest, &["-V"], r"^cargo-nextest\s+(\S+)", &[]),
    p(Just, VER, r"^just\s+(\S+)", &[]),
    p(Node, &["-v"], r"^v(\d+\.\S*)", &["nodejs"]),
    p(Pnpm, &["-v"], r"^(\d+\.\d\S*)", &[]),
    p(Bun, VER, r"^(\d+\.\d\S*)", &[]),
    p(Deno, VER, r"^deno\s+(\S+)", &[]),
    p(Clang, VER, r"(?i)\bclang version\s+(\S+)", &[]),
    p(
        Gcc,
        VER,
        r"(?i)gcc[^(\n]*\([^)\n]*\)\s+(\d+\.\d+(?:\.\d+)?)",
        &[],
    ),
    p(Mold, VER, r"^mold\s+(\S+)", &[]),
    p(LdLld, VER, r"(?i)\bLLD[ \t]+(\S+)", &["lld"]),
    p(Python3, &["-V"], r"^Python\s+(\S+)", &["python", "python3"]),
    p(Uv, VER, r"^uv\s+(\S+)", &[]),
    p(Ruff, VER, r"^ruff\s+(\S+)", &[]),
    p(Zig, &["version"], r"^(\d+\.\d\S*)", &[]),
    p(
        Go,
        &["version"],
        r"^go version (?:devel\s+(?:go)?|go)(\S+)",
        &[],
    ),
    p(Git, VER, r"^git version\s+(\S+)", &[]),
    p(Docker, VER, r"(?i)Docker version\s+([^,\s]+)", &[]),
    p(Podman, VER, r"(?i)podman version\s+(\S+)", &[]),
    p(WasmPack, VER, r"^wasm-pack\s+(\S+)", &[]),
    p(RustAnalyzer, VER, r"^rust-analyzer\s+(\S+)", &[]),
    p(CargoFuzz, VER, r"^cargo-fuzz\s+(\S+)", &[]),
    p(Rg, VER, r"^ripgrep\s+(\S+)", &["ripgrep"]),
    p(Fd, VER, r"^fd\s+(\S+)", &["fd", "fd-find"]),
    p(
        AstGrep,
        VER,
        r"^(?:ast-grep|sg)\s+(\d+\.\S*)",
        &["ast-grep"],
    ),
    p(Yq, VER, r"^yq\b", &[]),
];

const _: () = assert!(BUILTIN_PROBES.len() == Yq as usize + 1);

/// Look up an audited built-in probe recipe by its closed enum ID.
pub const fn lookup_builtin_probe(id: BuiltinProbeId) -> &'static BuiltinProbeRecipe {
    &BUILTIN_PROBES[id as usize]
}
