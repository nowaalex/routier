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
        let text = raw.trim();
        if self.id == Yq {
            return parse_yq(text);
        }
        match Regex::new(self.pattern).map(|re| re.captures(text)) {
            Ok(Some(caps)) => {
                ProbeParseOutcome::Verified(caps.get(1).map(|m| m.as_str().to_owned()))
            }
            _ => ProbeParseOutcome::IdentityMismatch,
        }
    }
}

/// Two unrelated programs are called `yq`; label the version with the flavor.
fn parse_yq(text: &str) -> ProbeParseOutcome {
    let version = |pattern| Some(Regex::new(pattern).ok()?.captures(text)?.get(1)?.as_str());
    let label = if text.to_ascii_lowercase().contains("mikefarah") {
        let ver = version(r"(?i)\bversion\s+v?(\d\S*)");
        ver.map_or_else(
            || "mikefarah/go".to_owned(),
            |v| format!("{v} (mikefarah/go)"),
        )
    } else if let Some(v) = version(r"^yq[ \t]+(\d+\.\d+\S*)") {
        format!("{v} (python-jq)")
    } else {
        return ProbeParseOutcome::IdentityMismatch;
    };
    ProbeParseOutcome::Verified(Some(label))
}

/// First line of free-form `--version` output without its `<name>` / `version` prefix or trailing notes.
pub fn short_version(raw: &str, name: &str) -> Option<String> {
    let line = raw.trim().lines().next()?;
    let mut s = line.split(" Copyright").next()?.trim();
    let stem = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"));
    let stem = stem.unwrap_or(name);
    if let Some(rest) = strip_word(s, stem) {
        // Skip a leading parenthetical package tag like `grep (GNU grep) 3.12`.
        let tagged = rest.strip_prefix('(').and_then(|r| r.split_once(')'));
        s = tagged.map_or(rest, |(_, after)| after.trim_start());
    }
    s = s.split(" (").next()?.trim();
    s = strip_word(s, "version").unwrap_or(s);
    (!s.is_empty()).then(|| s.chars().take(40).collect())
}

/// `s` without a leading whole `word` (ASCII case-insensitive) and the whitespace after it.
fn strip_word<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let (head, rest) = s.split_at_checked(word.len())?;
    let whole = rest.is_empty() || rest.starts_with(char::is_whitespace);
    (whole && !word.is_empty() && head.eq_ignore_ascii_case(word)).then(|| rest.trim_start())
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
