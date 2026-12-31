use std::borrow::Borrow;
#[cfg(feature = "schema")]
use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;
use std::sync::LazyLock;

use regex_lite::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

#[cfg(feature = "schema")]
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};

/// Current supported configuration and pack schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Strictly-typed schema version that only accepts `1` during deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SchemaV1;

impl Serialize for SchemaV1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(SCHEMA_VERSION)
    }
}

impl<'de> Deserialize<'de> for SchemaV1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u32::deserialize(deserializer)? {
            SCHEMA_VERSION => Ok(Self),
            v => Err(de::Error::custom(format!(
                "unsupported schema version {v} (expected {SCHEMA_VERSION})"
            ))),
        }
    }
}

#[cfg(feature = "schema")]
impl JsonSchema for SchemaV1 {
    fn schema_name() -> Cow<'static, str> {
        "SchemaV1".into()
    }

    fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "integer",
            "const": 1,
            "description": "Routier schema version (must be 1)."
        })
    }
}

/// Supported operating systems for closed-vocabulary predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum OsKind {
    Linux,
    Macos,
    Windows,
}

/// Supported CPU architectures for closed-vocabulary predicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ArchKind {
    #[serde(rename = "x86_64")]
    X86_64,
    Aarch64,
    Arm,
    X86,
    Riscv64,
}

/// Closed enum of every audited built-in version & identity probe recipe.
///
/// Using a closed enum ensures shareable packs can never reference unreviewed
/// commands and gives editors exact dropdown completion via JSON Schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[repr(usize)]
pub enum BuiltinProbeId {
    #[serde(rename = "builtin:rustc")]
    Rustc,
    #[serde(rename = "builtin:cargo")]
    Cargo,
    #[serde(rename = "builtin:cargo-nextest")]
    CargoNextest,
    #[serde(rename = "builtin:just")]
    Just,
    #[serde(rename = "builtin:node")]
    Node,
    #[serde(rename = "builtin:pnpm")]
    Pnpm,
    #[serde(rename = "builtin:bun")]
    Bun,
    #[serde(rename = "builtin:deno")]
    Deno,
    #[serde(rename = "builtin:clang")]
    Clang,
    #[serde(rename = "builtin:gcc")]
    Gcc,
    #[serde(rename = "builtin:mold")]
    Mold,
    #[serde(rename = "builtin:ld-lld")]
    LdLld,
    #[serde(rename = "builtin:python3")]
    Python3,
    #[serde(rename = "builtin:uv")]
    Uv,
    #[serde(rename = "builtin:ruff")]
    Ruff,
    #[serde(rename = "builtin:zig")]
    Zig,
    #[serde(rename = "builtin:go")]
    Go,
    #[serde(rename = "builtin:git")]
    Git,
    #[serde(rename = "builtin:docker")]
    Docker,
    #[serde(rename = "builtin:podman")]
    Podman,
    #[serde(rename = "builtin:wasm-pack")]
    WasmPack,
    #[serde(rename = "builtin:rust-analyzer")]
    RustAnalyzer,
    #[serde(rename = "builtin:cargo-fuzz")]
    CargoFuzz,
    #[serde(rename = "builtin:rg")]
    Rg,
    #[serde(rename = "builtin:fd")]
    Fd,
    #[serde(rename = "builtin:ast-grep")]
    AstGrep,
    #[serde(rename = "builtin:yq")]
    Yq,
}

/// `Display` prints exactly the serialized (TOML/JSON) name.
macro_rules! display_as_serialized {
    ($($name:ident),*) => {$(
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.serialize(f)
            }
        }
    )*};
}

display_as_serialized!(OsKind, ArchKind, BuiltinProbeId);

macro_rules! validated_string_newtypes {
    ($($name:ident => $pattern:expr, $desc:expr;)+) => {$(
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub const PATTERN: &'static str = $pattern;

            pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
                static RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new($pattern).ok());
                let s = raw.into();
                if RE.as_ref().is_some_and(|re| re.is_match(&s)) {
                    Ok(Self(s))
                } else {
                    Err(format!(
                        "invalid {} '{s}': must match {}",
                        stringify!($name),
                        Self::PATTERN
                    ))
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = str;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::parse(String::deserialize(deserializer)?).map_err(de::Error::custom)
            }
        }

        #[cfg(feature = "schema")]
        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_gen: &mut SchemaGenerator) -> Schema {
                json_schema!({
                    "type": "string",
                    "pattern": Self::PATTERN,
                    "description": $desc
                })
            }
        }
    )+};
}

validated_string_newtypes! {
    PackId =>
        r"^[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9._-]*$",
        "Namespaced pack identifier (e.g. `std/rust` or `alice/rust-perf`).";
    EntityId =>
        r"^[a-z0-9][a-z0-9._-]*$",
        "Lowercase stable identifier for a group, tool, intent, view, note, probe, or rule.";
    BinName =>
        r"^[A-Za-z0-9][A-Za-z0-9._+-]*$",
        "Executable filename without path separators or shell metacharacters.";
    HostId =>
        r"^[A-Za-z0-9][A-Za-z0-9._-]*$",
        "Host identifier (cannot begin with `-` or contain whitespace).";
    FactKey =>
        r"^(?:tool\.[a-z0-9][a-z0-9._-]*\.(?:version|present)|probe\.[a-z0-9][a-z0-9._-]*|sysctl\.[a-z0-9_]+(?:\.[a-z0-9_-]+)*|env\.[A-Za-z_][A-Za-z0-9_]*|hw\.(?:os|arch|threads|mem_gib))$",
        "Typed doctor fact key (`tool.<id>.version`, `tool.<id>.present`, `probe.<id>`, `sysctl.<key>`, `env.<VAR>`, `hw.<os|arch|threads|mem_gib>`).";
}

/// Hardware fact selector inside a `FactKey` (`hw.<os|arch|threads|mem_gib>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwFact {
    Os,
    Arch,
    Threads,
    MemGib,
}

/// Structured view of a `FactKey`, parsed once instead of repeated prefix slicing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactRef<'a> {
    ToolVersion(&'a str),
    ToolPresent(&'a str),
    Probe(&'a str),
    Sysctl(&'a str),
    Env(&'a str),
    Hw(HwFact),
}

impl<'a> FactRef<'a> {
    pub(crate) fn parse(raw: &'a str) -> Option<Self> {
        let (kind, key) = raw.split_once('.')?;
        if key.is_empty() {
            return None;
        }
        Some(match kind {
            "probe" => Self::Probe(key),
            "sysctl" => Self::Sysctl(key),
            "env" => Self::Env(key),
            "hw" => Self::Hw(match key {
                "os" => HwFact::Os,
                "arch" => HwFact::Arch,
                "threads" => HwFact::Threads,
                "mem_gib" => HwFact::MemGib,
                _ => return None,
            }),
            "tool" => match key.rsplit_once('.')? {
                (id, "version") if !id.is_empty() => Self::ToolVersion(id),
                (id, "present") if !id.is_empty() => Self::ToolPresent(id),
                _ => return None,
            },
            _ => return None,
        })
    }
}

impl FactKey {
    pub fn parsed(&self) -> Option<FactRef<'_>> {
        FactRef::parse(self)
    }
}

#[cfg(test)]
mod tests {
    use super::FactRef;

    #[test]
    fn fact_ref_parse_rejects_malformed_inputs() {
        for invalid in [
            "",
            "probe.",
            "env.",
            "sysctl.",
            "tool..version",
            "tool..present",
            "hw.bogus",
        ] {
            assert_eq!(FactRef::parse(invalid), None, "should reject {invalid:?}");
        }
    }
}
