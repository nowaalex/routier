use std::fmt;

use regex_lite::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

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
        let v = u32::deserialize(deserializer)?;
        if v == SCHEMA_VERSION {
            Ok(Self)
        } else {
            Err(de::Error::custom(format!(
                "unsupported schema version {v} (expected {SCHEMA_VERSION})"
            )))
        }
    }
}

#[cfg(feature = "schema")]
impl JsonSchema for SchemaV1 {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "SchemaV1".into()
    }

    fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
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

impl OsKind {
    pub fn matches_str(self, s: &str) -> bool {
        matches!(
            (self, s),
            (Self::Linux, "linux") | (Self::Macos, "macos") | (Self::Windows, "windows")
        )
    }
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

impl ArchKind {
    pub fn matches_str(self, s: &str) -> bool {
        matches!(
            (self, s),
            (Self::X86_64, "x86_64")
                | (Self::Aarch64, "aarch64")
                | (Self::Arm, "arm")
                | (Self::X86, "x86")
                | (Self::Riscv64, "riscv64")
        )
    }
}

/// Closed enum of every audited built-in version & identity probe recipe.
///
/// Using a closed enum ensures shareable packs can never reference unreviewed
/// commands and gives editors exact dropdown completion via JSON Schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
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

impl BuiltinProbeId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rustc => "builtin:rustc",
            Self::Cargo => "builtin:cargo",
            Self::CargoNextest => "builtin:cargo-nextest",
            Self::Just => "builtin:just",
            Self::Node => "builtin:node",
            Self::Pnpm => "builtin:pnpm",
            Self::Bun => "builtin:bun",
            Self::Deno => "builtin:deno",
            Self::Clang => "builtin:clang",
            Self::Gcc => "builtin:gcc",
            Self::Mold => "builtin:mold",
            Self::LdLld => "builtin:ld-lld",
            Self::Python3 => "builtin:python3",
            Self::Uv => "builtin:uv",
            Self::Ruff => "builtin:ruff",
            Self::Zig => "builtin:zig",
            Self::Go => "builtin:go",
            Self::Git => "builtin:git",
            Self::Docker => "builtin:docker",
            Self::Podman => "builtin:podman",
            Self::WasmPack => "builtin:wasm-pack",
            Self::RustAnalyzer => "builtin:rust-analyzer",
            Self::CargoFuzz => "builtin:cargo-fuzz",
            Self::Rg => "builtin:rg",
            Self::Fd => "builtin:fd",
            Self::AstGrep => "builtin:ast-grep",
            Self::Yq => "builtin:yq",
        }
    }
}

impl fmt::Display for BuiltinProbeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

macro_rules! validated_string_newtype {
    ($name:ident, $pattern:expr, $desc:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub const PATTERN: &'static str = $pattern;

            pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
                let s = raw.into();
                let re = Regex::new(Self::PATTERN)
                    .map_err(|e| format!("invalid pattern for {}: {e}", stringify!($name)))?;
                if re.is_match(&s) {
                    Ok(Self(s))
                } else {
                    Err(format!(
                        "invalid {} '{}': must match {}",
                        stringify!($name),
                        s,
                        Self::PATTERN
                    ))
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for $name {
            type Target = str;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl std::borrow::Borrow<str> for $name {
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
                let s = String::deserialize(deserializer)?;
                Self::parse(s).map_err(de::Error::custom)
            }
        }

        #[cfg(feature = "schema")]
        impl JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({
                    "type": "string",
                    "pattern": Self::PATTERN,
                    "description": $desc
                })
            }
        }
    };
}

validated_string_newtype!(
    PackId,
    r"^[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9._-]*$",
    "Namespaced pack identifier (e.g. `std/rust` or `alice/rust-perf`)."
);

validated_string_newtype!(
    EntityId,
    r"^[a-z0-9][a-z0-9._-]*$",
    "Lowercase stable identifier for a group, tool, intent, view, note, probe, or rule."
);

validated_string_newtype!(
    BinName,
    r"^[A-Za-z0-9][A-Za-z0-9._+-]*$",
    "Executable filename without path separators or shell metacharacters."
);

validated_string_newtype!(
    HostId,
    r"^[A-Za-z0-9][A-Za-z0-9._-]*$",
    "Host identifier (cannot begin with `-` or contain whitespace)."
);

validated_string_newtype!(
    FactKey,
    r"^(?:tool\.[a-z0-9][a-z0-9._-]*\.(?:version|present)|probe\.[a-z0-9][a-z0-9._-]*|sysctl\.[a-z0-9_]+(?:\.[a-z0-9_-]+)*|env\.[A-Za-z_][A-Za-z0-9_]*|hw\.(?:os|arch|threads|mem_gib))$",
    "Typed doctor fact key (`tool.<id>.version`, `tool.<id>.present`, `probe.<id>`, `sysctl.<key>`, `env.<VAR>`, `hw.<os|arch|threads|mem_gib>`)."
);
