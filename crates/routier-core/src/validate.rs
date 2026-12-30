use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::model::PackFile;

const MAX_SHORT_TEXT_LEN: usize = 200;
const MAX_NOTE_LEN: usize = 600;

/// Context for leak scanning during `routier pack check`.
#[derive(Debug, Clone, Default)]
pub struct LeakScanContext {
    pub local_hostnames: Vec<String>,
    pub local_username: Option<String>,
}

/// Severity of a pack validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationSeverity {
    Error,
    Warn,
}

/// Single diagnostic produced by `validate_pack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub severity: ValidationSeverity,
    pub path: String,
    pub message: String,
}

/// Result of validating a shareable pack file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackValidationReport {
    pub pack_id: String,
    pub ok: bool,
    pub issues: Vec<ValidationIssue>,
}

/// Validate a parsed `PackFile` for prohibited Unicode control/bidi characters,
/// text length caps, and accidental personal/topology leaks in prose.
///
/// Structural & schema invariants (`SchemaV1`, `PackId`, `EntityId`, `BinName`,
/// closed `BuiltinProbeId`, `deny_unknown_fields`) are already enforced strictly
/// at TOML deserialization time.
pub fn validate_pack(pack: &PackFile, leak_ctx: &LeakScanContext) -> PackValidationReport {
    let mut issues = Vec::new();

    check_text(
        "pack.description",
        &pack.pack.description,
        MAX_SHORT_TEXT_LEN,
        leak_ctx,
        &mut issues,
    );

    for (id, spec) in &pack.groups {
        if let Some(title) = &spec.title {
            check_text(
                &format!("groups.{id}.title"),
                title,
                MAX_SHORT_TEXT_LEN,
                leak_ctx,
                &mut issues,
            );
        }
    }

    for (id, spec) in &pack.intents {
        if let Some(title) = &spec.title {
            check_text(
                &format!("intents.{id}.title"),
                title,
                MAX_SHORT_TEXT_LEN,
                leak_ctx,
                &mut issues,
            );
        }
        for (tool_id, ps) in &spec.pick {
            if let Some(reason) = &ps.reason {
                check_text(
                    &format!("intents.{id}.pick.{tool_id}.for"),
                    reason,
                    MAX_SHORT_TEXT_LEN,
                    leak_ctx,
                    &mut issues,
                );
            }
            if let Some(runs) = &ps.run {
                for cmd in runs {
                    check_text(
                        &format!("intents.{id}.pick.{tool_id}.run"),
                        cmd,
                        MAX_SHORT_TEXT_LEN,
                        leak_ctx,
                        &mut issues,
                    );
                }
            }
        }
        for (note_id, note) in &spec.notes {
            if let Some(text) = &note.text {
                check_text(
                    &format!("intents.{id}.notes.{note_id}.text"),
                    text,
                    MAX_NOTE_LEN,
                    leak_ctx,
                    &mut issues,
                );
            }
        }
    }

    let ok = !issues
        .iter()
        .any(|i| i.severity == ValidationSeverity::Error);

    PackValidationReport {
        pack_id: pack.pack.id.as_str().to_owned(),
        ok,
        issues,
    }
}

fn check_text(
    field: &str,
    text: &str,
    max_len: usize,
    leak_ctx: &LeakScanContext,
    issues: &mut Vec<ValidationIssue>,
) {
    if text.len() > max_len {
        issues.push(err(
            field,
            format!("text exceeds max length ({} > {max_len} bytes)", text.len()),
        ));
    }

    if let Some(bad) = find_dangerous_char(text) {
        issues.push(err(
            field,
            format!(
                "contains disallowed control/bidi/zero-width character U+{:04X}",
                bad as u32
            ),
        ));
    }

    let ip_re = Regex::new(
        r"\b(?:10|100|127|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b",
    )
    .expect("valid ip regex");
    if let Some(m) = ip_re.find(text) {
        issues.push(err(
            field,
            format!("possible private/mesh IP leak '{}'", m.as_str()),
        ));
    }

    let home_re = Regex::new(
        r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)",
    )
    .expect("valid home path regex");
    if let Some(m) = home_re.find(text) {
        issues.push(err(
            field,
            format!("possible personal home path leak '{}'", m.as_str()),
        ));
    }

    for host in &leak_ctx.local_hostnames {
        if host.len() >= 3 && text.contains(host.as_str()) {
            issues.push(err(
                field,
                format!("mentions local/fleet hostname '{host}'"),
            ));
        }
    }

    if let Some(user) = &leak_ctx.local_username
        && user.len() >= 3
        && (text.contains(&format!("/{user}/")) || text.contains(&format!("\\{user}\\")))
    {
        issues.push(err(field, format!("mentions local username path '{user}'")));
    }
}

/// Detect ASCII control chars (except `\n`, `\t`), Unicode bidi overrides, and
/// zero-width characters commonly used in prompt/code-review obfuscation.
pub fn find_dangerous_char(s: &str) -> Option<char> {
    s.chars().find(|&c| {
        let cp = c as u32;
        (cp < 0x20 && c != '\n' && c != '\t')
            || cp == 0x7F
            || (0x200B..=0x200F).contains(&cp)
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || cp == 0xFEFF
    })
}

fn err(path: impl Into<String>, message: impl Into<String>) -> ValidationIssue {
    ValidationIssue {
        severity: ValidationSeverity::Error,
        path: path.into(),
        message: message.into(),
    }
}
