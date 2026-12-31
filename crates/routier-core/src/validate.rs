use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::model::{DoctorSeverity, PackFile};

const MAX_SHORT_TEXT_LEN: usize = 200;
const MAX_NOTE_LEN: usize = 600;
const PRIVATE_IP: &str = r"\b(?:10\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|127\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b";
const HOME_PATH: &str =
    r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)";

/// Context for leak scanning during `routier pack check`.
#[derive(Debug, Clone, Default)]
pub struct LeakScanContext {
    pub local_hostnames: Vec<String>,
    pub local_username: Option<String>,
}

/// Machine-readable category of a `ValidationIssue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationIssueKind {
    TextTooLong,
    DangerousChar,
    Leak,
}

/// Single diagnostic produced by `validate_pack`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub severity: DoctorSeverity,
    pub kind: ValidationIssueKind,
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
    let leaks = [
        ("private/mesh IP", Regex::new(PRIVATE_IP).ok()),
        ("personal home path", Regex::new(HOME_PATH).ok()),
    ];
    let mut check = |path: String, text: Option<&String>, max_len: usize| {
        let Some(text) = text else { return };
        let mut fail = |kind: ValidationIssueKind, message: String| {
            issues.push(ValidationIssue {
                severity: DoctorSeverity::Error,
                kind,
                path: path.clone(),
                message,
            });
        };
        if text.len() > max_len {
            let len = text.len();
            fail(
                ValidationIssueKind::TextTooLong,
                format!("text exceeds max length ({len} > {max_len} bytes)"),
            );
        }
        if let Some(bad) = find_dangerous_char(text) {
            let cp = bad as u32;
            fail(
                ValidationIssueKind::DangerousChar,
                format!("contains disallowed control/bidi/zero-width character U+{cp:04X}"),
            );
        }
        for (what, re) in &leaks {
            if let Some(m) = re.as_ref().and_then(|re| re.find(text)) {
                fail(
                    ValidationIssueKind::Leak,
                    format!("possible {what} leak '{}'", m.as_str()),
                );
            }
        }
        for host in leak_ctx.local_hostnames.iter().filter(|h| h.len() >= 3) {
            if text.contains(host) {
                fail(
                    ValidationIssueKind::Leak,
                    format!("mentions local/fleet hostname '{host}'"),
                );
            }
        }
        if let Some(user) = leak_ctx.local_username.as_ref().filter(|u| u.len() >= 3)
            && (text.contains(&format!("/{user}/")) || text.contains(&format!("\\{user}\\")))
        {
            fail(
                ValidationIssueKind::Leak,
                format!("mentions local username path '{user}'"),
            );
        }
    };

    check(
        "pack.description".to_owned(),
        Some(&pack.pack.description),
        MAX_SHORT_TEXT_LEN,
    );
    for (id, spec) in &pack.groups {
        check(
            format!("groups.{id}.title"),
            spec.title.as_ref(),
            MAX_SHORT_TEXT_LEN,
        );
    }
    for (id, spec) in &pack.intents {
        check(
            format!("intents.{id}.title"),
            spec.title.as_ref(),
            MAX_SHORT_TEXT_LEN,
        );
        for (tool, ps) in &spec.pick {
            let path = format!("intents.{id}.pick.{tool}");
            check(
                format!("{path}.for"),
                ps.reason.as_ref(),
                MAX_SHORT_TEXT_LEN,
            );
            for cmd in ps.run.iter().flatten() {
                check(format!("{path}.run"), Some(cmd), MAX_SHORT_TEXT_LEN);
            }
        }
        for (note, ns) in &spec.notes {
            check(
                format!("intents.{id}.notes.{note}.text"),
                ns.text.as_ref(),
                MAX_NOTE_LEN,
            );
        }
    }

    PackValidationReport {
        pack_id: pack.pack.id.to_string(),
        ok: issues.is_empty(),
        issues,
    }
}

/// Detect ASCII control chars (including `\n`/`\r` which can forge output lines),
/// Unicode bidi overrides, and zero-width characters used in prompt obfuscation.
pub fn find_dangerous_char(s: &str) -> Option<char> {
    s.chars().find(|&c| {
        let cp = c as u32;
        (cp < 0x20 && c != '\t')
            || cp == 0x7F
            || (0x200B..=0x200F).contains(&cp)
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || cp == 0xFEFF
    })
}
