use std::collections::BTreeMap;

use crate::facts::{HostFacts, ToolObservation};
use crate::model::HostConfig;

/// One fleet host as seen by this invocation: live or cached facts plus its user config.
///
/// The single input type of the doctor and pick evaluators and of every fleet renderer.
#[derive(Debug, Clone, Default)]
pub struct HostSnapshot {
    pub host: String,
    pub is_local: bool,
    pub online: bool,
    pub config: HostConfig,
    pub facts: Option<HostFacts>,
    /// Results of ad-hoc `routier has <tool>` checks, keyed by the raw query.
    pub which: BTreeMap<String, ToolObservation>,
    pub received_at: Option<u64>,
    pub routier_version: Option<String>,
    pub config_warning: Option<String>,
    pub error: Option<String>,
}

impl HostSnapshot {
    pub fn role(&self) -> &str {
        self.config.role()
    }

    pub fn has_tag(&self, tag: &str) -> bool {
        self.config.tags.iter().any(|t| **t == *tag)
    }
}
