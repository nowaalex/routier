use std::collections::BTreeMap;
use std::fmt::Write;

use serde::{Deserialize, Serialize};

#[cfg(feature = "schema")]
use schemars::JsonSchema;

use crate::CoreError;
use crate::facts::{HostFacts, ToolObservation};

/// Wire protocol version for `routier _rpc`.
pub const PROTOCOL_VERSION: u32 = 1;

/// ASCII response line prefix — allows ignoring noisy shell MOTD/profile output on stdout.
pub const RPC_RESPONSE_PREFIX: &str = "ROUTIER1 ";

/// Maximum request size accepted over stdin (64 KiB).
pub const MAX_RPC_REQUEST_BYTES: usize = 64 * 1024;

/// Maximum response size accepted from a remote peer (2 MiB).
pub const MAX_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Lightweight custom-tool descriptor sent over RPC so peers check local
/// user-defined tools without requiring config synchronization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct RpcToolSpec {
    pub id: String,
    #[serde(default)]
    pub bins: Vec<String>,
    #[serde(default)]
    pub aka: Vec<String>,
}

/// Request sent over stdin to `ssh -T ... HOST routier _rpc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct RpcRequest {
    pub protocol: u32,
    pub id: String,
    pub op: RpcOp,
    #[serde(default)]
    pub fresh: bool,
    /// Tool IDs or binary names to check for `op = "has"`.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Extra local tool specs to probe on the remote peer even without synced config.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_tools: Vec<RpcToolSpec>,
    /// Sysctl keys to read on the remote host (e.g. for `doctor`).
    #[serde(default)]
    pub sysctls: Vec<String>,
    /// Environment variable names requested by local user's `doctor` rules.
    #[serde(default)]
    pub env_vars: Vec<String>,
}

/// Supported read-only RPC operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum RpcOp {
    Facts,
    Has,
}

/// Structured response framed on one ASCII line with `ROUTIER1 `.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(JsonSchema))]
pub struct RpcResponse {
    pub protocol: u32,
    pub id: String,
    pub routier_version: String,
    #[serde(default)]
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<HostFacts>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub which: BTreeMap<String, ToolObservation>,
}

/// Serialize a response into a single ASCII-safe line prefixed with `ROUTIER1 `.
pub fn encode_response(resp: &RpcResponse) -> Result<String, CoreError> {
    let raw = serde_json::to_string(resp).map_err(|e| CoreError::Wire(e.to_string()))?;
    // Escape non-ASCII characters so output is strictly ASCII across Windows/Unix SSH.
    let mut ascii = String::with_capacity(RPC_RESPONSE_PREFIX.len() + raw.len());
    ascii.push_str(RPC_RESPONSE_PREFIX);
    for ch in raw.chars() {
        if ch.is_ascii() {
            ascii.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                let _ = write!(ascii, "\\u{unit:04x}");
            }
        }
    }
    Ok(ascii)
}

/// Extract and parse the `ROUTIER1 <json>` line from raw stdout (ignoring any
/// MOTD or `.bashrc` banner lines printed before/after it).
pub fn decode_response(stdout: &str, expected_id: &str) -> Result<RpcResponse, CoreError> {
    if stdout.len() > MAX_RPC_RESPONSE_BYTES {
        return Err(CoreError::Wire(format!(
            "response exceeds {MAX_RPC_RESPONSE_BYTES} byte limit"
        )));
    }
    let payload = stdout
        .lines()
        .find_map(|line| {
            let idx = line.find(RPC_RESPONSE_PREFIX)?;
            Some(line[idx + RPC_RESPONSE_PREFIX.len()..].trim())
        })
        .ok_or_else(|| {
            CoreError::Wire("missing ROUTIER1 response frame in remote stdout".to_owned())
        })?;
    let resp: RpcResponse =
        serde_json::from_str(payload).map_err(|e| CoreError::Wire(format!("invalid json: {e}")))?;
    if resp.protocol != PROTOCOL_VERSION {
        let hint = if resp.protocol > PROTOCOL_VERSION {
            "upgrade local routier"
        } else {
            "upgrade remote routier"
        };
        return Err(CoreError::Wire(format!(
            "protocol mismatch: remote={}, local={PROTOCOL_VERSION} ({hint})",
            resp.protocol
        )));
    }
    if resp.id != expected_id {
        return Err(CoreError::Wire(format!(
            "response id mismatch: got '{}', expected '{expected_id}'",
            resp.id
        )));
    }
    Ok(resp)
}
