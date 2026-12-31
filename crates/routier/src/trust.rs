use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache::{load_cache, write_json_atomic};

/// Trust registry mapping canonical `.routier.toml` paths to approved SHA-256 digests.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustStore {
    pub files: BTreeMap<String, String>,
}

impl TrustStore {
    pub fn load(path: &Path) -> Self {
        load_cache(path, false)
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        write_json_atomic(path, self)
    }

    /// Check whether `file_path` matches the trusted SHA-256 digest of `contents`.
    pub fn is_trusted(&self, file_path: &Path, contents: &[u8]) -> bool {
        let key = canonical_key(file_path);
        let digest = sha256_hex(contents);
        self.files.get(&key).is_some_and(|d| d == &digest)
    }

    pub fn trust_file(&mut self, file_path: &Path, contents: &[u8]) -> (String, String) {
        let key = canonical_key(file_path);
        let digest = sha256_hex(contents);
        self.files.insert(key.clone(), digest.clone());
        (key, digest)
    }

    pub fn revoke_file(&mut self, file_path: &Path) -> bool {
        let key = canonical_key(file_path);
        self.files.remove(&key).is_some()
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hex = String::new();
    for b in Sha256::digest(bytes) {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

pub fn sha256_short(bytes: &[u8], len: usize) -> String {
    sha256_hex(bytes).chars().take(len).collect()
}

pub fn canonical_key(path: &Path) -> String {
    canonicalize(path).to_string_lossy().into_owned()
}

/// Canonical path without the Windows `\\?\` prefix; the input itself if it cannot be resolved.
pub fn canonicalize(path: &Path) -> PathBuf {
    dunce::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Raw `std::fs::canonicalize` preserving Windows `\\?\` prefixes so prefix comparisons
/// across `MAX_PATH` stay aligned; falls back to the input path when resolution fails.
pub fn raw_canonicalize(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
