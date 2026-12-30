use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache::write_json_atomic;

/// Trust registry mapping canonical `.routier.toml` paths to approved SHA-256 digests.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustStore {
    pub files: BTreeMap<String, String>,
}

impl TrustStore {
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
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
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::with_capacity(out.len() * 2);
    for b in out {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn sha256_short(bytes: &[u8]) -> String {
    sha256_hex(bytes).chars().take(12).collect()
}

pub fn canonical_key(path: &Path) -> String {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path));
    #[cfg(windows)]
    let canon = dunce::simplified(&canon).to_path_buf();
    canon.to_string_lossy().into_owned()
}
