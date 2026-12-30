use routier_core::model::PackFile;

/// Embedded official standard pack definitions.
pub const BUILTIN_PACK_SOURCES: &[(&str, &str)] = &[
    ("std/base", include_str!("../packs/base.toml")),
    ("std/rust", include_str!("../packs/rust.toml")),
    ("std/web", include_str!("../packs/web.toml")),
    ("std/python", include_str!("../packs/python.toml")),
    ("std/go", include_str!("../packs/go.toml")),
    ("std/profile", include_str!("../packs/profile.toml")),
    ("std/debug", include_str!("../packs/debug.toml")),
    ("std/desktop", include_str!("../packs/desktop.toml")),
];

/// Default ordered pack list enabled when the user has not configured `packs = [...]`.
pub const DEFAULT_PACK_IDS: &[&str] = &[
    "std/base",
    "std/rust",
    "std/web",
    "std/python",
    "std/go",
    "std/profile",
    "std/debug",
    "std/desktop",
];

/// Load a built-in pack by ID (e.g. `"std/rust"`).
pub fn load_builtin_pack(id: &str) -> Option<Result<PackFile, String>> {
    BUILTIN_PACK_SOURCES
        .iter()
        .find(|(pid, _)| *pid == id)
        .map(|(pid, src)| {
            toml::from_str(src).map_err(|e| format!("invalid embedded pack {pid}: {e}"))
        })
}

/// Load all built-in packs for validation or listing.
pub fn all_builtin_packs() -> Result<Vec<PackFile>, String> {
    BUILTIN_PACK_SOURCES
        .iter()
        .map(|(pid, src)| {
            toml::from_str(src).map_err(|e| format!("invalid embedded pack {pid}: {e}"))
        })
        .collect()
}
