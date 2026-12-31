use routier_core::model::PackFile;

/// Embedded standard packs, in the order they are enabled by default.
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

/// Load a built-in pack by ID (e.g. `"std/rust"`).
pub fn load_builtin_pack(id: &str) -> Option<Result<PackFile, String>> {
    let (id, source) = BUILTIN_PACK_SOURCES.iter().find(|(pid, _)| *pid == id)?;
    Some(toml::from_str(source).map_err(|e| format!("invalid embedded pack {id}: {e}")))
}

/// Load all built-in packs for validation or listing.
pub fn all_builtin_packs() -> Result<Vec<PackFile>, String> {
    let ids = BUILTIN_PACK_SOURCES.iter().map(|(id, _)| id);
    ids.filter_map(|id| load_builtin_pack(id)).collect()
}
