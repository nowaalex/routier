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

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test assertions")]
mod tests {
    use std::collections::BTreeMap;

    use routier_core::facts::{HostFacts, RepoContext, ToolObservation, ToolStatus};
    use routier_core::intent::{evaluate_intent, resolve_intent};
    use routier_core::merge::{LayerTrust, PackLayer, compile_catalog};
    use routier_core::model::UserConfig;
    use routier_core::pick::{PickRequest, evaluate_pick};
    use routier_core::snapshot::HostSnapshot;

    use super::all_builtin_packs;

    #[test]
    fn builtin_debug_and_profile_packs_gate_wrappers_and_expand_bpfcc_bins() {
        let packs = all_builtin_packs().unwrap();
        let layers: Vec<PackLayer<'_>> = packs
            .iter()
            .map(|pack| PackLayer {
                source: pack.pack.id.to_string(),
                trust: LayerTrust::BuiltIn,
                pack,
            })
            .collect();
        let cat = compile_catalog(&layers, &UserConfig::default(), None);

        // `rust-gdb` and `rust-lldb` must be gated at tool level so `pick debug` rejects proxy-only hosts.
        assert_eq!(
            cat.tools["rust-gdb"]
                .when
                .as_ref()
                .and_then(|w| w.has.as_deref())
                .map(|v| v
                    .iter()
                    .map(routier_core::types::EntityId::as_str)
                    .collect::<Vec<_>>()),
            Some(vec!["gdb"])
        );
        assert_eq!(
            cat.tools["rust-lldb"]
                .when
                .as_ref()
                .and_then(|w| w.has.as_deref())
                .map(|v| v
                    .iter()
                    .map(routier_core::types::EntityId::as_str)
                    .collect::<Vec<_>>()),
            Some(vec!["lldb"])
        );

        let no_dbg = HostSnapshot {
            host: "no-dbg".to_owned(),
            online: true,
            facts: Some(HostFacts {
                host: "no-dbg".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                ..HostFacts::default()
            }),
            ..HostSnapshot::default()
        };
        let debug_intent = resolve_intent(&cat, "debug").unwrap();
        let pick = evaluate_pick(
            &cat,
            None,
            &PickRequest {
                intent: Some("debug".to_owned()),
                require_any_tools: debug_intent.picks.keys().cloned().collect(),
                ..PickRequest::default()
            },
            &[no_dbg],
        );
        assert!(pick.winner.is_none());

        // Suffixed BCC binaries expand `{bin}` in both `debug` and `profile` intents.
        let mut deb = HostFacts {
            host: "debian".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            ..HostFacts::default()
        };
        for (id, bin) in [
            ("execsnoop", "execsnoop-bpfcc"),
            ("offcputime", "offcputime-bpfcc"),
            ("biolatency", "biolatency-bpfcc"),
            ("funclatency", "funclatency-bpfcc"),
        ] {
            deb.tools.insert(
                id.to_owned(),
                ToolObservation {
                    status: ToolStatus::Present,
                    bin_name: Some(bin.to_owned()),
                    ..ToolObservation::default()
                },
            );
        }
        let dbg_eval = evaluate_intent(
            debug_intent,
            &deb,
            &RepoContext::default(),
            &BTreeMap::new(),
        );
        assert_eq!(
            dbg_eval.picks[0].run,
            vec!["sudo timeout -s INT 10 execsnoop-bpfcc"]
        );
        let prof_eval = evaluate_intent(
            resolve_intent(&cat, "profile").unwrap(),
            &deb,
            &RepoContext::default(),
            &BTreeMap::new(),
        );
        let runs: Vec<&str> = prof_eval
            .picks
            .iter()
            .flat_map(|p| p.run.iter().map(String::as_str))
            .collect();
        assert!(runs.contains(&"sudo offcputime-bpfcc -p <pid> 10"));
        assert!(runs.contains(&"sudo biolatency-bpfcc -m 5 1"));
        assert!(runs.contains(&"sudo funclatency-bpfcc -u -d 10 '<binary>:<function>'"));
    }
}
