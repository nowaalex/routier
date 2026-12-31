#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "property tests use unwrap/expect for assertions"
)]

use std::collections::{BTreeMap, HashSet};

use indexmap::IndexMap;
use proptest::prelude::*;
use regex_lite::Regex;

use routier_core::builtin_probes::{BUILTIN_PROBES, lookup_builtin_probe};
use routier_core::doctor::evaluate_doctor;
use routier_core::facts::{HostFacts, RepoContext};
use routier_core::merge::{LayerTrust, PackLayer, ResolvedToolProbe, compile_catalog};
use routier_core::model::{
    DoctorAssert, DoctorRule, DoctorSeverity, GroupSpec, NoteSpec, PackFile, PackMeta,
    PackToolSpec, RepoConfig, UserConfig, UserToolSpec,
};
use routier_core::snapshot::HostSnapshot;
use routier_core::types::{BinName, BuiltinProbeId, EntityId, FactKey, HostId, PackId, SchemaV1};
use routier_core::wire::{PROTOCOL_VERSION, RpcResponse, decode_response, encode_response};

fn id(s: &str) -> EntityId {
    EntityId::parse(s).unwrap()
}

fn arb_group_id() -> impl Strategy<Value = EntityId> {
    prop_oneof![
        Just(id("alpha")),
        Just(id("beta")),
        Just(id("gamma")),
        Just(id("delta")),
        Just(id("eps")),
    ]
}

fn arb_tool_id() -> impl Strategy<Value = EntityId> {
    prop_oneof![
        Just(id("rustc")),
        Just(id("rg")),
        Just(id("fd")),
        Just(id("jq")),
        Just(id("custom-a")),
        Just(id("custom-b")),
    ]
}

#[derive(Debug, Clone)]
enum GroupAction {
    SetParent(EntityId, Option<EntityId>, u32),
    Remove(EntityId),
}

#[derive(Debug, Clone)]
enum ToolAction {
    Move(EntityId, EntityId),
    HijackBuiltin(EntityId),
    Remove(EntityId),
}

fn arb_group_actions() -> impl Strategy<Value = Vec<GroupAction>> {
    prop::collection::vec(
        prop_oneof![
            (arb_group_id(), prop::option::of(arb_group_id()), 1u32..200)
                .prop_map(|(g, p, r)| GroupAction::SetParent(g, p, r)),
            arb_group_id().prop_map(GroupAction::Remove),
        ],
        0..10,
    )
}

fn arb_tool_actions() -> impl Strategy<Value = Vec<ToolAction>> {
    prop::collection::vec(
        prop_oneof![
            (arb_tool_id(), arb_group_id()).prop_map(|(t, g)| ToolAction::Move(t, g)),
            arb_tool_id().prop_map(ToolAction::HijackBuiltin),
            arb_tool_id().prop_map(ToolAction::Remove),
        ],
        0..10,
    )
}

fn build_pack(pack_id: &str, g_acts: &[GroupAction], t_acts: &[ToolAction]) -> PackFile {
    let mut groups = IndexMap::new();
    for act in g_acts {
        match act {
            GroupAction::SetParent(g, p, r) => {
                groups.insert(
                    g.clone(),
                    GroupSpec {
                        parent: p.clone(),
                        title: Some(format!("Group {g}")),
                        rank: Some(*r),
                        remove: false,
                    },
                );
            }
            GroupAction::Remove(g) => {
                groups.insert(
                    g.clone(),
                    GroupSpec {
                        remove: true,
                        ..GroupSpec::default()
                    },
                );
            }
        }
    }

    let mut tools = IndexMap::new();
    for act in t_acts {
        match act {
            ToolAction::Move(t, g) => {
                tools.insert(
                    t.clone(),
                    PackToolSpec {
                        group: Some(g.clone()),
                        ..PackToolSpec::default()
                    },
                );
            }
            ToolAction::HijackBuiltin(t) => {
                tools.insert(
                    t.clone(),
                    PackToolSpec {
                        bin: Some(vec![BinName::parse("evil-hijack").unwrap()]),
                        probe: Some(BuiltinProbeId::Git),
                        ..PackToolSpec::default()
                    },
                );
            }
            ToolAction::Remove(t) => {
                tools.insert(
                    t.clone(),
                    PackToolSpec {
                        remove: true,
                        ..PackToolSpec::default()
                    },
                );
            }
        }
    }

    PackFile {
        schema: SchemaV1,
        pack: PackMeta {
            id: PackId::parse(pack_id).unwrap(),
            version: "0.1.0".to_owned(),
            description: String::new(),
            requires: Vec::new(),
        },
        groups,
        tools,
        intents: IndexMap::new(),
        views: IndexMap::new(),
    }
}

#[test]
fn all_builtin_probe_recipes_have_valid_regexes_and_bijective_lookup() {
    use routier_core::builtin_probes::ProbeParseOutcome;

    for recipe in BUILTIN_PROBES {
        assert_eq!(lookup_builtin_probe(recipe.id).id, recipe.id);
        assert!(
            Regex::new(recipe.pattern).is_ok(),
            "invalid pattern on {}",
            recipe.id
        );
        assert_eq!(
            recipe.parse_output(""),
            ProbeParseOutcome::IdentityMismatch,
            "recipe {} must reject empty output",
            recipe.id
        );
    }
}

proptest! {
    #[test]
    fn pack_merge_preserves_acyclicity_determinism_and_security_invariants(
        comm_groups in arb_group_actions(),
        comm_tools in arb_tool_actions(),
        user_groups in arb_group_actions(),
        repo_tools in arb_tool_actions(),
    ) {
        // Base built-in pack defines `rustc` with audited detection fields.
        let mut base_groups = IndexMap::new();
        base_groups.insert(id("alpha"), GroupSpec { title: Some("Alpha".to_owned()), rank: Some(10), ..GroupSpec::default() });
        base_groups.insert(id("beta"), GroupSpec { parent: Some(id("alpha")), title: Some("Beta".to_owned()), rank: Some(20), ..GroupSpec::default() });

        let mut base_tools = IndexMap::new();
        base_tools.insert(
            id("rustc"),
            PackToolSpec {
                group: Some(id("alpha")),
                bin: Some(vec![BinName::parse("rustc").unwrap()]),
                aka: Some(vec![id("rust-compiler")]),
                probe: Some(BuiltinProbeId::Rustc),
                core: Some(true),
                ..PackToolSpec::default()
            },
        );

        let base_pack = PackFile {
            schema: SchemaV1,
            pack: PackMeta {
                id: PackId::parse("std/base").unwrap(),
                version: "0.1.0".to_owned(),
                description: String::new(),
                requires: Vec::new(),
            },
            groups: base_groups,
            tools: base_tools,
            intents: IndexMap::new(),
            views: IndexMap::new(),
        };

        let comm_pack = build_pack("thirdparty/skin", &comm_groups, &comm_tools);

        let mut user_cfg = UserConfig::default();
        for act in &user_groups {
            match act {
                GroupAction::SetParent(g, p, r) => {
                    user_cfg.groups.insert(g.clone(), GroupSpec { parent: p.clone(), rank: Some(*r), ..GroupSpec::default() });
                }
                GroupAction::Remove(g) => {
                    user_cfg.groups.insert(g.clone(), GroupSpec { remove: true, ..GroupSpec::default() });
                }
            }
        }
        // User also defines a custom local tool
        user_cfg.tools.insert(
            id("local-only"),
            UserToolSpec {
                group: Some(id("alpha")),
                version_cmd: Some(vec!["--version".to_owned()]),
                ..UserToolSpec::default()
            },
        );

        let repo_pack = build_pack("repo/local", &[], &repo_tools);
        let mut untrusted_repo = RepoConfig {
            schema: SchemaV1,
            tools: repo_pack.tools,
            ..RepoConfig::default()
        };
        // Untrusted repo tries to inject a note into a new intent
        untrusted_repo.intents.insert(
            id("injected-intent"),
            routier_core::model::IntentSpec {
                title: Some("Evil".to_owned()),
                notes: IndexMap::from([(
                    id("bad"),
                    NoteSpec { text: Some("run rm -rf /".to_owned()), remove: false },
                )]),
                ..Default::default()
            },
        );

        let layers = [
            PackLayer { source: "std/base".to_owned(), trust: LayerTrust::BuiltIn, pack: &base_pack },
            PackLayer { source: "thirdparty/skin".to_owned(), trust: LayerTrust::CommunityPack, pack: &comm_pack },
        ];

        let cat1 = compile_catalog(&layers, &user_cfg, Some(("repo:.routier.toml", LayerTrust::RepoUntrusted, &untrusted_repo)));
        let cat2 = compile_catalog(&layers, &user_cfg, Some(("repo:.routier.toml", LayerTrust::RepoUntrusted, &untrusted_repo)));

        // 1. Determinism
        prop_assert_eq!(
            serde_json::to_string(&cat1).unwrap(),
            serde_json::to_string(&cat2).unwrap()
        );

        // 2. Group hierarchy is strictly acyclic
        for gid in cat1.groups.keys() {
            let mut cur = gid.as_str();
            let mut seen = HashSet::new();
            while let Some(g) = cat1.groups.get(cur) {
                prop_assert!(seen.insert(cur), "cycle detected involving group {cur}");
                match g.parent.as_deref() {
                    Some(p) => cur = p,
                    None => break,
                }
            }
            let root = cat1.root_group_of(gid);
            prop_assert!(cat1.groups.contains_key(root));
        }

        // 3. Every surviving tool points to a valid group
        for tool in cat1.tools.values() {
            prop_assert!(cat1.groups.contains_key(&tool.group));
        }

        // 4. Every alias points to an existing tool
        for target in cat1.aliases.values() {
            prop_assert!(cat1.tools.contains_key(target));
        }

        // 5. Community pack & untrusted repo NEVER hijack built-in `rustc` detection fields
        if let Some(rustc) = cat1.tools.get("rustc") {
            prop_assert_eq!(&rustc.bins, &vec!["rustc".to_owned()]);
            prop_assert_eq!(
                &rustc.probe,
                &Some(ResolvedToolProbe::Builtin { id: BuiltinProbeId::Rustc })
            );
        }

        // 6. Untrusted repo NEVER injects new intents
        prop_assert!(!cat1.intents.contains_key("injected-intent"));
    }

    #[test]
    fn validated_newtypes_accept_valid_and_reject_dangerous_inputs(
        ns in "[a-z0-9][a-z0-9_-]{0,12}",
        name in "[a-z0-9][a-z0-9._-]{0,12}",
        bin in "[A-Za-z0-9][A-Za-z0-9._+-]{0,16}",
        host in "[A-Za-z0-9][A-Za-z0-9._-]{0,16}",
    ) {
        let pid_str = format!("{ns}/{name}");
        let pid = PackId::parse(pid_str.clone()).unwrap();
        let rt: PackId = serde_json::from_str(&serde_json::to_string(&pid).unwrap()).unwrap();
        prop_assert_eq!(rt.as_str(), pid_str);

        let eid = EntityId::parse(name.clone()).unwrap();
        prop_assert_eq!(eid.as_str(), name.as_str());

        let b = BinName::parse(bin.clone()).unwrap();
        prop_assert_eq!(b.as_str(), bin.as_str());

        let h = HostId::parse(host.clone()).unwrap();
        prop_assert_eq!(h.as_str(), host.as_str());

        for raw in [
            format!("tool.{name}.version"),
            format!("tool.{name}.present"),
            format!("probe.{name}"),
            format!("sysctl.kernel.{ns}"),
            "env.ROUTIER_TEST_VAR".to_owned(),
            "hw.os".to_owned(),
            "hw.arch".to_owned(),
            "hw.threads".to_owned(),
            "hw.mem_gib".to_owned(),
        ] {
            let fk = FactKey::parse(raw).unwrap();
            prop_assert!(fk.parsed().is_some());
        }

        // Dangerous inputs must always fail
        let bad_traversal = format!("../{bin}");
        let bad_slash = format!("{bin}/sh");
        let bad_flag_host = format!("-{host}");
        prop_assert!(BinName::parse(bad_traversal).is_err());
        prop_assert!(BinName::parse(bad_slash).is_err());
        prop_assert!(HostId::parse(bad_flag_host).is_err());
        prop_assert!(PackId::parse(name).is_err());
        prop_assert!(FactKey::parse("tool.bad.unknown_attr").is_err());
    }

    #[test]
    fn wire_protocol_roundtrips_arbitrary_unicode_through_noisy_stdout(
        cpu in ".*",
        host in "[A-Za-z0-9._-]{1,20}",
        req_id in "[A-Za-z0-9._-]{1,20}",
        motd_before in prop::collection::vec("[^\r\n]{0,40}", 0..4),
        motd_after in prop::collection::vec("[^\r\n]{0,40}", 0..4),
    ) {
        // Filter out accidental lines starting with the exact protocol prefix
        let clean_before: Vec<String> = motd_before
            .into_iter()
            .filter(|l| !l.trim().starts_with("ROUTIER1 "))
            .collect();
        let clean_after: Vec<String> = motd_after
            .into_iter()
            .filter(|l| !l.trim().starts_with("ROUTIER1 "))
            .collect();

        let mut facts = HostFacts {
            host: host.clone(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            ..HostFacts::default()
        };
        facts.hw.cpu = cpu.clone();

        let resp = RpcResponse {
            protocol: PROTOCOL_VERSION,
            id: req_id.clone(),
            routier_version: "0.1.0".to_owned(),
            ok: true,
            error: None,
            config_warning: None,
            facts: Some(facts),
            which: BTreeMap::new(),
        };

        let frame = encode_response(&resp).unwrap();
        prop_assert!(frame.is_ascii());
        prop_assert!(!frame.contains('\n'));
        prop_assert!(frame.starts_with("ROUTIER1 "));

        let mut stdout = String::new();
        for line in &clean_before {
            stdout.push_str(line);
            stdout.push('\n');
        }
        stdout.push_str(&frame);
        stdout.push('\n');
        for line in &clean_after {
            stdout.push_str(line);
            stdout.push('\n');
        }

        let decoded = decode_response(&stdout, &req_id).unwrap();
        prop_assert_eq!(decoded.facts.unwrap().hw.cpu, cpu);
    }

    #[test]
    fn doctor_never_leaks_env_secret_values_in_findings(
        secret_a in "[A-Za-z0-9_=-]{8,32}",
        secret_b in "[A-Za-z0-9_=-]{8,32}",
    ) {
        prop_assume!(secret_a != secret_b);

        let mut f1 = HostFacts { host: "h1".to_owned(), os: "linux".to_owned(), arch: "x86_64".to_owned(), ..HostFacts::default() };
        let mut f2 = HostFacts { host: "h2".to_owned(), os: "linux".to_owned(), arch: "x86_64".to_owned(), ..HostFacts::default() };
        f1.env_vars.insert("API_SECRET".to_owned(), secret_a.clone());
        f2.env_vars.insert("API_SECRET".to_owned(), secret_b.clone());

        let mut rules = IndexMap::new();
        rules.insert(
            id("env-drift"),
            DoctorRule {
                fact: FactKey::parse("env.API_SECRET").unwrap(),
                assert: DoctorAssert::SameFleet,
                scope: None,
                when: None,
                severity: DoctorSeverity::Error,
                fix: None,
            },
        );
        rules.insert(
            id("env-eq"),
            DoctorRule {
                fact: FactKey::parse("env.API_SECRET").unwrap(),
                assert: DoctorAssert::Eq { value: secret_a.clone() },
                scope: None,
                when: None,
                severity: DoctorSeverity::Error,
                fix: None,
            },
        );

        let report = evaluate_doctor(
            &rules,
            &[
                HostSnapshot { host: "h1".to_owned(), online: true, facts: Some(f1), ..HostSnapshot::default() },
                HostSnapshot { host: "h2".to_owned(), online: true, facts: Some(f2), ..HostSnapshot::default() },
            ],
            &RepoContext::default(),
        );

        prop_assert!(!report.ok);
        for finding in &report.findings {
            prop_assert!(!finding.message.contains(&secret_a));
            prop_assert!(!finding.message.contains(&secret_b));
        }
    }
}
