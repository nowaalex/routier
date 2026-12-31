use std::collections::{BTreeMap, HashSet};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::model::{
    GroupSpec, IntentSpec, OsToolOverrides, PackFile, RendererKind, RepoConfig, UserConfig,
    UserToolSpec, ViewSpec, WhenPredicate,
};
use crate::types::{BuiltinProbeId, EntityId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayerTrust {
    BuiltIn,
    CommunityPack,
    UserConfig,
    RepoUntrusted,
    RepoTrusted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    pub source: String,
    pub trust: LayerTrust,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedGroup {
    pub id: String,
    pub parent: Option<String>,
    pub title: String,
    pub rank: u32,
    pub provenance: Vec<ProvenanceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ResolvedToolProbe {
    Builtin { id: BuiltinProbeId },
    UserCmd { args: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedTool {
    pub id: String,
    pub group: String,
    pub bins: Vec<String>,
    pub aka: Vec<String>,
    pub probe: Option<ResolvedToolProbe>,
    pub core: bool,
    pub os: OsToolOverrides,
    pub when: Option<WhenPredicate>,
    pub defined_in_builtin: bool,
    pub provenance: Vec<ProvenanceRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolvedPick {
    pub tool_id: String,
    pub reason: String,
    pub run: Vec<String>,
    pub when: Option<WhenPredicate>,
    pub source: String,
    pub third_party: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedNote {
    pub id: String,
    pub text: String,
    pub source: String,
    pub third_party: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolvedIntent {
    pub id: String,
    pub title: String,
    pub aka: Vec<String>,
    pub picks: IndexMap<String, ResolvedPick>,
    pub notes: IndexMap<String, ResolvedNote>,
    pub provenance: Vec<ProvenanceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedView {
    pub id: String,
    pub renderer: RendererKind,
    pub budget_bytes: usize,
    pub max_tools_per_group: usize,
    pub roots: Vec<String>,
    pub order: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedPackInfo {
    pub id: String,
    pub version: String,
    pub description: String,
    pub trust: LayerTrust,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompiledCatalog {
    pub packs: Vec<LoadedPackInfo>,
    pub default_view: String,
    pub groups: IndexMap<String, ResolvedGroup>,
    pub tools: IndexMap<String, ResolvedTool>,
    pub aliases: BTreeMap<String, String>,
    pub intents: IndexMap<String, ResolvedIntent>,
    pub views: IndexMap<String, ResolvedView>,
    pub warnings: Vec<String>,
}

impl CompiledCatalog {
    pub fn resolve_tool_id<'a>(&'a self, raw: &'a str) -> &'a str {
        if self.tools.contains_key(raw) {
            return raw;
        }
        if let Some(canon) = self.aliases.get(raw) {
            return canon.as_str();
        }
        self.tools
            .iter()
            .find(|(_, t)| t.bins.iter().any(|b| b == raw))
            .map_or(raw, |(id, _)| id.as_str())
    }

    pub fn view(&self, name: Option<&str>) -> ResolvedView {
        self.views
            .get(name.unwrap_or(&self.default_view))
            .or_else(|| self.views.get("agent"))
            .cloned()
            .unwrap_or_else(|| default_view("agent"))
    }

    pub fn root_group_of<'a>(&'a self, group_id: &'a str) -> &'a str {
        let (mut cur, mut seen) = (group_id, HashSet::new());
        while let Some(g) = self.groups.get(cur) {
            if !seen.insert(cur) {
                break;
            }
            match g.parent.as_deref() {
                Some(p) if self.groups.contains_key(p) => cur = p,
                _ => break,
            }
        }
        cur
    }
}

fn default_view(id: &str) -> ResolvedView {
    ResolvedView {
        id: id.to_owned(),
        renderer: RendererKind::Agent,
        budget_bytes: 2048,
        max_tools_per_group: 24,
        roots: Vec::new(),
        order: Vec::new(),
    }
}

#[derive(Debug, Clone)]
pub struct PackLayer<'a> {
    pub source: String,
    pub trust: LayerTrust,
    pub pack: &'a PackFile,
}

/// Merge built-in packs, community packs, user config, and optional repo config.
pub fn compile_catalog(
    pack_layers: &[PackLayer<'_>],
    user: &UserConfig,
    repo: Option<(&str, LayerTrust, &RepoConfig)>,
) -> CompiledCatalog {
    let mut builtin_tools: HashSet<String> = pack_layers
        .iter()
        .filter(|l| l.trust == LayerTrust::BuiltIn)
        .flat_map(|l| l.pack.tools.keys().map(ToString::to_string))
        .collect();
    let mut cat = CompiledCatalog::default();
    cat.groups.insert(
        "other".to_owned(),
        ResolvedGroup {
            id: "other".to_owned(),
            parent: None,
            title: "Other".to_owned(),
            rank: 999,
            provenance: vec![
                Origin::new("builtin", LayerTrust::BuiltIn).did("default fallback group"),
            ],
        },
    );

    for layer in pack_layers {
        let (m, pack) = (&layer.pack.pack, layer.pack);
        for req in &m.requires {
            if !cat.packs.iter().any(|p| p.id == **req) {
                cat.warnings.push(format!(
                    "pack '{}' requires '{req}' which was not loaded before it",
                    m.id
                ));
            }
        }
        cat.packs.push(LoadedPackInfo {
            id: m.id.to_string(),
            version: m.version.clone(),
            description: m.description.clone(),
            trust: layer.trust,
        });
        let origin = Origin::new(&layer.source, layer.trust);
        apply_layer(&mut cat, origin, &pack.groups, &pack.intents, &pack.views);
        for (id, s) in &pack.tools {
            if layer.trust == LayerTrust::BuiltIn {
                builtin_tools.insert(id.to_string());
            }
            apply_tool(&mut cat, origin, id, s.into(), &builtin_tools);
        }
    }

    let origin = Origin::new("user-config", LayerTrust::UserConfig);
    apply_layer(&mut cat, origin, &user.groups, &user.intents, &user.views);
    for (id, s) in &user.tools {
        let target = if cat.tools.contains_key(id.as_str()) {
            id.to_string()
        } else {
            cat.tools
                .values()
                .find(|t| t.aka.iter().any(|a| a.eq_ignore_ascii_case(id)))
                .map_or_else(|| id.to_string(), |t| t.id.clone())
        };
        apply_tool(&mut cat, origin, &target, s.clone(), &builtin_tools);
    }
    let mut default_view = user.default_view.as_ref();

    if let Some((src, trust, rcfg)) = repo {
        if trust == LayerTrust::RepoUntrusted {
            cat.warnings.push(format!(
                "{src}: untrusted repo config ignored (review and run `routier trust`)"
            ));
        } else {
            let origin = Origin::new(src, trust);
            apply_layer(&mut cat, origin, &rcfg.groups, &rcfg.intents, &rcfg.views);
            for (id, s) in &rcfg.tools {
                apply_tool(&mut cat, origin, id, s.into(), &builtin_tools);
            }
            default_view = rcfg.default_view.as_ref().or(default_view);
        }
    }
    cat.default_view = default_view.map_or_else(|| "agent".to_owned(), ToString::to_string);

    let group_ids: HashSet<String> = cat.groups.keys().cloned().collect();
    for g in cat.groups.values_mut() {
        if let Some(p) = &g.parent
            && !group_ids.contains(p)
        {
            cat.warnings.push(format!(
                "group '{}' references unknown parent '{p}'; promoted to root",
                g.id
            ));
            g.parent = None;
        }
    }
    for t in cat.tools.values_mut() {
        if !group_ids.contains(&t.group) {
            cat.warnings.push(format!(
                "tool '{}' references unknown group '{}'; assigned to 'other'",
                t.id, t.group
            ));
            t.group = "other".to_owned();
        }
    }
    for (id, tool) in &cat.tools {
        for alias in &tool.aka {
            if let Some(prev) = cat.aliases.insert(alias.clone(), id.clone())
                && prev != *id
            {
                cat.warnings.push(format!(
                    "alias '{alias}' reassigned from '{prev}' to '{id}'"
                ));
            }
        }
    }
    cat
}

/// Where a layer came from: recorded in provenance and used for trust decisions.
#[derive(Clone, Copy)]
struct Origin<'a> {
    source: &'a str,
    trust: LayerTrust,
}

impl<'a> Origin<'a> {
    const fn new(source: &'a str, trust: LayerTrust) -> Self {
        Self { source, trust }
    }

    fn did(self, action: impl Into<String>) -> ProvenanceRecord {
        ProvenanceRecord {
            source: self.source.to_owned(),
            trust: self.trust,
            action: action.into(),
        }
    }
}

fn strings<T: ToString>(items: &[T]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

fn apply_layer(
    cat: &mut CompiledCatalog,
    origin: Origin<'_>,
    groups: &IndexMap<EntityId, GroupSpec>,
    intents: &IndexMap<EntityId, IntentSpec>,
    views: &IndexMap<EntityId, ViewSpec>,
) {
    apply_groups(cat, groups, origin);
    apply_intents(cat, intents, origin);
    apply_views(cat, views);
}

fn apply_groups(
    cat: &mut CompiledCatalog,
    entries: &IndexMap<EntityId, GroupSpec>,
    origin: Origin<'_>,
) {
    for (id, spec) in entries {
        let key = id.as_str();
        if spec.remove {
            if key != "other" {
                cat.groups.shift_remove(key);
            }
            continue;
        }
        if let Some(p) = &spec.parent
            && would_create_cycle(&cat.groups, key, p)
        {
            cat.warnings.push(format!(
                "{}: rejected cyclic group parent '{key}' -> '{p}'",
                origin.source
            ));
            continue;
        }
        let g = cat
            .groups
            .entry(key.to_owned())
            .or_insert_with(|| ResolvedGroup {
                id: key.to_owned(),
                parent: None,
                title: key.to_owned(),
                rank: 100,
                provenance: Vec::new(),
            });
        let mut log = |action: String| g.provenance.push(origin.did(action));
        if let Some(p) = &spec.parent {
            g.parent = Some(p.to_string());
            log(format!("parent = {p}"));
        }
        if let Some(t) = &spec.title {
            g.title.clone_from(t);
            log(format!("title = {t}"));
        }
        if let Some(r) = spec.rank {
            g.rank = r;
            log(format!("rank = {r}"));
        }
    }
}

fn would_create_cycle(groups: &IndexMap<String, ResolvedGroup>, child: &str, parent: &str) -> bool {
    if child == parent {
        return true;
    }
    let (mut cur, mut seen) = (parent, HashSet::new());
    while let Some(g) = groups.get(cur) {
        if !seen.insert(cur) {
            return true;
        }
        match g.parent.as_deref() {
            Some(p) if p == child => return true,
            Some(p) => cur = p,
            None => return false,
        }
    }
    false
}

fn apply_tool(
    cat: &mut CompiledCatalog,
    origin: Origin<'_>,
    id: &str,
    spec: UserToolSpec,
    builtin_tools: &HashSet<String>,
) {
    if spec.remove {
        cat.tools.shift_remove(id);
        return;
    }
    let probe = spec
        .probe
        .map(|id| ResolvedToolProbe::Builtin { id })
        .or(spec
            .version_cmd
            .map(|args| ResolvedToolProbe::UserCmd { args }));
    let (bin, aka) = (
        spec.bin.as_deref().map(strings),
        spec.aka.as_deref().map(strings),
    );
    let is_builtin = builtin_tools.contains(id);
    let can_override_detection =
        !is_builtin || matches!(origin.trust, LayerTrust::BuiltIn | LayerTrust::UserConfig);
    let warn_blocked = |cat: &mut CompiledCatalog| {
        for (field, set) in [
            ("bin", bin.is_some()),
            ("os", spec.os.is_some()),
            ("probe", probe.is_some()),
        ] {
            if set {
                cat.warnings.push(format!(
                    "{}: ignored attempt to override detection '{field}' on built-in tool '{id}'",
                    origin.source
                ));
            }
        }
    };

    let Some(tool) = cat.tools.get_mut(id) else {
        if !can_override_detection {
            warn_blocked(cat);
        }
        let group = spec.group.as_deref().unwrap_or("other").to_owned();
        cat.tools.insert(
            id.to_owned(),
            ResolvedTool {
                id: id.to_owned(),
                bins: if can_override_detection {
                    bin.unwrap_or_else(|| vec![id.to_owned()])
                } else {
                    vec![id.to_owned()]
                },
                aka: aka.unwrap_or_default(),
                probe: can_override_detection.then_some(probe).flatten(),
                core: spec.core.unwrap_or(false),
                os: if can_override_detection {
                    spec.os.unwrap_or_default()
                } else {
                    OsToolOverrides::default()
                },
                when: spec.when,
                defined_in_builtin: is_builtin,
                provenance: vec![origin.did(format!("defined in group '{group}'"))],
                group,
            },
        );
        return;
    };
    if origin.trust == LayerTrust::BuiltIn {
        tool.defined_in_builtin = true;
    }
    let mut log = |action: String| tool.provenance.push(origin.did(action));
    if let Some(g) = spec.group {
        tool.group = g.to_string();
        log(format!("moved to group '{g}'"));
    }
    if let Some(aka) = aka {
        log(format!("aka = [{}]", aka.join(", ")));
        tool.aka = aka;
    }
    if let Some(c) = spec.core {
        tool.core = c;
        log(format!("core = {c}"));
    }
    if spec.when.is_some() {
        tool.when = spec.when;
        log("updated when predicate".to_owned());
    }

    // Only built-in packs and the user's own config may change how a built-in tool is detected.
    if !can_override_detection {
        warn_blocked(cat);
        return;
    }
    if let Some(b) = bin {
        log(format!("bin = [{}]", b.join(", ")));
        tool.bins = b;
    }
    if let Some(os) = spec.os {
        tool.os = os;
        log("updated os overrides".to_owned());
    }
    if let Some(p) = probe {
        log(format!("probe = {p:?}"));
        tool.probe = Some(p);
    }
}

fn apply_intents(
    cat: &mut CompiledCatalog,
    entries: &IndexMap<EntityId, IntentSpec>,
    origin: Origin<'_>,
) {
    let source = origin.source;
    let third_party = matches!(
        origin.trust,
        LayerTrust::CommunityPack | LayerTrust::RepoTrusted
    );
    for (id, spec) in entries {
        let key = id.as_str();
        if spec.remove {
            cat.intents.shift_remove(key);
            continue;
        }
        let intent = cat
            .intents
            .entry(key.to_owned())
            .or_insert_with(|| ResolvedIntent {
                id: key.to_owned(),
                ..ResolvedIntent::default()
            });
        if let Some(t) = &spec.title {
            intent.title.clone_from(t);
            intent.provenance.push(origin.did("set title"));
        }
        if let Some(aka) = &spec.aka {
            intent.aka = strings(aka);
        }
        for (tid, ps) in &spec.pick {
            if ps.remove {
                intent.picks.shift_remove(tid.as_str());
                continue;
            }
            let pick = intent
                .picks
                .entry(tid.to_string())
                .or_insert_with(|| ResolvedPick {
                    tool_id: tid.to_string(),
                    source: source.to_owned(),
                    third_party,
                    ..ResolvedPick::default()
                });
            if ps.reason.is_some() || ps.run.is_some() {
                source.clone_into(&mut pick.source);
                pick.third_party = third_party;
            }
            if let Some(r) = &ps.reason {
                pick.reason.clone_from(r);
            }
            if let Some(run) = &ps.run {
                pick.run.clone_from(run);
            }
            if ps.when.is_some() {
                pick.when.clone_from(&ps.when);
            }
        }
        for (nid, ns) in &spec.notes {
            if ns.remove {
                intent.notes.shift_remove(nid.as_str());
            } else if let Some(text) = &ns.text {
                intent.notes.insert(
                    nid.to_string(),
                    ResolvedNote {
                        id: nid.to_string(),
                        text: text.clone(),
                        source: source.to_owned(),
                        third_party,
                    },
                );
            }
        }
    }
}

fn apply_views(cat: &mut CompiledCatalog, entries: &IndexMap<EntityId, ViewSpec>) {
    for (id, spec) in entries {
        let key = id.as_str();
        if spec.remove {
            cat.views.shift_remove(key);
            continue;
        }
        let v = cat
            .views
            .entry(key.to_owned())
            .or_insert_with(|| default_view(key));
        if let Some(r) = spec.renderer {
            v.renderer = r;
        }
        if let Some(b) = spec.budget_bytes {
            v.budget_bytes = b;
        }
        if let Some(m) = spec.max_tools_per_group {
            v.max_tools_per_group = m;
        }
        if let Some(r) = &spec.roots {
            v.roots = strings(r);
        }
        if let Some(o) = &spec.order {
            v.order = strings(o);
        }
    }
}
