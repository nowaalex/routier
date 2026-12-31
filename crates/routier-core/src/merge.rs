use std::collections::{BTreeMap, HashSet};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::model::{
    GroupSpec, IntentSpec, OsToolOverrides, PackFile, PackToolSpec, PickSpec, RendererKind,
    RepoConfig, UserConfig, UserToolSpec, ViewSpec, WhenPredicate,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    let mut cat = CompiledCatalog {
        default_view: "agent".to_owned(),
        ..CompiledCatalog::default()
    };
    cat.groups.insert(
        "other".to_owned(),
        ResolvedGroup {
            id: "other".to_owned(),
            parent: None,
            title: "Other".to_owned(),
            rank: 999,
            provenance: vec![prov(
                "builtin",
                LayerTrust::BuiltIn,
                "default fallback group",
            )],
        },
    );

    let mut loaded_ids = HashSet::new();
    for layer in pack_layers {
        let m = &layer.pack.pack;
        for req in &m.requires {
            if !loaded_ids.contains(req.as_str()) {
                cat.warnings.push(format!(
                    "pack '{}' requires '{}' which was not loaded before it",
                    m.id, req
                ));
            }
        }
        loaded_ids.insert(m.id.as_str().to_owned());
        cat.packs.push(LoadedPackInfo {
            id: m.id.as_str().to_owned(),
            version: m.version.clone(),
            description: m.description.clone(),
            trust: layer.trust,
        });
        apply_groups_intents_views(
            &mut cat,
            &layer.pack.groups,
            &layer.pack.intents,
            &layer.pack.views,
            &layer.source,
            layer.trust,
        );
        for (id, s) in &layer.pack.tools {
            apply_tool_patch(
                &mut cat,
                id.as_str(),
                &ToolPatch::from_pack(s),
                &layer.source,
                layer.trust,
            );
        }
    }

    if let Some(dv) = &user.default_view {
        cat.default_view = dv.as_str().to_owned();
    }
    apply_groups_intents_views(
        &mut cat,
        &user.groups,
        &user.intents,
        &user.views,
        "user-config",
        LayerTrust::UserConfig,
    );
    for (id, s) in &user.tools {
        let target = if cat.tools.contains_key(id.as_str()) {
            id.as_str().to_owned()
        } else {
            cat.tools
                .values()
                .find(|t| t.aka.iter().any(|a| a.eq_ignore_ascii_case(id.as_str())))
                .map_or_else(|| id.as_str().to_owned(), |t| t.id.clone())
        };
        apply_tool_patch(
            &mut cat,
            &target,
            &ToolPatch::from_user(s),
            "user-config",
            LayerTrust::UserConfig,
        );
    }

    if let Some((src, trust, rcfg)) = repo {
        if trust == LayerTrust::RepoUntrusted {
            cat.warnings.push(format!(
                "{src}: untrusted repo config ignored (review and run `routier trust`)"
            ));
        } else {
            if let Some(dv) = &rcfg.default_view {
                cat.default_view = dv.as_str().to_owned();
            }
            apply_groups_intents_views(
                &mut cat,
                &rcfg.groups,
                &rcfg.intents,
                &rcfg.views,
                src,
                trust,
            );
            for (id, s) in &rcfg.tools {
                apply_tool_patch(&mut cat, id.as_str(), &ToolPatch::from_pack(s), src, trust);
            }
        }
    }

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

fn apply_groups_intents_views(
    cat: &mut CompiledCatalog,
    groups: &IndexMap<EntityId, GroupSpec>,
    intents: &IndexMap<EntityId, IntentSpec>,
    views: &IndexMap<EntityId, ViewSpec>,
    source: &str,
    trust: LayerTrust,
) {
    apply_groups(cat, groups, source, trust);
    apply_intents(cat, intents, source, trust);
    apply_views(cat, views);
}

fn prov(source: &str, trust: LayerTrust, action: impl Into<String>) -> ProvenanceRecord {
    ProvenanceRecord {
        source: source.to_owned(),
        trust,
        action: action.into(),
    }
}

fn apply_groups(
    cat: &mut CompiledCatalog,
    entries: &IndexMap<EntityId, GroupSpec>,
    source: &str,
    trust: LayerTrust,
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
            && would_create_cycle(&cat.groups, key, p.as_str())
        {
            cat.warnings.push(format!(
                "{source}: rejected cyclic group parent '{key}' -> '{p}'"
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
        if let Some(p) = &spec.parent {
            g.parent = Some(p.as_str().to_owned());
            g.provenance
                .push(prov(source, trust, format!("parent = {p}")));
        }
        if let Some(t) = &spec.title {
            g.title = t.clone();
            g.provenance
                .push(prov(source, trust, format!("title = {t}")));
        }
        if let Some(r) = spec.rank {
            g.rank = r;
            g.provenance
                .push(prov(source, trust, format!("rank = {r}")));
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

struct ToolPatch<'a> {
    group: Option<&'a str>,
    bin: Option<Vec<String>>,
    aka: Option<Vec<String>>,
    probe: Option<ResolvedToolProbe>,
    core: Option<bool>,
    os: Option<&'a OsToolOverrides>,
    when: Option<&'a WhenPredicate>,
    remove: bool,
}

fn strs<T: std::ops::Deref<Target = str>>(opt: Option<&Vec<T>>) -> Option<Vec<String>> {
    opt.map(|v| v.iter().map(|s| (**s).to_owned()).collect())
}

impl<'a> ToolPatch<'a> {
    fn from_pack(s: &'a PackToolSpec) -> Self {
        Self {
            group: s.group.as_deref(),
            bin: strs(s.bin.as_ref()),
            aka: strs(s.aka.as_ref()),
            probe: s.probe.map(|id| ResolvedToolProbe::Builtin { id }),
            core: s.core,
            os: s.os.as_ref(),
            when: s.when.as_ref(),
            remove: s.remove,
        }
    }

    fn from_user(s: &'a UserToolSpec) -> Self {
        let probe = s
            .probe
            .map(|id| ResolvedToolProbe::Builtin { id })
            .or_else(|| {
                s.version_cmd
                    .as_ref()
                    .map(|args| ResolvedToolProbe::UserCmd { args: args.clone() })
            });
        Self {
            group: s.group.as_deref(),
            bin: strs(s.bin.as_ref()),
            aka: strs(s.aka.as_ref()),
            probe,
            core: s.core,
            os: s.os.as_ref(),
            when: s.when.as_ref(),
            remove: s.remove,
        }
    }
}

fn apply_tool_patch(
    cat: &mut CompiledCatalog,
    id: &str,
    patch: &ToolPatch<'_>,
    source: &str,
    trust: LayerTrust,
) {
    if patch.remove {
        cat.tools.shift_remove(id);
        return;
    }
    let can_det = matches!(trust, LayerTrust::BuiltIn | LayerTrust::UserConfig)
        || !cat.tools.get(id).is_some_and(|t| t.defined_in_builtin);

    let Some(tool) = cat.tools.get_mut(id) else {
        let group = patch.group.unwrap_or("other").to_owned();
        cat.tools.insert(
            id.to_owned(),
            ResolvedTool {
                id: id.to_owned(),
                bins: patch.bin.clone().unwrap_or_else(|| vec![id.to_owned()]),
                aka: patch.aka.clone().unwrap_or_default(),
                probe: patch.probe.clone(),
                core: patch.core.unwrap_or(false),
                os: can_det
                    .then(|| patch.os.cloned())
                    .flatten()
                    .unwrap_or_default(),
                when: patch.when.cloned(),
                defined_in_builtin: trust == LayerTrust::BuiltIn,
                provenance: vec![prov(source, trust, format!("defined in group '{group}'"))],
                group,
            },
        );
        return;
    };
    if let Some(g) = patch.group {
        tool.group = g.to_owned();
        tool.provenance
            .push(prov(source, trust, format!("moved to group '{g}'")));
    }
    if let Some(aka) = &patch.aka {
        tool.aka = aka.clone();
        tool.provenance
            .push(prov(source, trust, format!("aka = [{}]", aka.join(", "))));
    }
    if let Some(c) = patch.core {
        tool.core = c;
        tool.provenance
            .push(prov(source, trust, format!("core = {c}")));
    }
    if let Some(w) = patch.when {
        tool.when = Some(w.clone());
        tool.provenance
            .push(prov(source, trust, "updated when predicate"));
    }

    let mut warn_det = |f: &str| {
        cat.warnings.push(format!(
            "{source}: ignored attempt to override detection '{f}' on built-in tool '{id}'"
        ));
    };
    if let Some(b) = &patch.bin {
        if can_det {
            tool.bins = b.clone();
            tool.provenance
                .push(prov(source, trust, format!("bin = [{}]", b.join(", "))));
        } else {
            warn_det("bin");
        }
    }
    if let Some(os) = patch.os {
        if can_det {
            tool.os = os.clone();
            tool.provenance
                .push(prov(source, trust, "updated os overrides"));
        } else {
            warn_det("os");
        }
    }
    if let Some(p) = &patch.probe {
        if can_det {
            tool.probe = Some(p.clone());
            tool.provenance
                .push(prov(source, trust, format!("probe = {p:?}")));
        } else {
            warn_det("probe");
        }
    }
}

fn apply_intents(
    cat: &mut CompiledCatalog,
    entries: &IndexMap<EntityId, IntentSpec>,
    source: &str,
    trust: LayerTrust,
) {
    let third_party = matches!(trust, LayerTrust::CommunityPack | LayerTrust::RepoTrusted);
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
                title: String::new(),
                aka: Vec::new(),
                picks: IndexMap::new(),
                notes: IndexMap::new(),
                provenance: Vec::new(),
            });
        if let Some(t) = &spec.title {
            intent.title = t.clone();
            intent.provenance.push(prov(source, trust, "set title"));
        }
        if let Some(aka) = &spec.aka {
            intent.aka = aka.iter().map(|a| a.as_str().to_owned()).collect();
        }
        for (tid, ps) in &spec.pick {
            if ps.remove {
                intent.picks.shift_remove(tid.as_str());
            } else {
                apply_pick(intent, tid.as_str(), ps, source, third_party);
            }
        }
        for (nid, ns) in &spec.notes {
            if ns.remove {
                intent.notes.shift_remove(nid.as_str());
            } else if let Some(text) = &ns.text {
                intent.notes.insert(
                    nid.as_str().to_owned(),
                    ResolvedNote {
                        id: nid.as_str().to_owned(),
                        text: text.clone(),
                        source: source.to_owned(),
                        third_party,
                    },
                );
            }
        }
    }
}

fn apply_pick(
    intent: &mut ResolvedIntent,
    tool_id: &str,
    spec: &PickSpec,
    source: &str,
    third_party: bool,
) {
    let entry = intent
        .picks
        .entry(tool_id.to_owned())
        .or_insert_with(|| ResolvedPick {
            tool_id: tool_id.to_owned(),
            reason: String::new(),
            run: Vec::new(),
            when: None,
            source: source.to_owned(),
            third_party,
        });
    if let Some(r) = &spec.reason {
        entry.reason = r.clone();
        entry.source = source.to_owned();
        entry.third_party = third_party;
    }
    if let Some(run) = &spec.run {
        entry.run = run.clone();
        entry.source = source.to_owned();
        entry.third_party = third_party;
    }
    if let Some(w) = &spec.when {
        entry.when = Some(w.clone());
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
            v.roots = r.iter().map(|x| x.as_str().to_owned()).collect();
        }
        if let Some(o) = &spec.order {
            v.order = o.iter().map(|x| x.as_str().to_owned()).collect();
        }
    }
}
