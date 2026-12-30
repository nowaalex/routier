use std::collections::{BTreeMap, HashSet};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::model::{
    GroupSpec, IntentSpec, OsToolOverrides, PackFile, PackToolSpec, PickSpec, RendererKind,
    RepoConfig, UserConfig, UserToolSpec, ViewSpec, WhenPredicate,
};
use crate::types::{BuiltinProbeId, EntityId};

/// Trust tier of a configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayerTrust {
    BuiltIn,
    CommunityPack,
    UserConfig,
    RepoUntrusted,
    RepoTrusted,
}

/// One provenance record explaining where a field value originated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    pub source: String,
    pub trust: LayerTrust,
    pub action: String,
}

/// Resolved group node in the compiled catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedGroup {
    pub id: String,
    pub parent: Option<String>,
    pub title: String,
    pub rank: u32,
    pub provenance: Vec<ProvenanceRecord>,
}

/// Resolved version probe recipe for a tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ResolvedToolProbe {
    Builtin { id: BuiltinProbeId },
    UserCmd { args: Vec<String> },
}

/// Resolved tool definition in the compiled catalog.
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

/// Resolved pick inside an intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedPick {
    pub tool_id: String,
    pub reason: String,
    pub run: Vec<String>,
    pub when: Option<WhenPredicate>,
    pub source: String,
    pub third_party: bool,
}

/// Resolved note/caveat inside an intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedNote {
    pub id: String,
    pub text: String,
    pub source: String,
    pub third_party: bool,
}

/// Resolved workflow intent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedIntent {
    pub id: String,
    pub title: String,
    pub aka: Vec<String>,
    pub picks: IndexMap<String, ResolvedPick>,
    pub notes: IndexMap<String, ResolvedNote>,
    pub provenance: Vec<ProvenanceRecord>,
}

/// Resolved view ("skin") configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedView {
    pub id: String,
    pub renderer: RendererKind,
    pub budget_bytes: usize,
    pub max_tools_per_group: usize,
    pub roots: Vec<String>,
    pub order: Vec<String>,
}

/// Metadata about a loaded layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedPackInfo {
    pub id: String,
    pub version: String,
    pub description: String,
    pub trust: LayerTrust,
}

/// Fully compiled catalog ready for probing, intent resolution, and rendering.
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
    /// Resolve an alias or tool ID to the canonical tool ID if known.
    pub fn resolve_tool_id<'a>(&'a self, raw: &'a str) -> &'a str {
        if self.tools.contains_key(raw) {
            return raw;
        }
        if let Some(canon) = self.aliases.get(raw) {
            return canon.as_str();
        }
        for (id, tool) in &self.tools {
            if tool.bins.iter().any(|b| b == raw) {
                return id.as_str();
            }
        }
        raw
    }

    /// Return the effective view by name (falling back to default `agent`).
    pub fn view(&self, name: Option<&str>) -> ResolvedView {
        let key = name.unwrap_or(&self.default_view);
        if let Some(v) = self.views.get(key) {
            return v.clone();
        }
        if let Some(v) = self.views.get("agent") {
            return v.clone();
        }
        ResolvedView {
            id: "agent".to_owned(),
            renderer: RendererKind::Agent,
            budget_bytes: 2048,
            max_tools_per_group: 24,
            roots: Vec::new(),
            order: Vec::new(),
        }
    }

    /// Return top-level root group ID for any group (following `parent` pointers).
    pub fn root_group_of<'a>(&'a self, group_id: &'a str) -> &'a str {
        let mut cur = group_id;
        let mut seen = HashSet::new();
        while let Some(g) = self.groups.get(cur) {
            if !seen.insert(cur) {
                break;
            }
            if let Some(parent) = &g.parent
                && self.groups.contains_key(parent)
            {
                cur = parent.as_str();
            } else {
                break;
            }
        }
        cur
    }
}

/// Input pack bundled with its trust tier and source label.
#[derive(Debug, Clone)]
pub struct PackLayer<'a> {
    pub source: String,
    pub trust: LayerTrust,
    pub pack: &'a PackFile,
}

/// Merge built-in packs, community packs, user config, and optional repo config
/// into a deterministic `CompiledCatalog` with provenance and security guards.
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
            provenance: vec![ProvenanceRecord {
                source: "builtin".to_owned(),
                trust: LayerTrust::BuiltIn,
                action: "default fallback group".to_owned(),
            }],
        },
    );

    let mut loaded_pack_ids: HashSet<String> = HashSet::new();

    for layer in pack_layers {
        for req in &layer.pack.pack.requires {
            if !loaded_pack_ids.contains(req.as_str()) {
                cat.warnings.push(format!(
                    "pack '{}' requires '{}' which was not loaded before it",
                    layer.pack.pack.id, req
                ));
            }
        }
        loaded_pack_ids.insert(layer.pack.pack.id.as_str().to_owned());
        cat.packs.push(LoadedPackInfo {
            id: layer.pack.pack.id.as_str().to_owned(),
            version: layer.pack.pack.version.clone(),
            description: layer.pack.pack.description.clone(),
            trust: layer.trust,
        });

        apply_groups(&mut cat, &layer.pack.groups, &layer.source, layer.trust);
        apply_pack_tools(&mut cat, &layer.pack.tools, &layer.source, layer.trust);
        apply_intents(&mut cat, &layer.pack.intents, &layer.source, layer.trust);
        apply_views(&mut cat, &layer.pack.views, &layer.source, layer.trust);
    }

    if let Some(dv) = &user.default_view {
        cat.default_view = dv.as_str().to_owned();
    }
    apply_groups(
        &mut cat,
        &user.groups,
        "user-config",
        LayerTrust::UserConfig,
    );
    apply_user_tools(&mut cat, &user.tools, "user-config", LayerTrust::UserConfig);
    apply_intents(
        &mut cat,
        &user.intents,
        "user-config",
        LayerTrust::UserConfig,
    );
    apply_views(&mut cat, &user.views, "user-config", LayerTrust::UserConfig);

    if let Some((repo_src, trust, rcfg)) = repo {
        if let Some(dv) = &rcfg.default_view {
            cat.default_view = dv.as_str().to_owned();
        }
        apply_groups(&mut cat, &rcfg.groups, repo_src, trust);
        apply_pack_tools(&mut cat, &rcfg.tools, repo_src, trust);
        apply_intents(&mut cat, &rcfg.intents, repo_src, trust);
        apply_views(&mut cat, &rcfg.views, repo_src, trust);
    }

    let group_ids: HashSet<String> = cat.groups.keys().cloned().collect();
    for g in cat.groups.values_mut() {
        if let Some(parent) = &g.parent
            && !group_ids.contains(parent)
        {
            cat.warnings.push(format!(
                "group '{}' references unknown parent '{}'; promoted to root",
                g.id, parent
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

    cat.aliases.clear();
    for (id, tool) in &cat.tools {
        for alias in &tool.aka {
            if let Some(existing) = cat.aliases.get(alias)
                && existing != id
            {
                cat.warnings.push(format!(
                    "alias '{alias}' reassigned from '{existing}' to '{id}'"
                ));
            }
            cat.aliases.insert(alias.clone(), id.clone());
        }
    }

    cat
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
        if trust == LayerTrust::RepoUntrusted {
            cat.warnings.push(format!(
                "{source}: untrusted repo config cannot define or rename group '{key}' (run `routier trust`)"
            ));
            continue;
        }
        if let Some(proposed_parent) = &spec.parent
            && would_create_cycle(&cat.groups, key, proposed_parent.as_str())
        {
            cat.warnings.push(format!(
                "{source}: rejected cyclic group parent '{key}' -> '{proposed_parent}'"
            ));
            continue;
        }

        let entry = cat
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
            entry.parent = Some(p.as_str().to_owned());
            entry.provenance.push(ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: format!("parent = {p}"),
            });
        }
        if let Some(t) = &spec.title {
            entry.title = t.clone();
            entry.provenance.push(ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: format!("title = {t}"),
            });
        }
        if let Some(r) = spec.rank {
            entry.rank = r;
            entry.provenance.push(ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: format!("rank = {r}"),
            });
        }
    }
}

fn would_create_cycle(
    groups: &IndexMap<String, ResolvedGroup>,
    child: &str,
    proposed_parent: &str,
) -> bool {
    if child == proposed_parent {
        return true;
    }
    let mut cur = proposed_parent;
    let mut seen = HashSet::new();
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

fn apply_pack_tools(
    cat: &mut CompiledCatalog,
    entries: &IndexMap<EntityId, PackToolSpec>,
    source: &str,
    trust: LayerTrust,
) {
    for (id, spec) in entries {
        let patch = ToolPatch {
            group: spec.group.as_deref(),
            bin: spec
                .bin
                .as_ref()
                .map(|v| v.iter().map(|b| b.as_str().to_owned()).collect()),
            aka: spec
                .aka
                .as_ref()
                .map(|v| v.iter().map(|a| a.as_str().to_owned()).collect()),
            probe: spec.probe.map(|pid| ResolvedToolProbe::Builtin { id: pid }),
            core: spec.core,
            os: spec.os.as_ref(),
            when: spec.when.as_ref(),
            remove: spec.remove,
        };
        apply_tool_patch(cat, id.as_str(), &patch, source, trust);
    }
}

fn apply_user_tools(
    cat: &mut CompiledCatalog,
    entries: &IndexMap<EntityId, UserToolSpec>,
    source: &str,
    trust: LayerTrust,
) {
    for (id, spec) in entries {
        let probe = if let Some(pid) = spec.probe {
            Some(ResolvedToolProbe::Builtin { id: pid })
        } else {
            spec.version_cmd
                .as_ref()
                .map(|args| ResolvedToolProbe::UserCmd { args: args.clone() })
        };
        let patch = ToolPatch {
            group: spec.group.as_deref(),
            bin: spec
                .bin
                .as_ref()
                .map(|v| v.iter().map(|b| b.as_str().to_owned()).collect()),
            aka: spec
                .aka
                .as_ref()
                .map(|v| v.iter().map(|a| a.as_str().to_owned()).collect()),
            probe,
            core: spec.core,
            os: spec.os.as_ref(),
            when: spec.when.as_ref(),
            remove: spec.remove,
        };
        apply_tool_patch(cat, id.as_str(), &patch, source, trust);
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
    if trust == LayerTrust::RepoUntrusted {
        cat.warnings.push(format!(
            "{source}: untrusted repo config cannot add or edit tool '{id}' (run `routier trust`)"
        ));
        return;
    }

    let is_new = !cat.tools.contains_key(id);
    let existing_builtin = cat.tools.get(id).is_some_and(|t| t.defined_in_builtin);

    let can_edit_detection = match trust {
        LayerTrust::BuiltIn | LayerTrust::UserConfig => true,
        LayerTrust::CommunityPack | LayerTrust::RepoTrusted => !existing_builtin,
        LayerTrust::RepoUntrusted => false,
    };

    if is_new {
        let bins = patch.bin.clone().unwrap_or_else(|| vec![id.to_owned()]);
        let group = patch.group.unwrap_or("other").to_owned();
        let tool = ResolvedTool {
            id: id.to_owned(),
            group: group.clone(),
            bins,
            aka: patch.aka.clone().unwrap_or_default(),
            probe: patch.probe.clone(),
            core: patch.core.unwrap_or(false),
            os: if can_edit_detection {
                patch.os.cloned().unwrap_or_default()
            } else {
                OsToolOverrides::default()
            },
            when: patch.when.cloned(),
            defined_in_builtin: trust == LayerTrust::BuiltIn,
            provenance: vec![ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: format!("defined in group '{group}'"),
            }],
        };
        cat.tools.insert(id.to_owned(), tool);
        return;
    }

    let tool = cat.tools.get_mut(id).expect("checked exists");
    if let Some(g) = patch.group {
        tool.group = g.to_owned();
        tool.provenance.push(ProvenanceRecord {
            source: source.to_owned(),
            trust,
            action: format!("moved to group '{g}'"),
        });
    }
    if let Some(aka) = &patch.aka {
        tool.aka = aka.clone();
        tool.provenance.push(ProvenanceRecord {
            source: source.to_owned(),
            trust,
            action: format!("aka = [{}]", aka.join(", ")),
        });
    }
    if let Some(core) = patch.core {
        tool.core = core;
        tool.provenance.push(ProvenanceRecord {
            source: source.to_owned(),
            trust,
            action: format!("core = {core}"),
        });
    }
    if let Some(when) = patch.when {
        tool.when = Some(when.clone());
        tool.provenance.push(ProvenanceRecord {
            source: source.to_owned(),
            trust,
            action: "updated when predicate".to_owned(),
        });
    }

    if let Some(bins) = &patch.bin {
        if can_edit_detection {
            tool.bins = bins.clone();
            tool.provenance.push(ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: format!("bin = [{}]", tool.bins.join(", ")),
            });
        } else {
            cat.warnings.push(format!(
                "{source}: ignored attempt to override detection 'bin' on built-in tool '{id}'"
            ));
        }
    }
    if let Some(os) = patch.os {
        if can_edit_detection {
            tool.os = os.clone();
            tool.provenance.push(ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: "updated os overrides".to_owned(),
            });
        } else {
            cat.warnings.push(format!(
                "{source}: ignored attempt to override detection 'os' on built-in tool '{id}'"
            ));
        }
    }
    if let Some(probe) = &patch.probe {
        if can_edit_detection {
            tool.probe = Some(probe.clone());
            tool.provenance.push(ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: format!("probe = {probe:?}"),
            });
        } else {
            cat.warnings.push(format!(
                "{source}: ignored attempt to override detection 'probe' on built-in tool '{id}'"
            ));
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
        if trust == LayerTrust::RepoUntrusted {
            if let Some(existing) = cat.intents.get_mut(key) {
                for (k, p) in &spec.pick {
                    if p.remove {
                        existing.picks.shift_remove(k.as_str());
                    }
                }
                for (k, n) in &spec.notes {
                    if n.remove {
                        existing.notes.shift_remove(k.as_str());
                    }
                }
            }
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

        if let Some(title) = &spec.title {
            intent.title = title.clone();
            intent.provenance.push(ProvenanceRecord {
                source: source.to_owned(),
                trust,
                action: "set title".to_owned(),
            });
        }
        if let Some(aka) = &spec.aka {
            intent.aka = aka.iter().map(|a| a.as_str().to_owned()).collect();
        }

        for (tool_id, ps) in &spec.pick {
            if ps.remove {
                intent.picks.shift_remove(tool_id.as_str());
            } else {
                apply_pick(intent, tool_id.as_str(), ps, source, third_party);
            }
        }

        for (note_id, ns) in &spec.notes {
            if ns.remove {
                intent.notes.shift_remove(note_id.as_str());
            } else if let Some(text) = &ns.text {
                intent.notes.insert(
                    note_id.as_str().to_owned(),
                    ResolvedNote {
                        id: note_id.as_str().to_owned(),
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
    if let Some(reason) = &spec.reason {
        entry.reason = reason.clone();
        entry.source = source.to_owned();
        entry.third_party = third_party;
    }
    if let Some(run) = &spec.run {
        entry.run = run.clone();
        entry.source = source.to_owned();
        entry.third_party = third_party;
    }
    if let Some(when) = &spec.when {
        entry.when = Some(when.clone());
    }
}

fn apply_views(
    cat: &mut CompiledCatalog,
    entries: &IndexMap<EntityId, ViewSpec>,
    _source: &str,
    trust: LayerTrust,
) {
    if trust == LayerTrust::RepoUntrusted {
        return;
    }
    for (id, spec) in entries {
        let key = id.as_str();
        if spec.remove {
            cat.views.shift_remove(key);
            continue;
        }
        let view = cat
            .views
            .entry(key.to_owned())
            .or_insert_with(|| ResolvedView {
                id: key.to_owned(),
                renderer: RendererKind::Agent,
                budget_bytes: 2048,
                max_tools_per_group: 24,
                roots: Vec::new(),
                order: Vec::new(),
            });
        if let Some(r) = spec.renderer {
            view.renderer = r;
        }
        if let Some(b) = spec.budget_bytes {
            view.budget_bytes = b;
        }
        if let Some(m) = spec.max_tools_per_group {
            view.max_tools_per_group = m;
        }
        if let Some(roots) = &spec.roots {
            view.roots = roots.iter().map(|r| r.as_str().to_owned()).collect();
        }
        if let Some(order) = &spec.order {
            view.order = order.iter().map(|o| o.as_str().to_owned()).collect();
        }
    }
}
