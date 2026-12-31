#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "AST budget guard test uses unwrap/expect/panic on violations"
)]

//! AST-based production token-budget and architectural purity guards for Routier.
//!
//! Inspired by Layr's `v2_loc_guard.rs`: uses `syn` + `proc-macro2` spans (no regexes,
//! no raw LOC counting). Counts only production Rust tokens — excluding `#[cfg(test)]`,
//! `#[test]`, doc comments (`#[doc = ...]`), and commas (`,`) — so `rustfmt` reformatting
//! and documentation edits never perturb budgets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ImplItem, Item, Lit, TraitItem, UseTree};

/// Per-file production token ceilings (every reachable `crates/*/src/*.rs` must be listed).
const FILE_TOKEN_BUDGETS: &[(&str, usize)] = &[
    ("crates/routier-core/src/lib.rs", 150),
    ("crates/routier-core/src/types.rs", 1_500),
    ("crates/routier-core/src/model.rs", 3_300),
    ("crates/routier-core/src/builtin_probes.rs", 1_250),
    ("crates/routier-core/src/facts.rs", 1_450),
    ("crates/routier-core/src/snapshot.rs", 250),
    ("crates/routier-core/src/merge.rs", 3_950),
    ("crates/routier-core/src/validate.rs", 950),
    ("crates/routier-core/src/intent.rs", 1_250),
    ("crates/routier-core/src/doctor.rs", 2_100),
    ("crates/routier-core/src/pick.rs", 2_050),
    ("crates/routier-core/src/wire.rs", 900),
    ("crates/routier/src/lib.rs", 100),
    ("crates/routier/src/main.rs", 50),
    ("crates/routier/src/builtins.rs", 300),
    ("crates/routier/src/trust.rs", 650),
    ("crates/routier/src/cli.rs", 6_500),
    ("crates/routier/src/config.rs", 1_950),
    ("crates/routier/src/cache.rs", 850),
    ("crates/routier/src/ssh.rs", 2_800),
    ("crates/routier/src/render.rs", 4_300),
    ("crates/routier/src/guide.rs", 1_700),
    ("crates/routier/src/skill.rs", 1_100),
    ("crates/routier/src/setup.rs", 1_650),
    ("crates/routier/src/bootstrap.rs", 2_100),
    ("crates/routier/src/probe/mod.rs", 3_300),
    ("crates/routier/src/probe/hw.rs", 1_700),
    ("crates/routier/src/probe/path_index.rs", 2_000),
    ("crates/routier/src/probe/metadata.rs", 1_750),
    ("crates/routier/src/probe/custom.rs", 1_350),
    ("crates/routier/src/probe/exec.rs", 900),
];

/// Workspace-wide production token ceiling across all reachable `crates/*/src/*.rs`.
const TOTAL_PROD_TOKEN_BUDGET: usize = 50_500;

/// Forbidden `std::*` I/O modules inside pure `routier-core`.
const FORBIDDEN_CORE_STD_MODS: &[&str] = &["fs", "process", "env", "net"];

/// Forbidden dynamic serde/JSON/TOML values across ALL production `crates/*/src/`.
const FORBIDDEN_DYNAMIC_TYPES: &[(&str, &str)] = &[
    ("serde_json", "Value"),
    ("serde_json", "Map"),
    ("serde_json", "json"),
    ("toml", "Value"),
    ("toml", "Table"),
    ("serde_value", "Value"),
];

fn check_test_meta(meta: &syn::meta::ParseNestedMeta<'_>) -> syn::Result<bool> {
    if meta.path.is_ident("test") {
        return Ok(true);
    }
    if meta.path.is_ident("all") {
        let mut found = false;
        meta.parse_nested_meta(|nested| {
            if check_test_meta(&nested)? {
                found = true;
            }
            Ok(())
        })?;
        return Ok(found);
    }
    if meta.input.peek(syn::token::Paren) {
        let content;
        syn::parenthesized!(content in meta.input);
        let _: proc_macro2::TokenStream = content.parse()?;
    } else if meta.input.peek(syn::Token![=]) {
        let _: Expr = meta.value()?.parse()?;
    }
    Ok(false)
}

fn is_test_attr(attr: &Attribute) -> bool {
    if attr.path().is_ident("test") {
        return true;
    }
    if !attr.path().is_ident("cfg") {
        return false;
    }
    let mut matched = false;
    let _ = attr.parse_nested_meta(|meta| {
        if check_test_meta(&meta)? {
            matched = true;
        }
        Ok(())
    });
    matched
}

fn has_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(is_test_attr)
}

fn explicit_mod_path(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path")
            && let Ok(nv) = attr.meta.require_name_value()
            && let Expr::Lit(el) = &nv.value
            && let Lit::Str(s) = &el.lit
        {
            return Some(s.value());
        }
    }
    None
}

fn initial_mod_dir(file_path: &Path) -> PathBuf {
    let parent = file_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = file_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(stem, "lib" | "main" | "mod") {
        parent.to_path_buf()
    } else {
        parent.join(stem)
    }
}

fn resolve_mod_file(search_dir: &Path, mod_name: &str, path_attr: Option<&str>) -> Option<PathBuf> {
    if let Some(rel) = path_attr {
        let p = search_dir.join(rel);
        return p.is_file().then(|| fs::canonicalize(&p).unwrap_or(p));
    }
    let direct = search_dir.join(format!("{mod_name}.rs"));
    if direct.is_file() {
        return Some(fs::canonicalize(&direct).unwrap_or(direct));
    }
    let nested = search_dir.join(mod_name).join("mod.rs");
    if nested.is_file() {
        return Some(fs::canonicalize(&nested).unwrap_or(nested));
    }
    None
}

fn is_doc_attr_group(group: &proc_macro2::Group) -> bool {
    if group.delimiter() != proc_macro2::Delimiter::Bracket {
        return false;
    }
    let mut it = group.stream().into_iter();
    matches!(it.next(), Some(proc_macro2::TokenTree::Ident(id)) if id == "doc")
        && matches!(it.next(), Some(proc_macro2::TokenTree::Punct(p)) if p.as_char() == '=')
}

fn is_pos_excluded(
    excluded: &BTreeMap<usize, Vec<(usize, usize)>>,
    span: proc_macro2::Span,
) -> bool {
    let start = span.start();
    excluded.get(&start.line).is_some_and(|ranges| {
        ranges
            .iter()
            .any(|&(s, e)| start.column >= s && start.column < e)
    })
}

/// Count production Rust tokens excluding `#[cfg(test)]` / `#[test]` spans, doc comments
/// (`#[doc = ...]`), and commas (`,`) so formatting and comments never affect budgets.
fn count_prod_tokens(
    stream: proc_macro2::TokenStream,
    excluded: &BTreeMap<usize, Vec<(usize, usize)>>,
) -> usize {
    let mut total = 0usize;
    let mut iter = stream.into_iter().peekable();
    while let Some(tt) = iter.next() {
        if let proc_macro2::TokenTree::Punct(ref p) = tt
            && p.as_char() == '#'
        {
            let mut look = iter.clone();
            let has_bang =
                matches!(look.peek(), Some(proc_macro2::TokenTree::Punct(b)) if b.as_char() == '!');
            if has_bang {
                look.next();
            }
            if let Some(proc_macro2::TokenTree::Group(g)) = look.next()
                && is_doc_attr_group(&g)
            {
                if has_bang {
                    iter.next();
                }
                iter.next();
                continue;
            }
        }
        if is_pos_excluded(excluded, tt.span()) {
            continue;
        }
        match tt {
            proc_macro2::TokenTree::Group(g) => {
                total += 2 + count_prod_tokens(g.stream(), excluded);
            }
            proc_macro2::TokenTree::Punct(p) if p.as_char() == ',' => {}
            _ => total += 1,
        }
    }
    total
}

#[derive(Default)]
struct FileAudit {
    prod_tokens: usize,
    prod_child_mods: Vec<PathBuf>,
    test_child_mods: Vec<PathBuf>,
    forbidden_std_uses: Vec<String>,
}

struct AstAuditor {
    file_dir: PathBuf,
    mod_dir_stack: Vec<PathBuf>,
    excluded_ranges: BTreeMap<usize, Vec<(usize, usize)>>,
    prod_child_mods: Vec<PathBuf>,
    test_child_mods: Vec<PathBuf>,
    forbidden_std_uses: Vec<String>,
    check_purity: bool,
}

impl AstAuditor {
    fn current_mod_dir(&self) -> &Path {
        self.mod_dir_stack
            .last()
            .expect("mod_dir_stack is non-empty")
    }

    fn mod_base_dir(&self, has_path_attr: bool) -> &Path {
        if has_path_attr && self.mod_dir_stack.len() == 1 {
            &self.file_dir
        } else {
            self.current_mod_dir()
        }
    }

    fn exclude_span(&mut self, span: proc_macro2::Span) {
        let start = span.start();
        let end = span.end();
        if start.line == end.line {
            self.excluded_ranges
                .entry(start.line)
                .or_default()
                .push((start.column, end.column));
        } else {
            self.excluded_ranges
                .entry(start.line)
                .or_default()
                .push((start.column, usize::MAX));
            for line in (start.line + 1)..end.line {
                self.excluded_ranges
                    .entry(line)
                    .or_default()
                    .push((0, usize::MAX));
            }
            self.excluded_ranges
                .entry(end.line)
                .or_default()
                .push((0, end.column));
        }
    }

    fn collect_test_mods_recursive(&mut self, base: &Path, items: &[Item]) {
        for item in items {
            if let Item::Mod(m) = item {
                let path_attr = explicit_mod_path(&m.attrs);
                if let Some((_, inner)) = &m.content {
                    let sub = path_attr
                        .as_deref()
                        .map_or_else(|| base.join(m.ident.to_string()), |p| base.join(p));
                    self.collect_test_mods_recursive(&sub, inner);
                } else if let Some(resolved) =
                    resolve_mod_file(base, &m.ident.to_string(), path_attr.as_deref())
                {
                    self.test_child_mods.push(resolved);
                }
            }
        }
    }

    fn check_use_tree(&mut self, tree: &UseTree, prefix: &[String]) {
        match tree {
            UseTree::Path(p) => {
                let mut next = prefix.to_vec();
                next.push(p.ident.to_string());
                if self.check_purity
                    && next.len() == 2
                    && next[0] == "std"
                    && FORBIDDEN_CORE_STD_MODS.contains(&next[1].as_str())
                {
                    self.forbidden_std_uses.push(format!("std::{}", next[1]));
                }
                if next.len() == 2
                    && FORBIDDEN_DYNAMIC_TYPES
                        .iter()
                        .any(|&(m, t)| next[0] == m && next[1] == t)
                {
                    self.forbidden_std_uses
                        .push(format!("{}::{}", next[0], next[1]));
                }
                self.check_use_tree(&p.tree, &next);
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.check_use_tree(item, prefix);
                }
            }
            UseTree::Name(n) => {
                let name = n.ident.to_string();
                if self.check_purity
                    && prefix.len() == 1
                    && prefix[0] == "std"
                    && FORBIDDEN_CORE_STD_MODS.contains(&name.as_str())
                {
                    self.forbidden_std_uses.push(format!("std::{name}"));
                }
                if prefix.len() == 1
                    && FORBIDDEN_DYNAMIC_TYPES
                        .iter()
                        .any(|&(m, t)| prefix[0] == m && name == t)
                {
                    self.forbidden_std_uses
                        .push(format!("{}::{name}", prefix[0]));
                }
            }
            UseTree::Rename(r) => {
                let name = r.ident.to_string();
                if self.check_purity
                    && prefix.len() == 1
                    && prefix[0] == "std"
                    && FORBIDDEN_CORE_STD_MODS.contains(&name.as_str())
                {
                    self.forbidden_std_uses.push(format!("std::{name}"));
                }
                if prefix.len() == 1
                    && FORBIDDEN_DYNAMIC_TYPES
                        .iter()
                        .any(|&(m, t)| prefix[0] == m && name == t)
                {
                    self.forbidden_std_uses
                        .push(format!("{}::{name}", prefix[0]));
                }
            }
            UseTree::Glob(_) => {}
        }
    }
}

impl<'ast> Visit<'ast> for AstAuditor {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs: &[Attribute] = match item {
            Item::Const(i) => &i.attrs,
            Item::Enum(i) => &i.attrs,
            Item::ExternCrate(i) => &i.attrs,
            Item::Fn(i) => &i.attrs,
            Item::ForeignMod(i) => &i.attrs,
            Item::Impl(i) => &i.attrs,
            Item::Macro(i) => &i.attrs,
            Item::Mod(i) => &i.attrs,
            Item::Static(i) => &i.attrs,
            Item::Struct(i) => &i.attrs,
            Item::Trait(i) => &i.attrs,
            Item::TraitAlias(i) => &i.attrs,
            Item::Type(i) => &i.attrs,
            Item::Union(i) => &i.attrs,
            Item::Use(i) => &i.attrs,
            _ => &[],
        };

        if has_test_attr(attrs) {
            self.exclude_span(item.span());
            if let Item::Mod(m) = item {
                let path_attr = explicit_mod_path(&m.attrs);
                let base = self.mod_base_dir(path_attr.is_some()).to_path_buf();
                if let Some((_, inner)) = &m.content {
                    let sub = path_attr
                        .as_deref()
                        .map_or_else(|| base.join(m.ident.to_string()), |p| base.join(p));
                    self.collect_test_mods_recursive(&sub, inner);
                } else if let Some(resolved) =
                    resolve_mod_file(&base, &m.ident.to_string(), path_attr.as_deref())
                {
                    self.test_child_mods.push(resolved);
                }
            }
            return;
        }

        if let Item::Use(u) = item {
            self.check_use_tree(&u.tree, &[]);
        }

        if let Item::Mod(m) = item {
            let path_attr = explicit_mod_path(&m.attrs);
            let base = self.mod_base_dir(path_attr.is_some()).to_path_buf();
            if let Some((_, inner)) = &m.content {
                let sub = path_attr
                    .as_deref()
                    .map_or_else(|| base.join(m.ident.to_string()), |p| base.join(p));
                self.mod_dir_stack.push(sub);
                for sub_item in inner {
                    self.visit_item(sub_item);
                }
                self.mod_dir_stack.pop();
            } else if let Some(resolved) =
                resolve_mod_file(&base, &m.ident.to_string(), path_attr.as_deref())
            {
                self.prod_child_mods.push(resolved);
            }
            return;
        }

        visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        let attrs: &[Attribute] = match item {
            ImplItem::Const(i) => &i.attrs,
            ImplItem::Fn(i) => &i.attrs,
            ImplItem::Type(i) => &i.attrs,
            ImplItem::Macro(i) => &i.attrs,
            _ => &[],
        };
        if has_test_attr(attrs) {
            self.exclude_span(item.span());
            return;
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        let attrs: &[Attribute] = match item {
            TraitItem::Const(i) => &i.attrs,
            TraitItem::Fn(i) => &i.attrs,
            TraitItem::Type(i) => &i.attrs,
            TraitItem::Macro(i) => &i.attrs,
            _ => &[],
        };
        if has_test_attr(attrs) {
            self.exclude_span(item.span());
            return;
        }
        visit::visit_trait_item(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.segments.len() >= 2 {
            let s0 = path.segments[0].ident.to_string();
            let s1 = path.segments[1].ident.to_string();
            if self.check_purity && s0 == "std" && FORBIDDEN_CORE_STD_MODS.contains(&s1.as_str()) {
                self.forbidden_std_uses.push(format!("std::{s1}"));
            }
            if FORBIDDEN_DYNAMIC_TYPES
                .iter()
                .any(|&(m, t)| s0 == m && s1 == t)
            {
                self.forbidden_std_uses.push(format!("{s0}::{s1}"));
            }
        }
        visit::visit_path(self, path);
    }
}

fn audit_source(file_path: &Path, src: &str, check_purity: bool) -> FileAudit {
    let file = syn::parse_file(src)
        .unwrap_or_else(|e| panic!("failed to parse Rust file {}: {e}", file_path.display()));
    let file_dir = file_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mut auditor = AstAuditor {
        file_dir,
        mod_dir_stack: vec![initial_mod_dir(file_path)],
        excluded_ranges: BTreeMap::new(),
        prod_child_mods: Vec::new(),
        test_child_mods: Vec::new(),
        forbidden_std_uses: Vec::new(),
        check_purity,
    };

    if has_test_attr(&file.attrs) {
        let dir = initial_mod_dir(file_path);
        auditor.collect_test_mods_recursive(&dir, &file.items);
        return FileAudit {
            prod_tokens: 0,
            test_child_mods: auditor.test_child_mods,
            ..FileAudit::default()
        };
    }

    auditor.visit_file(&file);
    let stream: proc_macro2::TokenStream = src
        .parse()
        .unwrap_or_else(|e| panic!("failed to lex Rust file {}: {e}", file_path.display()));
    let prod_tokens = count_prod_tokens(stream, &auditor.excluded_ranges);

    FileAudit {
        prod_tokens,
        prod_child_mods: auditor.prod_child_mods,
        test_child_mods: auditor.test_child_mods,
        forbidden_std_uses: auditor.forbidden_std_uses,
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(fs::canonicalize(&p).unwrap_or(p));
        }
    }
}

fn crate_roots(src_dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for name in ["lib.rs", "main.rs"] {
        let p = src_dir.join(name);
        if p.is_file() {
            roots.push(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    roots
}

fn classify_test_only_files(
    roots: &[PathBuf],
    audits: &BTreeMap<PathBuf, FileAudit>,
) -> BTreeSet<PathBuf> {
    let mut prod_reachable = BTreeSet::new();
    let mut queue = roots.to_vec();
    while let Some(f) = queue.pop() {
        if !prod_reachable.insert(f.clone()) {
            continue;
        }
        if let Some(a) = audits.get(&f) {
            for child in &a.prod_child_mods {
                if !prod_reachable.contains(child) {
                    queue.push(child.clone());
                }
            }
        }
    }

    let mut test_only = BTreeSet::new();
    let mut tqueue = Vec::new();
    for f in &prod_reachable {
        if let Some(a) = audits.get(f) {
            for child in &a.test_child_mods {
                if !prod_reachable.contains(child) {
                    tqueue.push(child.clone());
                }
            }
        }
    }
    while let Some(f) = tqueue.pop() {
        if prod_reachable.contains(&f) || !test_only.insert(f.clone()) {
            continue;
        }
        if let Some(a) = audits.get(&f) {
            for child in a.prod_child_mods.iter().chain(a.test_child_mods.iter()) {
                if !prod_reachable.contains(child) && !test_only.contains(child) {
                    tqueue.push(child.clone());
                }
            }
        }
    }
    test_only
}

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let p = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("repo root")
        .to_path_buf();
    fs::canonicalize(&p).unwrap_or(p)
}

fn posix_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

#[test]
fn prod_token_budgets_and_core_purity() {
    let root = repo_root();
    let crates_dir = root.join("crates");
    let mut files = Vec::new();
    let mut all_roots = Vec::new();

    for entry in fs::read_dir(&crates_dir).expect("read crates").flatten() {
        let src_dir = entry.path().join("src");
        if src_dir.is_dir() {
            all_roots.extend(crate_roots(&src_dir));
            collect_rs_files(&src_dir, &mut files);
        }
    }
    files.sort();

    let mut audits = BTreeMap::new();
    for path in &files {
        let rel = posix_rel(&root, path);
        let check_purity = rel.starts_with("crates/routier-core/src/");
        let src = fs::read_to_string(path).expect("read rs file");
        audits.insert(path.clone(), audit_source(path, &src, check_purity));
    }

    let test_only = classify_test_only_files(&all_roots, &audits);
    let budgets: BTreeMap<&str, usize> = FILE_TOKEN_BUDGETS.iter().copied().collect();
    let mut seen_budget_files = BTreeSet::new();
    let mut errors = Vec::new();
    let mut total_prod_tokens = 0usize;

    for (path, audit) in &audits {
        if test_only.contains(path) {
            continue;
        }
        let rel = posix_rel(&root, path);
        total_prod_tokens += audit.prod_tokens;

        for forbidden in &audit.forbidden_std_uses {
            errors.push(format!(
                "purity/strictness violation in {rel}: must not use `{forbidden}`"
            ));
        }

        if let Some(&limit) = budgets.get(rel.as_str()) {
            seen_budget_files.insert(rel.clone());
            eprintln!("    {rel}: {} tokens (<= {limit})", audit.prod_tokens);
            if audit.prod_tokens > limit {
                errors.push(format!(
                    "prod tokens {rel}: {} > {limit}",
                    audit.prod_tokens
                ));
            }
        } else {
            errors.push(format!(
                "unlisted production file {rel} ({} tokens): add it to FILE_TOKEN_BUDGETS",
                audit.prod_tokens
            ));
        }
    }

    eprintln!(
        "    TOTAL workspace prod tokens: {total_prod_tokens} (<= {TOTAL_PROD_TOKEN_BUDGET})"
    );
    if total_prod_tokens > TOTAL_PROD_TOKEN_BUDGET {
        errors.push(format!(
            "total prod tokens: {total_prod_tokens} > {TOTAL_PROD_TOKEN_BUDGET}"
        ));
    }
    for &b in budgets.keys() {
        if !seen_budget_files.contains(b) {
            errors.push(format!("budgeted file missing: {b}"));
        }
    }

    assert!(
        errors.is_empty(),
        "token budget / purity guard failed:\n  {}",
        errors.join("\n  ")
    );
}

#[test]
fn prod_tokens_are_format_and_comment_invariant() {
    let compact = "pub fn f(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod t { fn x() {} }\n";
    let formatted = "/// Helpful doc comment\n/// spanning two lines.\npub fn f(\n    a: i32,\n    b: i32,\n) -> i32 {\n    // inline comment\n    a + b\n}\n#[cfg(test)]\nmod t {\n    fn x() {}\n}\n";
    let a = audit_source(Path::new("dummy.rs"), compact, false);
    let b = audit_source(Path::new("dummy.rs"), formatted, false);
    assert_eq!(a.prod_tokens, b.prod_tokens);
    assert!(a.prod_tokens > 0);
}

#[test]
fn purity_guard_catches_std_fs_in_core() {
    let impure = "use std::fs;\npub fn read() { let _ = std::env::var(\"X\"); }\n";
    let a = audit_source(Path::new("dummy.rs"), impure, true);
    assert!(a.forbidden_std_uses.iter().any(|s| s == "std::fs"));
    assert!(a.forbidden_std_uses.iter().any(|s| s == "std::env"));
}

#[test]
fn purity_guard_catches_dynamic_serde_values() {
    let dyn_code = "use serde_json::Value;\npub fn bad() { let _ = serde_json::json!({}); let _: toml::Table = Default::default(); }\n";
    let a = audit_source(Path::new("dummy.rs"), dyn_code, false);
    assert!(
        a.forbidden_std_uses
            .iter()
            .any(|s| s == "serde_json::Value")
    );
    assert!(a.forbidden_std_uses.iter().any(|s| s == "serde_json::json"));
    assert!(a.forbidden_std_uses.iter().any(|s| s == "toml::Table"));
}
