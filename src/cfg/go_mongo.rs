//! Resolve Go package, type, and receiver evidence for MongoDB filter structure
//! and writes to a Gorilla session map.
use super::{
    BodyCfg, CallMeta, NodeInfo, StmtKind, TaintMeta, helpers::node_str, imports::go_imports,
};
use crate::labels::{Cap, DataLabel};
use petgraph::graph::NodeIndex;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
};
use tree_sitter::Node;

#[path = "go_response_body.rs"]
pub(super) mod response_body;

#[path = "go_decode_fields.rs"]
mod decode_fields;

#[path = "go_decoder_helpers.rs"]
mod decoder_helpers;

#[path = "go_fixed_fields.rs"]
mod fixed_fields;

#[path = "go_session_keys.rs"]
mod session_keys;

#[path = "go_vendor_imports.rs"]
mod vendor_imports;

#[path = "go_websocket.rs"]
pub(super) mod websocket;

const SESSIONS: &str = "github.com/gorilla/sessions";
const DRIVER: &str = "go.mongodb.org/mongo-driver";
fn driver_package(path: &str, package: &str) -> bool {
    path.strip_prefix(DRIVER)
        .and_then(|s| s.strip_prefix("/v2/").or_else(|| s.strip_prefix('/')))
        == Some(package)
}
pub(super) fn pkg<'a>(root: Node, code: &'a [u8]) -> Option<&'a str> {
    let mut c = root.walk();
    root.named_children(&mut c)
        .find(|n| n.kind() == "package_clause")
        .and_then(|n| n.named_child(0))
        .and_then(|n| node_str(n, code))
}
type Imports = HashMap<String, String>;
fn import_bindings(
    declarations: Vec<super::imports::GoImport>,
    vendored: Option<&vendor_imports::Packages>,
) -> Imports {
    let mut inferred = Imports::new();
    let mut known = Imports::new();
    for import in declarations {
        if import.aliased {
            known.insert(import.name, import.path);
        } else if let Some(name) = vendored
            .and_then(|v| v.get(&import.path))
            .and_then(|v| v.name.as_ref())
        {
            known.insert(name.clone(), import.path);
        } else {
            inferred.insert(import.name, import.path);
        }
    }
    inferred.extend(known);
    inferred
}
fn parts<'a>(node: Node, code: &'a [u8]) -> Option<(&'a str, &'a str)> {
    let n = if node.kind() == "pointer_type" {
        node.named_child(0)?
    } else {
        node
    };
    let qualifier = n.child_by_field_name("package")?;
    Some((
        node_str(qualifier, code)?,
        node_str(n.child_by_field_name("name")?, code)?,
    ))
}
fn locals<'a>(root: Node<'_>, code: &'a [u8], imports: Imports) -> Vec<(&'a str, Kind)> {
    if !imports
        .values()
        .any(|p| driver_package(p, "mongo") || p == SESSIONS)
        || !root
            .named_children(&mut root.walk())
            .any(|n| n.kind() == "var_declaration")
    {
        return vec![];
    }
    let model = Model::new(root, code, imports, None);
    model
        .bindings
        .iter()
        .filter_map(|(&(scope, name), bindings)| {
            let binding = bindings.first()?;
            if scope != root.id() || binding.type_name {
                return None;
            }
            let kind = binding
                .ty
                .map(|t| model.ty(t))
                .or_else(|| binding.inferred.map(|v| model.kind(v, 0)))?;
            matches!(kind, Kind::Collection | Kind::SessionStore | Kind::Session)
                .then_some((name, kind))
        })
        .collect()
}

#[derive(Debug, Default, serde::Serialize)]
struct PackageBindings {
    collections: BTreeSet<String>,
    sessions: BTreeMap<String, Kind>,
    decoders: BTreeMap<String, decoder_helpers::Effect>,
    http_client_factories: BTreeSet<String>,
    custom_json: BTreeSet<String>,
}

#[doc(hidden)]
#[derive(Debug, Default)]
pub struct MongoPackages {
    fixed_fields: fixed_fields::Projects,
    bindings: BTreeMap<PathBuf, BTreeMap<String, PackageBindings>>,
    import_paths: BTreeMap<PathBuf, String>,
    module_roots: BTreeSet<PathBuf>,
    vendored: BTreeMap<PathBuf, vendor_imports::Packages>,
}

// Within the source root, the closest go.mod owns a directory. Cache each
// lookup once so nested modules and packages with the same name stay distinct.
fn go_import_path(
    dir: &Path,
    root: &Path,
    cache: &mut BTreeMap<PathBuf, Option<String>>,
    module_roots: &mut BTreeSet<PathBuf>,
) -> Option<String> {
    if let Some(path) = cache.get(dir) {
        return path.clone();
    }
    let manifest = dir.join("go.mod");
    let path = if let Ok(meta) = manifest.symlink_metadata()
        && (meta.is_file() || meta.is_symlink())
    {
        module_roots.insert(dir.to_owned());
        // A linked manifest still starts a module. Only read its contents when
        // the resolved regular file belongs to the scan.
        let manifest = if meta.is_symlink() {
            manifest
                .canonicalize()
                .ok()
                .filter(|p| p.starts_with(root) && p.is_file())
        } else {
            Some(manifest)
        };
        manifest
            .and_then(|p| crate::utils::project::read_bounded(&p))
            .and_then(|text| {
                text.lines().find_map(|line| {
                    let mut fields = line.split_whitespace();
                    if fields.next()? != "module" {
                        return None;
                    }
                    Some(fields.next()?.trim_matches(['"', '`']).to_owned())
                })
            })
    } else if dir != root {
        go_import_path(dir.parent()?, root, cache, module_roots)
            .and_then(|parent| Some(format!("{parent}/{}", dir.file_name()?.to_str()?)))
    } else {
        None
    };
    cache.insert(dir.to_owned(), path.clone());
    path
}
fn unconditional_go_filename(path: &Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    if stem.starts_with(['.', '_']) {
        return false;
    }
    // Go's internal/syslist keeps historical targets for filename matching.
    const BUILD_SUFFIXES: &str = "test aix android darwin dragonfly freebsd hurd illumos ios js linux nacl netbsd openbsd plan9 solaris wasip1 windows zos 386 amd64 amd64p32 arm armbe arm64 arm64be loong64 mips mipsle mips64 mips64le mips64p32 mips64p32le ppc ppc64 ppc64le riscv riscv64 s390 s390x sparc sparc64 wasm";
    !stem
        .rsplit_once('_')
        .is_some_and(|(_, suffix)| BUILD_SUFFIXES.split_ascii_whitespace().any(|s| s == suffix))
}

fn has_build_constraint(source: &str) -> bool {
    source
        .strip_prefix('\u{feff}')
        .unwrap_or(source)
        .lines()
        .any(|line| {
            let line = line.trim_start();
            line.starts_with("//go:build")
                || line
                    .strip_prefix("//")
                    .is_some_and(|body| body.trim_start().starts_with("+build"))
        })
}

impl MongoPackages {
    pub(crate) fn collect(root: &Path, files: &[PathBuf]) -> Option<Self> {
        let mut found = Self::default();
        let root_dir = root.canonicalize().ok()?;
        let mut import_paths = BTreeMap::new();
        let mut alias_candidates = Vec::new();
        let mut selected_vendored = BTreeMap::new();
        let mut session_imports: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
        for path in files
            .iter()
            .filter(|p| p.extension().is_some_and(|s| s == "go"))
        {
            let mut vendored_source = None;
            if let Some(dir) = path.parent().and_then(|p| p.canonicalize().ok())
                && dir.starts_with(&root_dir)
            {
                go_import_path(&dir, &root_dir, &mut import_paths, &mut found.module_roots);
                if dir
                    .strip_prefix(&root_dir)
                    .is_ok_and(|rel| rel.iter().any(|p| p == "vendor"))
                {
                    let source = selected_vendored.entry(dir).or_insert(None);
                    if source.is_none_or(|old| path.as_path() < old) {
                        vendored_source = Some(source);
                    }
                }
            }
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            let Ok(src) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if src.contains("type") && src.contains('=') {
                alias_candidates.push(path);
            }
            let unconditional = unconditional_go_filename(path) && !has_build_constraint(src);
            if unconditional && let Some(source) = vendored_source {
                *source = Some(path.as_path());
            }
            let custom_json = src.contains("UnmarshalJSON") || src.contains("UnmarshalText");
            if !custom_json
                && !(unconditional
                    && (src.contains(DRIVER) && src.contains("Collection")
                        || src.contains("net/http") && src.contains("Client")
                        || src.contains(SESSIONS)
                        || src.contains("encoding/json") && src.contains("NewDecoder")))
            {
                continue;
            }
            let Some(tree) = crate::ast::go_declaration_tree(&bytes, path, root) else {
                continue;
            };
            let node = tree.root_node();
            let Some(pkg) = pkg(node, &bytes) else {
                continue;
            };
            if custom_json && let Some(dir) = path.parent().and_then(|p| p.canonicalize().ok()) {
                let methods = decoder_helpers::custom_receivers(node, &bytes);
                if !methods.is_empty() {
                    found
                        .bindings
                        .entry(dir)
                        .or_default()
                        .entry(pkg.to_owned())
                        .or_default()
                        .custom_json
                        .extend(methods);
                }
            }
            if !unconditional {
                continue;
            }
            let declarations = go_imports(node, &bytes);
            if declarations.iter().any(|i| i.path == SESSIONS)
                && let Some(module) = found.module_root(path)
            {
                session_imports
                    .entry(module.clone())
                    .or_default()
                    .extend(declarations.iter().map(|i| i.path.clone()));
            }
            let im = import_bindings(declarations, None);
            let decoders = if im.values().any(|p| p == "encoding/json") {
                decoder_helpers::collect(node, &bytes, im.clone())
            } else {
                BTreeMap::new()
            };
            let factories = response_body::client_factories(node, &bytes, &im);
            let names = locals(node, &bytes, im);
            if !names.is_empty() || !decoders.is_empty() || !factories.is_empty() {
                let Some(dir) = path.parent().and_then(|d| d.canonicalize().ok()) else {
                    continue;
                };
                let bindings = found
                    .bindings
                    .entry(dir)
                    .or_default()
                    .entry(pkg.to_owned())
                    .or_default();
                bindings.decoders.extend(decoders);
                bindings.http_client_factories.extend(factories);
                for (name, kind) in names {
                    if kind == Kind::Collection {
                        bindings.collections.insert(name.to_owned());
                    } else {
                        bindings.sessions.insert(name.to_owned(), kind);
                    }
                }
            }
        }
        // Only packages that define both a helper and a custom receiver need
        // alias resolution. The alias may be in a third sibling file.
        let mut aliases = BTreeMap::new();
        for path in alias_candidates {
            let Some(dir) = path.parent().and_then(|p| p.canonicalize().ok()) else {
                continue;
            };
            let Some(packages) = found.bindings.get(&dir) else {
                continue;
            };
            if !packages
                .values()
                .any(|p| !p.custom_json.is_empty() && !p.decoders.is_empty())
            {
                continue;
            }
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            let Some(tree) = crate::ast::go_declaration_tree(&bytes, path, root) else {
                continue;
            };
            let node = tree.root_node();
            if let Some(name) = pkg(node, &bytes)
                && packages
                    .get(name)
                    .is_some_and(|p| !p.custom_json.is_empty() && !p.decoders.is_empty())
            {
                decoder_helpers::type_aliases(
                    node,
                    &bytes,
                    aliases.entry((dir, name.to_owned())).or_default(),
                );
            }
        }
        for ((dir, name), types) in aliases {
            if let Some(pkg) = found.bindings.get_mut(&dir).and_then(|p| p.get_mut(&name)) {
                decoder_helpers::extend_receivers(&mut pkg.custom_json, &types);
            }
        }
        found.import_paths = import_paths
            .into_iter()
            .filter_map(|(dir, path)| Some((dir, path?)))
            .collect();
        found.vendored = vendor_imports::collect(
            &root_dir,
            &selected_vendored,
            &found.module_roots,
            &found.import_paths,
        );
        found.fixed_fields = fixed_fields::packages(root, files, &found, session_imports);
        (!found.bindings.is_empty() || !found.module_roots.is_empty()).then_some(found)
    }
    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(&(
            &self.bindings,
            &self.import_paths,
            &self.module_roots,
            &self.vendored,
            &self.fixed_fields,
        ))
    }
    pub(super) fn import_path(&self, path: &Path) -> Option<&str> {
        self.import_paths
            .get(&path.parent()?.canonicalize().ok()?)
            .map(String::as_str)
    }
    fn module_root(&self, path: &Path) -> Option<&PathBuf> {
        if self.module_roots.is_empty() {
            return None;
        }
        self.module_root_for_dir(&path.parent()?.canonicalize().ok()?)
    }
    fn module_root_for_dir(&self, dir: &Path) -> Option<&PathBuf> {
        dir.ancestors().find_map(|p| self.module_roots.get(p))
    }
    fn vendored_imports(&self, path: &Path) -> Option<&vendor_imports::Packages> {
        if self.vendored.is_empty() {
            return None;
        }
        self.vendored.get(self.module_root(path)?)
    }
    fn bindings(&self, path: &Path, package: &str) -> Option<&PackageBindings> {
        self.bindings
            .get(&path.parent()?.canonicalize().ok()?)?
            .get(package)
    }
    #[cfg(test)]
    pub(super) fn names(&self, path: &Path, package: &str) -> Option<&BTreeSet<String>> {
        self.bindings(path, package).map(|b| &b.collections)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
enum Kind {
    SessionStore,
    Session,
    Collection,
    Database,
    Client,
    Request,
    Url,
    Values,
    JsonDecoder,
    Scalar,
    Document,
    Unknown,
}
#[derive(Clone, Copy, Default)]
struct Binding<'t> {
    start: usize,
    ty: Option<Node<'t>>,
    value: Option<Node<'t>>,
    inferred: Option<Node<'t>>,
    range_key: Option<Node<'t>>,
    type_name: bool,
    conditional: bool,
}
#[derive(Default)]
struct Structure {
    names: Vec<String>,
    source_span: Option<(usize, usize)>,
    contains_source: bool,
}
fn expression_values(list: Option<Node>) -> Vec<Node> {
    list.filter(|n| n.kind() == "expression_list")
        .map_or_else(Vec::new, |list| {
            list.named_children(&mut list.walk())
                .filter(|n| !n.is_extra())
                .collect()
        })
}

// A generic receiver declares type parameters using ordinary type arguments.
fn receiver_type_arguments(method: Node) -> Option<Node> {
    let receiver = method.child_by_field_name("receiver")?;
    let mut ty = receiver
        .named_children(&mut receiver.walk())
        .find(|p| p.kind() == "parameter_declaration")?
        .child_by_field_name("type")?;
    if ty.kind() == "pointer_type" {
        ty = ty.named_children(&mut ty.walk()).find(|n| !n.is_extra())?;
    }
    ty.child_by_field_name("type_arguments")
}

struct Model<'a, 't> {
    code: &'a [u8],
    imports: Imports,
    globals: Option<&'a PackageBindings>,
    scopes: HashMap<usize, usize>,
    parents: HashMap<usize, usize>,
    bindings: HashMap<(usize, &'a str), Vec<Binding<'t>>>,
    fields: HashMap<(usize, &'a str), Node<'t>>,
}
impl<'a, 't> Model<'a, 't> {
    fn new(
        root: Node<'t>,
        code: &'a [u8],
        imports: Imports,
        globals: Option<&'a PackageBindings>,
    ) -> Self {
        let mut model = Self {
            code,
            imports,
            globals,
            scopes: HashMap::new(),
            parents: HashMap::new(),
            bindings: HashMap::new(),
            fields: HashMap::new(),
        };
        let mut pending = vec![(root, root.id())];
        let mut writes = vec![];
        while let Some((n, outer)) = pending.pop() {
            let scope = match n.kind() {
                "function_declaration"
                | "method_declaration"
                | "func_literal"
                | "function_type"
                | "method_elem"
                | "type_alias"
                | "type_spec"
                | "block"
                | "if_statement"
                | "for_statement"
                | "expression_switch_statement"
                | "type_switch_statement"
                | "expression_case"
                | "type_case"
                | "default_case"
                | "communication_case" => {
                    model.parents.insert(n.id(), outer);
                    n.id()
                }
                _ => outer,
            };
            model.scopes.insert(n.id(), scope);
            match n.kind() {
                "method_declaration" => {
                    if let Some(args) = receiver_type_arguments(n) {
                        for param in args
                            .named_children(&mut args.walk())
                            .filter(|n| n.kind() == "type_elem")
                        {
                            if let Some(name) = param
                                .named_children(&mut param.walk())
                                .find(|n| n.kind() == "type_identifier")
                                .and_then(|n| node_str(n, code))
                            {
                                model
                                    .bindings
                                    .entry((scope, name))
                                    .or_default()
                                    .push(Binding {
                                        type_name: true,
                                        ..Default::default()
                                    });
                            }
                        }
                    }
                }
                "type_parameter_declaration" => {
                    for name in n.children_by_field_name("name", &mut n.walk()) {
                        if let Some(name) = node_str(name, code) {
                            model
                                .bindings
                                .entry((scope, name))
                                .or_default()
                                .push(Binding {
                                    type_name: true,
                                    ..Default::default()
                                });
                        }
                    }
                }
                "parameter_declaration"
                | "variadic_parameter_declaration"
                | "var_spec"
                | "const_spec" => {
                    let mut c = n.walk();
                    let vals = expression_values(n.child_by_field_name("value"));
                    for (i, name) in n.children_by_field_name("name", &mut c).enumerate() {
                        if let Some(name) = node_str(name, code) {
                            let value = vals.get(i).copied();
                            model
                                .bindings
                                .entry((scope, name))
                                .or_default()
                                .push(Binding {
                                    start: if scope == root.id() || n.kind().contains("parameter") {
                                        0
                                    } else {
                                        n.end_byte()
                                    },
                                    ty: n.child_by_field_name("type"),
                                    value,
                                    inferred: value,
                                    range_key: None,
                                    type_name: false,
                                    conditional: false,
                                });
                        }
                    }
                }
                "short_var_declaration"
                | "assignment_statement"
                | "range_clause"
                | "receive_statement"
                | "type_case"
                | "default_case" => {
                    let case_alias = matches!(n.kind(), "type_case" | "default_case")
                        .then(|| n.parent()?.child_by_field_name("alias"))
                        .flatten();
                    if let Some(left) = n.child_by_field_name("left").or(case_alias) {
                        let declare = case_alias.is_some()
                            || n.children(&mut n.walk()).any(|c| c.kind() == ":=");
                        let start = if case_alias.is_some() {
                            n.start_byte()
                        } else {
                            n.end_byte()
                        };
                        let values = expression_values(n.child_by_field_name("right"));
                        let mut c = left.walk();
                        for (i, l) in left
                            .named_children(&mut c)
                            .filter(|c| !c.is_extra())
                            .enumerate()
                            .filter(|(_, l)| l.kind() == "identifier")
                        {
                            let Some(name) = node_str(l, code) else {
                                continue;
                            };
                            let val = values.get(i).copied();
                            let formal_type = (n.kind() == "short_var_declaration"
                                && left.named_child_count() > 1)
                                .then(|| {
                                    crate::labels::go_redeclared_parameter(n, name, code)?
                                        .parent()?
                                        .child_by_field_name("type")
                                })
                                .flatten();
                            let b = Binding {
                                start,
                                ty: formal_type,
                                value: val,
                                inferred: val,
                                range_key: (n.kind() == "range_clause" && i == 0)
                                    .then(|| n.child_by_field_name("right"))
                                    .flatten(),
                                type_name: false,
                                conditional: false,
                            };
                            if declare {
                                model.bindings.entry((scope, name)).or_default().push(b);
                            } else {
                                writes.push((scope, name, b));
                            }
                        }
                    }
                }
                "type_spec" | "type_alias" => {
                    if let (Some(name), Some(t)) = (
                        n.child_by_field_name("name")
                            .and_then(|v| node_str(v, code)),
                        n.child_by_field_name("type"),
                    ) {
                        // A distinct defined type does not inherit the driver methods.
                        let ty =
                            (n.kind() == "type_alias" || t.kind() == "struct_type").then_some(t);
                        model
                            .bindings
                            .entry((outer, name))
                            .or_default()
                            .push(Binding {
                                start: if outer == root.id() {
                                    0
                                } else {
                                    n.start_byte()
                                },
                                ty,
                                value: None,
                                inferred: None,
                                range_key: None,
                                type_name: true,
                                conditional: false,
                            });
                    }
                }
                "struct_type" => {
                    if let Some(list) = n.named_child(0) {
                        let mut c = list.walk();
                        for f in list.named_children(&mut c) {
                            let Some(ty) = f.child_by_field_name("type") else {
                                continue;
                            };
                            let mut cursor = f.walk();
                            for field in f
                                .children_by_field_name("name", &mut cursor)
                                .filter_map(|n| node_str(n, code))
                            {
                                model.fields.insert((n.id(), field), ty);
                            }
                        }
                    }
                }
                _ => {}
            }
            let mut c = n.walk();
            pending.extend(n.named_children(&mut c).map(|child| (child, scope)));
        }
        // A short declaration that reuses a name in the same block retains
        // that variable's declared type, including an interface type.
        for bindings in model.bindings.values_mut() {
            bindings.sort_unstable_by_key(|v| v.start);
            if let Some((original, rest)) = bindings.split_first_mut() {
                for binding in rest {
                    binding.ty = original.ty;
                    binding.inferred = original.inferred;
                }
            }
        }
        let assignments: Vec<_> = writes
            .into_iter()
            .filter_map(|(write_scope, name, mut b)| {
                let (scope, decl) = model.lookup(write_scope, name, b.start)?;
                b.ty = decl.ty;
                b.inferred = decl.inferred;
                // Outside a conditional write, both the previous and assigned
                // literal operator may reach the use. Retain the value in this case.
                b.conditional = scope != write_scope;
                Some((scope, name, b))
            })
            .collect();
        for (s, name, b) in assignments {
            model.bindings.entry((s, name)).or_default().push(b);
        }
        for vals in model.bindings.values_mut() {
            vals.sort_unstable_by_key(|v| v.start);
        }
        model
    }
    fn lookup(&self, mut scope: usize, name: &str, at: usize) -> Option<(usize, Binding<'t>)> {
        loop {
            if let Some(bs) = self.bindings.get(&(scope, name)) {
                let i = bs.partition_point(|b| b.start <= at);
                if i > 0 {
                    return Some((scope, bs[i - 1]));
                }
            }
            scope = *self.parents.get(&scope)?;
        }
    }
    fn binding(&self, n: Node<'t>) -> Option<Binding<'t>> {
        self.lookup(
            *self.scopes.get(&n.id())?,
            node_str(n, self.code)?,
            n.start_byte(),
        )
        .map(|(_, b)| b)
    }
    fn pkg_of(&self, n: Node<'t>) -> Option<&str> {
        if self.binding(n).is_some() {
            return None;
        }
        self.imports
            .get(node_str(n, self.code)?)
            .map(String::as_str)
    }
    fn resolved_type(&self, mut n: Node<'t>) -> Node<'t> {
        for _ in 0..16 {
            if n.kind() == "pointer_type"
                && let Some(t) = n.named_child(0)
            {
                n = t;
            } else if n.kind() == "type_identifier"
                && let Some(b) = self.binding(n)
                && b.type_name
                && let Some(t) = b.ty
            {
                n = t;
            } else {
                break;
            }
        }
        n
    }
    fn ty(&self, n: Node<'t>) -> Kind {
        let n = self.resolved_type(n);
        if let Some((_, name)) = parts(n, self.code)
            && let Some(p) = n
                .child_by_field_name("package")
                .and_then(|q| self.pkg_of(q))
        {
            if p == SESSIONS {
                return match name {
                    "CookieStore" | "FilesystemStore" | "Store" => Kind::SessionStore,
                    "Session" => Kind::Session,
                    _ => Kind::Unknown,
                };
            }
            if driver_package(p, "mongo") {
                return match name {
                    "Collection" => Kind::Collection,
                    "Database" => Kind::Database,
                    "Client" => Kind::Client,
                    "Pipeline" => Kind::Document,
                    _ => Kind::Unknown,
                };
            }
            if driver_package(p, "bson") || driver_package(p, "bson/primitive") {
                return match name {
                    "M" | "D" | "E" | "A" | "Raw" => Kind::Document,
                    "ObjectID" => Kind::Scalar,
                    _ => Kind::Unknown,
                };
            }
            return match (p, name) {
                ("encoding/json", "Decoder") => Kind::JsonDecoder,
                ("net/http", "Request") => Kind::Request,
                ("net/url", "Values") | ("net/http", "Header") => Kind::Values,
                ("net/url", "URL") => Kind::Url,
                _ => Kind::Unknown,
            };
        }
        match node_str(n, self.code) {
            Some(
                "string" | "bool" | "int" | "int32" | "int64" | "uint" | "uint32" | "uint64"
                | "float32" | "float64",
            ) => Kind::Scalar,
            _ if n.kind() == "map_type" => Kind::Document,
            _ => Kind::Unknown,
        }
    }
    /// Declared type of a simple expression, including the element type of a lookup.
    fn expression_type(&self, n: Node<'t>, depth: usize) -> Option<Node<'t>> {
        Some(self.resolved_type(self.declared_expression_type(n, depth)?))
    }

    fn declared_expression_type(&self, n: Node<'t>, depth: usize) -> Option<Node<'t>> {
        if depth > 16 {
            return None;
        }
        let ty = match n.kind() {
            "identifier" => {
                let b = self.binding(n)?;
                b.ty.or_else(|| self.declared_expression_type(b.inferred?, depth + 1))?
            }
            "composite_literal" => n.child_by_field_name("type")?,
            "parenthesized_expression" | "unary_expression" => {
                return self.declared_expression_type(n.named_child(0)?, depth + 1);
            }
            "selector_expression" => {
                let base = self.expression_type(n.child_by_field_name("operand")?, depth + 1)?;
                let field = node_str(n.child_by_field_name("field")?, self.code)?;
                *self.fields.get(&(base.id(), field))?
            }
            "index_expression" => {
                let container =
                    self.expression_type(n.child_by_field_name("operand")?, depth + 1)?;
                match container.kind() {
                    "map_type" => container.child_by_field_name("value")?,
                    "slice_type" | "array_type" => container.child_by_field_name("element")?,
                    _ => return None,
                }
            }
            "call_expression" => {
                let function = n.child_by_field_name("function")?;
                if function.kind() != "identifier"
                    || node_str(function, self.code)? != "make"
                    || self.binding(function).is_some()
                {
                    return None;
                }
                n.child_by_field_name("arguments")?.named_child(0)?
            }
            _ => return None,
        };
        Some(ty)
    }

    fn concrete_method_receiver(
        &self,
        call: Node<'t>,
        local_package: &str,
        module_scoped: bool,
        vendored: Option<&vendor_imports::Packages>,
    ) -> Option<String> {
        let method = call.child_by_field_name("function")?;
        let operand = method.child_by_field_name("operand")?;
        let mut ty = self.declared_expression_type(operand, 0)?;
        let mut pointer = false;
        for _ in 0..16 {
            match ty.kind() {
                "pointer_type" => {
                    pointer = true;
                    ty = ty.named_child(0)?;
                }
                "type_identifier" => {
                    let binding = self.binding(ty)?;
                    let underlying = binding.ty?;
                    let declaration = underlying.parent()?;
                    let name = node_str(ty, self.code)?;
                    if crate::labels::go_local_binding(ty, name, self.code)
                        .is_some_and(|local| Some(local) != declaration.child_by_field_name("name"))
                    {
                        return None;
                    }
                    if declaration.kind() == "type_alias" {
                        ty = underlying;
                        continue;
                    }
                    // Methods belong to a package-level type. A local type can
                    // share its name and promote a different type's methods.
                    return (binding.type_name
                        && binding.start == 0
                        && underlying.kind() == "struct_type")
                        .then(|| format!("{local_package}::{name}"));
                }
                "qualified_type" if pointer => {
                    let path = self.pkg_of(ty.child_by_field_name("package")?)?;
                    let name = node_str(ty.child_by_field_name("name")?, self.code)?;
                    let package = if module_scoped {
                        vendored
                            .and_then(|packages| packages.get(path))
                            .map(|package| package.identity.clone())
                            .unwrap_or_else(|| path.to_owned())
                    } else {
                        super::imports::go_package_names(path).into_iter().next()?
                    };
                    return Some(format!("{package}::{name}"));
                }
                _ => return None,
            }
        }
        None
    }

    fn empty_slice(&self, call: Node<'t>) -> bool {
        let Some(name) = call.child_by_field_name("function") else {
            return false;
        };
        if name.kind() != "identifier"
            || node_str(name, self.code) != Some("make")
            || self.binding(name).is_some()
        {
            return false;
        }
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        let mut cursor = args.walk();
        let mut args = args
            .named_children(&mut cursor)
            .filter(|arg| !arg.is_extra());
        args.next().is_some_and(|ty| ty.kind() == "slice_type")
            && args
                .next()
                .is_some_and(|n| n.kind() == "int_literal" && node_str(n, self.code) == Some("0"))
            && args.next().is_some()
            && args.next().is_none()
    }

    /// The stdlib accessor heuristic also recognizes request-shaped variable names.
    /// An explicitly local struct with no embedded receiver implements its own methods.
    fn local_request_lookalike(&self, call: Node<'t>) -> bool {
        let Some(f) = call.child_by_field_name("function") else {
            return false;
        };
        let Some(obj) = f.child_by_field_name("operand") else {
            return false;
        };
        let method = f
            .child_by_field_name("field")
            .and_then(|n| node_str(n, self.code));
        let request_accessor = match method {
            Some("FormValue" | "PostFormValue" | "PathValue") => true,
            Some("Get") => obj
                .child_by_field_name("field")
                .and_then(|n| node_str(n, self.code))
                .is_some_and(|field| matches!(field, "Header" | "Form" | "PostForm")),
            _ => false,
        };
        if !request_accessor {
            return false;
        }
        let Some(ty) = self
            .expression_type(obj, 0)
            .filter(|t| t.kind() == "struct_type")
        else {
            return false;
        };
        let Some(fields) = ty.named_child(0) else {
            return false;
        };
        let mut cursor = fields.walk();
        fields.named_children(&mut cursor).all(|field| {
            field.kind() != "field_declaration" || field.child_by_field_name("name").is_some()
        })
    }
    /// For `map[request.FormValue(...)]=value`, the CFG already defines the
    /// accessor's SSA result. Reuse it as an indexed store's key.
    fn inline_key_store(
        &self,
        stmt: Node<'t>,
        value: Node<'t>,
        info: &NodeInfo,
    ) -> Option<NodeInfo> {
        let lhs = unwrap(stmt.child_by_field_name("left")?);
        if lhs.kind() != "index_expression" {
            return None;
        }
        let container = lhs.child_by_field_name("operand")?;
        let key = lhs.child_by_field_name("index")?;
        let function = key.child_by_field_name("function")?;
        let receiver = function.child_by_field_name("operand")?;
        let result = info.taint.defines.as_deref()?;
        if container.kind() != "identifier"
            || self.kind(container, 0) != Kind::Document
            || key.kind() != "call_expression"
            || self.kind(key, 0) != Kind::Scalar
            || !matches!(self.kind(receiver, 0), Kind::Request | Kind::Values)
            || node_str(function, self.code) != Some(result)
            || info.call.callee.as_deref() != Some(result)
            || !info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Source(c) if c.contains(Cap::NOSQL_QUERY)))
            || value.kind() == "call_expression"
            || super::helpers::has_call_descendant(value, "go")
        {
            return None;
        }
        let map = node_str(container, self.code)?;
        Some(NodeInfo {
            kind: StmtKind::Call,
            call: CallMeta {
                callee: Some("__index_set__".into()),
                receiver: Some(map.into()),
                arg_uses: vec![vec![result.into()], vec![]],
                ..Default::default()
            },
            taint: TaintMeta {
                uses: vec![map.into(), result.into()],
                ..Default::default()
            },
            ast: info.ast.clone(),
            bson_structure: Some(vec![result.into()]),
            ..Default::default()
        })
    }
    fn kind(&self, n: Node<'t>, depth: usize) -> Kind {
        if depth > 16 {
            return Kind::Unknown;
        }
        match n.kind() {
            "identifier" => {
                if let Some(b) = self.binding(n) {
                    b.ty.map(|n| self.ty(n))
                        .or_else(|| b.inferred.map(|v| self.kind(v, depth + 1)))
                        .unwrap_or(Kind::Unknown)
                } else if let Some((name, globals)) = node_str(n, self.code).zip(self.globals) {
                    if globals.collections.contains(name) {
                        Kind::Collection
                    } else {
                        globals.sessions.get(name).copied().unwrap_or(Kind::Unknown)
                    }
                } else {
                    Kind::Unknown
                }
            }
            "interpreted_string_literal"
            | "raw_string_literal"
            | "int_literal"
            | "float_literal"
            | "true"
            | "false" => Kind::Scalar,
            "parenthesized_expression" | "literal_element" | "unary_expression" => n
                .named_child(0)
                .map(|v| self.kind(v, depth + 1))
                .unwrap_or(Kind::Unknown),
            "composite_literal" => n
                .child_by_field_name("type")
                .map(|v| self.ty(v))
                .unwrap_or(Kind::Unknown),
            "index_expression" => self
                .expression_type(n, depth)
                .map(|ty| self.ty(ty))
                .unwrap_or(Kind::Unknown),
            "binary_expression"
                if n.named_child(0)
                    .is_some_and(|v| self.kind(v, depth + 1) == Kind::Scalar) =>
            {
                Kind::Scalar
            }
            "selector_expression" => {
                let Some(obj) = n.child_by_field_name("operand") else {
                    return Kind::Unknown;
                };
                let prop = n
                    .child_by_field_name("field")
                    .and_then(|n| node_str(n, self.code))
                    .unwrap_or("");
                if self.kind(obj, depth + 1) == Kind::Request {
                    return match prop {
                        "URL" => Kind::Url,
                        "Header" | "Form" | "PostForm" => Kind::Values,
                        _ => Kind::Unknown,
                    };
                }
                self.expression_type(n, depth)
                    .map(|t| self.ty(t))
                    .unwrap_or(Kind::Unknown)
            }
            "call_expression" => {
                let Some(f) = n.child_by_field_name("function") else {
                    return Kind::Unknown;
                };
                if f.kind() == "identifier"
                    && self.binding(f).is_none()
                    && node_str(f, self.code) == Some("string")
                {
                    return Kind::Scalar;
                }
                let Some(obj) = f.child_by_field_name("operand") else {
                    return Kind::Unknown;
                };
                let name = f
                    .child_by_field_name("field")
                    .and_then(|n| node_str(n, self.code))
                    .unwrap_or("");
                if let Some(p) = self.pkg_of(obj) {
                    if (driver_package(p, "bson") || driver_package(p, "bson/primitive"))
                        && matches!(name, "ObjectIDFromHex" | "NewObjectID")
                    {
                        return Kind::Scalar;
                    }
                    if p == SESSIONS && name == "NewSession" {
                        return Kind::Session;
                    }
                    if p == SESSIONS && matches!(name, "NewCookieStore" | "NewFilesystemStore") {
                        return Kind::SessionStore;
                    }
                    if p == "encoding/json" && name == "NewDecoder" {
                        return Kind::JsonDecoder;
                    }
                    if driver_package(p, "mongo") && matches!(name, "Connect" | "NewClient") {
                        return Kind::Client;
                    }
                    if p == "strconv"
                        && matches!(
                            name,
                            "Atoi" | "ParseInt" | "ParseUint" | "ParseFloat" | "Itoa"
                        )
                    {
                        return Kind::Scalar;
                    }
                }
                match (self.kind(obj, depth + 1), name) {
                    (Kind::SessionStore, "Get" | "New") => Kind::Session,
                    (Kind::Client, "Database") => Kind::Database,
                    (Kind::Database, "Collection") => Kind::Collection,
                    (Kind::Request, "FormValue" | "PostFormValue") | (Kind::Values, "Get") => {
                        Kind::Scalar
                    }
                    (Kind::Url, "Query") => Kind::Values,
                    _ => Kind::Unknown,
                }
            }
            _ => Kind::Unknown,
        }
    }
    /// Select variables that can affect document syntax. Unknown values keep
    /// their ordinary SSA flow; only positively typed scalar data is excluded.
    fn structure(&self, n: Node<'t>, source_span: Option<(usize, usize)>) -> Option<Structure> {
        let n = unwrap(n);
        if n.kind() != "composite_literal" {
            return None;
        }
        let t = n.child_by_field_name("type")?;
        let form = self.form(t)?;
        let mut inputs = Structure {
            source_span,
            ..Default::default()
        };
        self.document(n.child_by_field_name("body")?, form, &mut inputs, 0);
        inputs.names.sort_unstable();
        inputs.names.dedup();
        Some(inputs)
    }
    fn form(&self, t: Node<'t>) -> Option<&'a str> {
        if matches!(t.kind(), "slice_type" | "array_type") {
            let item = t.child_by_field_name("element")?;
            return match self.form(item) {
                Some("M") => Some("maps"),
                Some("D") => Some("documents"),
                Some("E") => Some("elements"),
                _ if self.ty(item) == Kind::Scalar => Some("scalars"),
                _ => None,
            };
        }
        if t.kind() == "map_type" {
            return (t
                .child_by_field_name("key")
                .and_then(|n| node_str(n, self.code))
                == Some("string"))
            .then_some("M");
        }
        let (_, name) = parts(t, self.code)?;
        let pkg = self.pkg_of(t.child_by_field_name("package")?)?;
        if (driver_package(pkg, "bson") || driver_package(pkg, "bson/primitive"))
            && matches!(name, "M" | "D" | "E" | "Regex" | "A")
        {
            Some(name)
        } else {
            None
        }
    }
    fn names(&self, n: Node<'t>, out: &mut Structure) {
        let mut paths = vec![];
        super::helpers::collect_idents_with_paths(n, self.code, &mut out.names, &mut paths);
        out.names.extend(paths);
        if out
            .source_span
            .is_some_and(|(lo, hi)| n.start_byte() <= lo && hi <= n.end_byte())
        {
            out.contains_source = true;
        }
    }
    fn value(&self, key: Option<&str>, val: Node<'t>, out: &mut Structure, depth: usize) {
        let val = unwrap(val);
        if matches!(
            key,
            Some("$where" | "$regex" | "$function" | "$accumulator" | "$expr")
        ) {
            self.names(val, out);
            return;
        }
        if matches!(key, Some("$eq" | "$ne" | "$lt" | "$lte" | "$gt" | "$gte")) {
            return;
        }
        if val.kind() == "composite_literal"
            && let Some(kind) = val.child_by_field_name("type").and_then(|t| self.form(t))
            && let Some(body) = val.child_by_field_name("body")
        {
            self.document(body, kind, out, depth + 1)
        } else if self.kind(val, 0) != Kind::Scalar {
            self.names(val, out);
        }
    }
    fn literal_key(&self, n: Node<'t>, depth: usize) -> Option<Node<'t>> {
        if depth > 16 {
            return None;
        }
        let n = unwrap(n);
        match n.kind() {
            "raw_string_literal" | "interpreted_string_literal" => Some(n),
            "identifier" => self.literal_key(self.binding(n)?.value?, depth + 1),
            _ => None,
        }
    }
    fn pair(&self, key: Node<'t>, val: Node<'t>, out: &mut Structure, depth: usize) {
        let key = unwrap(key);
        if key.kind() == "identifier" && self.binding(key).is_some_and(|b| b.conditional) {
            self.names(key, out);
            self.names(val, out);
            return;
        }
        let literal_node = self.literal_key(key, 0);
        let literal = literal_node
            .and_then(|n| node_str(n, self.code))
            .and_then(|s| s.get(1..s.len().checked_sub(1)?));
        if literal.is_none() {
            self.names(key, out)
        }
        // A Go escape can spell an operator. If its spelling has not been
        // decoded, retain the value as structural input.
        if literal_node.is_some_and(|n| n.kind() == "interpreted_string_literal")
            && literal.is_some_and(|s| s.contains('\\'))
        {
            self.names(val, out);
        } else {
            self.value(literal, val, out, depth)
        }
    }
    fn document(&self, n: Node<'t>, form: &str, out: &mut Structure, depth: usize) {
        if depth > 24 {
            self.names(n, out);
            return;
        }
        let mut cursor = n.walk();
        let mut key = None;
        let mut val = None;
        for (idx, e) in n
            .named_children(&mut cursor)
            .filter(|e| e.kind() != "comment")
            .enumerate()
        {
            let e = unwrap(e);
            if form == "scalars" {
                continue;
            }
            if e.kind() == "literal_value" {
                let item = match form {
                    "maps" => Some("M"),
                    "documents" => Some("D"),
                    "elements" => Some("E"),
                    _ => None,
                };
                if let Some(item) = item {
                    self.document(e, item, out, depth + 1);
                    continue;
                }
            }
            if form == "D" && e.kind() == "literal_value" {
                self.document(e, "E", out, depth + 1);
                continue;
            }
            if form == "E" {
                if e.kind() == "keyed_element" {
                    match e
                        .named_child(0)
                        .map(unwrap)
                        .and_then(|k| node_str(k, self.code))
                    {
                        Some("Key") => key = e.named_child(1),
                        Some("Value") => val = e.named_child(1),
                        _ => self.names(e, out),
                    }
                } else if idx == 0 {
                    key = Some(e)
                } else {
                    val = Some(e)
                }
            } else if form == "Regex" {
                if e.kind() != "keyed_element"
                    || e.named_child(0)
                        .map(unwrap)
                        .and_then(|k| node_str(k, self.code))
                        == Some("Pattern")
                {
                    self.names(e, out)
                }
            } else if e.kind() == "keyed_element"
                && let (Some(k), Some(v)) = (e.named_child(0), e.named_child(1))
            {
                self.pair(k, v, out, depth + 1)
            } else {
                self.value(None, e, out, depth + 1)
            }
        }
        if let (Some(k), Some(v)) = (key, val) {
            self.pair(k, v, out, depth + 1);
        }
    }
}

fn unwrap(mut n: Node) -> Node {
    while matches!(
        n.kind(),
        "literal_element" | "parenthesized_expression" | "expression_list"
    ) && n.named_child_count() == 1
    {
        let Some(k) = n.named_child(0) else { break };
        n = k;
    }
    n
}

fn potential_request_accessor(name: &str) -> bool {
    matches!(
        name.rsplit('.').next(),
        Some("FormValue" | "PostFormValue" | "PathValue")
    ) || name.ends_with(".Header.Get")
        || name.ends_with(".Form.Get")
        || name.ends_with(".PostForm.Get")
}

pub(super) fn annotate(
    bodies: &mut [BodyCfg],
    summaries: &mut super::FuncSummaries,
    root: Node,
    code: &[u8],
    path: &Path,
    packages: Option<&MongoPackages>,
) {
    let import_path = packages.and_then(|packages| packages.import_path(path));
    // Even an unreadable module manifest rules out bare package-name lookup.
    let module_scoped =
        import_path.is_some() || packages.and_then(|p| p.module_root(path)).is_some();
    let local_package = import_path.or_else(|| pkg(root, code)).unwrap_or_default();
    let vendored = packages.and_then(|p| p.vendored_imports(path));
    let im = import_bindings(go_imports(root, code), vendored);
    let globals = pkg(root, code).and_then(|name| packages?.bindings(path, name));
    let mongo = globals.is_some_and(|g| !g.collections.is_empty())
        || im.values().any(|p| p.starts_with(DRIVER));
    let sessions = (globals.is_some_and(|g| !g.sessions.is_empty())
        || im.values().any(|p| p == SESSIONS))
        && code.windows(6).any(|s| s == b"Values");
    // A helper can supply a key to a different file. Qualify its source
    // before computing its return summary, even without a local sink.
    let local_accessors = || {
        code.windows(6).any(|s| s == b"struct")
            && bodies.iter().any(|body| {
                body.graph.node_weights().any(|info| {
                    info.call
                        .callee
                        .as_deref()
                        .is_some_and(potential_request_accessor)
                })
            })
    };
    let helper_calls = globals.is_some_and(|g| {
        !g.decoders.is_empty()
            && bodies.iter().any(|b| {
                b.graph
                    .node_weights()
                    .any(|n| decoder_helpers::called_helper(&n.call, g))
            })
    });
    let json_locals = helper_calls
        || im.values().any(|p| p == "encoding/json")
            && bodies.iter().any(|body| {
                body.graph.node_weights().any(|info| {
                    info.call
                        .callee
                        .as_deref()
                        .is_some_and(|s| s.ends_with(".Decode"))
                })
            });
    let method_names: std::collections::HashSet<String> = summaries
        .keys()
        .filter(|key| !key.container.is_empty())
        .map(|key| key.name.clone())
        .collect();
    let methods = bodies.iter().any(|body| {
        body.graph.node_weights().any(|node| {
            node.call.callee.as_deref().is_some_and(|name| {
                name == "make"
                    || name
                        .rsplit_once('.')
                        .is_some_and(|(_, method)| method_names.contains(method))
            })
        })
    });
    let fixed = packages.and_then(|p| {
        if p.fixed_fields.is_empty() || !im.values().any(|name| name == SESSIONS) {
            return None;
        }
        p.fixed_fields.get(p.module_root(path)?)
    });
    if !mongo && !sessions && !json_locals && !methods && fixed.is_none() && !local_accessors() {
        return;
    }
    let model = Model::new(root, code, im, globals);
    let mut fields = json_locals.then(|| decode_fields::Fields::collect(root, bodies, &model));
    if let Some(fixed) = fixed {
        fixed_fields::collect_reads(
            root,
            &model,
            local_package,
            vendored,
            fixed,
            fields.get_or_insert_with(Default::default),
        );
    }
    for body in bodies {
        let mut stores = Vec::new();
        let mut removed_key_source = false;
        for (index, info) in body.graph.node_weights_mut().enumerate() {
            let (a, b) = info.ast.span;
            if a >= b {
                continue;
            }
            let Some(n) = root.descendant_for_byte_range(a, b) else {
                continue;
            };
            if methods
                && let Some(callee) = info.call.callee.as_deref()
                && let Some(call) = super::literals::find_call_node(n, "go")
            {
                if let Some(method) = call
                    .child_by_field_name("function")
                    .and_then(|f| f.child_by_field_name("field"))
                    .and_then(|f| node_str(f, code))
                    && method_names.contains(method)
                    && callee.rsplit('.').next() == Some(method)
                {
                    info.call.go_receiver_type = model.concrete_method_receiver(
                        call,
                        local_package,
                        module_scoped,
                        vendored,
                    );
                }
                if callee == "make"
                    && model.empty_slice(call)
                    && let Some(target) = &info.taint.defines
                {
                    stores.push((
                        NodeIndex::new(index),
                        NodeInfo {
                            taint: TaintMeta {
                                defines: Some(target.clone()),
                                ..Default::default()
                            },
                            ast: info.ast.clone(),
                            ..Default::default()
                        },
                    ));
                }
            }
            if let Some(fields) = &fields {
                fields.annotate(n, info, code);
                stores.extend(
                    fields
                        .stores(n, info, &model)
                        .into_iter()
                        .map(|store| (NodeIndex::new(index), store)),
                );
            }
            if sessions && let Some(store) = model.session_store(n, info) {
                stores.push((NodeIndex::new(index), store));
            }
            if let Some(tree) = info.call.nested_calls.as_deref_mut() {
                for call in &mut tree.calls {
                    if call.label_source.contains(Cap::TRUST_BOUNDARY)
                        && potential_request_accessor(&call.callee)
                        && root
                            .descendant_for_byte_range(call.span.0, call.span.1)
                            .is_some_and(|n| model.local_request_lookalike(n))
                    {
                        call.label_source.remove(Cap::TRUST_BOUNDARY);
                    }
                }
            }
            if let Some(callee) = info.call.callee.as_deref()
                && potential_request_accessor(callee)
                && info.taint.labels.iter().any(|l| matches!(l, DataLabel::Source(c) if c.intersects(Cap::NOSQL_QUERY | Cap::TRUST_BOUNDARY)))
            {
                let (lo, hi) = info.classification_span();
                if let Some(source) = root
                    .descendant_for_byte_range(lo, hi)
                    .and_then(|span| super::literals::find_call_node(span, "go"))
                    && model.local_request_lookalike(source)
                {
                    for label in &mut info.taint.labels {
                        if let DataLabel::Source(caps) = label {
                            removed_key_source |= caps.contains(Cap::TRUST_BOUNDARY);
                            caps.remove(Cap::TRUST_BOUNDARY);
                            if mongo && !callee.ends_with(".Get") {
                                caps.remove(Cap::NOSQL_QUERY);
                            }
                        }
                    }
                }
            }
            if !mongo {
                continue;
            }
            let val = n
                .child_by_field_name("right")
                .or_else(|| n.child_by_field_name("value"))
                .map(unwrap);
            if info.taint.defines.is_some()
                && let Some(shape) = val.and_then(|v| model.structure(v, None))
            {
                info.bson_structure = Some(shape.names)
            }
            if let Some(store) = val.and_then(|v| model.inline_key_store(n, v, info)) {
                stores.push((NodeIndex::new(index), store));
            }
            if let Some(index) = n.child_by_field_name("left").map(unwrap)
                && index.kind() == "index_expression"
                && let Some(base) = index.child_by_field_name("operand")
                && model.kind(base, 0) == Kind::Document
                && let Some(container) = node_str(base, code)
                && (info.call.callee.as_deref() == Some("__index_set__")
                    || info.taint.defines.as_deref() == Some(container))
                && let (Some(key), Some(value)) = (index.child_by_field_name("index"), val)
            {
                let mut inputs = Structure::default();
                model.pair(key, value, &mut inputs, 0);
                let mut names = inputs.names;
                // A call in an indexed assignment uses the ordinary definition
                // path. Its previous map still contributes the existing keys.
                if info.taint.defines.as_deref() == Some(container) {
                    names.push(container.to_owned());
                    if !info.taint.uses.iter().any(|u| u == container) {
                        info.taint.uses.push(container.to_owned());
                    }
                }
                names.sort_unstable();
                names.dedup();
                info.bson_structure = Some(names);
            }
            let outer = info
                .call
                .outer_callee
                .as_deref()
                .or(info.call.callee.as_deref());
            if outer.is_some_and(|c| c.ends_with(".Unmarshal") || c.ends_with(".Decode"))
                && let Some(call) = super::literals::find_call_node(n, "go")
                && let Some(f) = call.child_by_field_name("function")
                && let Some(obj) = f.child_by_field_name("operand")
                && let Some(args) = call.child_by_field_name("arguments")
            {
                let destination = match f
                    .child_by_field_name("field")
                    .and_then(|v| node_str(v, code))
                {
                    Some("Unmarshal")
                        if model
                            .pkg_of(obj)
                            .is_some_and(|p| p == "encoding/json" || driver_package(p, "bson")) =>
                    {
                        Some(1)
                    }
                    Some("Decode") if model.kind(obj, 0) == Kind::JsonDecoder => Some(0),
                    _ => None,
                };
                if let Some(pos) = destination
                    && let Some(dest) = args
                        .named_children(&mut args.walk())
                        .filter(|c| !c.is_extra())
                        .nth(pos)
                    && dest.kind() == "unary_expression"
                    && dest.child(0).is_some_and(|op| op.kind() == "&")
                    && dest
                        .named_child(0)
                        .is_some_and(|d| model.kind(d, 0) == Kind::Document)
                {
                    info.bson_decode_destination = Some(pos);
                }
            }
            if !outer.is_some_and(|c| c.ends_with(".Find") || c.ends_with(".FindOne")) {
                continue;
            }
            let Some(call) = super::literals::find_call_node(n, "go") else {
                continue;
            };
            let Some(f) = call.child_by_field_name("function") else {
                continue;
            };
            if !f
                .child_by_field_name("field")
                .and_then(|n| node_str(n, code))
                .is_some_and(|s| matches!(s, "Find" | "FindOne"))
            {
                continue;
            }
            let Some(obj) = f.child_by_field_name("operand") else {
                continue;
            };
            if model.kind(obj, 0) != Kind::Collection {
                continue;
            }
            let Some(args) = call.child_by_field_name("arguments") else {
                continue;
            };
            let mut cursor = args.walk();
            let Some(filter) = args
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "comment")
                .nth(1)
            else {
                continue;
            };
            if model.kind(filter, 0) == Kind::Scalar {
                continue;
            }
            let mut shape = model.structure(filter, info.call.callee_span);
            if shape.as_ref().is_some_and(|s| s.names.is_empty()) {
                continue;
            }
            if info.call.outer_callee.is_some() {
                // The regular call classifier may pick a source inside the
                // BSON literal as the callee. Recover the enclosing driver
                // operation only when this source occupies a structural slot.
                let Some(inputs) = shape.as_mut().filter(|s| s.contains_source) else {
                    continue;
                };
                if !info
                    .taint
                    .labels
                    .iter()
                    .all(|l| matches!(l, DataLabel::Source(_)))
                    || !info
                        .taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, DataLabel::Source(c) if c.contains(Cap::NOSQL_QUERY)))
                {
                    continue;
                }
                let Some(source) = info
                    .call
                    .arg_uses
                    .get(1)
                    .and_then(|uses| uses.iter().find(|u| u.starts_with("__nyx_src_")))
                else {
                    continue;
                };
                inputs.names.push(source.clone());
                // Lowering has already emitted the inner source as its own
                // SSA input at the filter argument's position.
                info.taint.labels.clear();
                info.call.callee = info.call.outer_callee.take();
                info.call.callee_span = Some((call.start_byte(), call.end_byte()));
            }
            info.taint.labels.push(DataLabel::Sink(Cap::NOSQL_QUERY));
            info.call.sink_payload_args = Some(vec![1]);
            if let Some(inputs) = shape {
                info.call.sink_reaching_uses = Some(inputs.names);
            }
        }
        // Local summaries were collected during lowering. Remove the capability
        // only when this body has no remaining source that can supply it.
        if removed_key_source
            && let Some(summary) = body
                .meta
                .func_key
                .as_ref()
                .and_then(|k| summaries.get_mut(k))
            && !body.graph.node_weights().any(|info| {
                info.taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Source(c) if c.contains(Cap::TRUST_BOUNDARY)))
            })
        {
            summary.source_caps.remove(Cap::TRUST_BOUNDARY);
        }
        for (after, store) in stores {
            body.insert_after(after, store);
        }
    }
}
