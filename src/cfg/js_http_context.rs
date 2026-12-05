//! Request contracts witnessed by a resolved HTTP registration.

use super::fast_kind::{FastKind, lookup_node};
use super::helpers::{node_str, unwrap_ts_expression_wrappers};
use super::js_host_guard::RequestData;
use super::js_http_route_proof::JsHttpAdapter;
use crate::labels::Kind;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tree_sitter::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HttpContract {
    adapter: JsHttpAdapter,
    parameter: usize,
    body_parsed: bool,
    exported: bool,
}

type FileContracts = BTreeMap<String, HttpContract>;

#[doc(hidden)]
#[derive(Debug, Default)]
pub struct JsHttpContracts {
    nest_express_files: BTreeSet<PathBuf>,
    files: BTreeMap<PathBuf, Arc<FileContracts>>,
    // Exports with object initializers whose identities never leave the
    // defining module through a selected import or re-export.
    local_objects: BTreeMap<PathBuf, Arc<BTreeSet<String>>>,
}

impl JsHttpContracts {
    fn new(
        nest_express_files: BTreeSet<PathBuf>,
        files: BTreeMap<PathBuf, FileContracts>,
        local_objects: BTreeMap<PathBuf, Arc<BTreeSet<String>>>,
    ) -> Self {
        Self {
            nest_express_files,
            local_objects,
            files: files
                .into_iter()
                .map(|(path, entries)| (path, Arc::new(entries)))
                .collect(),
        }
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        let ordered: Vec<_> = self
            .files
            .iter()
            .map(|(path, entries)| {
                let handlers: Vec<_> = entries
                    .iter()
                    .map(|(name, contract)| {
                        (
                            name,
                            matches!(contract.adapter, JsHttpAdapter::Koa),
                            contract.parameter,
                            contract.body_parsed,
                            contract.exported,
                        )
                    })
                    .collect();
                (path.as_os_str().as_encoded_bytes(), handlers)
            })
            .collect();
        let objects: Vec<_> = self
            .local_objects
            .iter()
            .map(|(path, names)| (path.as_os_str().as_encoded_bytes(), names.as_ref()))
            .collect();
        crate::summary::deps::fp_value(&(ordered, objects, &self.nest_express_files))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty() && self.local_objects.is_empty() && self.nest_express_files.is_empty()
    }
}

thread_local! {
    static NEST_EXPRESS: Cell<bool> = const { Cell::new(false) };
    static LOCAL_OBJECTS: RefCell<Option<Arc<BTreeSet<String>>>> = const { RefCell::new(None) };
    static FILE_CONTRACTS: RefCell<Option<Arc<FileContracts>>> = const { RefCell::new(None) };
}

pub(super) fn nest_express() -> bool {
    NEST_EXPRESS.get()
}

pub(crate) struct JsHttpRequestScope(
    Option<Arc<FileContracts>>,
    Option<Arc<BTreeSet<String>>>,
    bool,
);

impl JsHttpRequestScope {
    pub(crate) fn enter(project: Option<&JsHttpContracts>, path: &Path) -> Self {
        let path = project.and_then(|_| path.canonicalize().ok());
        let canonical = project.zip(path.as_ref());
        let contracts = canonical.and_then(|(p, file)| p.files.get(file)).cloned();
        let objects = canonical
            .and_then(|(p, file)| p.local_objects.get(file))
            .cloned();
        Self(
            FILE_CONTRACTS.replace(contracts),
            LOCAL_OBJECTS.replace(objects),
            NEST_EXPRESS
                .replace(canonical.is_some_and(|(p, file)| p.nest_express_files.contains(file))),
        )
    }
}

impl Drop for JsHttpRequestScope {
    fn drop(&mut self) {
        FILE_CONTRACTS.replace(self.0.take());
        LOCAL_OBJECTS.replace(self.1.take());
        NEST_EXPRESS.set(self.2);
    }
}

pub(super) fn export_used_only_here(name: &str) -> bool {
    LOCAL_OBJECTS.with_borrow(|objects| objects.as_ref().is_some_and(|all| all.contains(name)))
}

pub(super) fn request_data(node: Node, code: &[u8]) -> Option<RequestData> {
    FILE_CONTRACTS.with_borrow(|file| request_data_with(node, code, file.as_deref()?))
}

fn request_data_with(node: Node, code: &[u8], file: &FileContracts) -> Option<RequestData> {
    let (receiver, fields) = access_path(node, code)?;
    let name = node_str(receiver, code)?;
    let handler = std::iter::successors(node.parent(), |node| node.parent())
        .find(|node| lookup_node("typescript", *node) == Kind::Function)?;
    let (binding, declaration, owner) = module_binding(handler)?;
    let contract = *file.get(node_str(binding, code)?)?;
    if !handler_is_exclusive(binding, declaration, owner, contract.exported, code) {
        return None;
    }

    let arguments = handler.child_by_field_name("parameters")?;
    let parameters: smallvec::SmallVec<[Node; 4]> = arguments
        .named_children(&mut arguments.walk())
        .filter(|node| !node.is_extra())
        .collect();
    if matches!(contract.adapter, JsHttpAdapter::Express) && parameters.len() > 3 {
        return None;
    }
    if parameters
        .iter()
        .any(|parameter| formal_binding(*parameter).is_none())
    {
        return None;
    }
    let request = request_fields(&fields, contract.adapter)?;
    if node_str(formal_binding(*parameters.get(contract.parameter)?)?, code)? != name
        || !request_reads_only(
            handler.child_by_field_name("body")?,
            name,
            contract.adapter,
            request.first() == Some(&"body"),
            code,
        )
    {
        return None;
    }
    match request {
        ["headers", key] if scalar_header(key) => Some(RequestData::String),
        ["body", key] if contract.body_parsed && data_key(key) => Some(RequestData::Plain),
        ["body"] if contract.body_parsed => Some(RequestData::Plain),
        _ => None,
    }
}

fn formal_binding(parameter: Node) -> Option<Node> {
    let binding = parameter
        .child_by_field_name("pattern")
        .unwrap_or(parameter);
    (binding.fkind() == "identifier").then_some(binding)
}

fn module_binding(handler: Node) -> Option<(Node, Node, Node)> {
    if handler.fkind() == "function_declaration" {
        return Some((
            handler.child_by_field_name("name")?,
            handler,
            handler.parent()?,
        ));
    }
    let declarator = handler
        .parent()
        .filter(|node| node.fkind() == "variable_declarator")?;
    let declaration = declarator
        .parent()
        .filter(|node| node.fkind() == "lexical_declaration")?;
    if declaration.child_by_field_name("kind")?.fkind() != "const"
        || declarator.child_by_field_name("value") != Some(handler)
    {
        return None;
    }
    Some((
        declarator.child_by_field_name("name")?,
        declaration,
        declaration.parent()?,
    ))
}

fn handler_is_exclusive(
    binding: Node,
    declaration: Node,
    owner: Node,
    exported: bool,
    code: &[u8],
) -> bool {
    let Some(module) = (if owner.fkind() == "export_statement" {
        owner.parent()
    } else {
        Some(owner)
    })
    .filter(|node| node.fkind() == "program") else {
        return false;
    };
    let Some(name) = node_str(binding, code) else {
        return false;
    };
    let mut count = 0;
    let mut commonjs_export = false;
    let mut pending = vec![module];
    while let Some(node) = pending.pop() {
        if matches!(
            node.fkind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) && node_str(node, code) == Some(name)
            && node != binding
        {
            count += 1;
            commonjs_export |= commonjs_shorthand_export(node, module, code);
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    if exported {
        return (owner.fkind() == "export_statement"
            && owner.child_by_field_name("declaration") == Some(declaration)
            && count == 0)
            || (owner == module && commonjs_export && count == 1);
    }
    owner == module && count == 1 && !commonjs_export
}

fn commonjs_shorthand_export(node: Node, module: Node, code: &[u8]) -> bool {
    if node.fkind() != "shorthand_property_identifier" {
        return false;
    }
    let Some(object) = node.parent().filter(|node| node.fkind() == "object") else {
        return false;
    };
    let Some(assign) = object
        .parent()
        .filter(|node| node.fkind() == "assignment_expression")
    else {
        return false;
    };
    assign.child_by_field_name("right") == Some(object)
        && assign
            .child_by_field_name("left")
            .and_then(|lhs| node_str(lhs, code))
            == Some("module.exports")
        && assign.parent().is_some_and(|statement| {
            statement.fkind() == "expression_statement" && statement.parent() == Some(module)
        })
}

fn request_fields<'a, 'c>(fields: &'a [&'c str], adapter: JsHttpAdapter) -> Option<&'a [&'c str]> {
    match adapter {
        JsHttpAdapter::Express => Some(fields),
        JsHttpAdapter::Koa => fields.strip_prefix(&["request"]),
    }
}

fn scalar_header(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !matches!(key, "set-cookie" | "prototype" | "constructor")
}

fn data_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !matches!(
            key,
            "prototype"
                | "constructor"
                | "__proto__"
                | "toString"
                | "toLocaleString"
                | "valueOf"
                | "hasOwnProperty"
                | "isPrototypeOf"
                | "propertyIsEnumerable"
                | "__defineGetter__"
                | "__defineSetter__"
                | "__lookupGetter__"
                | "__lookupSetter__"
        )
}

fn access_path<'c, 't>(
    node: Node<'t>,
    code: &'c [u8],
) -> Option<(Node<'t>, smallvec::SmallVec<[&'c str; 4]>)> {
    let mut current = unwrap_ts_expression_wrappers(node);
    let mut fields = smallvec::SmallVec::new();
    loop {
        match current.fkind() {
            "identifier" => {
                fields.reverse();
                return Some((current, fields));
            }
            "member_expression" => {
                fields.push(node_str(current.child_by_field_name("property")?, code)?);
            }
            "subscript_expression" => {
                let index = unwrap_ts_expression_wrappers(current.child_by_field_name("index")?);
                if index.fkind() != "string" {
                    return None;
                }
                let text = node_str(index, code)?;
                fields.push(text.get(1..text.len().checked_sub(1)?)?);
            }
            _ => return None,
        }
        current = unwrap_ts_expression_wrappers(current.child_by_field_name("object")?);
    }
}

fn request_reads_only(
    body: Node,
    name: &str,
    adapter: JsHttpAdapter,
    checking_body: bool,
    code: &[u8],
) -> bool {
    let mut pending = vec![body];
    let mut projected_body_reads = 0;
    while let Some(node) = pending.pop() {
        pending.extend(node.named_children(&mut node.walk()));
        if !matches!(
            node.fkind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) || node_str(node, code) != Some(name)
        {
            continue;
        }
        // Keep request aliases and stores outside the proof. Koa response
        // writes target a different part of the context.
        let mut read = node;
        for parent in std::iter::successors(node.parent(), |parent| parent.parent()) {
            if matches!(parent.fkind(), "member_expression" | "subscript_expression")
                && parent.child_by_field_name("object") == Some(read)
                || unwrap_ts_expression_wrappers(parent) == unwrap_ts_expression_wrappers(read)
            {
                read = parent;
            } else {
                break;
            }
        }
        let Some((_, fields)) = access_path(read, code) else {
            return false;
        };
        if matches!(adapter, JsHttpAdapter::Koa)
            && (matches!(fields.as_slice(), ["status" | "body"])
                || matches!(fields.as_slice(), ["set"])
                    && read.parent().is_some_and(|call| {
                        call.fkind() == "call_expression"
                            && call.child_by_field_name("function") == Some(read)
                    }))
        {
            continue;
        }
        let Some(field) = request_fields(&fields, adapter) else {
            return false;
        };
        if !matches!(field, ["headers", _] | ["body"] | ["body", _]) {
            return false;
        }
        let Some(parent) = read.parent() else {
            return false;
        };
        if checking_body {
            match field {
                ["body", _] => projected_body_reads += 1,
                ["body"] if is_body_presence_check(parent, read, name, adapter, code) => {}
                ["body"] => return false,
                _ => {}
            }
        }
        if matches!(
            parent.fkind(),
            "update_expression" | "arguments" | "return_statement" | "array" | "pair"
        ) || (matches!(
            parent.fkind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) && parent.child_by_field_name("left") == Some(read))
            || (parent.fkind() == "unary_expression"
                && parent
                    .child_by_field_name("operator")
                    .is_some_and(|node| node.fkind() == "delete"))
            || matches!(field, ["body"]) && parent.fkind() != "binary_expression"
        {
            return false;
        }
    }
    !checking_body || projected_body_reads == 1
}

fn is_body_presence_check(
    parent: Node,
    read: Node,
    name: &str,
    adapter: JsHttpAdapter,
    code: &[u8],
) -> bool {
    parent.fkind() == "binary_expression"
        && parent.child_by_field_name("left") == Some(read)
        && parent.child_by_field_name("operator").is_some_and(|operator| operator.fkind() == "&&")
        && parent.child_by_field_name("right").and_then(|right| access_path(right, code))
            .is_some_and(|(receiver, fields)| {
                node_str(receiver, code) == Some(name)
                    && matches!(request_fields(&fields, adapter), Some(["body", key]) if data_key(key))
            })
}

/// Resolve only first-party registration edges within the scanner's selected
/// source set. A different importer without a verified mount cancels the
/// contract for the same export.
pub(crate) fn collect_contracts(
    root: &Path,
    paths: &[PathBuf],
    modules: &crate::resolve::ModuleGraph,
) -> JsHttpContracts {
    use super::js_http_route_proof::{
        JsHttpHandler, JsHttpRouteProof, JsKoaRouterMount, collect_js_http_route_inventory,
    };
    use rayon::prelude::*;

    type Target = (PathBuf, String);
    struct FileEvidence {
        nest_bootstrap: Option<bool>,
        nest_controller_module: bool,
        path: PathBuf,
        routes: Vec<(Target, HttpContract, JsHttpRouteProof)>,
        mounts: Vec<(PathBuf, JsKoaRouterMount)>,
        unproved: BTreeSet<Target>,
        objects: BTreeSet<String>,
        imported: BTreeSet<Target>,
    }

    // Computed module loads and unavailable source files leave the set of
    // clients open. They must not serve as evidence for a local projection.
    let unresolved = std::sync::atomic::AtomicBool::new(false);
    let unknown_client = || unresolved.store(true, std::sync::atomic::Ordering::Relaxed);
    let selected: BTreeSet<_> = paths
        .iter()
        .filter(|path| {
            matches!(
                crate::ast::lang_slug_for_path(path),
                Some("javascript" | "typescript" | "tsx")
            )
        })
        .filter_map(|path| path.canonicalize().inspect_err(|_| unknown_client()).ok())
        .collect();
    let resolve = |path: &Path, specifier: &str| {
        let resolved = modules
            .resolve_specifier(path, specifier)?
            .file?
            .canonicalize()
            .ok()?;
        selected.contains(&resolved).then_some(resolved)
    };
    let chunks: Vec<FileEvidence> = selected
        .par_iter()
        .filter_map(|path| {
            let bytes = std::fs::read(path).inspect_err(|_| unknown_client()).ok()?;
            let text = std::str::from_utf8(&bytes)
                .inspect_err(|_| unknown_client())
                .ok()?;
            if ![
                "import",
                "require",
                "export",
                "eval",
                "Function",
                "module",
                "getBuiltinModule",
                "mainModule",
                "process",
                "global",
                "\\",
            ]
            .iter()
            .any(|word| text.contains(word))
            {
                return None;
            }
            let Some(tree) = crate::ast::js_http_route_tree(&bytes, path, root) else {
                unknown_client();
                return None;
            };
            let root = tree.root_node();
            if root.has_error() {
                unknown_client();
            }
            let objects = super::js_export_uses::object_exports(root, &bytes);
            let mut imported = BTreeSet::new();
            let inventory = collect_js_http_route_inventory(root, &bytes);
            let mut routes = Vec::new();
            let mut registered_imports = BTreeSet::new();
            for proof in inventory.proofs {
                let (target, exported) = match &proof.handler {
                    JsHttpHandler::Local { name } => ((path.clone(), name.clone()), false),
                    JsHttpHandler::Imported { specifier, name } => {
                        let Some(file) = resolve(path, specifier) else {
                            continue;
                        };
                        registered_imports.insert((specifier.clone(), name.clone()));
                        ((file, name.clone()), true)
                    }
                };
                routes.push((
                    target,
                    HttpContract {
                        adapter: proof.adapter,
                        parameter: proof.request_parameter,
                        body_parsed: proof.body_parsed,
                        exported,
                    },
                    proof,
                ));
            }
            let mounts = inventory
                .koa_mounts
                .into_iter()
                .filter_map(|mount| {
                    let file = resolve(path, &mount.specifier)?;
                    registered_imports.insert((mount.specifier.clone(), "default".to_owned()));
                    Some((file, mount))
                })
                .collect();
            let mut unproved = BTreeSet::new();
            for import in crate::resolve::walk_js_root_imports(root, &bytes) {
                let name = super::js_export_uses::imported_name(&import.exported);
                // A namespace exposes its loaders through computed keys too.
                if matches!(import.source_spec.as_str(), "module" | "node:module") {
                    if import.local.is_empty() || matches!(name, "isBuiltin" | "builtinModules") {
                        continue;
                    }
                    unknown_client();
                } else if import.source_spec == "node:process"
                    && matches!(name, "" | "getBuiltinModule" | "mainModule")
                {
                    unknown_client();
                }
                let Some(target) = resolve(path, &import.source_spec) else {
                    if !import.source_spec.starts_with("node:") {
                        unknown_client();
                    }
                    continue;
                };
                imported.insert((target.clone(), name.to_owned()));
                if import.exported == "*"
                    || import.exported == "default"
                    || import.exported.is_empty()
                {
                    if !registered_imports
                        .iter()
                        .any(|(specifier, _)| specifier == &import.source_spec)
                    {
                        unproved.insert((target, String::new()));
                    }
                } else if !registered_imports
                    .contains(&(import.source_spec, import.exported.clone()))
                {
                    unproved.insert((target, import.exported));
                }
            }
            // Literal loads that are not declarator imports, and barrel
            // re-exports, otherwise bypass the import binding inventory.
            let mut pending = vec![root];
            while let Some(node) = pending.pop() {
                pending.extend(node.named_children(&mut node.walk()));
                if super::js_export_uses::opaque_loader(node, &bytes) {
                    unknown_client();
                }
                let specifier = match node.kind() {
                    "export_statement" | "import_require_clause" => {
                        node.child_by_field_name("source")
                    }
                    "call_expression"
                        if node
                            .child_by_field_name("function")
                            .and_then(|callee| callee.utf8_text(&bytes).ok())
                            .is_some_and(|name| matches!(name, "require" | "import")) =>
                    {
                        node.child_by_field_name("arguments")
                            .and_then(|args| args.named_child(0))
                    }
                    _ => None,
                };
                if specifier.is_some_and(|n| n.kind() != "string") {
                    unknown_client();
                }
                let Some(specifier) = specifier.filter(|node| node.kind() == "string") else {
                    continue;
                };
                let Some(raw) = specifier.utf8_text(&bytes).ok() else {
                    continue;
                };
                let specifier = raw.trim_matches(['\'', '"']);
                if matches!(specifier, "module" | "node:module" | "node:process") {
                    unknown_client();
                }
                let Some(target) = resolve(path, specifier) else {
                    if !specifier.starts_with("node:") {
                        unknown_client();
                    }
                    continue;
                };
                imported.insert((target.clone(), String::new()));
                if node.kind() == "export_statement"
                    || !registered_imports
                        .iter()
                        .any(|(registered, _)| registered == specifier)
                {
                    unproved.insert((target, String::new()));
                }
            }
            let nest_bootstrap = text
                .contains("@nestjs/core")
                .then(|| super::language::nest::default_express_bootstrap(root, &bytes))
                .flatten();
            Some(FileEvidence {
                nest_bootstrap,
                nest_controller_module: text.contains("@nestjs/common"),
                path: path.clone(),
                routes,
                mounts,
                unproved,
                imported,
                objects,
            })
        })
        .collect();
    let mut all = BTreeMap::new();
    let mut unproved = BTreeSet::new();
    let mut mounts: BTreeMap<&Path, Vec<&JsKoaRouterMount>> = BTreeMap::new();
    for chunk in &chunks {
        unproved.extend(chunk.unproved.iter().cloned());
        for (file, mount) in &chunk.mounts {
            mounts.entry(file).or_default().push(mount);
        }
    }
    for chunk in &chunks {
        let parents = mounts
            .get(chunk.path.as_path())
            .filter(|_| !unproved.contains(&(chunk.path.clone(), String::new())));
        for (target, contract, proof) in &chunk.routes {
            let mut contract = *contract;
            contract.body_parsed |= parents
                .is_some_and(|mounts| mounts.iter().all(|mount| mount.carries_body_for(proof)));
            merge_contract(&mut all, target.clone(), Some(contract));
        }
    }
    let mut files: BTreeMap<PathBuf, FileContracts> = BTreeMap::new();
    for ((path, name), proof) in all {
        if let Some(proof) = proof
            && !unproved.contains(&(path.clone(), String::new()))
            && !unproved.contains(&(path.clone(), name.clone()))
        {
            files.entry(path).or_default().insert(name, proof);
        }
    }
    let mut local_objects = BTreeMap::new();
    if !unresolved.load(std::sync::atomic::Ordering::Relaxed) {
        let mut escaped: BTreeMap<&Path, BTreeSet<&str>> = BTreeMap::new();
        for chunk in &chunks {
            for (path, name) in &chunk.imported {
                escaped.entry(path).or_default().insert(name);
            }
        }
        for chunk in &chunks {
            if chunk.objects.is_empty() {
                continue;
            }
            let exports = escaped.get(chunk.path.as_path());
            let names: BTreeSet<_> = chunk
                .objects
                .iter()
                .filter(|name| {
                    !exports.is_some_and(|used| used.contains("") || used.contains(name.as_str()))
                })
                .cloned()
                .collect();
            if !names.is_empty() {
                local_objects.insert(chunk.path.clone(), Arc::new(names));
            }
        }
    }
    // Restrict the default adapter to controllers in the same package as a
    // witnessed factory call. A second, ambiguous bootstrap invalidates it.
    let mut packages = BTreeMap::new();
    for chunk in &chunks {
        if let Some(default) = chunk.nest_bootstrap
            && let Some(package) = modules.package_for(&chunk.path)
            && package.nest_express_dependency
        {
            let trusted = modules
                .resolve_specifier(&chunk.path, "@nestjs/core")
                .is_none_or(|resolved| resolved.file.is_none());
            *packages.entry(&package.root).or_insert(true) &= default && trusted;
        }
    }
    let nest_express_files = chunks
        .iter()
        .filter(|chunk| {
            chunk.nest_controller_module
                && modules
                    .package_for(&chunk.path)
                    .is_some_and(|p| packages.get(&p.root) == Some(&true))
                && modules
                    .resolve_specifier(&chunk.path, "@nestjs/common")
                    .is_none_or(|resolved| resolved.file.is_none())
        })
        .map(|chunk| chunk.path.clone())
        .collect();
    JsHttpContracts::new(nest_express_files, files, local_objects)
}

fn merge_contract<K: Ord>(
    contracts: &mut BTreeMap<K, Option<HttpContract>>,
    key: K,
    proof: Option<HttpContract>,
) {
    contracts
        .entry(key)
        .and_modify(|found| {
            *found = found.zip(proof).and_then(|(mut earlier, later)| {
                if earlier.adapter != later.adapter
                    || earlier.parameter != later.parameter
                    || earlier.exported != later.exported
                {
                    return None;
                }
                earlier.body_parsed &= later.body_parsed;
                Some(earlier)
            });
        })
        .or_insert(proof);
}
