//! Connect a Nest HTTP bootstrap to the controllers registered in its module graph.
use super::{decorator_call, named_imports};
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::node_str;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tree_sitter::Node;

#[derive(Default)]
struct Module {
    imports: Vec<String>,
    controllers: Vec<String>,
    #[cfg(not(feature = "dynamic"))]
    providers: Vec<Provider>,
}

#[cfg(not(feature = "dynamic"))]
enum Provider {
    Class(String),
    Replacement(String),
    Unknown,
}

#[derive(Default)]
pub(in crate::cfg) struct NestFile {
    local_common: bool,
    roots: Vec<String>,
    modules: HashMap<String, Module>,
    controllers: HashMap<String, usize>,
    #[cfg(not(feature = "dynamic"))]
    providers: HashMap<String, bool>,
    imports: HashMap<String, (PathBuf, String)>,
    exports: HashMap<String, String>,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub(in crate::cfg) struct NestControllers {
    pub(in crate::cfg) local_common: bool,
    pub(in crate::cfg) express: BTreeSet<usize>,
    #[cfg(not(feature = "dynamic"))]
    pub(in crate::cfg) providers: BTreeMap<usize, BTreeSet<String>>,
}

fn nodes(n: Node) -> impl Iterator<Item = Node> {
    n.named_children(&mut n.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}

fn property_name<'a>(field: Node, code: &'a [u8]) -> Option<&'a str> {
    let key = field.child_by_field_name("key")?;
    match key.fkind() {
        "property_identifier" => node_str(key, code),
        "string" => super::string_literal(key, code),
        _ => None,
    }
    .filter(|s| !s.contains('\\'))
}

#[cfg(not(feature = "dynamic"))]
fn provider(item: Node, code: &[u8]) -> Option<Provider> {
    if item.fkind() == "identifier" {
        return node_str(item, code).map(|name| Provider::Class(name.to_owned()));
    }
    if item.fkind() != "object" {
        return Some(Provider::Unknown);
    }
    let mut token = None;
    for field in nodes(item) {
        match property_name(field, code) {
            Some("provide") => token = field.child_by_field_name("value"),
            Some(_) => {}
            None => token = None,
        }
    }
    match token {
        Some(value) if value.fkind() == "identifier" => {
            node_str(value, code).map(|name| Provider::Replacement(name.to_owned()))
        }
        // A string token cannot replace a class.
        Some(value) if value.fkind() == "string" => None,
        _ => Some(Provider::Unknown),
    }
}

fn registered_module(call: Node, code: &[u8]) -> Option<Module> {
    let options = nodes(call.child_by_field_name("arguments")?)
        .next()
        .filter(|n| n.fkind() == "object")?;
    let mut module = Module::default();
    for field in nodes(options) {
        let Some(name) = property_name(field, code) else {
            // A spread or computed key can replace either list.
            module = Module::default();
            continue;
        };
        let array = field
            .child_by_field_name("value")
            .filter(|n| n.fkind() == "array");
        #[cfg(not(feature = "dynamic"))]
        if name == "providers" {
            module.providers = array
                .into_iter()
                .flat_map(nodes)
                .filter_map(|n| provider(n, code))
                .collect();
            continue;
        }
        let items = match name {
            "controllers" => &mut module.controllers,
            "imports" => &mut module.imports,
            _ => continue,
        };
        items.clear();
        if let Some(arr) = array {
            items.extend(
                nodes(arr)
                    .filter(|n| n.fkind() == "identifier")
                    .filter_map(|n| node_str(n, code).map(str::to_owned)),
            );
        }
    }
    Some(module)
}

fn express_arguments<'a>(
    args: Node,
    code: &'a [u8],
    express: &super::Imports<'_>,
) -> Option<(&'a str, Option<&'a str>)> {
    let mut args = nodes(args);
    let root = args.next().filter(|n| n.fkind() == "identifier")?;
    let mut adapter = None;
    if let Some(second) = args.next() {
        match second.fkind() {
            "object" if args.next().is_none() => {
                // Nest distinguishes an adapter by its patch method. Accept only
                // explicit option keys that cannot supply it or a prototype.
                if !nodes(second).all(|field| {
                    field.fkind() == "pair"
                        && field.child_by_field_name("key").is_some_and(|key| {
                            key.fkind() == "property_identifier"
                                && node_str(key, code).is_some_and(|s| {
                                    !s.contains('\\') && !matches!(s, "patch" | "__proto__")
                                })
                        })
                }) {
                    return None;
                }
            }
            "new_expression"
                if second
                    .child_by_field_name("constructor")
                    .and_then(|n| node_str(n, code))
                    .and_then(|name| express.get(name))
                    == Some(&"ExpressAdapter")
                    && second
                        .child_by_field_name("arguments")
                        .is_some_and(|a| nodes(a).next().is_none()) =>
            {
                adapter = second
                    .child_by_field_name("constructor")
                    .and_then(|n| node_str(n, code));
                if args.next().is_some_and(|n| n.fkind() != "object") || args.next().is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some((node_str(root, code)?, adapter))
}

fn function_scope(site: Node) -> Option<Node> {
    std::iter::successors(site.parent(), |n| n.parent()).find(|n| {
        matches!(
            n.fkind(),
            "function_declaration"
                | "arrow_function"
                | "function_expression"
                | "method_definition"
                | "generator_function"
                | "generator_function_declaration"
        )
    })
}

fn bootstrap_roots(root: Node, code: &[u8], express: &super::Imports<'_>) -> Vec<String> {
    let factory = named_imports(root, code, "@nestjs/core");
    if !factory.values().any(|name| *name == "NestFactory") {
        return Vec::new();
    }
    let mut pending = vec![root];
    let mut calls = Vec::new();
    let mut invoked = HashSet::new();
    let mut shadowed = Vec::new();
    while let Some(node) = pending.pop() {
        if node.fkind() == "import_statement" {
            continue;
        }
        pending.extend(nodes(node));
        if node.fkind() == "call_expression"
            && let Some(callee) = node.child_by_field_name("function")
        {
            if callee.fkind() == "identifier" && function_scope(node).is_none() {
                invoked.insert(node_str(callee, code).unwrap_or_default());
            }
            if callee.fkind() == "member_expression"
                && callee
                    .child_by_field_name("property")
                    .and_then(|n| node_str(n, code))
                    == Some("create")
                && let Some(obj) = callee
                    .child_by_field_name("object")
                    .and_then(|n| node_str(n, code))
                && factory.get(obj) == Some(&"NestFactory")
                && let Some((module, adapter)) = node
                    .child_by_field_name("arguments")
                    .and_then(|args| express_arguments(args, code, express))
            {
                calls.push((node, obj, module, adapter));
            }
        } else if matches!(
            node.fkind(),
            "required_parameter" | "optional_parameter" | "variable_declarator" | "catch_clause"
        ) {
            if let Some(name) = ["name", "pattern", "parameter"]
                .iter()
                .find_map(|key| node.child_by_field_name(key))
                .and_then(|n| node_str(n, code))
            {
                shadowed.push((name, function_scope(node).unwrap_or(root)));
            }
        } else if matches!(node.fkind(), "identifier" | "shorthand_property_identifier")
            && node_str(node, code).and_then(|name| factory.get(name)) == Some(&"NestFactory")
        {
            // A copy, mutation or escape of the factory can replace its create method.
            let trusted = node.parent().is_some_and(|member| {
                member.fkind() == "member_expression"
                    && member.child_by_field_name("object") == Some(node)
                    && member.parent().is_some_and(|call| {
                        call.fkind() == "call_expression"
                            && call.child_by_field_name("function") == Some(member)
                    })
            });
            if !trusted {
                return Vec::new();
            }
        }
    }
    calls
        .into_iter()
        .filter_map(|(call, factory, module, adapter)| {
            if let Some(scope) = function_scope(call) {
                let active = scope.fkind() == "function_declaration"
                    && function_scope(scope).is_none()
                    && scope
                        .child_by_field_name("name")
                        .and_then(|n| node_str(n, code))
                        .is_some_and(|name| invoked.contains(name));
                if !active {
                    return None;
                }
            }
            let shadow = shadowed.iter().any(|(name, scope)| {
                [Some(factory), Some(module), adapter].contains(&Some(*name))
                    && scope.start_byte() <= call.start_byte()
                    && call.end_byte() <= scope.end_byte()
            });
            (!shadow).then(|| module.to_owned())
        })
        .collect()
}

pub(in crate::cfg) fn project_file(
    root: Node,
    code: &[u8],
    path: &Path,
    resolver: &crate::resolve::ModuleGraph,
) -> Option<NestFile> {
    if root.has_error() {
        return None;
    }
    let external = |name| {
        resolver
            .resolve_specifier(path, name)
            .is_none_or(|r| r.file.is_none())
    };
    let mut file = NestFile {
        local_common: !external("@nestjs/common"),
        ..NestFile::default()
    };
    if file.local_common
        || !resolver
            .package_for(path)
            .is_some_and(|p| p.nest_express_dependency)
    {
        return file.local_common.then_some(file);
    }
    if external("@nestjs/core") {
        let adapter = if external("@nestjs/platform-express") {
            named_imports(root, code, "@nestjs/platform-express")
        } else {
            HashMap::new()
        };
        file.roots = bootstrap_roots(root, code, &adapter);
    }
    {
        let common = named_imports(root, code, "@nestjs/common");
        for item in nodes(root) {
            let exported = item.fkind() == "export_statement";
            let class = if exported {
                item.child_by_field_name("declaration")
            } else {
                Some(item)
            };
            let Some(class) = class.filter(|n| n.fkind() == "class_declaration") else {
                continue;
            };
            let Some(name) = class
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code))
            else {
                continue;
            };
            let declarations = std::iter::once(class).chain(exported.then_some(item));
            for decl in declarations {
                for dec in decl.children_by_field_name("decorator", &mut decl.walk()) {
                    match decorator_call(dec, code, &common) {
                        Some(("Module", call)) => {
                            if let Some(m) = registered_module(call, code) {
                                file.modules.insert(name.to_owned(), m);
                            }
                        }
                        #[cfg(not(feature = "dynamic"))]
                        Some(("Injectable", call)) => {
                            file.providers
                                .insert(name.to_owned(), super::has_no_arguments(call));
                        }
                        Some(("Controller", _)) => {
                            file.controllers.insert(name.to_owned(), class.start_byte());
                        }
                        _ => {}
                    }
                }
            }
            if exported {
                let visible = if item
                    .children(&mut item.walk())
                    .any(|n| n.fkind() == "default")
                {
                    "default"
                } else {
                    name
                };
                file.exports.insert(visible.to_owned(), name.to_owned());
            }
        }
    }
    #[cfg(not(feature = "dynamic"))]
    let has_providers = !file.providers.is_empty();
    #[cfg(feature = "dynamic")]
    let has_providers = false;
    if file.roots.is_empty()
        && file.modules.is_empty()
        && file.controllers.is_empty()
        && !has_providers
    {
        return None;
    }
    for binding in crate::resolve::walk_js_runtime_imports(root, code) {
        if let Some(target) = resolver
            .resolve_specifier(path, &binding.source_spec)
            .and_then(|r| r.file)
            .and_then(|f| f.canonicalize().ok())
        {
            file.imports
                .insert(binding.local, (target, binding.exported));
        }
    }
    Some(file)
}

pub(in crate::cfg) fn express_controllers<'a>(
    files: impl Iterator<Item = (&'a PathBuf, &'a NestFile)>,
) -> BTreeMap<PathBuf, Arc<NestControllers>> {
    let files: HashMap<_, _> = files.collect();
    let resolve = |path: &'a PathBuf, name: &'a String| {
        let file = files.get(path)?;
        if let Some((target, export)) = file.imports.get(name) {
            Some((target, files.get(target)?.exports.get(export)?))
        } else {
            Some((path, name))
        }
    };
    let mut pending = Vec::new();
    for (&path, file) in &files {
        pending.extend(file.roots.iter().filter_map(|name| resolve(path, name)));
    }
    let mut seen = HashSet::new();
    let mut controllers: BTreeMap<PathBuf, Arc<NestControllers>> = files
        .iter()
        .filter(|(_, file)| file.local_common)
        .map(|(&path, _)| {
            (
                path.clone(),
                Arc::new(NestControllers {
                    local_common: true,
                    ..Default::default()
                }),
            )
        })
        .collect();
    while let Some((path, name)) = pending.pop() {
        if !seen.insert((path, name)) {
            continue;
        }
        let Some(module) = files.get(path).and_then(|f| f.modules.get(name)) else {
            continue;
        };
        pending.extend(module.imports.iter().filter_map(|name| resolve(path, name)));
        #[cfg(not(feature = "dynamic"))]
        let providers = {
            let mut classes = HashMap::new();
            let mut unknown_registration = false;
            for entry in &module.providers {
                let class = match entry {
                    Provider::Class(name) | Provider::Replacement(name) => resolve(path, name),
                    Provider::Unknown => None,
                };
                let Some((key, default_scope)) =
                    class.and_then(|key| Some((key, *files.get(key.0)?.providers.get(key.1)?)))
                else {
                    // A variable may supply a custom provider for any class.
                    unknown_registration = true;
                    classes.clear();
                    continue;
                };
                if matches!(entry, Provider::Replacement(_)) {
                    classes.insert(key, false);
                } else if default_scope {
                    classes.insert(key, true);
                } else {
                    // Nest retains an existing registration for transient providers.
                    classes.entry(key).or_insert(!unknown_registration);
                }
            }
            classes
        };
        for (path, name) in module
            .controllers
            .iter()
            .filter_map(|name| resolve(path, name))
        {
            if let Some(&start) = files.get(path).and_then(|f| f.controllers.get(name)) {
                let contract = Arc::make_mut(controllers.entry(path.clone()).or_default());
                contract.express.insert(start);
                #[cfg(not(feature = "dynamic"))]
                {
                    // Keep only tokens bound by every module registering this controller.
                    let locals: BTreeSet<_> = files[path]
                        .imports
                        .keys()
                        .filter(|local| {
                            resolve(path, local)
                                .is_some_and(|provider| providers.get(&provider) == Some(&true))
                        })
                        .cloned()
                        .collect();
                    contract
                        .providers
                        .entry(start)
                        .and_modify(|old| old.retain(|name| locals.contains(name)))
                        .or_insert(locals);
                }
            }
        }
    }
    controllers
}
