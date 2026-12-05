//! Default arguments visible at calls to a free C++ variadic function.
use super::FileCfg;
use crate::symbol::FuncKind;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser, Point};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Prototype {
    types: Vec<Vec<String>>,
    variadic: bool,
}

#[derive(Clone, Debug, serde::Serialize)]
struct DefaultArgs {
    after: (usize, usize),
    required: usize,
    total: usize,
}

#[derive(Debug)]
pub struct CppVariadicDefaults(BTreeMap<PathBuf, BTreeMap<String, Vec<DefaultArgs>>>);

fn position(point: Point) -> (usize, usize) {
    (point.row + 1, point.column + 1)
}

// Compare tokens, excluding the parameter's declarator identifier and its
// default expression. An unnamed pointer and its named definition thus match.
fn parameter_type(param: Node<'_>, source: &[u8]) -> Option<Vec<String>> {
    let mut declarator = param.child_by_field_name("declarator");
    let mut name = None;
    while let Some(d) = declarator {
        match d.kind() {
            "identifier" => {
                name = Some(d);
                break;
            }
            "pointer_declarator"
            | "reference_declarator"
            | "abstract_pointer_declarator"
            | "abstract_reference_declarator" => {
                let mut cursor = d.walk();
                declarator = d.child_by_field_name("declarator").or_else(|| {
                    d.named_children(&mut cursor)
                        .find(|n| n.kind() == "identifier" || n.kind().ends_with("declarator"))
                });
            }
            _ => return None,
        }
    }
    let default = param.child_by_field_name("default_value");
    let mut work = vec![param];
    let mut tokens = Vec::new();
    while let Some(n) = work.pop() {
        if n.is_extra() || Some(n) == name || Some(n) == default || n.kind() == "=" {
            continue;
        }
        if n.child_count() == 0 {
            tokens.push(n.utf8_text(source).ok()?.to_owned());
        } else {
            work.extend((0..n.child_count()).rev().filter_map(|i| n.child(i as u32)));
        }
    }
    Some(tokens)
}

fn named_function<'tree, 'src>(
    item: Node<'tree>,
    source: &'src [u8],
) -> Option<(&'src str, Node<'tree>)> {
    let decl = super::params::c_function_declarator(item)?;
    let name = decl.child_by_field_name("declarator")?;
    (name.kind() == "identifier").then(|| name.utf8_text(source).ok().map(|n| (n, decl)))?
}

fn prototype(decl: Node<'_>, source: &[u8]) -> Option<(Prototype, usize)> {
    let args = decl.child_by_field_name("parameters")?;
    if args.has_error() {
        return None;
    }
    let mut types = Vec::new();
    let mut required = 0;
    let mut variadic = false;
    let mut cursor = args.walk();
    for n in args.children(&mut cursor).filter(|n| !n.is_extra()) {
        match n.kind() {
            "parameter_declaration" | "optional_parameter_declaration" if !variadic => {
                types.push(parameter_type(n, source)?);
                required += usize::from(n.kind() == "parameter_declaration");
            }
            "..." => variadic = true,
            "(" | ")" | "," => {}
            _ => return None,
        }
    }
    Some((Prototype { types, variadic }, required))
}

// Visit unconditional file-scope declarations, including a conventional
// #ifndef/#define header guard. Other conditional declarations stay unknown.
fn file_items<'a>(root: Node<'a>, source: &[u8]) -> Vec<Node<'a>> {
    let mut cursor = root.walk();
    let items: Vec<_> = root
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .collect();
    if let [guard] = &items[..]
        && guard.kind() == "preproc_ifdef"
        && guard.child(0).is_some_and(|n| n.kind() == "#ifndef")
        && guard.child_by_field_name("alternative").is_none()
        && let Some(name) = guard.child_by_field_name("name")
        && let Some(def) = name.next_named_sibling()
        && def.kind() == "preproc_def"
        && let Some(define) = def.child_by_field_name("name")
        && source[name.byte_range()] == source[define.byte_range()]
    {
        let mut inner = guard.walk();
        return guard.named_children(&mut inner).collect();
    }
    items
}

impl CppVariadicDefaults {
    pub(crate) fn collect(files: &[PathBuf]) -> Option<Self> {
        if !files
            .iter()
            .any(|p| crate::utils::ext::lowercase_ext(p) == Some("cpp"))
        {
            return None;
        }
        let files: Vec<_> = files
            .iter()
            .filter(|p| {
                crate::utils::ext::lowercase_ext(p) == Some("cpp")
                    || p.extension().is_some_and(|e| e == "h")
            })
            .collect();
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .ok()?;
        let mut defaults: BTreeMap<PathBuf, Vec<(String, Prototype, DefaultArgs)>> =
            BTreeMap::new();
        for path in &files {
            let Ok(source) = std::fs::read(path) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&source) else {
                continue;
            };
            // Most C++ sources contain no variadic declarations. An empty
            // ellipsis list, as in catch (...), cannot contain a default.
            if !text.contains('=')
                || !text
                    .match_indices("...")
                    .any(|(i, _)| !text[..i].trim_end().ends_with('('))
            {
                continue;
            }
            let tree = parser.parse(&source, None)?;
            for item in file_items(tree.root_node(), &source) {
                if item.kind() != "declaration" {
                    continue;
                }
                let Some((name, d)) = named_function(item, &source) else {
                    continue;
                };
                let Some((sig, required)) = prototype(d, &source) else {
                    continue;
                };
                if sig.variadic && required < sig.types.len() {
                    let args = DefaultArgs {
                        after: position(item.end_position()),
                        required,
                        total: sig.types.len(),
                    };
                    defaults
                        .entry(path.to_path_buf())
                        .or_default()
                        .push((name.into(), sig, args));
                }
            }
        }
        if defaults.is_empty() {
            return None;
        }
        let names: BTreeSet<_> = defaults
            .values()
            .flatten()
            .map(|(name, _, _)| name.as_str())
            .collect();
        let mut definitions: BTreeMap<String, Vec<Option<Prototype>>> = BTreeMap::new();
        let mut known: BTreeMap<String, Vec<Option<Prototype>>> = BTreeMap::new();
        let mut visible = BTreeMap::<PathBuf, Vec<(String, Prototype, DefaultArgs)>>::new();
        for path in files {
            let source = std::fs::read(path).ok()?;
            let Ok(text) = std::str::from_utf8(&source) else {
                continue;
            };
            // Only a file mentioning the identifier can declare, define or
            // call it. Tokenizing once bounds the cost across many prototypes.
            let relevant = match names.first() {
                Some(name) if names.len() == 1 => text.contains(name),
                _ => text
                    .split(|ch: char| ch != '_' && !ch.is_alphanumeric())
                    .any(|word| names.contains(word)),
            };
            if !relevant {
                continue;
            }
            let tree = parser.parse(&source, None)?;
            for item in file_items(tree.root_node(), &source) {
                if item.kind() == "preproc_include" {
                    if let Some(header) = item
                        .child_by_field_name("path")
                        .filter(|n| n.kind() == "string_literal")
                        .and_then(|n| n.utf8_text(&source).ok())
                        .and_then(|s| s.strip_prefix('"')?.strip_suffix('"'))
                        .and_then(|s| defaults.get(&path.parent()?.join(s)))
                    {
                        let entries = visible.entry(path.clone()).or_default();
                        for (name, sig, args) in header {
                            let mut args = args.clone();
                            args.after = position(item.end_position());
                            entries.push((name.clone(), sig.clone(), args));
                        }
                    }
                } else if matches!(item.kind(), "declaration" | "function_definition")
                    && let Some((name, d)) = named_function(item, &source)
                    && names.contains(name)
                {
                    let sig = prototype(d, &source).map(|p| p.0);
                    known.entry(name.into()).or_default().push(sig.clone());
                    if item.kind() == "function_definition" {
                        let mut c = item.walk();
                        let internal = item.named_children(&mut c).any(|n| {
                            n.kind() == "storage_class_specifier"
                                && n.utf8_text(&source).ok() == Some("static")
                        });
                        definitions
                            .entry(name.into())
                            .or_default()
                            .push(sig.filter(|_| !internal));
                    }
                }
            }
            if let Some(local) = defaults.get(path) {
                visible
                    .entry(path.clone())
                    .or_default()
                    .extend(local.clone());
            }
        }
        let mut bound = BTreeMap::<PathBuf, BTreeMap<String, Vec<DefaultArgs>>>::new();
        for (path, entries) in visible {
            for (name, sig, args) in entries {
                if definitions
                    .get(&name)
                    .is_some_and(|defs| defs.len() == 1 && defs[0].as_ref() == Some(&sig))
                    && known
                        .get(&name)
                        .is_some_and(|all| all.iter().all(|d| d.as_ref() == Some(&sig)))
                {
                    bound
                        .entry(path.clone())
                        .or_default()
                        .entry(name)
                        .or_default()
                        .push(args);
                }
            }
        }
        (!bound.is_empty()).then_some(Self(bound))
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(&self.0)
    }

    pub(crate) fn apply(&self, file: &Path, code: &[u8], cfg: &mut FileCfg) {
        let Some(names) = self.0.get(file) else {
            return;
        };
        let expand = |name: &str, supplied, position| -> Option<usize> {
            names
                .get(name)?
                .iter()
                .find(|a| a.after <= position && a.required <= supplied && supplied < a.total)
                .map(|a| a.total)
        };
        let starts: Vec<_> = std::iter::once(0)
            .chain(
                code.iter()
                    .enumerate()
                    .filter_map(|(i, &b)| (b == b'\n').then_some(i + 1)),
            )
            .collect();
        for body in &mut cfg.bodies {
            if !body
                .meta
                .func_key
                .as_ref()
                .is_some_and(|k| k.kind == FuncKind::Function && k.container.is_empty())
            {
                continue;
            }
            for info in body.graph.node_weights_mut() {
                if let Some(name) = info
                    .call
                    .callee
                    .as_deref()
                    .filter(|name| names.contains_key(*name))
                    && info.call.receiver.is_none()
                {
                    let offset = info.ast.span.0;
                    let row = starts.partition_point(|&p| p <= offset);
                    if let Some(total) = expand(
                        name,
                        info.call.arg_uses.len(),
                        (row, offset - starts[row - 1] + 1),
                    ) {
                        info.call.arg_uses.resize_with(total, Vec::new);
                    }
                }
            }
        }
        for (key, local) in &mut cfg.summaries {
            if key.kind != FuncKind::Function || !key.container.is_empty() {
                continue;
            }
            for site in &mut local.callees {
                if let (Some(given), Some((row, column))) = (site.arity, site.span)
                    && let Some(total) = expand(&site.name, given, (row as usize, column as usize))
                {
                    site.arity = Some(total);
                }
            }
        }
    }
}
