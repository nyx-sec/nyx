//! Write back standard String mutations to the local place the method borrowed.
mod fields;
use super::fast_kind::FastKind;
use super::helpers::node_str;
use super::{BinOp, NodeInfo, StmtKind, TaintMeta, rust_std_names};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

type Locals<'a> = HashMap<(usize, &'a str), Vec<Node<'a>>>;

#[derive(Clone)]
struct Definition {
    target: String,
    inputs: Vec<String>,
    aliases: Vec<String>,
    append: bool,
    clear: bool,
}

impl Definition {
    fn node(self) -> NodeInfo {
        NodeInfo {
            kind: StmtKind::Seq,
            taint: TaintMeta {
                defines: Some(self.target),
                uses: self.inputs,
                extra_defines: self.aliases,
                const_text: self.clear.then(|| "\"\"".to_owned()),
                ..Default::default()
            },
            bin_op: self.append.then_some(BinOp::Add),
            rmw_assign: self.append,
            ..Default::default()
        }
    }
}

struct Shadow {
    start: usize,
    end: usize,
    key: String,
}

type Scopes = HashMap<usize, Vec<Shadow>>;

#[derive(Default)]
struct Mutations {
    calls: HashMap<usize, Definition>,
    fields: fields::Fields,
    // Only names participating in a writeback need disambiguation.
    renamed: HashMap<String, Scopes>,
    participating: HashSet<String>,
}

thread_local! {
    static MUTATIONS: RefCell<Mutations> = RefCell::default();
}

pub(super) fn with_scope<R>(root: Node, code: &[u8], build: impl FnOnce() -> R) -> R {
    struct Restore(Mutations);
    impl Drop for Restore {
        fn drop(&mut self) {
            MUTATIONS.replace(std::mem::take(&mut self.0));
        }
    }
    let mutations = if rust_std_names::string_methods_available() {
        analyze(root, code)
    } else {
        Mutations::default()
    };
    let _restore = Restore(MUTATIONS.replace(mutations));
    build()
}

fn spelling<'a>(n: Node, code: &'a [u8]) -> Option<&'a str> {
    node_str(n, code).map(|s| s.strip_prefix("r#").unwrap_or(s))
}

fn one_child(n: Node) -> Option<Node> {
    let mut cursor = n.walk();
    let mut children = n.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn peel(mut n: Node) -> Option<Node> {
    while n.fkind() == "parenthesized_expression" {
        n = one_child(n)?;
    }
    Some(n)
}

fn argument(args: Node) -> Option<Node> {
    let n = peel(one_child(args)?)?;
    if n.fkind() == "reference_expression" {
        peel(n.child_by_field_name("value")?)
    } else {
        Some(n)
    }
}

fn statement_value(stmt: Node) -> Option<Node> {
    peel(match stmt.fkind() {
        "expression_statement" => one_child(stmt)?,
        "let_declaration" => stmt.child_by_field_name("value")?,
        "call_expression" | "parenthesized_expression" => stmt,
        _ => return None,
    })
}

fn method<'a>(call: Node<'a>, code: &'a [u8]) -> Option<(Node<'a>, &'a str, Node<'a>)> {
    let f = call.child_by_field_name("function")?;
    if f.fkind() != "field_expression" {
        return None;
    }
    Some((
        peel(f.child_by_field_name("value")?)?,
        spelling(f.child_by_field_name("field")?, code)?,
        call.child_by_field_name("arguments")?,
    ))
}

fn analyze<'a>(root: Node<'a>, code: &'a [u8]) -> Mutations {
    let mut locals = Locals::new();
    let mut calls = Vec::new();
    let mut pending = vec![root];
    while let Some(n) = pending.pop() {
        match n.fkind() {
            "let_declaration" | "parameter" | "let_condition" | "for_expression" | "match_arm" => {
                if let Some(pattern) = n.child_by_field_name("pattern")
                    && let Some(scope) = binding_scope(n)
                {
                    let mut names = vec![pattern];
                    while let Some(p) = names.pop() {
                        if matches!(p.fkind(), "identifier" | "shorthand_field_identifier")
                            && let Some(name) = spelling(p, code)
                        {
                            locals.entry((scope.id(), name)).or_default().push(n);
                        } else {
                            let mut c = p.walk();
                            names.extend(p.named_children(&mut c));
                        }
                    }
                }
            }
            "call_expression" => {
                if let Some((receiver, m, args)) = method(n, code)
                    && matches!(m, "push_str" | "push" | "clear")
                {
                    calls.push((n, receiver, m, args));
                }
            }
            _ => {}
        }
        let mut c = n.walk();
        pending.extend(n.named_children(&mut c));
    }
    let mut out = Mutations::default();
    if calls.is_empty() {
        return out;
    }
    for decls in locals.values_mut() {
        decls.sort_unstable_by_key(|n| n.start_byte());
    }
    let candidates = calls
        .iter()
        .filter(|(_, recv, _, _)| string_place(&locals, *recv, code, 24).is_some())
        .flat_map(|(_, recv, _, args)| {
            let arg = argument(*args);
            [Some(*recv), arg]
                .into_iter()
                .flatten()
                .filter(|n| n.fkind() == "field_expression")
        })
        .collect::<Vec<_>>();
    out.fields = fields::Fields::collect(&locals, root, &candidates, code);
    let mut participating = HashSet::new();
    for (call, receiver, m, args) in calls {
        let write = write(&locals, receiver, m, args, code, &out.fields);
        if let Some((write, root)) = write {
            participating.insert(root);
            for n in [Some(receiver), argument(args)]
                .into_iter()
                .flatten()
                .filter(|n| n.fkind() == "identifier")
            {
                if let Some(name) = spelling(n, code) {
                    participating.insert(name);
                }
            }
            out.calls.insert(call.id(), write);
        } else if receiver.fkind() == "identifier"
            && let Some(name) = spelling(receiver, code)
            && let Some(shadow) = resolve(&locals, receiver, name)
            && let Some(outer) = resolve(&locals, shadow, name)
            && outer
                .child_by_field_name("type")
                .is_some_and(|t| string_type(t, code))
        {
            // A same-named local of a different type must not replace the
            // outer String's SSA value when leaving the inner block.
            participating.insert(name);
        }
    }
    for ((_, name), decls) in &locals {
        if !participating.contains(*name) {
            continue;
        }
        for &decl in decls {
            if decl.fkind() != "let_declaration" || resolve(&locals, decl, name).is_none() {
                continue;
            }
            let Some(scope) = binding_scope(decl) else {
                continue;
            };
            let key = local_key(&locals, decl, name);
            out.renamed
                .entry((*name).to_string())
                .or_default()
                .entry(scope.id())
                .or_default()
                .push(Shadow {
                    start: decl.start_byte(),
                    end: decl.end_byte(),
                    key,
                });
        }
    }
    out.participating = participating.into_iter().map(str::to_owned).collect();
    out
}

fn binding_scope(n: Node) -> Option<Node> {
    match n.fkind() {
        "let_declaration" => n.parent(),
        "parameter" => n.parent()?.parent(),
        "for_expression" => n.child_by_field_name("body"),
        "match_arm" => Some(n),
        "let_condition" => std::iter::successors(n.parent(), |n| n.parent())
            .take_while(|n| {
                matches!(
                    n.fkind(),
                    "let_chain" | "if_expression" | "while_expression"
                )
            })
            .find_map(|n| {
                n.child_by_field_name("consequence")
                    .or_else(|| n.child_by_field_name("body"))
            }),
        _ => None,
    }
}

fn resolve<'a>(locals: &Locals<'a>, site: Node<'a>, name: &str) -> Option<Node<'a>> {
    visible(locals, site, name, false)
}

fn visible<'a>(
    locals: &Locals<'a>,
    site: Node<'a>,
    name: &str,
    captures: bool,
) -> Option<Node<'a>> {
    for scope in std::iter::successors(site.parent(), |n| n.parent()) {
        if let Some(decls) = locals.get(&(scope.id(), name)) {
            let end = decls.partition_point(|d| d.start_byte() < site.start_byte());
            if let Some(decl) = decls[..end]
                .iter()
                .rev()
                .find(|d| d.fkind() != "let_declaration" || d.end_byte() <= site.start_byte())
            {
                return Some(*decl);
            }
        }
        if scope.fkind() == "function_item" || !captures && scope.fkind() == "closure_expression" {
            break;
        }
    }
    None
}

fn local_key(locals: &Locals, decl: Node, name: &str) -> String {
    if decl.fkind() == "let_declaration" && resolve(locals, decl, name).is_some() {
        format!("{name}@{}", decl.start_byte())
    } else {
        name.to_owned()
    }
}

fn string_type(n: Node, code: &[u8]) -> bool {
    node_str(n, code).is_some_and(|s| {
        matches!(
            s,
            "String" | "std::string::String" | "::std::string::String"
        )
    })
}

fn has_mut(n: Node) -> bool {
    let mut c = n.walk();
    n.named_children(&mut c)
        .any(|child| child.fkind() == "mutable_specifier")
}

struct Place<'a> {
    root: &'a str,
    key: String,
    aliases: Vec<String>,
}

// Following an initializer always moves to an earlier binding. Limit work on
// generated chains of aliases and clones.
fn string_place<'a>(
    locals: &Locals<'a>,
    n: Node<'a>,
    code: &'a [u8],
    depth: u8,
) -> Option<Place<'a>> {
    if depth == 0 {
        return None;
    }
    let n = peel(n)?;
    if n.fkind() == "field_expression" {
        let base = n.child_by_field_name("value")?;
        let field = spelling(n.child_by_field_name("field")?, code)?;
        let name = spelling(base, code).filter(|_| base.fkind() == "identifier")?;
        let decl = resolve(locals, base, name)?;
        let value = decl.child_by_field_name("value")?;
        if value.fkind() != "struct_expression" {
            return None;
        }
        let fields = value.child_by_field_name("body")?;
        let mut c = fields.walk();
        let init = fields
            .named_children(&mut c)
            .find(|f| {
                f.child_by_field_name("field")
                    .and_then(|n| spelling(n, code))
                    == Some(field)
            })?
            .child_by_field_name("value")?;
        if !string_value(locals, init, code, depth - 1) {
            return None;
        }
        return Some(Place {
            root: name,
            aliases: Vec::new(),
            key: format!("{}.{field}", local_key(locals, decl, name)),
        });
    }
    let name = spelling(n, code).filter(|_| n.fkind() == "identifier")?;
    let decl = resolve(locals, n, name)?;
    let pat = decl.child_by_field_name("pattern")?;
    if pat.fkind() != "identifier" || spelling(pat, code)? != name {
        return None;
    }
    let val = decl.child_by_field_name("value").and_then(peel);
    // An immutable reference binding cannot later be pointed at a different
    // owner. Mutating through it writes the original String.
    if let Some(v) = val.filter(|v| v.fkind() == "reference_expression" && has_mut(*v))
        && !has_mut(decl)
        && decl.child_by_field_name("type").is_none()
    {
        let target = peel(v.child_by_field_name("value")?)?;
        if target.fkind() != "identifier" {
            return None;
        }
        let mut place = string_place(locals, target, code, depth - 1)?;
        place.aliases.push(local_key(locals, decl, name));
        return Some(place);
    }
    if let Some(value) = val.filter(|v| v.fkind() == "identifier")
        && decl.child_by_field_name("type").is_none()
    {
        let mut moved = string_place(locals, value, code, depth - 1)?;
        if !moved.aliases.is_empty() {
            if has_mut(decl) {
                return None;
            }
            moved.aliases.push(local_key(locals, decl, name));
            return Some(moved);
        }
        return Some(Place {
            root: name,
            key: local_key(locals, decl, name),
            aliases: vec![],
        });
    }
    let standard = match decl.child_by_field_name("type") {
        Some(ty) => string_type(ty, code),
        None => val.is_some_and(|v| string_value(locals, v, code, depth - 1)),
    };
    standard.then(|| Place {
        root: name,
        aliases: Vec::new(),
        key: local_key(locals, decl, name),
    })
}

fn string_value<'a>(locals: &Locals<'a>, n: Node<'a>, code: &'a [u8], depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let Some(n) = peel(n) else { return false };
    if n.fkind() == "macro_invocation" {
        return n
            .child_by_field_name("macro")
            .and_then(|n| node_str(n, code))
            .is_some_and(rust_std_names::format_macro);
    }
    if n.fkind() == "identifier" {
        return string_place(locals, n, code, depth - 1)
            .is_some_and(|place| place.aliases.is_empty());
    }
    if n.fkind() != "call_expression" {
        return false;
    }
    if let Some((recv, m, args)) = method(n, code) {
        if args.named_child_count() != 0 {
            return false;
        }
        return match m {
            "to_string" | "to_owned" => {
                matches!(recv.fkind(), "string_literal" | "raw_string_literal")
            }
            "clone" => string_place(locals, recv, code, depth - 1).is_some(),
            _ => false,
        };
    }
    let Some(f) = n.child_by_field_name("function") else {
        return false;
    };
    f.fkind() == "scoped_identifier"
        && f.child_by_field_name("path")
            .is_some_and(|t| string_type(t, code))
        && matches!(
            f.child_by_field_name("name")
                .and_then(|m| spelling(m, code)),
            Some("new" | "from" | "with_capacity")
        )
}

fn write<'a>(
    locals: &Locals<'a>,
    receiver: Node<'a>,
    m: &str,
    args: Node<'a>,
    code: &'a [u8],
    fields: &fields::Fields,
) -> Option<(Definition, &'a str)> {
    let mut place = string_place(locals, receiver, code, 24)?;
    if receiver.fkind() == "field_expression" {
        place.key = fields.slot(receiver)?.clone();
    }
    let append = m != "clear";
    let mut uses = Vec::new();
    if append {
        uses.push(place.key.clone());
        let mut arg = argument(args)?;
        if let Some((recv, "as_str", args)) = method(arg, code)
            && one_child(args).is_none()
            && recv.fkind() == "identifier"
            && string_place(locals, recv, code, 24).is_some()
        {
            arg = recv;
        }
        match arg.fkind() {
            "identifier" => {
                let name = spelling(arg, code)?;
                let value = resolve(locals, arg, name)
                    .map_or_else(|| name.to_owned(), |d| local_key(locals, d, name));
                uses.push(value);
            }
            "field_expression" => {
                uses.push(fields.slot(arg)?.clone());
            }
            // The argument call gets its own CFG value, including any source,
            // sanitizer or local return summary associated with that result.
            "call_expression" => {}
            "string_literal" | "raw_string_literal" | "char_literal" => {}
            _ => return None,
        }
    } else {
        let mut c = args.walk();
        if args.named_children(&mut c).any(|n| !n.is_extra()) {
            return None;
        }
    }
    Some((
        Definition {
            target: place.key,
            inputs: uses,
            aliases: place.aliases,
            append,
            clear: !append,
        },
        place.root,
    ))
}

pub(super) fn writeback(stmt: Node) -> Option<(NodeInfo, Option<Node>)> {
    if MUTATIONS.with_borrow(|m| m.calls.is_empty()) {
        return None;
    }
    let call = statement_value(stmt)?;
    let write = MUTATIONS
        .with_borrow(|m| m.calls.get(&call.id()).cloned())?
        .node();
    let arg = (write.taint.uses.len() == 1)
        .then(|| argument(call.child_by_field_name("arguments")?))
        .flatten()
        .filter(|n| n.fkind() == "call_expression");
    Some((write, arg))
}

pub(super) fn resolve_names(n: &mut NodeInfo, ast: Node) {
    MUTATIONS.with_borrow(|m| {
        m.fields.resolve_reads(n, ast);
        if m.participating.is_empty() {
            return;
        }
        let rename = |value: &mut String, defining: bool| {
            let name = value.strip_prefix("r#").unwrap_or(value);
            if !m.participating.contains(name) {
                return;
            }
            if let Some(scopes) = m.renamed.get(name) {
                for scope in std::iter::successors(ast.parent(), |n| n.parent()) {
                    if let Some(decls) = scopes.get(&scope.id()) {
                        let end = decls.partition_point(|binding| {
                            binding.end <= ast.start_byte()
                                || defining && binding.start == ast.start_byte()
                        });
                        if let Some(binding) = decls[..end].last() {
                            value.clone_from(&binding.key);
                            return;
                        }
                    }
                    if matches!(scope.fkind(), "function_item" | "closure_expression") {
                        break;
                    }
                }
            }
            if value.starts_with("r#") {
                *value = name.to_owned();
            }
        };
        if let Some(def) = &mut n.taint.defines {
            rename(def, true);
        }
        for def in &mut n.taint.extra_defines {
            rename(def, true);
        }
        for u in n
            .taint
            .uses
            .iter_mut()
            .chain(n.call.arg_uses.iter_mut().flatten())
            .chain(n.call.receiver.iter_mut())
        {
            rename(u, false);
        }
    });
}

pub(super) fn define_fields(ast: Node) -> Vec<NodeInfo> {
    MUTATIONS.with_borrow(|m| {
        m.fields
            .initializers(ast)
            .into_iter()
            .flatten()
            .cloned()
            .map(Definition::node)
            .collect()
    })
}

/// A proven constant-returning helper contributes no data to the append.
pub(super) fn appends_constant(stmt: Node, code: &[u8], functions: &HashSet<String>) -> bool {
    let Some(call) = statement_value(stmt) else {
        return false;
    };
    let Some((_, "push_str" | "push", args)) = method(call, code) else {
        return false;
    };
    argument(args)
        .and_then(|n| n.child_by_field_name("function"))
        .is_some_and(|n| {
            n.fkind() == "identifier"
                && spelling(n, code).is_some_and(|name| functions.contains(name))
        })
}
