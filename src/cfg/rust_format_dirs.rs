//! A formatted path whose first operand is restricted to a literal list of directories.
use super::helpers::node_str;
use super::rust_shell_words::{immutable_local, literal};
use tree_sitter::Node;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectoryFormat {
    pub leaf: String,
    pub accessors: Vec<StringAccessor>,
}

/// A method whose declared result must be a standard string for the bytes
/// tested by `contains` / `as_str` to be the bytes printed by `Display`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StringAccessor {
    pub receiver_type: String,
    pub method: String,
}

pub(super) fn directory_format(mac: Node, code: &[u8]) -> Option<Box<DirectoryFormat>> {
    if super::rust_std_names::collection_method_ambiguous()
        || !super::language::rust_returns::standard_string_type("String")
        || mac.kind() != "macro_invocation"
        || !super::rust_std_names::format_macro(node_str(mac.child_by_field_name("macro")?, code)?)
    {
        return None;
    }
    let stmt = mac.parent()?;
    if stmt.kind() != "let_declaration"
        || stmt.child_by_field_name("value")? != mac
        || stmt.parent()?.kind() != "block"
    {
        return None;
    }
    let mut cursor = mac.walk();
    let tt = mac
        .named_children(&mut cursor)
        .find(|n| n.kind() == "token_tree")?;
    let segments = super::expressions::numeric_values::split_format_macro_segments(tt);
    let [template, base, leaf] = segments.as_slice() else {
        return None;
    };
    let ([template], [base], [leaf]) = (template.as_slice(), base.as_slice(), leaf.as_slice())
    else {
        return None;
    };
    if literal(*template, code)? != "{}/{}"
        || base.kind() != "identifier"
        || leaf.kind() != "identifier"
    {
        return None;
    }
    let base = node_str(*base, code)?;
    let leaf = node_str(*leaf, code)?;
    let base_value = immutable_local(mac, base, code)?;
    let leaf_value = immutable_local(mac, leaf, code)?;
    let guards = || {
        std::iter::successors(stmt.prev_named_sibling(), |n| n.prev_named_sibling())
            .take(32)
            .filter_map(rejecting_condition)
    };
    // Rejection axes can come from a compound condition. Bind this proof to
    // the exact immutable operand whose bytes were searched for a parent.
    if !guards()
        .take_while(|g| g.start_byte() > leaf_value.end_byte())
        .any(|g| rejects_parent(g, leaf, code))
    {
        return None;
    }
    let root_literal = literal(base_value, code).is_some_and(rooted);
    if !root_literal
        && !guards()
            .take_while(|g| g.start_byte() > base_value.end_byte())
            .any(|g| excludes_other_roots(g, code, base, base_value))
    {
        return None;
    }
    let mut accessors = Vec::new();
    for value in [(!root_literal).then_some(base_value), Some(leaf_value)]
        .into_iter()
        .flatten()
    {
        if value
            .parent()?
            .child_by_field_name("type")
            .and_then(|n| node_str(n, code))
            .is_some_and(super::language::rust_returns::standard_string_type)
        {
            continue;
        }
        let method = accessor(value, code)?;
        if !accessors.contains(&method) {
            accessors.push(method);
        }
    }
    Some(Box::new(DirectoryFormat {
        leaf: leaf.to_owned(),
        accessors,
    }))
}

fn rooted(text: &str) -> bool {
    text.starts_with('/')
        && !text.starts_with("//")
        && !text.contains('\\')
        && !text.split('/').any(|p| p == "..")
}

fn rejecting_condition(stmt: Node) -> Option<Node> {
    let guard = (if stmt.kind() == "expression_statement" {
        stmt.named_child(0)
    } else {
        Some(stmt)
    })
    .filter(|g| g.kind() == "if_expression")?;
    if guard.child_by_field_name("alternative").is_some()
        || std::iter::successors(stmt.prev_named_sibling(), |s| s.prev_named_sibling())
            .find(|s| !s.is_extra())
            .is_some_and(|n| n.kind() == "attribute_item")
    {
        return None;
    }
    let last = guard
        .child_by_field_name("consequence")
        .filter(|b| b.named_child_count() == 1)
        .and_then(|b| b.named_child(0))?;
    let last = if last.kind() == "expression_statement" {
        last.named_child(0)
    } else {
        Some(last)
    };
    if last.is_none_or(|n| n.kind() != "return_expression") {
        return None;
    }
    guard.child_by_field_name("condition")
}

fn rejects_parent(cond: Node, leaf: &str, code: &[u8]) -> bool {
    let mut pending = vec![cond];
    while let Some(n) = pending.pop() {
        if n.kind() == "parenthesized_expression" {
            pending.extend(n.named_child(0));
        } else if n.kind() == "binary_expression"
            && n.child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "||")
        {
            pending.extend(n.child_by_field_name("left"));
            pending.extend(n.child_by_field_name("right"));
        } else if let Some((receiver, "contains", args)) = method(n, code)
            && receiver.kind() == "identifier"
            && node_str(receiver, code) == Some(leaf)
            && args.named_child_count() == 1
            && args.named_child(0).and_then(|v| literal(v, code)) == Some("..")
        {
            return true;
        }
    }
    false
}

fn excludes_other_roots(guard: Node, code: &[u8], base: &str, base_value: Node) -> bool {
    if guard.kind() != "unary_expression" || guard.child(0).is_none_or(|op| op.kind() != "!") {
        return false;
    }
    let Some((set, "contains", args)) = guard.named_child(0).and_then(|n| method(n, code)) else {
        return false;
    };
    let Some(view) = args
        .named_child(0)
        .filter(|_| args.named_child_count() == 1)
        .filter(|n| n.kind() == "reference_expression")
        .and_then(|r| r.child_by_field_name("value"))
    else {
        return false;
    };
    let Some((obj, "as_str", args)) = method(view, code) else {
        return false;
    };
    if obj.kind() != "identifier"
        || node_str(obj, code) != Some(base)
        || args.named_child_count() != 0
        || immutable_local(guard, base, code) != Some(base_value)
        || set.kind() != "identifier"
    {
        return false;
    }
    let Some(array) = node_str(set, code)
        .and_then(|s| immutable_local(guard, s, code))
        .filter(|a| a.kind() == "array_expression" && a.child_by_field_name("length").is_none())
    else {
        return false;
    };
    let mut cursor = array.walk();
    array.named_child_count() > 0
        && array
            .named_children(&mut cursor)
            .all(|item| literal(item, code).is_some_and(rooted))
}

pub(crate) fn method<'a, 'c>(
    node: Node<'a>,
    code: &'c [u8],
) -> Option<(Node<'a>, &'c str, Node<'a>)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let f = node.child_by_field_name("function")?;
    Some((
        f.child_by_field_name("value")?,
        node_str(f.child_by_field_name("field")?, code)?,
        node.child_by_field_name("arguments")?,
    ))
}

pub(super) fn accessor(init: Node, code: &[u8]) -> Option<StringAccessor> {
    let (recv, method, _) = method(init, code)?;
    if recv.kind() != "identifier" {
        return None;
    }
    formal_accessor(init.parent()?, recv, method, code)
}

pub(super) fn formal_accessor(
    decl: Node,
    recv: Node,
    method: &str,
    code: &[u8],
) -> Option<StringAccessor> {
    let block = decl.parent()?;
    let func = block.parent()?;
    if block.kind() != "block"
        || func.kind() != "function_item"
        || func.parent().is_none_or(|p| p.kind() != "source_file")
    {
        return None;
    }
    let spelling = |n: Node| node_str(n, code).map(|s| s.trim_start_matches("r#"));
    let name = spelling(recv)?;
    // Only an unshadowed formal in the outer function block has the type on
    // the signature. Pattern bindings and statement macros can hide it.
    for stmt in std::iter::successors(decl.prev_named_sibling(), |s| s.prev_named_sibling()) {
        match stmt.kind() {
            "let_declaration"
                if stmt
                    .child_by_field_name("pattern")
                    .is_some_and(|p| p.kind() == "identifier" && spelling(p) != Some(name)) => {}
            _ if stmt.is_extra() => {}
            _ => return None,
        }
    }
    let params = func.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    let param = params
        .named_children(&mut cursor)
        .find(|p| p.child_by_field_name("pattern").and_then(spelling) == Some(name))?;
    let ty = param.child_by_field_name("type")?;
    let ty = if ty.kind() == "reference_type" {
        ty.child_by_field_name("type")?
    } else {
        ty
    };
    let ty = node_str(ty, code)?;
    // An unqualified name in a generic function may be a type parameter in
    // place of the same-named concrete type. Qualified paths are unaffected.
    if !ty.contains("::") && func.child_by_field_name("type_parameters").is_some() {
        return None;
    }
    if !ty
        .split("::")
        .all(|s| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
    {
        return None;
    }
    Some(StringAccessor {
        receiver_type: ty.to_owned(),
        method: method.to_owned(),
    })
}

/// Resolve inherent methods on a type from this file or an explicitly named
/// sibling module. A same-name method in another module cannot vouch for the
/// bytes an unknown `Display` implementation will write.
pub(crate) fn accessor_returns_string(
    accessor: &StringAccessor,
    globals: Option<&crate::summary::GlobalSummaries>,
    namespace: &str,
) -> bool {
    globals
        .and_then(|global| method_key(accessor, global, namespace).and_then(|k| global.get_ssa(k)))
        .is_some_and(|s| s.return_type == Some(crate::ssa::type_facts::TypeKind::String))
}

pub(crate) fn accessor_forwards_string(
    accessor: &StringAccessor,
    globals: &crate::summary::GlobalSummaries,
    namespace: &str,
) -> bool {
    method_key(accessor, globals, namespace).is_some_and(|key| {
        globals
            .get(key)
            .is_some_and(|s| s.param_names.first().is_some_and(|p| p == "self"))
            && globals
                .get_ssa(key)
                .is_some_and(|s| s.return_type == Some(crate::ssa::type_facts::TypeKind::String))
            && globals
                .get_body_shape(key)
                .and_then(|body| body.node_meta.get(&0))
                .is_some_and(|entry| entry.info.rust_forwards_text)
    })
}

pub(super) fn method_key<'a>(
    accessor: &StringAccessor,
    global: &'a crate::summary::GlobalSummaries,
    namespace: &str,
) -> Option<&'a crate::symbol::FuncKey> {
    use std::path::Path;
    let current = Path::new(namespace);
    let mut components = accessor.receiver_type.rsplit("::");
    let owner = components.next()?;
    let qualified = format!("{owner}::{}", accessor.method);
    let [key] = global.keys_qualified(crate::symbol::Lang::Rust, &qualified) else {
        return None;
    };
    let method_file = Path::new(&key.namespace);
    let expected_module = match (components.next(), components.next(), components.next()) {
        (None, None, None) => method_file == current,
        (Some(module), Some("super"), None)
            if !matches!(
                current.file_stem().and_then(|n| n.to_str()),
                Some("lib" | "main" | "mod")
            ) =>
        {
            current.parent().is_some_and(|dir| {
                method_file == dir.join(module).with_extension("rs")
                    || method_file == dir.join(module).join("mod.rs")
            })
        }
        _ => false,
    };
    expected_module.then_some(key)
}
