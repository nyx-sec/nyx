//! A raw Actix request header or cookie that selects an HTTP success response.
use crate::auth_analysis::config::names_privileged_role;
use crate::auth_analysis::model::{ClientOrigin, ClientRoleDecision};
use crate::cfg::rust_format_dirs::method;
use crate::rust_resolve::{RustUseMap, parse_scope_uses_tracking_conditions};
use std::collections::{BTreeSet, HashMap};
use tree_sitter::Node;

#[derive(Debug, Clone)]
pub(super) struct Types {
    uses: RustUseMap,
    blocked: BTreeSet<String>,
}

impl Types {
    pub(super) fn from_root(root: Node, code: &[u8]) -> Option<Self> {
        if !code.windows(9).any(|s| s == b"actix_web") {
            return None;
        }
        let mut blocked = BTreeSet::new();
        let uses = parse_scope_uses_tracking_conditions(code, root, Some(&mut blocked));
        for item in root.named_children(&mut root.walk()) {
            if matches!(item.kind(), "macro_invocation" | "extern_crate_declaration") {
                return None;
            }
            if let Some(name) = item
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(code).ok())
            {
                blocked.insert(name.trim_start_matches("r#").to_owned());
            }
        }
        Some(Self { uses, blocked })
    }

    fn framework_type(&self, path: &str, leaf: &str) -> bool {
        let path = path
            .strip_prefix('&')
            .unwrap_or(path)
            .trim()
            .trim_start_matches("::");
        let (first, rest) = path.split_once("::").unwrap_or((path, ""));
        if self.blocked.contains(first) || self.blocked.contains("actix_web") {
            return false;
        }
        let base = self.uses.aliases.get(first).map_or(first, String::as_str);
        (base == "actix_web" && rest == leaf)
            || (rest.is_empty() && base.strip_prefix("actix_web::") == Some(leaf))
    }
}

fn nullary<'t>(call: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let (receiver, member, args) = method(call, code)?;
    (member == name && args.named_child_count() == 0).then_some(receiver)
}

fn plain_text<'a>(n: Node, code: &'a [u8]) -> Option<&'a str> {
    if n.kind() != "string_literal" {
        return None;
    }
    let s = n
        .utf8_text(code)
        .ok()?
        .strip_prefix('"')?
        .strip_suffix('"')?;
    (!s.contains('\\')).then_some(s)
}

fn source<'a>(value: Node, formal: &str, code: &'a [u8]) -> Option<(ClientOrigin, &'a str)> {
    let (origin, read) = if let Some(cookie) = nullary(value, "value", code) {
        (ClientOrigin::Cookie, nullary(cookie, "unwrap", code)?)
    } else {
        let as_text = nullary(value, "unwrap", code)?;
        let header = nullary(as_text, "to_str", code)?;
        (ClientOrigin::Header, nullary(header, "unwrap", code)?)
    };
    let (holder, member, args) = method(read, code)?;
    let request = match (origin, member) {
        (ClientOrigin::Header, "get") => nullary(holder, "headers", code)?,
        (ClientOrigin::Cookie, "cookie") => holder,
        _ => return None,
    };
    if request.kind() != "identifier"
        || request.utf8_text(code).ok()? != formal
        || args.named_child_count() != 1
    {
        return None;
    }
    let key = plain_text(args.named_child(0)?, code)?;
    let lower = key.to_ascii_lowercase();
    if !lower.split(['-', '_']).any(|part| {
        matches!(
            part,
            "role" | "admin" | "superadmin" | "administrator" | "superuser" | "authenticated"
        )
    }) || super::super::client_role::deployment_key(origin, key)
    {
        return None;
    }
    Some((origin, key))
}

fn status(block: Node, expected: &[&str], types: &Types, code: &[u8]) -> bool {
    let Some(expr) = (block.kind() == "block" && block.named_child_count() == 1)
        .then(|| block.named_child(0))
        .flatten()
    else {
        return false;
    };
    let Some(builder) = nullary(expr, "finish", code) else {
        return false;
    };
    let Some(path) = builder
        .child_by_field_name("function")
        .and_then(|n| n.utf8_text(code).ok())
    else {
        return false;
    };
    let Some((ty, name)) = path.rsplit_once("::") else {
        return false;
    };
    expected.contains(&name)
        && types.framework_type(ty, "HttpResponse")
        && builder
            .child_by_field_name("arguments")
            .is_some_and(|a| a.named_child_count() == 0)
}

pub(super) fn decision(
    unit: Node,
    at: Node,
    counts: &HashMap<String, u32>,
    types: &Types,
    code: &[u8],
) -> Option<ClientRoleDecision> {
    let body = unit.child_by_field_name("body")?;
    let statement = at.parent()?;
    if statement.kind() != "expression_statement"
        || statement.child_count() != 1
        || statement.parent()? != body
        || unit.child_by_field_name("type_parameters").is_some()
        || !types.framework_type(
            unit.child_by_field_name("return_type")?
                .utf8_text(code)
                .ok()?,
            "HttpResponse",
        )
    {
        return None;
    }
    let condition = at.child_by_field_name("condition")?;
    if condition.kind() != "binary_expression" {
        return None;
    }
    let operator = super::super::ownership::binary_operator_text(condition, code)?;
    let grant = at.child_by_field_name("consequence")?;
    let deny = at.child_by_field_name("alternative")?.named_child(0)?;
    let (grant, deny) = match operator.as_str() {
        "==" => (grant, deny),
        "!=" => (deny, grant),
        _ => return None,
    };
    if !status(deny, &["Forbidden", "Unauthorized"], types, code)
        || !status(grant, &["Ok", "NoContent", "Accepted"], types, code)
    {
        return None;
    }
    let l = condition.child_by_field_name("left")?;
    let r = condition.child_by_field_name("right")?;
    let (value, expected) = plain_text(r, code)
        .map(|s| (l, s))
        .or_else(|| plain_text(l, code).map(|s| (r, s)))?;
    let mut body_nodes = body
        .named_children(&mut body.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>();
    if body_nodes.pop()? != statement {
        return None;
    }
    // A guard evaluated before this decision can already deny the request.
    let read = match body_nodes.as_slice() {
        [] => value,
        [binding]
            if binding.kind() == "let_declaration"
                && value.kind() == "identifier"
                && binding.child_by_field_name("pattern").is_some_and(|n| {
                    n.kind() == "identifier" && n.utf8_text(code) == value.utf8_text(code)
                }) =>
        {
            binding.child_by_field_name("value")?
        }
        _ => return None,
    };
    let params = unit.child_by_field_name("parameters")?;
    // Other extractor parameters may already require an authenticated role.
    let mut cursor = params.walk();
    let mut iter = params.named_children(&mut cursor).filter(|n| !n.is_extra());
    let p = iter.next()?;
    if iter.next().is_some()
        || !types.framework_type(
            p.child_by_field_name("type")?.utf8_text(code).ok()?,
            "HttpRequest",
        )
    {
        return None;
    }
    let name = p.child_by_field_name("pattern")?;
    if name.kind() != "identifier" {
        return None;
    }
    let name = name.utf8_text(code).ok()?;
    if counts.get(name) != Some(&1) {
        return None;
    }
    let (origin, key) = source(read, name, code)?;
    let flag = matches!(expected, "true" | "1")
        && (names_privileged_role(key) || key.eq_ignore_ascii_case("authenticated"));
    if !flag && !names_privileged_role(expected) {
        return None;
    }
    Some(ClientRoleDecision {
        span: (condition.start_byte(), condition.end_byte()),
        test: condition.utf8_text(code).ok()?.to_owned(),
        origin,
        key: Some(key.to_owned()),
        granted: (grant.start_byte(), grant.end_byte()),
        responds: true,
    })
}
