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
        // Raw identifiers bind the same name as their ordinary spelling.
        blocked.extend(
            uses.aliases
                .keys()
                .filter_map(|name| name.strip_prefix("r#").map(str::to_owned)),
        );
        if uses
            .aliases
            .get("actix_web")
            .is_some_and(|origin| origin != "actix_web")
        {
            blocked.insert("actix_web".to_owned());
        }
        for item in root.named_children(&mut root.walk()) {
            if matches!(item.kind(), "macro_invocation" | "extern_crate_declaration")
                || (item.kind() == "expression_statement"
                    && item
                        .named_child(0)
                        .is_some_and(|expr| expr.kind() == "macro_invocation"))
            {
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

    fn actix_item<'a>(&'a self, path: &'a str) -> Option<&'a str> {
        if self.blocked.contains("actix_web") {
            return None;
        }
        if path.starts_with("::") {
            // An absolute path cannot use a module imported under a local alias.
            return path.strip_prefix("::actix_web::");
        }
        let (first, rest) = path.split_once("::").unwrap_or((path, ""));
        if self.blocked.contains(first) || !self.uses.wildcards.is_empty() {
            return None;
        }
        let base = self.uses.aliases.get(first).map_or(first, String::as_str);
        if base == "actix_web" {
            Some(rest)
        } else if rest.is_empty() {
            base.strip_prefix("actix_web::")
        } else {
            None
        }
    }

    // Other attribute macros may wrap the handler in an access check. Actix's
    // own route macros can also install a guard or middleware in their arguments.
    fn unguarded_attributes(&self, unit: Node, code: &[u8]) -> bool {
        std::iter::successors(unit.prev_named_sibling(), |n| n.prev_named_sibling())
            .take_while(|n| n.is_extra() || n.kind() == "attribute_item")
            .filter(|n| !n.is_extra())
            .all(|item| {
                let Some(attr) = item.named_child(0) else {
                    return false;
                };
                let Some(path) = attr.named_child(0).and_then(|n| n.utf8_text(code).ok()) else {
                    return false;
                };
                matches!(path, "allow" | "warn" | "deny" | "forbid" | "cfg" | "doc")
                    || (matches!(
                        self.actix_item(path),
                        Some(
                            "get"
                                | "post"
                                | "put"
                                | "patch"
                                | "delete"
                                | "head"
                                | "options"
                                | "trace"
                                | "connect"
                        )
                    ) && attr.child_by_field_name("arguments").is_some_and(|args| {
                        args.named_child_count() == 1
                            && args
                                .named_child(0)
                                .is_some_and(|arg| arg.kind() == "string_literal")
                    }))
            })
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
        && types.actix_item(ty) == Some("HttpResponse")
        && builder
            .child_by_field_name("arguments")
            .is_some_and(|a| a.named_child_count() == 0)
}

pub(super) fn decision(
    unit: Node,
    counts: &HashMap<String, u32>,
    types: &Types,
    code: &[u8],
) -> Option<ClientRoleDecision> {
    if unit.child_by_field_name("type_parameters").is_some()
        || types.actix_item(
            unit.child_by_field_name("return_type")?
                .utf8_text(code)
                .ok()?,
        ) != Some("HttpResponse")
        || !types.unguarded_attributes(unit, code)
    {
        return None;
    }
    // The only statement permitted before the returned decision is its source binding.
    let body = unit.child_by_field_name("body")?;
    let mut cursor = body.walk();
    let mut stmts = body.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = stmts.next()?;
    let (binding, statement) = if first.kind() == "let_declaration" {
        (Some(first), stmts.next()?)
    } else {
        (None, first)
    };
    if stmts.next().is_some()
        || statement.kind() != "expression_statement"
        || statement.child_count() != 1
    {
        return None;
    }
    let at = statement.named_child(0)?;
    if at.kind() != "if_expression" {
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
    let read = match binding {
        None => value,
        Some(binding)
            if value.kind() == "identifier"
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
    let formal_type = p.child_by_field_name("type")?.utf8_text(code).ok()?;
    if iter.next().is_some()
        || types.actix_item(formal_type.strip_prefix('&').unwrap_or(formal_type).trim())
            != Some("HttpRequest")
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

#[cfg(test)]
mod tests {
    use super::Types;

    #[test]
    fn actix_request_origin_respects_module_scope_and_absolute_paths() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        for (imports, path, expected) in [
            ("use actix_web as aw;", "aw::HttpRequest", true),
            ("use actix_web as aw;", "::aw::HttpRequest", false),
            ("use actix_web as aw;", "::actix_web::HttpRequest", true),
            (
                "use crate::stand_in as actix_web; use actix_web::HttpRequest;",
                "HttpRequest",
                false,
            ),
            (
                "use crate::stand_in as r#actix_web; use actix_web::HttpRequest;",
                "HttpRequest",
                false,
            ),
            (
                "use crate::stand_ins::*; use actix_web::HttpRequest;",
                "HttpRequest",
                false,
            ),
            (
                "install_types!(); use actix_web::HttpRequest;",
                "HttpRequest",
                false,
            ),
            (
                "#[cfg(test)] use actix_web::HttpRequest;",
                "HttpRequest",
                false,
            ),
        ] {
            let tree = parser.parse(imports, None).unwrap();
            let resolved = Types::from_root(tree.root_node(), imports.as_bytes())
                .is_some_and(|types| types.actix_item(path) == Some("HttpRequest"));
            assert_eq!(resolved, expected, "{imports} {path}");
        }
    }
}
