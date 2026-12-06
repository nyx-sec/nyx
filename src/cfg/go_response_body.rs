//! Distinguish HTTP client response bodies from request-body source selectors.
use super::{Imports, MongoPackages, import_bindings, node_str, pkg};
use crate::cfg::{
    go_http::{only_child, selector_call},
    imports::{GoImport, GoLocalDeclarations},
};
use crate::labels::{go_bound_expression, go_name_bound_locally, go_redeclared_parameter};
use crate::patterns::go_jwt::descendants;
use std::{
    collections::{BTreeSet, HashSet},
    path::Path,
};
use tree_sitter::Node;

fn http_type(ty: Node, name: &str, imports: &Imports, code: &[u8]) -> bool {
    super::parts(ty, code).is_some_and(|(qual, ty_name)| {
        ty_name == name
            && imports.get(qual).is_some_and(|p| p == "net/http")
            && !go_name_bound_locally(ty, qual, code)
    })
}

/// Only package functions with a single, explicit *http.Client result.
pub(super) fn client_factories(root: Node, code: &[u8], imports: &Imports) -> BTreeSet<String> {
    if !imports.values().any(|p| p == "net/http") {
        return BTreeSet::new();
    }
    root.named_children(&mut root.walk())
        .filter(|f| f.kind() == "function_declaration")
        .filter_map(|f| {
            let mut ty = f.child_by_field_name("result")?;
            if ty.kind() == "parameter_list" {
                let param = only_child(ty)?;
                if param
                    .children_by_field_name("name", &mut param.walk())
                    .count()
                    > 1
                {
                    return None;
                }
                ty = param.child_by_field_name("type")?;
            }
            (ty.kind() == "pointer_type" && http_type(ty, "Client", imports, code))
                .then(|| node_str(f.child_by_field_name("name")?, code).map(str::to_owned))?
        })
        .collect()
}

pub(in crate::cfg) fn reads(
    root: Node,
    code: &[u8],
    imports: &[GoImport],
    packages: Option<&MongoPackages>,
    path: &Path,
) -> HashSet<usize> {
    let mut reads = HashSet::new();
    if !code.windows(4).any(|w| w == b"Body") {
        return reads;
    }
    let package = pkg(root, code).and_then(|p| packages?.bindings(path, p));
    let imports = import_bindings(
        imports.to_vec(),
        packages.and_then(|p| p.vendored_imports(path)),
    );
    if !imports.values().any(|p| p == "net/http")
        && package.is_none_or(|p| p.http_client_factories.is_empty())
    {
        return reads;
    }
    let local = client_factories(root, code, &imports);
    let mut declarations = GoLocalDeclarations::default();
    for selector in descendants(root).filter(|n| {
        n.kind() == "selector_expression"
            && n.child_by_field_name("field")
                .and_then(|f| node_str(f, code))
                == Some("Body")
    }) {
        let Some(receiver) = selector
            .child_by_field_name("operand")
            .filter(|r| r.kind() == "identifier")
        else {
            continue;
        };
        let name = node_str(receiver, code).unwrap_or_default();
        // These are the literal request-name matchers. Typed request formals of
        // any name continue through the regular alias and operand classifiers.
        if !(name.eq_ignore_ascii_case("r") || name == "Request") {
            continue;
        }
        let Some(binding) = declarations.binding(receiver, name, code) else {
            continue;
        };
        let Some(decl) = binding.parent() else {
            continue;
        };
        let response = if decl.kind() == "parameter_declaration" {
            decl.child_by_field_name("type")
                .is_some_and(|ty| http_type(ty, "Response", &imports, code))
        } else {
            let Some(short) = decl
                .parent()
                .filter(|n| n.kind() == "short_var_declaration")
            else {
                continue;
            };
            if go_redeclared_parameter(short, name, code).is_some() {
                continue;
            }
            let Some((call, Some(0))) = go_bound_expression(short, name, code) else {
                continue;
            };
            let Some((client, "Do")) = selector_call(call, code) else {
                continue;
            };
            match client.kind() {
                "identifier" => declarations
                    .binding(client, node_str(client, code).unwrap_or_default(), code)
                    .and_then(|n| n.parent()?.child_by_field_name("type"))
                    .is_some_and(|ty| http_type(ty, "Client", &imports, code)),
                "call_expression" => client
                    .child_by_field_name("function")
                    .filter(|f| f.kind() == "identifier")
                    .and_then(|f| node_str(f, code))
                    .is_some_and(|f| {
                        !go_name_bound_locally(client, f, code)
                            && (local.contains(f)
                                || package.is_some_and(|p| p.http_client_factories.contains(f)))
                    }),
                _ => false,
            }
        };
        if response && unchanged_body(receiver, binding, name, code) {
            reads.insert(selector.id());
        }
    }
    reads
}

// After the receiver escaped, an alias could have replaced its Body with an
// incoming stream. Retain the name-based source when a write can reach this read.
fn unchanged_body(receiver: Node, binding: Node, name: &str, code: &[u8]) -> bool {
    let mut node = receiver;
    while let Some(p) = node.parent() {
        if p.kind() == "for_statement" {
            return false;
        }
        if matches!(
            p.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            if binding.start_byte() < p.start_byte() {
                return false;
            }
            let Some(body) = p.child_by_field_name("body") else {
                return false;
            };
            return !descendants(body).any(|n| {
                n.kind() == "goto_statement"
                    || (n.kind() == "identifier"
                        && n.start_byte() > binding.start_byte()
                        && n.start_byte() < receiver.start_byte()
                        && node_str(n, code) == Some(name)
                        && !observes_response(n, code))
            });
        }
        node = p;
    }
    false
}

// Comparing the pointer with nil or scheduling Close on the current stream
// cannot replace the field before the read.
fn observes_response(id: Node, code: &[u8]) -> bool {
    let Some(parent) = id.parent() else {
        return false;
    };
    if parent.kind() == "binary_expression" {
        return ["left", "right"].iter().any(|field| {
            parent
                .child_by_field_name(field)
                .is_some_and(|n| n.kind() == "nil")
        });
    }
    if parent.kind() == "selector_expression"
        && parent.child_by_field_name("operand") == Some(id)
        && parent
            .child_by_field_name("field")
            .and_then(|f| node_str(f, code))
            == Some("Body")
    {
        let Some(call) = parent.parent().and_then(|n| n.parent()) else {
            return false;
        };
        return call.parent().is_some_and(|n| n.kind() == "defer_statement")
            && matches!(selector_call(call, code), Some((stream, "Close")) if stream == parent);
    }
    false
}
