//! Resolve outbound WebSocket calls to their URL argument before CFG lowering.

use super::{Model, MongoPackages, import_bindings, node_str};
use crate::cfg::{
    go_http::selector_call,
    imports::{GoImport, GoLocalDeclarations},
};
use std::{collections::HashMap, path::Path};
use tree_sitter::Node;

const GORILLA: &str = "github.com/gorilla/websocket";
const X_NET: &str = "golang.org/x/net/websocket";
const NHOOYR: &str = "nhooyr.io/websocket";
const CODER: &str = "github.com/coder/websocket";

enum DialReceiver {
    Value,
    Type,
}

pub(in crate::cfg) fn destinations(
    root: Node,
    code: &[u8],
    imports: &[GoImport],
    packages: Option<&MongoPackages>,
    path: &Path,
) -> HashMap<usize, &'static [usize]> {
    let mut result = HashMap::new();
    if !imports
        .iter()
        .any(|i| matches!(i.path.as_str(), GORILLA | X_NET | NHOOYR | CODER))
    {
        return result;
    }
    let mut candidates = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if let Some((receiver, method @ ("Dial" | "DialContext"))) = selector_call(node, code) {
            candidates.push((node, receiver, method));
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    if candidates.is_empty() {
        return result;
    }
    let bindings = import_bindings(
        imports.to_vec(),
        packages.and_then(|p| p.vendored_imports(path)),
    );
    let model = Model::new(root, code, bindings, None);
    let mut declarations = GoLocalDeclarations::default();
    for (call, receiver, method) in candidates {
        let args: &'static [usize] =
            match (model.websocket_package(receiver, &mut declarations), method) {
                (Some(X_NET), "Dial") => &[0],
                (Some(NHOOYR | CODER), "Dial") => &[1],
                (None, _) => match (model.gorilla_dialer(receiver, 0, &mut declarations), method) {
                    (Some(DialReceiver::Value), "Dial") => &[0],
                    (Some(DialReceiver::Value), "DialContext")
                    | (Some(DialReceiver::Type), "Dial") => &[1],
                    (Some(DialReceiver::Type), "DialContext") => &[2],
                    _ => continue,
                },
                _ => continue,
            };
        result.insert(call.id(), args);
    }
    result
}

impl<'t> Model<'_, 't> {
    fn websocket_package(
        &self,
        node: Node,
        declarations: &mut GoLocalDeclarations,
    ) -> Option<&str> {
        if !matches!(node.kind(), "identifier" | "package_identifier") {
            return None;
        }
        let name = node_str(node, self.code)?;
        let path = self.imports.get(name)?;
        declarations
            .binding(node, name, self.code)
            .is_none()
            .then_some(path)
    }

    fn gorilla_dialer(
        &self,
        node: Node<'t>,
        depth: usize,
        declarations: &mut GoLocalDeclarations,
    ) -> Option<DialReceiver> {
        if depth > 16 {
            return None;
        }
        if node.kind() == "parenthesized_expression"
            || (node.kind() == "unary_expression"
                && node
                    .child_by_field_name("operator")
                    .and_then(|n| node_str(n, self.code))
                    .is_some_and(|op| matches!(op, "&" | "*")))
        {
            return node
                .named_children(&mut node.walk())
                .find(|n| !n.is_extra())
                .and_then(|n| self.gorilla_dialer(n, depth + 1, declarations));
        }
        if node.kind() == "selector_expression"
            && node
                .child_by_field_name("operand")
                .and_then(|n| self.websocket_package(n, declarations))
                == Some(GORILLA)
        {
            return match node
                .child_by_field_name("field")
                .and_then(|n| node_str(n, self.code))
            {
                Some("DefaultDialer") => Some(DialReceiver::Value),
                Some("Dialer") => Some(DialReceiver::Type),
                _ => None,
            };
        }
        if node.kind() == "identifier"
            && let Some(b) = self.binding(node)
            && b.ty.is_none()
            && let Some(value) = b.inferred
        {
            return self.gorilla_dialer(value, depth + 1, declarations);
        }
        let ty = if node.kind() == "call_expression"
            && let Some(function) = node.child_by_field_name("function")
            && function.kind() == "identifier"
            && node_str(function, self.code) == Some("new")
            && self.binding(function).is_none()
        {
            node.child_by_field_name("arguments")
                .and_then(|args| {
                    args.named_children(&mut args.walk())
                        .find(|n| !n.is_extra())
                })
                .map(|ty| self.resolved_type(ty))
        } else {
            self.expression_type(node, depth)
        };
        let ty = ty?;
        let gorilla_type = ty.kind() == "qualified_type"
            && ty
                .child_by_field_name("name")
                .and_then(|n| node_str(n, self.code))
                == Some("Dialer")
            && ty
                .child_by_field_name("package")
                .and_then(|n| self.websocket_package(n, declarations))
                == Some(GORILLA);
        if !gorilla_type {
            return None;
        }
        Some(
            if node.kind() == "identifier" && self.binding(node).is_some_and(|b| b.type_name) {
                DialReceiver::Type
            } else {
                DialReceiver::Value
            },
        )
    }
}
