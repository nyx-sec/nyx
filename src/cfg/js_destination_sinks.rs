//! JS/TS sinks whose destination depends on the resolved package and call shape.

use super::expressions::conditions::condition_facts;
use super::fast_kind::{FastKind, lookup_node};
use super::helpers::{node_str, unwrap_ts_expression_wrappers};
use super::literals::{
    destination_field_reading_source, extract_destination_field_pairs, find_call_node,
    is_unshadowed_string,
};
use super::lower::sink_labels::SinkSlots;
use super::{BodyCfg, CalleeNesting, NodeInfo, collect_js_declared_names};
use crate::labels::{Cap, DataLabel, Kind};
use crate::resolve::RawJsImport;
use tree_sitter::{Node, Tree};

pub(super) fn label_calls(bodies: &mut [BodyCfg], tree: &Tree, lang: &str, code: &[u8]) {
    let imports: Vec<_> = crate::resolve::walk_js_top_level_imports(tree, code)
        .into_iter()
        .filter(|import| matches!(import.source_spec.as_str(), "net" | "node:net"))
        .collect();
    if imports.is_empty() {
        return;
    }

    let root = tree.root_node();
    for i in 0..bodies.len() {
        let (parents, tail) = bodies.split_at_mut(i);
        let body = &mut tail[0];
        let declared = |name: &str| {
            if body
                .meta
                .declared_names
                .iter()
                .any(|binding| binding == name)
                && (i != 0 || matches!(name, "require" | "globalThis"))
            {
                return true;
            }
            let mut parent = body.meta.parent_body_id;
            while let Some(id) = parent {
                let meta = &parents[id.0 as usize].meta;
                if meta.declared_names.iter().any(|binding| binding == name)
                    && (meta.parent_body_id.is_some() || matches!(name, "require" | "globalThis"))
                {
                    return true;
                }
                parent = meta.parent_body_id;
            }
            false
        };

        for info in body.graph.node_weights_mut() {
            if info.call.callee.is_none()
                || info
                    .taint
                    .labels
                    .iter()
                    .any(|label| matches!(label, DataLabel::Sink(_)))
            {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(outer) = root
                .descendant_for_byte_range(start, end)
                .and_then(|node| find_call_node(node, lang))
            else {
                continue;
            };
            let Some(callee) = outer.child_by_field_name("function") else {
                continue;
            };
            let receiver = callee
                .child_by_field_name("object")
                .map(unwrap_ts_expression_wrappers);
            let member = callee
                .child_by_field_name("property")
                .and_then(|n| node_str(n, code));
            if is_node_connect(callee, receiver, member, &imports, &declared, code) {
                label_network(info, outer, lang, code);
            }
        }
    }
}

pub(super) fn suppress_confined_unlinks(
    bodies: &mut [BodyCfg],
    tree: &Tree,
    lang: &str,
    code: &[u8],
) {
    if !code
        .windows(b"unlinkSync".len())
        .any(|window| window == b"unlinkSync")
    {
        return;
    }
    let root = tree.root_node();
    let imports: Vec<_> = crate::resolve::walk_js_top_level_imports(tree, code)
        .into_iter()
        .filter(|import| matches!(import.source_spec.as_str(), "fs" | "node:fs"))
        .collect();
    if imports.is_empty()
        || root.has_error()
        || !super::js_host_guard::stable_builtins_except(root, code, |_| false)
    {
        return;
    }

    for body in bodies {
        for info in body.graph.node_weights_mut() {
            if info.call.callee_nesting != CalleeNesting::Own
                || !info.taint.labels.iter().any(
                    |label| matches!(label, DataLabel::Sink(caps) if caps.contains(Cap::FILE_IO)),
                )
            {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(call) = root
                .descendant_for_byte_range(start, end)
                .and_then(|node| find_call_node(node, lang))
                .filter(|call| {
                    info.call
                        .callee_span
                        .is_none_or(|span| span == (call.start_byte(), call.end_byte()))
                })
            else {
                continue;
            };
            if confined_unlink(call, &imports, code).is_some() {
                SinkSlots {
                    labels: &mut info.taint.labels,
                    payload_args: &mut info.call.sink_payload_args,
                    gate_filters: &mut info.call.gate_filters,
                    destination_uses: &mut info.call.destination_uses,
                    reaching_uses: &mut info.call.sink_reaching_uses,
                }
                .strip_sink_cap(Cap::FILE_IO);
            }
        }
    }
}

fn confined_unlink(call: Node, imports: &[RawJsImport], code: &[u8]) -> Option<()> {
    if !call
        .parent()
        .is_some_and(|parent| parent.fkind() == "expression_statement")
        || !matches!(
            super::js_host_guard::module_function(call, imports, code),
            Some(("fs", "default" | "*", Some("unlinkSync")) | ("fs", "unlinkSync", None))
        )
        || arg_at(call, 1).is_some()
    {
        return None;
    }
    let (prefix, filename) = js_concat(arg_at(call, 0)?)?;
    if prefix.fkind() != "string" {
        return None;
    }
    let prefix = node_str(prefix, code)?;
    let directory = prefix
        .get(1..prefix.len().checked_sub(1)?)?
        .strip_prefix('/')?
        .strip_suffix('/')?;
    // unlinkSync unlinks the final name itself, including a symlink. The
    // checked string occupies that entire name under a fixed POSIX directory.
    (directory.split('/').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    }) && guarded_literal_token(filename, code))
    .then_some(())
}

fn arg_at(call: Node, position: usize) -> Option<Node> {
    let args = call.child_by_field_name("arguments")?;
    args.named_children(&mut args.walk())
        .filter(|child| !child.is_extra())
        .nth(position)
}

fn previous_const<'t>(reference: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let name = ident(reference, code)?;
    let statement = containing_statement(reference)?;
    for sibling in std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    }) {
        if sibling.fkind() != "lexical_declaration" {
            continue;
        }
        for binding in sibling.named_children(&mut sibling.walk()) {
            if binding
                .child_by_field_name("name")
                .and_then(|n| ident(n, code))
                != Some(name)
            {
                continue;
            }
            return sibling
                .child_by_field_name("kind")
                .filter(|kind| kind.fkind() == "const")
                .and_then(|_| binding.child_by_field_name("value"));
        }
    }
    None
}

fn containing_statement(node: Node) -> Option<Node> {
    std::iter::successors(node.parent(), |node| node.parent())
        .take_while(|statement| {
            !matches!(
                statement.fkind(),
                "for_statement" | "for_in_statement" | "switch_statement" | "with_statement"
            ) && lookup_node("typescript", *statement) != Kind::Function
        })
        .find(|statement| {
            statement
                .parent()
                .is_some_and(|p| matches!(p.fkind(), "statement_block" | "program"))
        })
}

fn ident<'c>(node: Node, code: &'c [u8]) -> Option<&'c str> {
    (node.fkind() == "identifier")
        .then(|| node_str(node, code))
        .flatten()
}

fn sqlite_receiver(
    receiver: Node,
    imports: &[RawJsImport],
    declared: &impl Fn(&str) -> bool,
    code: &[u8],
) -> bool {
    let value = if receiver.fkind() == "identifier" {
        let Some(value) = previous_const(receiver, code) else {
            return false;
        };
        unwrap_ts_expression_wrappers(value)
    } else {
        receiver
    };
    // A lazily initialized global cache can hold the driver on the
    // initialization path. Follow only the exact nullish assignment to
    // a global property, and require the initializer's constructor proof.
    let constructor = if value.fkind() == "augmented_assignment_expression"
        && value
            .child_by_field_name("operator")
            .is_some_and(|n| n.fkind() == "??=")
        && !declared("globalThis")
        && value.child_by_field_name("left").is_some_and(|left| {
            left.fkind() == "member_expression"
                && left
                    .child_by_field_name("object")
                    .map(unwrap_ts_expression_wrappers)
                    .and_then(|n| ident(n, code))
                    == Some("globalThis")
        }) {
        value
            .child_by_field_name("right")
            .map(unwrap_ts_expression_wrappers)
    } else {
        Some(value)
    };
    let Some(callee) = constructor
        .filter(|n| n.fkind() == "new_expression")
        .and_then(|n| n.child_by_field_name("constructor"))
    else {
        return false;
    };
    let Some(name) = ident(callee, code) else {
        return false;
    };
    if let Some(init) = previous_const(callee, code).map(unwrap_ts_expression_wrappers) {
        return !declared("require")
            && init.fkind() == "call_expression"
            && init
                .child_by_field_name("function")
                .and_then(|n| ident(n, code))
                == Some("require")
            && arg_at(init, 1).is_none()
            && arg_at(init, 0).is_some_and(|module| {
                module.fkind() == "string"
                    && matches!(
                        node_str(module, code),
                        Some("\"better-sqlite3\"" | "'better-sqlite3'")
                    )
            });
    }
    !declared(name)
        && imports.iter().any(|import| {
            import.local == name
                && import.exported == "default"
                && import.source_spec == "better-sqlite3"
        })
}

fn is_node_connect(
    callee: Node,
    receiver: Option<Node>,
    member: Option<&str>,
    imports: &[RawJsImport],
    declared: &impl Fn(&str) -> bool,
    code: &[u8],
) -> bool {
    let name = match receiver {
        Some(receiver) if matches!(member, Some("connect" | "createConnection")) => {
            ident(receiver, code)
        }
        None => ident(callee, code),
        _ => None,
    };
    name.is_some_and(|name| {
        !declared(name)
            && imports.iter().any(|import| {
                import.local == name
                    && matches!(import.source_spec.as_str(), "node:net" | "net")
                    && if receiver.is_some() {
                        matches!(import.exported.as_str(), "default" | "*")
                    } else {
                        matches!(import.exported.as_str(), "connect" | "createConnection")
                    }
            })
    })
}

/// Resolve the same payload-bearing call in source discovery and CFG lowering.
pub(super) fn sqlite_sink_call<'t>(
    mut call: Node<'t>,
    lang: &str,
    code: &[u8],
) -> Option<Node<'t>> {
    if !matches!(lang, "javascript" | "typescript" | "tsx") {
        return None;
    }
    loop {
        let callee = call.child_by_field_name("function")?;
        let receiver = unwrap_ts_expression_wrappers(callee.child_by_field_name("object")?);
        if callee
            .child_by_field_name("property")
            .and_then(|n| node_str(n, code))
            == Some("prepare")
        {
            let sql = unwrap_ts_expression_wrappers(arg_at(call, 0)?);
            if matches!(sql.fkind(), "string" | "spread_element")
                || previous_const(sql, code)
                    .map(unwrap_ts_expression_wrappers)
                    .is_some_and(|value| value.fkind() == "string")
                || sqlite_order_by_operand(sql, code).is_some_and(|column| {
                    (sqlite_quoted_identifier(column, code) || guarded_literal_token(column, code))
                        && sqlite_builtins_stable(call, code)
                })
            {
                return None;
            }
            let mut shadowed = Vec::new();
            let root = std::iter::successors(Some(call), |node| node.parent()).find(|node| {
                if lookup_node(lang, *node) == Kind::Function {
                    collect_js_declared_names(*node, code, true, &mut shadowed);
                    for (name, _, fields) in super::params::extract_param_meta(*node, lang, code) {
                        shadowed.push(name);
                        shadowed.extend(fields);
                    }
                }
                node.fkind() == "program"
            })?;
            let mut globals = Vec::new();
            collect_js_declared_names(root, code, false, &mut globals);
            let imports = crate::resolve::walk_js_root_imports(root, code);
            let declared = |name: &str| {
                shadowed.iter().any(|binding| binding == name)
                    || (matches!(name, "require" | "globalThis")
                        && (globals.iter().any(|binding| binding == name)
                            || imports.iter().any(|import| import.local == name)))
            };
            return sqlite_receiver(receiver, &imports, &declared, code).then_some(call);
        }
        call = (receiver.fkind() == "call_expression").then_some(receiver)?;
    }
}

fn sqlite_builtins_stable(site: Node, code: &[u8]) -> bool {
    std::iter::successors(Some(site), |node| node.parent())
        .last()
        .is_some_and(|root| {
            super::js_host_guard::stable_builtins_except(root, code, |node| {
                node_str(node, code) == Some("globalThis")
                    && is_global_cache_initialization(node, code)
            })
        })
}

/// A literal, application-named cache property initialized with a
/// constructor does not expose the global object or select a builtin.
fn is_global_cache_initialization(global: Node, code: &[u8]) -> bool {
    let Some(member) = std::iter::successors(global.parent(), |node| node.parent())
        .find(|node| unwrap_ts_expression_wrappers(*node) != global)
        .filter(|node| node.fkind() == "member_expression")
    else {
        return false;
    };
    let Some(property) = member
        .child_by_field_name("property")
        .and_then(|node| node_str(node, code))
    else {
        return false;
    };
    member
        .child_by_field_name("object")
        .map(unwrap_ts_expression_wrappers)
        == Some(global)
        && property
            .as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_lowercase() || *c == b'_')
        && property
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !matches!(
            property,
            "__proto__" | "constructor" | "prototype" | "globalThis"
        )
        && member.parent().is_some_and(|node| {
            node.fkind() == "augmented_assignment_expression"
                && node.child_by_field_name("left") == Some(member)
                && node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.fkind() == "??=")
                && node.child_by_field_name("right").is_some_and(|value| {
                    unwrap_ts_expression_wrappers(value).fkind() == "new_expression"
                })
        })
}

/// Restrict the identifier proofs to a terminal ORDER BY clause after a
/// literal SELECT prefix with no quote, comment, or statement delimiters.
fn sqlite_order_by_operand<'t>(sql: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (prefix, column) = js_concat(sql)?;
    if prefix.fkind() != "string" {
        return None;
    }
    let prefix = node_str(prefix, code)?
        .trim_matches(['\'', '"'])
        .to_ascii_lowercase();
    (prefix.starts_with("select ")
        && prefix.ends_with(" order by ")
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" _,.*".contains(&b)))
    .then_some(column)
}

/// SQLite escapes an embedded double quote by doubling it.
fn sqlite_quoted_identifier(column: Node, code: &[u8]) -> bool {
    let column = previous_const(column, code).unwrap_or(column);
    let Some((begin, close)) = js_concat(column) else {
        return false;
    };
    let Some((open, escaped)) = js_concat(begin) else {
        return false;
    };
    if [open, close]
        .into_iter()
        .any(|quote| !matches!(node_str(quote, code), Some("'\"'" | "\"\\\"\"")))
    {
        return false;
    }
    let Some(method) = escaped.child_by_field_name("function") else {
        return false;
    };
    if method.fkind() != "member_expression"
        || method
            .child_by_field_name("property")
            .and_then(|n| node_str(n, code))
            != Some("replace")
        || arg_at(escaped, 0).and_then(|n| node_str(n, code)) != Some("/\"/g")
        || !matches!(
            arg_at(escaped, 1).and_then(|n| node_str(n, code)),
            Some("'\"\"'" | "\"\\\"\\\"\"")
        )
        || arg_at(escaped, 2).is_some()
    {
        return false;
    }
    method
        .child_by_field_name("object")
        .is_some_and(|coercion| {
            coercion.fkind() == "call_expression"
                && coercion
                    .child_by_field_name("function")
                    .is_some_and(|callee| {
                        ident(callee, code) == Some("String") && is_unshadowed_string(callee, code)
                    })
                && arg_at(coercion, 0).is_some_and(|arg| arg.fkind() != "spread_element")
                && arg_at(coercion, 1).is_none()
        })
}

fn guarded_literal_token(column: Node, code: &[u8]) -> bool {
    let Some(init) = previous_const(column, code) else {
        return false;
    };
    let init = unwrap_ts_expression_wrappers(init);
    let (name, initialized_at) = if let Some(alias) = ident(init, code) {
        let Some(origin) = previous_const(init, code) else {
            return false;
        };
        (alias, origin.end_byte())
    } else {
        let Some(name) = ident(column, code) else {
            return false;
        };
        (name, init.end_byte())
    };
    let Some(statement) = containing_statement(column) else {
        return false;
    };
    std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .take_while(|earlier| earlier.start_byte() >= initialized_at)
    .filter(|earlier| earlier.fkind() == "if_statement")
    .any(|guard| {
        if guard.child_by_field_name("alternative").is_some() {
            return false;
        }
        let Some(consequence) = guard.child_by_field_name("consequence") else {
            return false;
        };
        let terminator = if consequence.fkind() == "statement_block" {
            consequence
                .named_children(&mut consequence.walk())
                .filter(|node| !node.is_extra())
                .last()
                .unwrap_or(consequence)
        } else {
            consequence
        };
        if !matches!(terminator.fkind(), "return_statement" | "throw_statement") {
            return false;
        }
        let facts = condition_facts(guard, "typescript", code);
        facts.negated && facts.html_token_guard.as_deref() == Some(name)
    })
}

fn js_concat(node: Node) -> Option<(Node, Node)> {
    let node = unwrap_ts_expression_wrappers(node);
    if node.fkind() != "binary_expression" || node.child_by_field_name("operator")?.fkind() != "+" {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

fn label_network(info: &mut NodeInfo, call: Node, lang: &str, code: &[u8]) {
    let Some(first) = arg_at(call, 0).map(unwrap_ts_expression_wrappers) else {
        return;
    };
    match first.fkind() {
        "number"
            if arg_at(call, 1).is_some_and(|host| {
                !matches!(
                    unwrap_ts_expression_wrappers(host).fkind(),
                    "arrow_function" | "function_expression"
                )
            }) =>
        {
            info.call.sink_payload_args = Some(vec![1]);
        }
        "object" => {
            let fields = &["host", "port", "path"];
            info.call.sink_payload_args = Some(vec![0]);
            if let Some(mut pairs) = extract_destination_field_pairs(call, 0, fields, code) {
                if let Some(field) =
                    destination_field_reading_source(call, 0, fields, lang, code, None)
                    && let Some(argument) = info.call.arg_uses.first()
                {
                    pairs.extend(
                        argument
                            .iter()
                            .filter(|name| name.starts_with("__nyx_src_"))
                            .map(|name| (field.clone(), name.clone())),
                    );
                }
                let (fields, names): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
                info.call.destination_uses = Some(names.clone());
                info.call.gate_filters.push(super::GateFilter {
                    label_caps: Cap::SSRF,
                    payload_args: vec![0],
                    destination_uses: Some(names),
                    destination_fields: fields,
                });
            }
        }
        _ => return,
    }
    info.taint.labels.push(DataLabel::Sink(Cap::SSRF));
}
