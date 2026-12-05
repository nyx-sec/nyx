use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::{collect_idents_with_paths, member_expr_text, text_of};
use tree_sitter::Node;

/// Extract `(field_name, ident_name)` pairs from specified fields of an
/// object-literal argument.
///
/// Returns:
/// * `Some(pairs)` if the positional argument at `index` IS an object literal
///   (JS `object`, TS `object`, Python `dictionary`). Each pair is
///   `(field_name, ident_name)` where `field_name` is the matched key from
///   `fields` and `ident_name` is an identifier lifted from that pair's
///   value expression. When no destination-field pairs are present, returns
///   `Some(vec![])`, the sink is effectively silenced because no destination
///   identifier exists.
/// * `None` if the arg is absent, is not an object literal (plain string
///   / ident / expression), or has splat/spread children that break static
///   per-field reasoning. Callers fall back to the whole-arg positional
///   filter in this case.
pub(in crate::cfg) fn extract_destination_field_pairs(
    call_node: Node,
    arg_index: usize,
    fields: &[&str],
    code: &[u8],
) -> Option<Vec<(String, String)>> {
    let values = destination_field_values(call_node, arg_index, fields, code)?;
    let mut out: Vec<(String, String)> = Vec::new();
    for (key, val_node) in values {
        let mut idents: Vec<String> = Vec::new();
        let mut paths: Vec<String> = Vec::new();
        if matches!(call_node.fkind(), "call_expression" | "new_expression") {
            collect_js_payload_names(val_node, code, &mut idents, &mut paths);
        } else {
            collect_idents_with_paths(val_node, code, &mut idents, &mut paths);
        }
        if idents.is_empty() && paths.is_empty() {
            // Shorthand `{ url }`: the node is the binding itself.
            if let Some(name) = text_of(val_node, code)
                && matches!(
                    val_node.fkind(),
                    "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
                )
            {
                idents.push(name);
            }
        }
        for name in paths.into_iter().chain(idents) {
            if !out.iter().any(|(_, v)| v == &name) {
                out.push((key.clone(), name));
            }
        }
    }
    Some(out)
}

/// A static member key names a property, while a computed key reads its
/// expression. Only value references can select an SSA operand of the call.
pub(in crate::cfg) fn collect_js_payload_names(
    node: Node,
    code: &[u8],
    names: &mut Vec<String>,
    paths: &mut Vec<String>,
) {
    match node.fkind() {
        "member_expression" => {
            if crate::cfg::js_object_projection::reads_literal(node, code) {
                return;
            }
            if let Some(path) = member_expr_text(node, code) {
                paths.push(path);
            }
            if let Some(object) = node.child_by_field_name("object") {
                collect_js_payload_names(object, code, names, paths);
            }
        }
        "property_identifier" => {}
        _ if node.named_child_count() == 0 => collect_idents_with_paths(node, code, names, paths),
        _ => {
            for child in node.named_children(&mut node.walk()) {
                collect_js_payload_names(child, code, names, paths);
            }
        }
    }
}

/// The first destination field of the object-literal argument at
/// `arg_index` that reads a member Source (`{ text: 'SELECT ' +
/// req.query.id }`).  Such a Source is lowered to the synthetic
/// `__nyx_src_*` binding of the whole argument (see
/// `cfg::pre_emit_arg_source_nodes`), which the destination filter must
/// keep.
pub(in crate::cfg) fn destination_field_reading_source(
    call_node: Node,
    arg_index: usize,
    fields: &[&str],
    lang: &str,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Option<String> {
    destination_field_values(call_node, arg_index, fields, code)?
        .into_iter()
        .find(|(_, v)| {
            matches!(
                crate::cfg::helpers::first_member_label(*v, lang, code, extra),
                Some(crate::labels::DataLabel::Source(_))
            )
        })
        .map(|(key, _)| key)
}

/// `(field_name, value node)` for every field of the object-literal argument
/// at `arg_index` whose key is listed in `fields`.  A shorthand property
/// (`{ url }`) yields the shorthand node itself.  `None` under the same
/// conditions as [`extract_destination_field_pairs`].
fn destination_field_values<'a>(
    call_node: Node<'a>,
    arg_index: usize,
    fields: &[&str],
    code: &[u8],
) -> Option<Vec<(String, Node<'a>)>> {
    if fields.is_empty() {
        return None;
    }
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let arg = args.named_children(&mut cursor).nth(arg_index)?;

    // Only object / dict literal forms carry per-field destination semantics.
    // For anything else (identifier, member expression, string, call), return
    // None so the caller treats the whole arg as destination.
    if !matches!(arg.fkind(), "object" | "dictionary") {
        return None;
    }

    let mut out: Vec<(String, Node<'a>)> = Vec::new();
    let mut c = arg.walk();
    for child in arg.named_children(&mut c) {
        match child.fkind() {
            // `spread_element` (JS/TS) / `dictionary_splat` (Python): we can't
            // statically attribute spread contents to specific fields, so
            // bail out, caller falls back to the whole-arg filter, matching
            // the conservative posture used by arg_uses for splats.
            "spread_element" | "dictionary_splat" => {
                return None;
            }
            // Shorthand property `{ url }` binds the `url` field to a binding
            // also named `url`. Treat as destination iff the name matches.
            "shorthand_property_identifier" | "shorthand_property_identifier_pattern" => {
                let Some(name) = text_of(child, code) else {
                    continue;
                };
                if fields.iter().any(|&f| f == name) {
                    out.push((name, child));
                }
            }
            "pair" => {
                let Some(key_node) = child.child_by_field_name("key") else {
                    continue;
                };
                let key_text = match key_node.fkind() {
                    // Strip quotes from string-literal keys so `"url"` and `url`
                    // both match the configured field list.
                    "string" | "string_literal" => text_of(key_node, code).map(|raw| {
                        if raw.len() >= 2 {
                            raw[1..raw.len() - 1].to_string()
                        } else {
                            raw
                        }
                    }),
                    // Computed keys: resolve only when the inner expression
                    // is a pure string literal (`['url']`).  Dynamic forms
                    // (`[someVar]`, `[`url-${i}`]`, ``[`url`]`` with
                    // interpolation) stay conservative-skip.
                    "computed_property_name" => {
                        let mut inner_cursor = key_node.walk();
                        let inner = key_node.named_children(&mut inner_cursor).find(|c| {
                            !matches!(c.fkind(), "comment" | "block_comment" | "line_comment")
                        });
                        match inner.map(|n| (n.fkind(), n)) {
                            Some(("string" | "string_literal", n)) => text_of(n, code).map(|raw| {
                                if raw.len() >= 2 {
                                    raw[1..raw.len() - 1].to_string()
                                } else {
                                    raw
                                }
                            }),
                            // Template strings only when no interpolation
                            // (no `template_substitution` children).
                            Some(("template_string", n))
                                if {
                                    let mut tc = n.walk();
                                    !n.named_children(&mut tc)
                                        .any(|c| c.fkind() == "template_substitution")
                                } =>
                            {
                                text_of(n, code).map(|raw| {
                                    if raw.len() >= 2 {
                                        raw[1..raw.len() - 1].to_string()
                                    } else {
                                        raw
                                    }
                                })
                            }
                            _ => continue,
                        }
                    }
                    _ => text_of(key_node, code),
                };
                let Some(key) = key_text else {
                    continue;
                };
                if !fields.iter().any(|&f| f == key) {
                    continue;
                }
                let Some(val_node) = child.child_by_field_name("value") else {
                    continue;
                };
                out.push((key, val_node));
            }
            _ => {}
        }
    }
    Some(out)
}

/// Extract `(field_name, ident_name)` pairs from `keyword_argument` /
/// `named_argument` children of a call whose keyword name matches one of
/// `fields`.  Used for languages where destination-bearing fields are passed
/// as direct kwargs rather than wrapped in a dict literal, e.g. Python
/// `requests.post(url, data=tainted, json=safe)` where `data` and `json` are
/// `keyword_argument` siblings of the positional URL.
///
/// Also covers Ruby, where tree-sitter-ruby emits `pair` nodes (with
/// `key`/`value` fields) directly under `argument_list` for the
/// `Faraday.new(url: x)` / `Net::HTTP.start(host, port, proxy_addr: prx)`
/// kwarg shape.  The `key` is typically a `hash_key_symbol` whose text is the
/// bare identifier (`url`); `simple_symbol` (`:url`) and string keys are
/// normalised by stripping a leading `:` or wrapping quotes.
///
/// Returns the union of matching kwargs, preserving the kwarg name in the
/// `field` slot so callers can still attribute findings per-field.  Empty
/// when no matching kwargs exist or the call has no `arguments` field.
pub(in crate::cfg) fn extract_destination_kwarg_pairs(
    call_node: Node,
    fields: &[&str],
    code: &[u8],
) -> Vec<(String, String)> {
    if fields.is_empty() {
        return Vec::new();
    }
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out: Vec<(String, String)> = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        let kind = child.fkind();
        let (name_node, value_node) = if kind == "keyword_argument" || kind == "named_argument" {
            let named_count = child.named_child_count();
            (
                child
                    .child_by_field_name("name")
                    .or_else(|| child.named_child(0)),
                child
                    .child_by_field_name("value")
                    .or_else(|| child.named_child(named_count.saturating_sub(1) as u32)),
            )
        } else if kind == "pair" {
            // Ruby `pair` node sits directly under `argument_list` for
            // kwarg-style call args (`f(url: x)`).  `key`/`value` fields
            // are populated; key text is `hash_key_symbol` ("url"),
            // `simple_symbol` (":url"), or a string literal.
            (
                child.child_by_field_name("key"),
                child.child_by_field_name("value"),
            )
        } else {
            continue;
        };
        let (Some(nn), Some(vn)) = (name_node, value_node) else {
            continue;
        };
        let Some(name_raw) = text_of(nn, code) else {
            continue;
        };
        let name = name_raw
            .trim_start_matches(':')
            .trim_matches(['"', '\''])
            .to_string();
        if !fields.iter().any(|&f| f == name) {
            continue;
        }
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        collect_idents_with_paths(vn, code, &mut idents, &mut paths);
        for ident in paths.into_iter().chain(idents) {
            if !out.iter().any(|(_, v)| v == &ident) {
                out.push((name.clone(), ident));
            }
        }
    }
    out
}
