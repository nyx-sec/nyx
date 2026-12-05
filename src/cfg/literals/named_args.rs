use super::constant_values::const_string_value;
use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::{collect_idents_with_paths, text_of};
use tree_sitter::Node;

/// Whether `call_node` has a positional argument at `index`.
///
/// Used by the gated-sink activation logic (via
/// [`crate::labels::classify_gated_sink_with_presence`]) to distinguish a
/// **missing** activation argument from a **present-but-dynamic** one.  A
/// `ValueMatch` gate whose activation arg is *absent* must not fire
/// conservatively: the guarded flag / option was never passed, so the call
/// takes the library's default (safe) behaviour.  For example PHP
/// `simplexml_load_string($xml)` / `$dom->loadXML($xml)` with no `$options`
/// literal is XXE-safe (libxml >= 2.9 default), so it should suppress; whereas
/// `loadXML($xml, $dynamicFlags)` (present but dynamic) still fires because the
/// runtime flags could enable entity expansion.
///
/// Mirrors the argument walk in [`extract_const_string_arg`] /
/// [`extract_const_macro_arg`] (`child_by_field_name("arguments")`) so
/// presence stays consistent with the const-extraction those closures do; the
/// `argument_list` fallback errs toward "present" (never a spurious suppress)
/// for any grammar that names the container differently.
pub(in crate::cfg) fn call_has_arg_at(call_node: Node, index: usize) -> bool {
    let Some(args) = call_node
        .child_by_field_name("arguments")
        .or_else(|| call_node.child_by_field_name("argument_list"))
    else {
        return false;
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor).nth(index).is_some()
}

/// Extract the value of a keyword argument from a call node (e.g. Python `shell=True`).
/// Walks argument children looking for `keyword_argument` nodes, matches the keyword
/// name, and extracts the value node text for literals.
pub(in crate::cfg) fn extract_const_keyword_arg(
    call_node: Node,
    keyword_name: &str,
    code: &[u8],
) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.fkind() == "keyword_argument" || child.fkind() == "named_argument" {
            // keyword_argument has a "name" field and a "value" field in Python tree-sitter
            let Some(name_node) = child.child_by_field_name("name") else {
                continue;
            };
            let Some(name_text) = text_of(name_node, code) else {
                continue;
            };
            if name_text != keyword_name {
                continue;
            }
            let value_node = child.child_by_field_name("value")?;
            if keyword_name == "shell" && !python_literal_is_falsy(value_node, code) {
                // Any truthy value starts a shell (`shell=1`, `shell="yes"`),
                // so only a falsy literal counts as a known value.
                return python_truthy_literal_is_true(value_node, code).then(|| "True".to_string());
            }
            // Only return a literal, identifiers / calls / complex exprs are
            // "dynamic" and must be reported as `None` so the gate can
            // distinguish literal-safe from dynamic.
            return match value_node.fkind() {
                "true" | "false" | "none" | "integer" | "float" | "string" | "string_literal"
                | "identifier" => text_of(value_node, code),
                _ => None,
            }
            .filter(|_| {
                // identifiers are only "literal" when they're the Python
                // booleans True/False/None (tree-sitter-python classifies
                // these as identifiers in older grammar versions).
                match value_node.fkind() {
                    "identifier" => text_of(value_node, code)
                        .as_deref()
                        .is_some_and(|s| matches!(s, "True" | "False" | "None")),
                    _ => true,
                }
            });
        }
    }
    if keyword_name == "shell" {
        // Not given by name: the ninth positional argument of the `subprocess`
        // family, when present.
        return python_positional_shell(call_node, code).flatten();
    }
    None
}

/// Position of `shell` in the positional arguments of `Popen` (and of `run`,
/// `call` and `check_*`, which forward their positionals to it).
const PY_POPEN_SHELL_POSITION: usize = 8;

/// Whether a Python call passes `shell` other than by name, as the ninth
/// positional argument or through a `*args` spread that could hold it.
/// `Some(None)` means present with an unknown value, `Some(Some("True"))` a
/// literal truthy value, and `None` that it is not passed this way.
fn python_positional_shell(call_node: Node, code: &[u8]) -> Option<Option<String>> {
    // Only a Python call: its callee is a `function` field.
    call_node.child_by_field_name("function")?;
    let args = call_node.child_by_field_name("arguments")?;
    if args.fkind() != "argument_list" {
        return None;
    }
    let mut cursor = args.walk();
    let mut pos = 0usize;
    for child in args.named_children(&mut cursor) {
        match child.fkind() {
            "keyword_argument" | "dictionary_splat" | "comment" => {}
            "list_splat" => return Some(None),
            _ => {
                if pos == PY_POPEN_SHELL_POSITION {
                    if python_literal_is_falsy(child, code) {
                        return None;
                    }
                    return Some(
                        python_truthy_literal_is_true(child, code).then(|| "True".to_string()),
                    );
                }
                pos += 1;
            }
        }
    }
    None
}

/// A Python literal that is false in a boolean context.
fn python_literal_is_falsy(node: Node, code: &[u8]) -> bool {
    match node.fkind() {
        "false" | "none" => true,
        "integer" | "float" => text_of(node, code).is_some_and(|t| {
            t.chars()
                .all(|c| matches!(c, '0' | '.' | '_' | 'x' | 'X' | 'b' | 'B' | 'o' | 'O'))
        }),
        "string" => text_of(node, code).is_some_and(|t| {
            let body = t.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            body.len() == 2
        }),
        "identifier" => text_of(node, code).is_some_and(|t| matches!(t.as_str(), "False" | "None")),
        _ => false,
    }
}

/// A truthy value is the literal `True` only when spelled so; any other
/// literal is truthy too but reported as unknown, which the gate also fires on.
fn python_truthy_literal_is_true(node: Node, code: &[u8]) -> bool {
    node.fkind() == "true" || text_of(node, code).is_some_and(|t| t == "True")
}

/// Return `true` if the call node has a keyword/named argument whose name
/// matches `keyword_name` (regardless of whether the value is a literal).
/// Used by gated-sink classification to distinguish an absent kwarg (language
/// default) from a present-but-dynamic kwarg (conservative).
pub(in crate::cfg) fn has_keyword_arg(call_node: Node, keyword_name: &str, code: &[u8]) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.fkind() != "keyword_argument" && child.fkind() != "named_argument" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        if text_of(name_node, code).as_deref() == Some(keyword_name) {
            return true;
        }
    }
    // A `**opts` spread may carry `shell`, and so may the ninth positional
    // argument; neither is visible, so the keyword counts as passed with an
    // unknown value.
    keyword_name == "shell"
        && (args
            .named_children(&mut args.walk())
            .any(|c| c.fkind() == "dictionary_splat" && splat_may_carry_shell(c, code))
            || python_positional_shell(call_node, code).is_some())
}

/// Whether a `**value` spread may contain a `shell` key.  A literal dict or a
/// `dict(...)` call whose keys are all visible and none is `shell` cannot; any
/// other value (a variable, a call, a nested spread) might.
fn splat_may_carry_shell(splat: Node, code: &[u8]) -> bool {
    let Some(inner) = splat.named_child(0) else {
        return true;
    };
    let inner = unwrap_parens(inner);
    let mut cursor = inner.walk();
    match inner.fkind() {
        "dictionary" => inner.named_children(&mut cursor).any(|pair| {
            if pair.fkind() != "pair" {
                return true;
            }
            match pair.child_by_field_name("key") {
                Some(key) if key.fkind() == "string" => {
                    const_string_value(key, code).is_none_or(|k| k == "shell")
                }
                _ => true,
            }
        }),
        "call" => {
            let is_dict = inner
                .child_by_field_name("function")
                .and_then(|f| text_of(f, code))
                .is_some_and(|t| t == "dict");
            let Some(args) = inner.child_by_field_name("arguments") else {
                return true;
            };
            !is_dict
                || args.named_children(&mut args.walk()).any(|a| {
                    a.fkind() != "keyword_argument"
                        || a.child_by_field_name("name")
                            .and_then(|n| text_of(n, code))
                            .is_none_or(|n| n == "shell")
                })
        }
        _ => true,
    }
}

/// Extract the literal value of a property `prop_name` from the object
/// literal at positional argument `arg_index`.  Returns `None` if the
/// arg is absent, is not an object literal, the prop key isn't found,
/// or the prop value isn't a literal (so callers can distinguish
/// "present but dynamic" from "absent" only via [`has_object_arg_property`]).
///
/// Used by JS/TS-style "options object as kwargs" gates — e.g.
/// `_.template(tpl, { evaluate: false })` — where the safe-flag lives
/// in an inline object literal rather than as a dedicated kwarg node
/// (which JS does not have).  Strict-additive: returns `None` for any
/// non-JS-object shape, including bare identifiers passed as the
/// options arg, so the gate falls back to the conservative dynamic
/// branch.
pub(in crate::cfg) fn extract_object_arg_property(
    call_node: Node,
    arg_index: usize,
    prop_name: &str,
    code: &[u8],
) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let arg = args.named_children(&mut cursor).nth(arg_index)?;
    let arg = unwrap_parens(arg);
    if !matches!(arg.fkind(), "object" | "dictionary") {
        return None;
    }
    let mut c = arg.walk();
    for child in arg.named_children(&mut c) {
        if child.fkind() != "pair" {
            continue;
        }
        let Some(key_node) = child.child_by_field_name("key") else {
            continue;
        };
        let key_text = match key_node.fkind() {
            "string" | "string_literal" => text_of(key_node, code).map(|raw| {
                if raw.len() >= 2 {
                    raw[1..raw.len() - 1].to_string()
                } else {
                    raw
                }
            }),
            "computed_property_name" => continue,
            _ => text_of(key_node, code),
        };
        if key_text.as_deref() != Some(prop_name) {
            continue;
        }
        let val_node = child.child_by_field_name("value")?;
        let val_node = unwrap_parens(val_node);
        return match val_node.fkind() {
            "true" | "false" | "null" | "undefined" | "number" | "string" | "string_literal" => {
                text_of(val_node, code)
            }
            // JS booleans true/false are their own node kinds (above), but
            // some grammar versions wrap them as identifier literals; surface
            // `undefined` similarly.
            "identifier" => text_of(val_node, code)
                .filter(|s| matches!(s.as_str(), "true" | "false" | "null" | "undefined")),
            _ => None,
        };
    }
    None
}

/// True when the object literal at positional argument `arg_index` sets
/// `prop_name` and holds no spread element, so no spread can override it.
/// Used where an options object pins a value the callee enforces
/// (`res.sendFile(p, { root })`).
pub(in crate::cfg) fn object_arg_sets_property_without_spread(
    call_node: Node,
    arg_index: usize,
    prop_name: &str,
    code: &[u8],
) -> bool {
    if !has_object_arg_property(call_node, arg_index, prop_name, code) {
        return false;
    }
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg) = args.named_children(&mut cursor).nth(arg_index) else {
        return false;
    };
    let arg = unwrap_parens(arg);
    let mut c = arg.walk();
    !arg.named_children(&mut c)
        .any(|child| child.fkind() == "spread_element")
}

/// Return `true` if the call node's positional arg at `arg_index` is an
/// object literal containing a property named `prop_name` (whether the
/// value is a literal or a dynamic expression).  Used alongside
/// [`extract_object_arg_property`] so gated-sink classification can
/// distinguish "options key absent" (language default) from "options
/// key present with dynamic value" (conservative dangerous).
pub(in crate::cfg) fn has_object_arg_property(
    call_node: Node,
    arg_index: usize,
    prop_name: &str,
    code: &[u8],
) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg) = args.named_children(&mut cursor).nth(arg_index) else {
        return false;
    };
    let arg = unwrap_parens(arg);
    if !matches!(arg.fkind(), "object" | "dictionary") {
        return false;
    }
    let mut c = arg.walk();
    for child in arg.named_children(&mut c) {
        match child.fkind() {
            "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
                if text_of(child, code).as_deref() == Some(prop_name) =>
            {
                return true;
            }
            "pair" => {
                if let Some(key_node) = child.child_by_field_name("key") {
                    let key_text = match key_node.fkind() {
                        "string" | "string_literal" => text_of(key_node, code).map(|raw| {
                            if raw.len() >= 2 {
                                raw[1..raw.len() - 1].to_string()
                            } else {
                                raw
                            }
                        }),
                        "computed_property_name" => continue,
                        _ => text_of(key_node, code),
                    };
                    if key_text.as_deref() == Some(prop_name) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Ruby keyword arguments written at the call site (`f(a, dir: x)`), as
/// `(name, position)` pairs where `position` indexes the call's positional
/// argument list as [`extract_arg_uses`] numbers it.  Ruby passes keywords as
/// a trailing `pair` in the argument list, so each one occupies a positional
/// slot there.  Braced hash literals (`f({dir: x})`) are not keywords and are
/// not listed.  Empty when a splat makes positions unreliable.
pub(in crate::cfg) fn extract_ruby_kw_arg_positions(
    call_node: Node,
    code: &[u8],
) -> Vec<(String, usize)> {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = args_node.walk();
    for (pos, child) in args_node.named_children(&mut cursor).enumerate() {
        match child.fkind() {
            "splat_argument" | "hash_splat_argument" => return Vec::new(),
            "pair" => {
                let Some(key) = child.child_by_field_name("key") else {
                    continue;
                };
                let name = match key.fkind() {
                    "hash_key_symbol" => text_of(key, code),
                    "simple_symbol" => {
                        text_of(key, code).map(|t| t.trim_start_matches(':').to_string())
                    }
                    _ => None,
                };
                if let Some(name) = name {
                    out.push((name, pos));
                }
            }
            _ => {}
        }
    }
    out
}

/// Extract keyword / named argument bindings for a call node.
///
/// Returns `Vec<(name, uses)>` where `uses` are the identifier references
/// from the keyword's value expression, in the same shape used by
/// `arg_uses` entries.  Empty for calls with no named arguments, or for
/// languages whose grammar does not produce `keyword_argument` / `named_argument`
/// children (C, Java, Go, …).
pub(in crate::cfg) fn extract_kwargs(call_node: Node, code: &[u8]) -> Vec<(String, Vec<String>)> {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        let kind = child.fkind();
        // JS/TS object-literal positional arg: `f(x, { a: true, b: 'str' })`.
        // The pairs inside the object are not tree-sitter
        // `keyword_argument` nodes (those are Python/Ruby), but
        // downstream consumers (xml_config's
        // `lookup_kwargs(inst.cfg_node)` JS branch checking
        // `processEntities`) expect these fields in the kwargs vector.
        // Lift each `pair` (and `shorthand_property_identifier`) into
        // the kwargs list using the property name as kwarg name and the
        // raw text of the value expression as the single value.
        // Boolean / numeric / string / identifier values all surface as
        // their textual form, which is what xml_config's kwarg-value
        // matchers (e.g. `v == "true"`) compare against.
        if kind == "object" {
            let mut oc = child.walk();
            for pair in child.named_children(&mut oc) {
                let pk = pair.fkind();
                if pk == "pair" {
                    let Some(kn) = pair.child_by_field_name("key") else {
                        continue;
                    };
                    let Some(vn) = pair.child_by_field_name("value") else {
                        continue;
                    };
                    let Some(raw_name) = text_of(kn, code) else {
                        continue;
                    };
                    let name = raw_name
                        .trim_start_matches(['"', '\''])
                        .trim_end_matches(['"', '\''])
                        .to_string();
                    if let Some(val_text) = text_of(vn, code) {
                        out.push((name, vec![val_text.to_string()]));
                    }
                } else if pk == "shorthand_property_identifier" {
                    if let Some(name) = text_of(pair, code) {
                        out.push((name.to_string(), vec![name.to_string()]));
                    }
                }
            }
            continue;
        }
        if kind != "keyword_argument" && kind != "named_argument" {
            continue;
        }
        // Python `keyword_argument` uses `name`/`value`; Ruby `named_argument`
        // uses `name`/`value` as well (with `:` syntax in source).  Fall back
        // to the first/last named children if fields are absent.
        let named_count = child.named_child_count();
        let name_node = child
            .child_by_field_name("name")
            .or_else(|| child.named_child(0));
        let value_node = child
            .child_by_field_name("value")
            .or_else(|| child.named_child(named_count.saturating_sub(1) as u32));
        let (Some(nn), Some(vn)) = (name_node, value_node) else {
            continue;
        };
        let Some(name) = text_of(nn, code) else {
            continue;
        };
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        collect_idents_with_paths(vn, code, &mut idents, &mut paths);
        let mut combined = paths;
        combined.extend(idents);
        // Boolean / numeric literal kwarg values (Python `True`/`False`,
        // Ruby `true`/`false`/integer/float, JS `true`/`false`/number)
        // do not surface through `collect_idents_with_paths` — the value
        // node's kind is `true`/`false`/`integer`/`float`/`number`, not
        // an identifier kind.  Capture the raw text so consumers like
        // `xml_config::classify_call` (which checks
        // `values.iter().any(|v| v == "True" || v == "true")` for the
        // lxml `resolve_entities=True` opt-in) can match.
        if combined.is_empty() {
            if matches!(
                vn.fkind(),
                "true"
                    | "false"
                    | "integer"
                    | "float"
                    | "number"
                    | "string"
                    | "string_literal"
                    | "true_constant"
                    | "false_constant"
            ) {
                if let Some(txt) = text_of(vn, code) {
                    combined.push(txt.trim_matches(['"', '\'']).to_string());
                }
            }
        }
        out.push((name, combined));
    }
    out
}
