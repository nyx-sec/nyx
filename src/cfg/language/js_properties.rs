#[cfg(not(feature = "dynamic"))]
pub(in crate::cfg) mod selected_record;
use crate::cfg::*;

///
/// Returns `true` when the assignment is provably safe and the
/// `Cap::PROTOTYPE_POLLUTION` sink label should be elided.  The three
/// CFG-layer recognised shapes are flow-insensitive AST patterns:
///
/// 1. Constant string key whose value is not one of the dangerous
///    keys (`__proto__`, `constructor`, `prototype`).  A literal-keyed
///    write cannot pollute even if the value is tainted.
/// 2. Reject pattern `if (idx === "__proto__" || idx === "constructor"
///    || idx === "prototype") <return/throw/break>` enclosing the
///    assignment.  The dangerous-key path terminates before reaching
///    the synthesised store.
/// 3. Allowlist pattern `if (idx === "name" || idx === "id") { obj[idx]
///    = v }`.  The assignment only executes when `idx` is one of a
///    small set of known-safe constants.
///
/// The null-prototype receiver suppression (`Object.create(null)`) is
/// handled flow-sensitively in the SSA taint engine via
/// `TypeKind::NullPrototypeObject`, since AST scans cannot honour
/// branch-local re-bindings or phi joins.
///
/// Conservative: any unrecognised shape returns `false` so the sink
/// label is attached and the SSA layer decides on taint reachability.
pub(in crate::cfg) fn pp_should_suppress_index_set(
    assign_ast: Node,
    subscript_node: Node,
    _arr_text: &str,
    idx_text: &str,
    code: &[u8],
) -> bool {
    // 1. Constant-key fold.
    if let Some(idx_node) = subscript_node
        .child_by_field_name("index")
        .or_else(|| subscript_node.child_by_field_name("subscript"))
        .or_else(|| {
            let mut cur = subscript_node.walk();
            subscript_node.named_children(&mut cur).nth(1)
        })
    {
        if let Some(literal) = pp_string_literal_value(idx_node, code) {
            return !pp_is_dangerous_proto_key(&literal);
        }
    }

    // 2 + 3. Dominator-style guard ancestors (reject + allowlist).
    pp_is_guarded_by_proto_check(assign_ast, idx_text, code)
}

/// Dangerous prototype-pollution key strings.  Matches the literal
/// values that JS engines treat as references into the prototype chain.
fn pp_is_dangerous_proto_key(s: &str) -> bool {
    matches!(s, "__proto__" | "constructor" | "prototype")
}

/// Extract the value of a JS/TS string literal node, stripping the
/// outer quote bytes (single, double, or backtick).  Returns `None`
/// for non-literal nodes, template literals containing interpolation,
/// or anything that doesn't resemble a single-segment string.
fn pp_string_literal_value(n: Node, code: &[u8]) -> Option<String> {
    let kind = n.fkind();
    if !matches!(kind, "string" | "string_literal" | "template_string") {
        return None;
    }
    let raw = slice_str(code, n.start_byte(), n.end_byte())?;
    if raw.len() < 2 {
        return None;
    }
    let bytes = raw.as_bytes();
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !matches!(first, b'"' | b'\'' | b'`') || first != last {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    // Reject template literals carrying `${...}` interpolation — we
    // can't fold those to a single concrete value.
    if first == b'`' && inner.contains("${") {
        return None;
    }
    Some(inner.to_string())
}

/// Walk up from the assignment node looking for two structural guard
/// shapes:
///
/// * **Reject pattern** — a *previous sibling* `if_statement` in any
///   enclosing block whose condition is `idx === DANGEROUS [|| …]` and
///   whose consequence terminates control flow (`return` / `throw` /
///   `break` / `continue`).  The dangerous-key path never reaches the
///   subsequent assignment.
/// * **Allowlist pattern** — an *ancestor* `if_statement` whose
///   condition is `idx === SAFE [|| …]` and through whose consequence
///   the descendant flows.  Only the safe-key arm reaches the
///   assignment.
///
/// Both shapes must compare against the same key variable as the
/// synthetic `__index_set__` node.  Stops at the enclosing function so
/// guards in an outer scope around a closure passed elsewhere don't
/// accidentally suppress inner assignments.
fn pp_is_guarded_by_proto_check(from: Node, idx_text: &str, code: &[u8]) -> bool {
    let mut cur = from;
    while let Some(parent) = cur.parent() {
        match parent.fkind() {
            "function_declaration"
            | "function"
            | "function_expression"
            | "arrow_function"
            | "method_definition"
            | "generator_function_declaration"
            | "program"
            | "source_file" => return false,
            "if_statement" => {
                if let Some(cond) = parent.child_by_field_name("condition") {
                    let consequence = parent.child_by_field_name("consequence");
                    if let Some(verdict) =
                        pp_classify_proto_guard(cond, consequence, cur, idx_text, code)
                    {
                        return verdict;
                    }
                }
            }
            _ => {}
        }

        // Reject pattern: scan previous siblings in the parent block
        // for `if (idx === DANGEROUS [|| …]) { return; }` shapes that
        // dominate the assignment via early-return.
        let mut sibling_cursor = parent.walk();
        for sibling in parent.named_children(&mut sibling_cursor) {
            if sibling.start_byte() >= cur.start_byte() {
                break;
            }
            if sibling.fkind() != "if_statement" {
                continue;
            }
            if pp_is_reject_pattern(sibling, idx_text, code) {
                return true;
            }
        }

        cur = parent;
    }
    false
}

/// True when `if_node` is `if (idx === DANGEROUS [|| idx === DANGEROUS]
/// …) { return; / throw …; / break; }` shaped — every disjunct
/// compares the named key variable to a dangerous prototype key, and
/// the consequence terminates control flow.
fn pp_is_reject_pattern(if_node: Node, idx_text: &str, code: &[u8]) -> bool {
    let Some(cond) = if_node.child_by_field_name("condition") else {
        return false;
    };
    let consequence = if_node.child_by_field_name("consequence");
    let clauses = pp_split_or_clauses(cond);
    if clauses.is_empty() {
        return false;
    }
    for clause in &clauses {
        let Some((var, lit)) = pp_extract_eq_compare(*clause, code) else {
            return false;
        };
        if var != idx_text || !pp_is_dangerous_proto_key(&lit) {
            return false;
        }
    }
    consequence.map(pp_block_terminates).unwrap_or(false)
}

/// Decide whether an enclosing `if` clause around an `__index_set__`
/// statement constitutes a prototype-pollution guard.
///
/// `cond` is the if's condition expression, `consequence` is the
/// optional consequence block, and `descendant` is the node on the
/// path from the if-statement down to the assignment (used to
/// distinguish "assignment lives inside the consequence" from
/// "assignment lives after the if").  `idx_text` is the textual key
/// variable used by the synthetic `__index_set__`.
///
/// Returns `Some(true)` to suppress, `Some(false)` to keep the gate
/// (e.g. an unrelated guard), and `None` when the if-statement is
/// not a recognised guard so the walker continues outward.
fn pp_classify_proto_guard(
    cond: Node,
    consequence: Option<Node>,
    descendant: Node,
    idx_text: &str,
    code: &[u8],
) -> Option<bool> {
    let cond_clauses = pp_split_or_clauses(cond);
    if cond_clauses.is_empty() {
        return None;
    }

    let mut all_against_idx = true;
    let mut all_dangerous = true;
    let mut all_safe = true;
    for clause in &cond_clauses {
        let (var, lit) = pp_extract_eq_compare(*clause, code)?;
        if var != idx_text {
            all_against_idx = false;
            break;
        }
        let dangerous = pp_is_dangerous_proto_key(&lit);
        if dangerous {
            all_safe = false;
        } else {
            all_dangerous = false;
        }
    }
    if !all_against_idx {
        return None;
    }

    let consequence_contains_descendant = consequence
        .map(|c| pp_subtree_contains(c, descendant))
        .unwrap_or(false);

    // Allowlist pattern: every clause is `idx === SAFE` and the
    // assignment lives inside the consequence (true arm).
    if all_safe && consequence_contains_descendant {
        return Some(true);
    }

    // Reject pattern: every clause is `idx === DANGEROUS` and the
    // consequence terminates control flow before reaching the
    // assignment.  Only suppress when the assignment is *outside* the
    // consequence (i.e., follows the if).
    if all_dangerous
        && !consequence_contains_descendant
        && consequence.map(pp_block_terminates).unwrap_or(false)
    {
        return Some(true);
    }

    None
}

/// True when `descendant` is identical to or transitively a child of
/// `root`.  Identity is checked via byte-range equality because
/// tree-sitter `Node` doesn't implement `Eq` directly.
fn pp_subtree_contains(root: Node, descendant: Node) -> bool {
    let dr = (descendant.start_byte(), descendant.end_byte());
    let rr = (root.start_byte(), root.end_byte());
    dr.0 >= rr.0 && dr.1 <= rr.1
}

/// True when `block` (typically an `if` consequence) terminates
/// control flow on every path: the last meaningful statement is a
/// return / throw / break / continue.  Conservative — falls back to
/// `false` for empty blocks or anything non-trivial.
fn pp_block_terminates(block: Node) -> bool {
    // Bare statement consequence (no braces): the if's consequence is
    // the terminator itself.
    if pp_is_terminator(block) {
        return true;
    }
    if !matches!(block.fkind(), "statement_block" | "block") {
        return false;
    }
    let mut cursor = block.walk();
    let last_stmt = block.named_children(&mut cursor).last();
    match last_stmt {
        Some(s) => pp_is_terminator(s),
        None => false,
    }
}

/// True when `n` is a control-flow-ending statement: return / throw /
/// break / continue.
fn pp_is_terminator(n: Node) -> bool {
    matches!(
        n.fkind(),
        "return_statement" | "throw_statement" | "break_statement" | "continue_statement"
    )
}

/// Split an expression by top-level `||` operators.  Returns the
/// individual disjunct sub-expressions.  Single (non-OR) expressions
/// yield a one-element vector.  Walks `binary_expression` nodes whose
/// `operator` field is `||` and recurses into both sides.
fn pp_split_or_clauses<'a>(expr: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    pp_collect_or_clauses(expr, &mut out);
    out
}

fn pp_collect_or_clauses<'a>(expr: Node<'a>, out: &mut Vec<Node<'a>>) {
    let stripped = pp_unwrap_paren(expr);
    if matches!(stripped.fkind(), "binary_expression") {
        let op = stripped
            .child_by_field_name("operator")
            .map(|o| o.fkind())
            .unwrap_or("");
        if op == "||" {
            if let Some(l) = stripped.child_by_field_name("left") {
                pp_collect_or_clauses(l, out);
            }
            if let Some(r) = stripped.child_by_field_name("right") {
                pp_collect_or_clauses(r, out);
            }
            return;
        }
    }
    out.push(stripped);
}

fn pp_unwrap_paren(n: Node) -> Node {
    let mut cur = n;
    while matches!(cur.fkind(), "parenthesized_expression") {
        match cur.named_child(0) {
            Some(inner) => cur = inner,
            None => break,
        }
    }
    cur
}

/// Extract `(var_text, literal_value)` from an equality comparison
/// `var === "literal"` / `var == "literal"` (and reversed forms).
/// Returns `None` for any other shape.
fn pp_extract_eq_compare(expr: Node, code: &[u8]) -> Option<(String, String)> {
    let stripped = pp_unwrap_paren(expr);
    if !matches!(stripped.fkind(), "binary_expression") {
        return None;
    }
    let op = stripped
        .child_by_field_name("operator")
        .map(|o| o.fkind())
        .unwrap_or("");
    if !matches!(op, "===" | "==") {
        return None;
    }
    let left = stripped.child_by_field_name("left")?;
    let right = stripped.child_by_field_name("right")?;
    let left = pp_unwrap_paren(left);
    let right = pp_unwrap_paren(right);
    if let (Some(lv), Some(rs)) = (text_of(left, code), pp_string_literal_value(right, code)) {
        if matches!(left.fkind(), "identifier" | "shorthand_property_identifier") {
            return Some((lv, rs));
        }
    }
    if let (Some(rv), Some(ls)) = (text_of(right, code), pp_string_literal_value(left, code)) {
        if matches!(
            right.fkind(),
            "identifier" | "shorthand_property_identifier"
        ) {
            return Some((rv, ls));
        }
    }
    None
}

/// `is_koa_json_body_assignment` for a statement node that is, or wraps, the
/// assignment.  Only reached after a Sink label was found, so the lookups
/// stay off the common path.
pub(in crate::cfg) fn is_koa_json_body_node(
    ast: Node,
    lang: &str,
    code: &[u8],
    label: &DataLabel,
) -> bool {
    if !matches!(lang, "javascript" | "typescript" | "tsx")
        || !matches!(label, DataLabel::Sink(c) if *c == Cap::HTML_ESCAPE)
    {
        return false;
    }
    let assign = if matches!(lookup_node(lang, ast), Kind::Assignment) {
        Some(ast)
    } else {
        let mut cursor = ast.walk();
        ast.children(&mut cursor)
            .find(|c| matches!(lookup_node(lang, c), Kind::Assignment))
    };
    assign
        .and_then(|a| a.child_by_field_name("left").map(|l| (a, l)))
        .is_some_and(|(a, l)| is_koa_json_body_assignment(a, l, lang, code, label))
}

/// Koa serialises an object or array `ctx.body` as JSON with
/// `Content-Type: application/json`, so assigning a literal of that shape is
/// not a direct XSS sink.  A string, template, identifier or call value keeps
/// the sink because Koa may send it as `text/html`.
pub(in crate::cfg) fn is_koa_json_body_assignment(
    assign: Node,
    lhs: Node,
    lang: &str,
    code: &[u8],
    label: &DataLabel,
) -> bool {
    if !matches!(lang, "javascript" | "typescript" | "tsx")
        || !matches!(label, DataLabel::Sink(c) if *c == Cap::HTML_ESCAPE)
        || lhs.fkind() != "member_expression"
    {
        return false;
    }
    let Some(rhs) = assign.child_by_field_name("right") else {
        return false;
    };
    if !is_json_container_literal(rhs) {
        return false;
    }
    // With an HTML content type set in the same function, the body is
    // rendered as markup (an object with a custom `toString` included), so
    // the sink stays.
    member_expr_text(lhs, code).is_some_and(|t| {
        t.eq_ignore_ascii_case("ctx.body") || t.eq_ignore_ascii_case("ctx.response.body")
    }) && !scope_sets_html_content_type(assign, code)
}

fn is_json_container_literal(node: Node) -> bool {
    matches!(unwrap_parens(node).fkind(), "object" | "array")
}

/// A conventional Express handler may write its HTML body directly with
/// ServerResponse.end after setting the same response's content type.
pub(in crate::cfg) fn express_end_sends_html(call: Node, code: &[u8]) -> bool {
    let Some(statement) = call
        .parent()
        .filter(|node| matches!(node.fkind(), "expression_statement" | "return_statement"))
    else {
        return false;
    };
    let Some(body) = statement
        .parent()
        .filter(|node| node.fkind() == "statement_block")
    else {
        return false;
    };
    let Some(handler) = body
        .parent()
        .filter(|node| node.child_by_field_name("body") == Some(body))
    else {
        return false;
    };
    let Some(params) = handler.child_by_field_name("parameters") else {
        return false;
    };
    let mut cursor = params.walk();
    let mut params = params
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    for expected in ["req", "res"] {
        let Some(param) = params.next() else {
            return false;
        };
        let binding = param
            .child_by_field_name("pattern")
            .or_else(|| param.child_by_field_name("name"))
            .unwrap_or(param);
        if binding.fkind() != "identifier" || binding.utf8_text(code).ok() != Some(expected) {
            return false;
        }
    }
    let set_type = std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .find(|node| !node.is_extra())
    .filter(|node| node.fkind() == "expression_statement")
    .and_then(|node| node.named_child(0))
    .filter(|node| node.fkind() == "call_expression");
    let Some(set_type) = set_type else {
        return false;
    };
    let setter = set_type
        .child_by_field_name("function")
        .and_then(|node| member_expr_text(node, code));
    let args = extract_arg_string_literals(set_type, code);
    match (setter.as_deref(), args.as_slice()) {
        (Some("res.set" | "res.header" | "res.setHeader"), [Some(header), Some(value)])
            if header.eq_ignore_ascii_case("content-type") =>
        {
            value
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
        }
        (Some("res.type"), [Some(value)]) => matches!(value.as_str(), "html" | "text/html"),
        _ => false,
    }
}

/// Fastify serializes literal objects and arrays as JSON by default.
/// Retain the HTML label if the handler changes the response representation.
pub(in crate::cfg) fn fastify_send_uses_default_json(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let payload = args
        .named_children(&mut cursor)
        .find(|arg| arg.fkind() != "comment");
    if !payload.is_some_and(is_json_container_literal) || scope_sets_html_content_type(call, code) {
        return false;
    }

    let mut nodes = vec![helpers::js_response_scope(call)];
    while let Some(node) = nodes.pop() {
        if let Some(callee) = node.child_by_field_name("function")
            && let Some(name) = call_fn_callee_text(callee, "javascript", code)
            && matches!(
                name.as_str(),
                "reply.type"
                    | "reply.header"
                    | "reply.headers"
                    | "reply.serializer"
                    | "reply.raw.setHeader"
                    | "reply.raw.writeHead"
            )
        {
            return false;
        }
        let mut cursor = node.walk();
        nodes.extend(node.named_children(&mut cursor));
    }
    true
}

/// `location` properties that name the page's own origin.
pub(in crate::cfg) const LOCATION_ORIGIN_PARTS: &[&str] =
    &["origin", "host", "hostname", "port", "protocol"];

/// True for `location.origin + location.pathname`.  The origin carries the
/// scheme and the full host, and a pathname always starts with `/`, so the
/// host of the resulting URL is fixed and the value cannot navigate off site.
pub(in crate::cfg) fn is_location_origin_plus_pathname(n: Node, code: &[u8]) -> bool {
    let is_location_part = |node: Node, part: &str| {
        let node = unwrap_parens(node);
        node.fkind() == "member_expression"
            && node
                .child_by_field_name("property")
                .and_then(|p| text_of(p, code))
                .as_deref()
                == Some(part)
            && node.child_by_field_name("object").is_some_and(|o| {
                matches!(
                    member_expr_text(o, code).as_deref(),
                    Some("location" | "window.location" | "document.location" | "self.location")
                )
            })
    };
    let op_is_plus = n
        .child_by_field_name("operator")
        .and_then(|o| text_of(o, code))
        .as_deref()
        == Some("+");
    op_is_plus
        && n.child_by_field_name("left")
            .is_some_and(|l| is_location_part(l, "origin"))
        && n.child_by_field_name("right")
            .is_some_and(|r| is_location_part(r, "pathname"))
}

/// JS/TS: the gated sink `push_node` rebinds a call node to when its outermost
/// call is unclassified and a call further up the receiver chain is a gated
/// sink (`QueryBuilder.where` under `.getMany()`, `http.get` under `.on(..)`).
/// `None` when the outermost call is not rebound, so [`pre_emit_arg_source_nodes`]
/// and `push_node` agree on which call's arguments the node carries.
pub(in crate::cfg) fn js_rebound_chain_sink_call<'a>(
    outer: Node<'a>,
    lang: &str,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Option<Node<'a>> {
    if !matches!(lang, "javascript" | "typescript" | "tsx") {
        return None;
    }
    let (inner, inner_text) = find_chained_gated_sink_call(outer, lang, code)?;
    if inner.id() == outer.id() || !literals::chain_level_is_gated(lang, &inner_text, inner, code) {
        return None;
    }
    let outer_text = outer
        .child_by_field_name("function")
        .and_then(|f| call_fn_callee_text(f, lang, code))?;
    let outer_text: String = outer_text.chars().filter(|c| !c.is_whitespace()).collect();
    classify_all(lang, &outer_text, extra)
        .is_empty()
        .then_some(inner)
}

/// Own data fields of module-local records that cannot be reached through
/// another binding. Each accepted access is a direct reference inside a body.
pub(in crate::cfg) fn isolated_module_record_fields(
    root: Node,
    code: &[u8],
    lang: &str,
) -> HashMap<String, Vec<String>> {
    if root.has_error()
        || !root
            .named_children(&mut root.walk())
            .any(|node| matches!(node.fkind(), "import_statement" | "export_statement"))
    {
        return HashMap::new();
    }
    let mut candidates = HashMap::new();
    for declaration in root.named_children(&mut root.walk()) {
        if declaration.fkind() != "lexical_declaration"
            || declaration
                .child_by_field_name("kind")
                .map(|kind| kind.fkind())
                != Some("const")
        {
            continue;
        }
        for declarator in declaration.named_children(&mut declaration.walk()) {
            let Some(binding) = declarator
                .child_by_field_name("name")
                .filter(|name| name.fkind() == "identifier")
            else {
                continue;
            };
            let Some(record) = declarator
                .child_by_field_name("value")
                .filter(|value| value.fkind() == "object")
            else {
                continue;
            };
            let Some(name) = text_of(binding, code) else {
                continue;
            };
            let fields: Option<HashSet<&str>> = record
                .named_children(&mut record.walk())
                .filter(|child| !child.is_extra())
                .map(|pair| {
                    let key = pair.child_by_field_name("key")?;
                    let value = pair.child_by_field_name("value")?;
                    let name = key.utf8_text(code).ok()?;
                    (pair.fkind() == "pair"
                        && key.fkind() == "property_identifier"
                        && !pp_is_dangerous_proto_key(name)
                        && matches!(
                            value.fkind(),
                            "string" | "number" | "true" | "false" | "null"
                        ))
                    .then_some(name)
                })
                .collect();
            if let Some(fields) = fields.filter(|fields| !fields.is_empty()) {
                candidates.insert(name, (binding.id(), fields));
            }
        }
    }
    // Escaped identifiers can refer to the candidates under different spellings.
    if candidates.is_empty() || code.windows(2).any(|pair| pair == b"\\u") {
        return HashMap::new();
    }
    let mut pending = vec![(root, false)];
    while let Some((node, in_body)) = pending.pop() {
        if node.fkind() == "with_statement" {
            return HashMap::new();
        }
        if matches!(
            node.fkind(),
            "identifier"
                | "type_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) && let Ok(name) = node.utf8_text(code)
        {
            if name == "eval" {
                return HashMap::new();
            }
            if let Some((decl, fields)) = candidates.get(name)
                && *decl != node.id()
            {
                let direct_field = in_body
                    && node.parent().is_some_and(|member| {
                        member.fkind() == "member_expression"
                            && member.child_by_field_name("object") == Some(node)
                            && member.child_by_field_name("optional_chain").is_none()
                            && member
                                .child_by_field_name("property")
                                .and_then(|key| key.utf8_text(code).ok())
                                .is_some_and(|field| fields.contains(field))
                            && supported_record_field_use(member)
                    });
                if !direct_field {
                    candidates.remove(name);
                }
            }
        }
        if candidates.is_empty() {
            break;
        }
        let in_body = in_body || lookup_node(lang, node) == Kind::Function;
        pending.extend(
            node.named_children(&mut node.walk())
                .map(|child| (child, in_body)),
        );
    }

    candidates
        .into_iter()
        .map(|(name, (_, fields))| {
            let mut paths: Vec<_> = fields
                .iter()
                .map(|field| format!("{name}.{field}"))
                .collect();
            paths.sort_unstable();
            (name, paths)
        })
        .collect()
}

/// Only consume fields as strings or assign to them directly. Passing a field
/// value to another binding or unknown operation can expose mutable objects.
fn supported_record_field_use(mut expression: Node) -> bool {
    while let Some(parent) = expression.parent() {
        match parent.fkind() {
            "parenthesized_expression" => expression = parent,
            "assignment_expression" => {
                return parent.child_by_field_name("left") == Some(expression)
                    && parent
                        .parent()
                        .is_some_and(|stmt| stmt.fkind() == "expression_statement");
            }
            "binary_expression" => {
                return parent
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.fkind() == "+");
            }
            "template_substitution" => {
                return parent
                    .parent()
                    .and_then(|template| template.parent())
                    .is_some_and(|owner| {
                        !matches!(owner.fkind(), "call_expression" | "tagged_template")
                    });
            }
            _ => return false,
        }
    }
    false
}
