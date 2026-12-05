use crate::cfg::*;

/// True when `ast` is (or wraps) an assignment whose target is reached
/// through a pointer or a container element: `*out = v`, `arr[i] = v`,
/// `$a[] = v`, `m[k] = v`.  The defined name is then the pointer or the
/// container, not a fresh local holding the value.
pub(in crate::cfg) fn assignment_target_is_indirect(ast: Node, lang: &str) -> bool {
    let assign = if lookup_node(lang, ast) == Kind::Assignment {
        Some(ast)
    } else if matches!(lookup_node(lang, ast), Kind::CallWrapper) {
        let mut cursor = ast.walk();
        ast.named_children(&mut cursor)
            .find(|c| lookup_node(lang, c) == Kind::Assignment)
    } else {
        None
    };
    // C / C++ chained store `regs = cfg->priv = xmalloc(n)`: the value also
    // lands in the inner target, which the outer name does not own.
    if matches!(lang, "c" | "cpp") {
        let mut cur = assign;
        while let Some(a) = cur
            && let Some(inner) = a
                .child_by_field_name("right")
                .map(unwrap_parens)
                .filter(|r| lookup_node(lang, r) == Kind::Assignment)
        {
            if let Some(l) = inner.child_by_field_name("left").map(unwrap_parens)
                && matches!(
                    l.fkind(),
                    "field_expression" | "pointer_expression" | "subscript_expression"
                )
            {
                return true;
            }
            cur = Some(inner);
        }
    }
    let Some(lhs) = assign.and_then(|a| a.child_by_field_name("left")) else {
        return false;
    };
    let mut lhs = unwrap_parens(lhs);
    // Go: `left` is an expression_list; only a single target qualifies.
    if lhs.fkind() == "expression_list" {
        let mut cursor = lhs.walk();
        let named: Vec<Node> = lhs.named_children(&mut cursor).collect();
        if named.len() != 1 {
            return false;
        }
        lhs = named[0];
    }
    match lhs.fkind() {
        "pointer_expression" | "unary_expression" => lhs
            .child_by_field_name("operator")
            .is_some_and(|op| op.fkind() == "*"),
        "subscript_expression"
        | "subscript"
        | "index_expression"
        | "array_access"
        | "element_reference" => true,
        // `f(..)->field = v`, `get().field = v`: the object is a call result,
        // so the field lives in storage the call hands out, not in a local.
        "field_expression"
        | "member_expression"
        | "field_access"
        | "selector_expression"
        | "member_access_expression"
        | "attribute" => member_base_is_call(lhs, lang),
        _ => false,
    }
}

/// True when the object a member expression reads from, looking through
/// nested member accesses and parentheses, is a call.
fn member_base_is_call(member: Node, lang: &str) -> bool {
    let mut cur = member;
    for _ in 0..8 {
        let Some(base) = cur
            .child_by_field_name("argument")
            .or_else(|| cur.child_by_field_name("object"))
            .or_else(|| cur.child_by_field_name("operand"))
        else {
            return false;
        };
        let base = unwrap_parens(base);
        if matches!(
            lookup_node(lang, base),
            Kind::CallFn | Kind::CallMethod | Kind::CallMacro
        ) {
            return true;
        }
        cur = base;
    }
    false
}

/// Names a C / C++ / Go / Java function declares itself: parameters
/// (including receivers and named results) and local declarations in any
/// nested scope.  Over-approximate on purpose: a name counted as local here
/// keeps its resource tracking.
fn collect_local_decl_names(n: Node, lang: &str, code: &[u8], out: &mut PendingStores) {
    if out.is_resolved() {
        return;
    }
    fn push_text(n: Node, code: &[u8], out: &mut PendingStores) {
        if let Some(t) = node_str(n, code) {
            out.declare(t);
        }
    }
    fn push_identifiers(n: Node, code: &[u8], out: &mut PendingStores) {
        if n.fkind() == "identifier" {
            push_text(n, code, out);
            return;
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            if c.fkind() == "identifier" {
                push_text(c, code, out);
            }
        }
    }
    fn c_declarator_names(mut d: Node, code: &[u8], out: &mut PendingStores) {
        for _ in 0..16 {
            match d.fkind() {
                "identifier" | "field_identifier" => {
                    push_text(d, code, out);
                    return;
                }
                "structured_binding_declarator" => {
                    push_identifiers(d, code, out);
                    return;
                }
                "init_declarator"
                | "pointer_declarator"
                | "array_declarator"
                | "reference_declarator"
                | "attributed_declarator"
                | "function_declarator"
                | "parenthesized_declarator" => {
                    let next = d.child_by_field_name("declarator").or_else(|| {
                        let mut cursor = d.walk();
                        d.named_children(&mut cursor).next()
                    });
                    match next {
                        Some(x) => d = x,
                        None => return,
                    }
                }
                _ => return,
            }
        }
    }

    match (lang, n.fkind()) {
        (
            "c" | "cpp",
            "declaration"
            | "parameter_declaration"
            | "optional_parameter_declaration"
            | "variadic_parameter_declaration"
            | "for_range_loop",
        ) => {
            // A function-scope `static` outlives every call, like a global.
            let mut cursor = n.walk();
            let is_static = n.children(&mut cursor).any(|c| {
                c.fkind() == "storage_class_specifier"
                    && node_str(c, code).is_some_and(|t| t == "static")
            });
            if !is_static {
                let mut cursor = n.walk();
                for d in n.children_by_field_name("declarator", &mut cursor) {
                    c_declarator_names(d, code, out);
                }
            }
        }
        ("go", "short_var_declaration" | "range_clause" | "receive_statement") => {
            if let Some(left) = n.child_by_field_name("left") {
                push_identifiers(left, code, out);
            }
        }
        ("go", "type_switch_statement") => {
            if let Some(alias) = n.child_by_field_name("alias") {
                push_identifiers(alias, code, out);
            }
        }
        (
            "go",
            "var_spec" | "const_spec" | "parameter_declaration" | "variadic_parameter_declaration",
        ) => {
            let mut cursor = n.walk();
            for name in n.children_by_field_name("name", &mut cursor) {
                push_text(name, code, out);
            }
        }
        (
            "java",
            "variable_declarator"
            | "formal_parameter"
            | "catch_formal_parameter"
            | "enhanced_for_statement"
            | "resource",
        ) => {
            if let Some(name) = n.child_by_field_name("name") {
                push_text(name, code, out);
            }
        }
        ("java", "inferred_parameters") => push_identifiers(n, code, out),
        ("java", "lambda_expression") => {
            if let Some(p) = n.child_by_field_name("parameters")
                && p.fkind() == "identifier"
            {
                push_text(p, code, out);
            }
        }
        _ => {}
    }
    let mut cursor = n.walk();
    for c in n.children(&mut cursor) {
        collect_local_decl_names(c, lang, code, out);
    }
}

/// Candidate store targets of a body that no declaration has accounted for
/// yet.  Declarations remove their name; whatever remains is non-local.
struct PendingStores {
    names: HashSet<String>,
}

impl PendingStores {
    fn declare(&mut self, name: &str) {
        self.names.remove(name);
    }

    fn is_resolved(&self) -> bool {
        self.names.is_empty()
    }
}

pub(in crate::cfg) fn is_js_ts_lang(lang: &str) -> bool {
    matches!(lang, "javascript" | "typescript" | "tsx")
}

/// Collect the names a JS/TS scope binds itself into `out` (see
/// [`BodyMeta::declared_names`]).  `root` is the function node (`is_fn`) or
/// the program root; nested function and class bodies are not entered.
pub(in crate::cfg) fn collect_js_declared_names(
    root: Node,
    code: &[u8],
    is_fn: bool,
    out: &mut Vec<String>,
) {
    fn pattern_names(n: Node, code: &[u8], out: &mut Vec<String>) {
        match n.fkind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                if let Some(t) = node_str(n, code) {
                    out.push(t.to_string());
                }
            }
            "pair_pattern" => {
                if let Some(v) = n.child_by_field_name("value") {
                    pattern_names(v, code, out);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(l) = n.child_by_field_name("left") {
                    pattern_names(l, code, out);
                }
            }
            "object_pattern" | "array_pattern" | "rest_pattern" => {
                let mut cursor = n.walk();
                for c in n.named_children(&mut cursor) {
                    pattern_names(c, code, out);
                }
            }
            _ => {}
        }
    }
    fn walk(n: Node, code: &[u8], out: &mut Vec<String>) {
        match n.fkind() {
            "variable_declarator" => {
                if let Some(name) = n.child_by_field_name("name") {
                    pattern_names(name, code, out);
                }
            }
            "catch_clause" => {
                if let Some(p) = n.child_by_field_name("parameter") {
                    pattern_names(p, code, out);
                }
            }
            "for_in_statement" => {
                // Only a declaring loop (`for (const x of ..)`) binds `x`.
                if n.child_by_field_name("kind").is_some()
                    && let Some(l) = n.child_by_field_name("left")
                {
                    pattern_names(l, code, out);
                }
            }
            "function_declaration" | "generator_function_declaration" | "class_declaration" => {
                if let Some(name) = n.child_by_field_name("name") {
                    pattern_names(name, code, out);
                }
                return;
            }
            "function_expression"
            | "function"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
            | "class"
            | "class_expression" => return,
            _ => {}
        }
        let mut cursor = n.walk();
        for c in n.children(&mut cursor) {
            walk(c, code, out);
        }
    }
    if is_fn {
        let mut cursor = root.walk();
        for c in root.children(&mut cursor) {
            walk(c, code, out);
        }
    } else {
        walk(root, code, out);
    }
}

/// Flag nodes of a C / C++ / Go / Java body that assign a name the function
/// never declares (a global, package variable or unqualified field).  See
/// [`NodeInfo::escaping_store`].
pub(in crate::cfg) fn mark_nonlocal_defines(
    g: &mut Cfg,
    func: Node,
    lang: &str,
    code: &[u8],
    params: &[String],
) {
    if matches!(lang, "javascript" | "typescript" | "tsx") {
        mark_param_rooted_member_stores(g, params);
        return;
    }
    if !matches!(lang, "c" | "cpp" | "go" | "java") {
        return;
    }
    let is_candidate = |def: &str| {
        !def.is_empty()
            && !def.starts_with("__")
            && def != "_"
            && def.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    // Only names some node actually stores to need a verdict, so the
    // declaration walk can stop as soon as every one of them is declared.
    let mut pending = PendingStores {
        names: HashSet::new(),
    };
    for idx in g.node_indices() {
        if let Some(def) = g[idx].taint.defines.as_deref()
            && is_candidate(def)
            && !params.iter().any(|p| p == def)
            && !pending.names.contains(def)
        {
            pending.names.insert(def.to_string());
        }
    }
    if pending.is_resolved() {
        return;
    }
    collect_local_decl_names(func, lang, code, &mut pending);
    if pending.is_resolved() {
        return;
    }
    for idx in g.node_indices().collect::<Vec<_>>() {
        let info = &mut g[idx];
        let Some(def) = info.taint.defines.as_deref() else {
            continue;
        };
        if pending.names.contains(def) {
            info.escaping_store = true;
        }
    }
}

/// JS / TS: flag `param.field = v` / `param.a.b = v` stores.  The object
/// belongs to the caller, so a handle stored on it is handed off (Koa
/// `ctx.body = fs.createReadStream(p)`).  `this.field` is not flagged: a
/// class-field acquire is the leak the state checks exist to report.
fn mark_param_rooted_member_stores(g: &mut Cfg, params: &[String]) {
    if params.is_empty() {
        return;
    }
    for idx in g.node_indices().collect::<Vec<_>>() {
        let info = &mut g[idx];
        let Some(def) = info.taint.defines.as_deref() else {
            continue;
        };
        let Some((root, _)) = def.split_once('.') else {
            continue;
        };
        if root != "this" && params.iter().any(|p| p == root) {
            info.escaping_store = true;
        }
    }
}

/// Root identifier of a Go operand: `p`, `p.f`, `p[i]`, `(p)`.
fn go_root_ident<'a>(mut n: Node<'a>, code: &[u8]) -> Option<String> {
    loop {
        match n.fkind() {
            "identifier" => return text_of(n, code),
            "selector_expression" | "index_expression" | "parenthesized_expression" => {
                n = n
                    .child_by_field_name("operand")
                    .or_else(|| n.named_child(0))?;
            }
            _ => return None,
        }
    }
}

/// Node kind ids the alias walk dispatches on, resolved once per walk:
/// comparing `kind_id()` avoids the C-string conversion `kind()` does on
/// every node.
struct GoAliasKinds {
    func_literal: u16,
    unary_expression: u16,
    assignment_statement: u16,
}

fn collect_go_aliased_names(n: Node, in_closure: bool, code: &[u8], out: &mut HashSet<String>) {
    let lang = n.language();
    let kinds = GoAliasKinds {
        func_literal: lang.id_for_node_kind("func_literal", true),
        unary_expression: lang.id_for_node_kind("unary_expression", true),
        assignment_statement: lang.id_for_node_kind("assignment_statement", true),
    };
    collect_go_aliased_names_with(n, in_closure, code, &kinds, out);
}

fn collect_go_aliased_names_with(
    n: Node,
    in_closure: bool,
    code: &[u8],
    kinds: &GoAliasKinds,
    out: &mut HashSet<String>,
) {
    let mut in_closure = in_closure;
    let kind = n.kind_id();
    if kind == kinds.func_literal {
        in_closure = true;
    } else if kind == kinds.unary_expression {
        if n.child_by_field_name("operator")
            .is_some_and(|o| o.fkind() == "&")
            && let Some(operand) = n.child_by_field_name("operand")
            && let Some(name) = go_root_ident(operand, code)
        {
            out.insert(name);
        }
    } else if kind == kinds.assignment_statement
        && in_closure
        && let Some(left) = n.child_by_field_name("left")
    {
        let mut cursor = left.walk();
        for target in left.named_children(&mut cursor) {
            if let Some(name) = go_root_ident(target, code) {
                out.insert(name);
            }
        }
    }
    let mut cursor = n.walk();
    for c in n.children(&mut cursor) {
        collect_go_aliased_names_with(c, in_closure, code, kinds, out);
    }
}

/// Flag Go nodes that define a variable whose address is taken or that a
/// nested function literal assigns.  See [`NodeInfo::aliased_def`].
/// Byte pre-filter for [`mark_aliased_defines`]: whether `body` may take the
/// address of a variable (`&p`, `&p.f`, `&p[i]`).  A unary `&` follows an
/// operator, an opening bracket, a separator or the start of the text, and
/// is followed by a name.  `&&`, `&=`, `&^`, a binary `a & b` and the
/// composite literal `&T{..}` (no variable) do not count.  A superset of what
/// the walk collects is fine; missing one is not.
pub(in crate::cfg) fn go_body_takes_address_of_name(body: &[u8]) -> bool {
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    while let Some(off) = body[i..].iter().position(|&b| b == b'&') {
        let at = i + off;
        i = at + 1;
        let next = body.get(at + 1).copied().unwrap_or(b' ');
        if !(next.is_ascii_alphabetic() || next == b'_' || next == b'(') {
            continue;
        }
        let before = body[..at].trim_ascii_end();
        let prev = before.last().copied().unwrap_or(b'(');
        if prev == b'&' || matches!(prev, b')' | b']' | b'}' | b'"' | b'\'' | b'`') {
            continue;
        }
        if is_ident(prev) {
            // `a &b` is a binary and, but after a keyword (`return &x`,
            // `range &xs`) the `&` is unary.
            let word_start = before
                .iter()
                .rposition(|&b| !is_ident(b))
                .map_or(0, |p| p + 1);
            if !matches!(
                &before[word_start..],
                b"return" | b"range" | b"case" | b"go" | b"defer" | b"else"
            ) {
                continue;
            }
        }
        // Skip the operand path; a `{` right after it is a composite literal.
        let mut j = at + 1;
        while j < body.len() && (is_ident(body[j]) || body[j] == b'.') {
            j += 1;
        }
        if body.get(j) == Some(&b'{') {
            continue;
        }
        return true;
    }
    false
}

pub(in crate::cfg) fn mark_aliased_defines(g: &mut Cfg, func: Node, lang: &str, code: &[u8]) {
    if lang != "go" {
        return;
    }
    // Both shapes leave a byte witness, so most functions skip the walk.
    let body = &code[func.start_byte()..func.end_byte().min(code.len())];
    let has_closure = body
        .windows(5)
        .skip(1)
        .any(|w| w == b"func(" || w == b"func ");
    if !has_closure && !go_body_takes_address_of_name(body) {
        return;
    }
    let mut names = HashSet::new();
    collect_go_aliased_names(func, false, code, &mut names);
    if names.is_empty() {
        return;
    }
    for idx in g.node_indices().collect::<Vec<_>>() {
        let info = &mut g[idx];
        if info
            .taint
            .defines
            .as_deref()
            .is_some_and(|d| names.contains(d))
        {
            info.aliased_def = true;
        }
    }
}
