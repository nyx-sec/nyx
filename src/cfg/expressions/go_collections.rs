use crate::cfg::expressions::assignments::assignment_rhs;
use crate::cfg::language::go::first_go_expr;
use crate::cfg::*;

/// Find the RHS value node of an assignment-like AST node (variable declarator,
/// lexical declaration, assignment expression). Used by helpers that need to
/// inspect what an identifier is being initialized to.
/// Key text of `container[key]` when `ast` is a plain assignment or
/// declaration whose entire right-hand side is that subscript read (see
/// [`NodeInfo::index_read_key`]).  The kind check comes first so ordinary
/// nodes pay one string match.
pub(in crate::cfg) fn plain_index_read_key(ast: Node, code: &[u8]) -> Option<Box<str>> {
    if matches!(
        ast.fkind(),
        "short_var_declaration" | "assignment_statement"
    ) {
        // A comma-ok lookup also binds a predicate about the key. Keep its
        // operands available to the membership and allowlist analysis.
        let left = ast.child_by_field_name("left")?;
        if left.named_child_count() != 1 || left.named_child(0)?.fkind() != "identifier" {
            return None;
        }
        let rhs = ast.child_by_field_name("right")?;
        let expr = rhs.named_child(0)?;
        if rhs.named_child_count() != 1 || expr.fkind() != "index_expression" {
            return None;
        }
        let key = expr.child_by_field_name("index")?;
        if key.fkind() != "identifier" {
            return None;
        }
        let (base, key) = subscript_components(expr, code)?;
        return (base != key).then(|| key.into_boxed_str());
    }
    let assign = match ast.fkind() {
        "variable_declarator"
        | "assignment_expression"
        | "assignment"
        | "lexical_declaration"
        | "variable_declaration" => ast,
        "expression_statement" => ast
            .named_child(0)
            .filter(|c| matches!(c.fkind(), "assignment_expression" | "assignment"))?,
        _ => return None,
    };
    let mut rhs = assignment_rhs(assign)?;
    while matches!(
        rhs.fkind(),
        "parenthesized_expression" | "non_null_expression" | "as_expression"
    ) {
        rhs = rhs.named_child(0)?;
    }
    let (arr, key) = subscript_components(rhs, code)?;
    (arr != key).then(|| key.into_boxed_str())
}

/// Keys stored into named maps by a Go statement (see
/// [`NodeInfo::map_stores`]).
pub(in crate::cfg) fn go_map_stores(ast: Node, code: &[u8]) -> Vec<MapStore> {
    let mut out = Vec::new();
    let mut push_index = |n: Node| {
        if n.fkind() == "index_expression"
            && let (Some(op), Some(ix)) = (
                n.child_by_field_name("operand"),
                n.child_by_field_name("index"),
            )
            && op.fkind() == "identifier"
            && let Some(base) = text_of(op, code)
        {
            let mut key_idents = Vec::new();
            collect_idents(ix, code, &mut key_idents);
            out.push(MapStore { base, key_idents });
        }
    };
    match ast.fkind() {
        "assignment_statement" => {
            if let Some(left) = ast.child_by_field_name("left") {
                if left.fkind() == "expression_list" {
                    let mut c = left.walk();
                    for l in left.named_children(&mut c) {
                        push_index(l);
                    }
                } else {
                    push_index(left);
                }
            }
        }
        "inc_dec_statement" => {
            if let Some(op) = ast.named_child(0) {
                push_index(op);
            }
        }
        _ => {}
    }
    // `m := map[K]V{k: v}` / `m = map[K]V{k: v}` / `var m = map[K]V{k: v}`.
    let (names, values) = match ast.fkind() {
        "short_var_declaration" | "assignment_statement" => (
            ast.child_by_field_name("left"),
            ast.child_by_field_name("right"),
        ),
        "var_spec" => (
            ast.child_by_field_name("name"),
            ast.child_by_field_name("value"),
        ),
        _ => (None, None),
    };
    if let (Some(names), Some(values)) = (names, values)
        && let Some(base) = {
            let first = if names.fkind() == "expression_list" {
                names.named_child(0)
            } else {
                Some(names)
            };
            first
                .filter(|n| n.fkind() == "identifier")
                .and_then(|n| text_of(n, code))
        }
    {
        let lit = if values.fkind() == "expression_list" {
            values.named_child(0)
        } else {
            Some(values)
        };
        if let Some(lit) = lit.filter(|l| l.fkind() == "composite_literal") {
            let mut stack = vec![lit];
            while let Some(n) = stack.pop() {
                if n.fkind() == "func_literal" {
                    continue;
                }
                if n.fkind() == "keyed_element"
                    && let Some(key) = n.named_child(0)
                {
                    let mut key_idents = Vec::new();
                    collect_idents(key, code, &mut key_idents);
                    if !key_idents.is_empty() {
                        out.push(MapStore {
                            base: base.clone(),
                            key_idents,
                        });
                    }
                }
                let mut c = n.walk();
                stack.extend(n.children(&mut c));
            }
        }
    }
    out
}

/// Go: how many statements of `func` (and of function literals nested in it)
/// define the plain identifier `base`.  More than one means a redefinition or
/// a shadowing declaration, so a guard on `base[0]` may name another variable
/// than the one a later read of `base[0]` does.
pub(crate) fn go_base_def_count(cfg: &Cfg, func: Option<&str>, base: &str) -> usize {
    let mut range: Option<(usize, usize)> = None;
    for n in cfg.node_weights() {
        if n.ast.enclosing_func.as_deref() == func {
            let (a, b) = n.ast.span;
            range = Some(match range {
                Some((lo, hi)) => (lo.min(a), hi.max(b)),
                None => (a, b),
            });
        }
    }
    let Some((lo, hi)) = range else {
        return 0;
    };
    cfg.node_weights()
        .filter(|n| {
            (n.ast.enclosing_func.as_deref() == func || (n.ast.span.0 >= lo && n.ast.span.1 <= hi))
                && (n.taint.defines.as_deref() == Some(base)
                    || n.taint.extra_defines.iter().any(|d| d == base))
        })
        .count()
}

/// Whether this occurrence of the Go identifier `id` cannot write the array it
/// names: an element read, `len`/`cap`, ranging over it, or (re)defining the
/// variable itself.
fn go_base_use_is_benign(id: Node, code: &[u8]) -> bool {
    let Some(p) = id.parent() else {
        return false;
    };
    let is_left = |owner: Node, child: Node| {
        owner
            .child_by_field_name("left")
            .is_some_and(|l| l.id() == child.id())
    };
    match p.fkind() {
        "index_expression" => {
            if p.child_by_field_name("operand").map(|o| o.id()) != Some(id.id()) {
                return false;
            }
            // A target list `a[0], b = ...` wraps the element in an expression_list.
            let mut anc = p;
            if let Some(list) = p.parent().filter(|l| l.fkind() == "expression_list") {
                anc = list;
            }
            match anc.parent() {
                Some(g) if g.fkind() == "assignment_statement" => !is_left(g, anc),
                Some(g) if g.fkind() == "inc_dec_statement" => false,
                // `&parts[0]` hands out a pointer to the element.
                Some(g) if g.fkind() == "unary_expression" => {
                    g.child(0).is_some_and(|op| op.fkind() != "&")
                }
                _ => true,
            }
        }
        "argument_list" => p
            .parent()
            .filter(|c| c.fkind() == "call_expression")
            .and_then(|c| c.child_by_field_name("function"))
            .filter(|f| f.fkind() == "identifier")
            .and_then(|f| text_of(f, code))
            .is_some_and(|f| matches!(f.as_str(), "len" | "cap")),
        "short_var_declaration" | "assignment_statement" => is_left(p, id),
        "expression_list" => p.parent().is_some_and(|g| {
            matches!(
                g.fkind(),
                "short_var_declaration" | "assignment_statement" | "range_clause"
            ) && is_left(g, p)
        }),
        "range_clause" => true,
        "var_spec" | "parameter_declaration" => true,
        _ => false,
    }
}

/// Set [`NodeInfo::elem_base_unstable`] on every Go node that reads a
/// constant-index element of a base the enclosing function can write through
/// another route.  Runs once per Go file and only when such reads exist; the
/// function is walked once per distinct base.
pub(in crate::cfg) fn mark_unstable_elem_bases(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let mut targets: Vec<(usize, petgraph::graph::NodeIndex)> = Vec::new();
    for (i, b) in bodies.iter().enumerate() {
        for idx in b.graph.node_indices() {
            if !b.graph[idx].elem_reads.is_empty() {
                targets.push((i, idx));
            }
        }
    }
    if targets.is_empty() {
        return;
    }
    let mut cache: HashMap<(usize, usize, String), bool> = HashMap::new();
    for (i, idx) in targets {
        let info = &bodies[i].graph[idx];
        let (lo, hi) = info.ast.span;
        let bases: Vec<String> = info
            .elem_reads
            .iter()
            .filter_map(|e| e.split_once('[').map(|(b, _)| b.to_string()))
            .collect();
        // Outermost function around the read; closures sit inside it.
        let mut func = root;
        if let Some(mut n) = root.descendant_for_byte_range(lo, hi) {
            let mut outer = None;
            loop {
                if matches!(
                    n.fkind(),
                    "function_declaration" | "method_declaration" | "func_literal"
                ) {
                    outer = Some(n);
                }
                match n.parent() {
                    Some(p) => n = p,
                    None => break,
                }
            }
            func = outer.unwrap_or(root);
        }
        let key = (func.start_byte(), func.end_byte());
        let mut unstable = false;
        for base in bases {
            let u = *cache
                .entry((key.0, key.1, base.clone()))
                .or_insert_with(|| {
                    let mut stack = vec![func];
                    while let Some(n) = stack.pop() {
                        if n.fkind() == "identifier"
                            && text_of(n, code).as_deref() == Some(base.as_str())
                            && !go_base_use_is_benign(n, code)
                        {
                            return true;
                        }
                        let mut c = n.walk();
                        stack.extend(n.children(&mut c));
                    }
                    false
                });
            unstable |= u;
        }
        if unstable {
            bodies[i].graph[idx].elem_base_unstable = true;
        }
    }
}

/// `base[idx]` spelling of a constant-index element read, when `idx` is a
/// plain decimal literal and `base` a bare identifier.
pub(in crate::cfg) fn const_index_name(base: &str, idx: &str) -> Option<String> {
    let plain_base =
        !base.is_empty() && base.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    let plain_idx = idx.len() <= 4
        && idx.bytes().all(|c| c.is_ascii_digit())
        && (idx == "0" || !idx.starts_with('0'));
    (plain_base && plain_idx).then(|| format!("{base}[{idx}]"))
}

/// Constant-index element reads in a Go expression or statement (see
/// [`NodeInfo::elem_reads`]).  Only `ident[<decimal literal>]` counts, and only
/// when the identifier is not read any other way in the same subtree, because
/// lowering swaps the base operand for the element value.  Assignment targets
/// are writes and are left out; function literals are separate bodies.
pub(in crate::cfg) fn go_const_index_reads(root: Node, code: &[u8]) -> Vec<Box<str>> {
    // Only `ident[<decimal literal>]` counts, so a `[` directly followed by a
    // digit is a sound witness; slices, maps and generics skip the walk.
    if !code
        .get(root.start_byte()..root.end_byte())
        .is_some_and(|b| b.windows(2).any(|w| w[0] == b'[' && w[1].is_ascii_digit()))
    {
        return Vec::new();
    }
    let start = if matches!(
        root.fkind(),
        "assignment_statement" | "short_var_declaration"
    ) {
        match root.child_by_field_name("right") {
            Some(r) => r,
            None => return Vec::new(),
        }
    } else {
        root
    };
    let mut elems: Vec<String> = Vec::new();
    let mut bare: Vec<String> = Vec::new();
    let mut stack = vec![start];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "func_literal" => continue,
            "identifier" => {
                if let Some(t) = text_of(n, code) {
                    bare.push(t);
                }
                continue;
            }
            "index_expression" => {
                if let (Some(op), Some(ix)) = (
                    n.child_by_field_name("operand"),
                    n.child_by_field_name("index"),
                ) && op.fkind() == "identifier"
                    && ix.fkind() == "int_literal"
                    && let (Some(b), Some(i)) = (text_of(op, code), text_of(ix, code))
                    && let Some(name) = const_index_name(&b, &i)
                {
                    elems.push(name);
                    continue;
                }
            }
            _ => {}
        }
        let mut c = n.walk();
        stack.extend(n.children(&mut c));
    }
    elems.sort();
    elems.dedup();
    elems
        .into_iter()
        .filter(|e| {
            let base = e.split_once('[').map_or(e.as_str(), |(b, _)| b);
            !bare.iter().any(|b| b == base)
        })
        .map(String::into_boxed_str)
        .collect()
}

/// The subtree [`go_const_index_reads`] should scan for a CFG node, or `None`
/// for node kinds that never carry such reads.  An `if` node reads only its
/// condition; its body is built from separate nodes.
pub(in crate::cfg) fn go_elem_read_scope<'a>(ast: Node<'a>, is_if: bool) -> Option<Node<'a>> {
    if is_if {
        return helpers::find_condition_subtree(ast, "go");
    }
    matches!(
        ast.fkind(),
        "short_var_declaration"
            | "assignment_statement"
            | "var_declaration"
            | "expression_statement"
            | "return_statement"
            | "go_statement"
            | "defer_statement"
            | "call_expression"
            | "binary_expression"
            | "unary_expression"
            | "parenthesized_expression"
    )
    .then_some(ast)
}

/// The operand of a Go `<string literal> + <operand>` right-hand side, with the
/// literal's whole text, when the operand is a bare identifier or a call.
/// The literal must hold no escape sequence so its text is its value.
pub(in crate::cfg) fn go_literal_plus_operand<'a>(
    scope: Node<'a>,
    code: &[u8],
) -> Option<(String, Node<'a>)> {
    fn unwrap<'t>(mut n: Node<'t>) -> Node<'t> {
        for _ in 0..4 {
            match n.fkind() {
                "parenthesized_expression" => match n.named_child(0) {
                    Some(c) => n = c,
                    None => return n,
                },
                "expression_list" if n.named_child_count() == 1 => match n.named_child(0) {
                    Some(c) => n = c,
                    None => return n,
                },
                _ => return n,
            }
        }
        n
    }
    if !matches!(
        scope.fkind(),
        "assignment_statement" | "short_var_declaration"
    ) {
        return None;
    }
    let rhs = unwrap(assignment_rhs(scope)?);
    if rhs.fkind() != "binary_expression" || rhs.child_by_field_name("operator")?.fkind() != "+" {
        return None;
    }
    let left = unwrap(rhs.child_by_field_name("left")?);
    if !matches!(
        left.fkind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        return None;
    }
    let text = text_of(left, code)?;
    let inner = text.get(1..text.len().checked_sub(1)?)?;
    if inner.is_empty() || inner.contains('\\') && left.fkind() == "interpreted_string_literal" {
        return None;
    }
    let operand = unwrap(rhs.child_by_field_name("right")?);
    matches!(operand.fkind(), "identifier" | "call_expression")
        .then(|| (inner.to_string(), operand))
}

/// `_, ok := m[k]` / `v, ok := m[k]` / `ok := m[k]` where `m` and `k` are
/// bare identifiers.  Type assertions (`x.(T)`), channel receives, multi-value
/// right-hand sides and literal keys return `None`.
pub(in crate::cfg) fn extract_go_membership_lookup(
    ast: Node,
    code: &[u8],
) -> Option<MembershipLookup> {
    if !matches!(
        ast.fkind(),
        "short_var_declaration" | "assignment_statement"
    ) {
        return None;
    }
    let index = first_go_expr(ast.child_by_field_name("right")?)?;
    if index.fkind() != "index_expression" {
        return None;
    }
    let base = index.child_by_field_name("operand")?;
    let key = index.child_by_field_name("index")?;
    if base.fkind() != "identifier" {
        return None;
    }
    // The key is a bare identifier or a constant-index element read
    // (`fields[parts[0]]`), which lowering gives a value named `parts[0]`.
    let key_text = if key.fkind() == "identifier" {
        text_of(key, code)?
    } else {
        let reads = go_const_index_reads(key, code);
        match (key.fkind(), reads.as_slice()) {
            ("index_expression", [one]) => one.to_string(),
            _ => return None,
        }
    };
    let left = ast.child_by_field_name("left")?;
    let mut cursor = left.walk();
    let targets: Vec<Node> = left.named_children(&mut cursor).collect();
    if targets.iter().any(|t| t.fkind() != "identifier") {
        return None;
    }
    let named = |n: Node| text_of(n, code).filter(|t| t != "_");
    let (result_var, value_var) = match targets.as_slice() {
        [value, ok] => (named(*ok)?, named(*value)),
        [ok] => (named(*ok)?, None),
        _ => return None,
    };
    Some(MembershipLookup {
        result_var,
        base: text_of(base, code)?,
        key: key_text,
        value_var,
        filled_elsewhere: false,
    })
}

/// Set [`MembershipLookup::filled_elsewhere`] on every lookup of a map its own
/// body does not define when a different body stores a non-literal key into a
/// map of that name that body does not define either.  Runs once per Go file
/// and only when both a lookup and such a store exist.
pub(in crate::cfg) fn mark_shared_map_lookups(bodies: &mut [BodyCfg]) {
    let defines = |b: &BodyCfg, name: &str| {
        b.graph.node_weights().any(|n| {
            n.taint.defines.as_deref() == Some(name)
                || n.taint.extra_defines.iter().any(|d| d == name)
        })
    };
    // (body index, map name) for every store with a non-literal key into a
    // map the storing body does not define.
    let mut stores: Vec<(usize, String)> = Vec::new();
    for (i, b) in bodies.iter().enumerate() {
        for n in b.graph.node_weights() {
            for ms in &n.map_stores {
                if !ms.key_idents.is_empty()
                    && !defines(b, &ms.base)
                    && !stores.iter().any(|(j, m)| *j == i && *m == ms.base)
                {
                    stores.push((i, ms.base.clone()));
                }
            }
        }
    }
    if stores.is_empty() {
        return;
    }
    let mut marks: Vec<(usize, petgraph::graph::NodeIndex)> = Vec::new();
    for (i, b) in bodies.iter().enumerate() {
        for idx in b.graph.node_indices() {
            let Some(l) = b.graph[idx].membership_lookup.as_ref() else {
                continue;
            };
            if stores.iter().any(|(j, m)| *j != i && *m == l.base) && !defines(b, &l.base) {
                marks.push((i, idx));
            }
        }
    }
    for (i, idx) in marks {
        if let Some(l) = bodies[i].graph[idx].membership_lookup.as_mut() {
            l.filled_elsewhere = true;
        }
    }
}
