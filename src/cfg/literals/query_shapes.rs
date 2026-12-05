use super::constant_values::has_string_interpolation;
use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use crate::labels::{Cap, DataLabel, Kind, lookup};
use tree_sitter::Node;

/// Inspect the first positional argument of a call node and return its
/// tree-sitter `kind()` plus a flag indicating whether any descendant is an
/// `interpolation` node.  Skips parenthesisation (`(arg0)` is treated as
/// `arg0`).  Returns `None` when the call has no arguments.
///
/// Used by per-language shape-aware sink suppression, for example, Ruby
/// ActiveRecord query methods (`where`, `order`, `pluck`, …) are intrinsically
/// parameterised when arg 0 is a hash/symbol/array/non-interpolated string,
/// regardless of taint reaching that argument.
pub(in crate::cfg) fn arg0_kind_and_interpolation(call_node: Node) -> Option<(String, bool)> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let arg0 = args.named_children(&mut cursor).next()?;
    let arg0 = unwrap_ts_value_wrappers(unwrap_parens(arg0));
    let kind = arg0.fkind().to_string();
    let has_interp = subtree_has_interpolation(arg0);
    Some((kind, has_interp))
}

/// Strip TypeScript value-transparent wrappers (`x as T`, `x satisfies T`,
/// `x!`) so the underlying value node's kind is observed.  A cast does not
/// change the runtime value, only its static type, so `db.query(key as UID)`
/// carries the same model-UID reference (`key`, an `identifier`) as
/// `db.query(key)`.  Recurses to handle nested casts.
fn unwrap_ts_value_wrappers(node: Node) -> Node {
    match node.fkind() {
        "as_expression" | "satisfies_expression" | "non_null_expression" => {
            if let Some(inner) = node.named_child(0) {
                return unwrap_ts_value_wrappers(unwrap_parens(inner));
            }
            node
        }
        _ => node,
    }
}

/// Arg-0 shapes that denote a model-UID *reference* for the ORM-accessor chain
/// `<recv>.query(UID).<orm_method>(...)` (e.g. Strapi
/// `strapi.db.query(uid).findMany({...})`,
/// `strapi.db.query(RELEASE_MODEL_UID).findOne({...})`).
///
/// A Strapi / TypeORM model UID handed to `db.query(...)` is a string literal,
/// a const / variable identifier (`uid`, `RELEASE_MODEL_UID`), or a member
/// access (`models.Release`, `this.uid`) — it is *never* a runtime-computed
/// SQL string (`"SELECT " + x` → `binary_expression`, a call, etc.).  What
/// proves the chain is a parameterised ORM accessor is the trailing ORM method
/// (`findMany` / `findOne` / `update` / …), not the literalness of the UID;
/// requiring a string *literal* at arg 0 misses the dominant real-repo shapes
/// where the UID is passed by variable or module constant.  Interpolated
/// templates are still rejected by the `!has_interp` gate at the call site, so
/// a raw `db.query(`SELECT ${x}`)` never reaches here.
pub(in crate::cfg) fn js_orm_query_arg0_is_uid_ref(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_fragment"
            | "template_string"
            | "identifier"
            | "shorthand_property_identifier"
            | "property_identifier"
            | "member_expression"
    )
}

/// Walk a Java method-chain receiver looking for an inner `method_invocation`
/// whose method name matches one of `target_methods` (e.g. `createQuery`,
/// `prepareStatement`).  Returns the kind of that inner call's arg 0, used
/// to verify the SQL-bearing call up-chain was given a string literal rather
/// than a concatenation / method call.
///
/// Conservative: returns `None` when no matching call is found in the chain.
/// Stops drilling into args of an unrelated call, so the chain walk is
/// strictly down the receiver spine.
pub(in crate::cfg) fn java_chain_arg0_kind_for_method(
    expr: Node,
    target_methods: &[&str],
    code: &[u8],
) -> Option<String> {
    let n = unwrap_parens(expr);
    if n.fkind() == "method_invocation"
        && let Some(name_node) = n.child_by_field_name("name")
        && let Some(name) = text_of(name_node, code)
        && target_methods.iter().any(|m| *m == name)
    {
        let args = n.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let arg0 = args.named_children(&mut cursor).next()?;
        let arg0 = unwrap_parens(arg0);
        return Some(arg0.fkind().to_string());
    }
    // Drill down the receiver spine.  Java grammar uses `object` for the
    // receiver of a `method_invocation`.
    if n.fkind() == "method_invocation"
        && let Some(recv) = n.child_by_field_name("object")
        && let Some(found) = java_chain_arg0_kind_for_method(recv, target_methods, code)
    {
        return Some(found);
    }
    None
}

/// Decide whether every ActiveRecord query call in a Ruby statement has a
/// parameter-safe argument shape, so the statement may carry a synthesised
/// `Sanitizer(SQL_QUERY)`.
///
/// The CFG node for a Ruby statement stands for the whole expression:
/// `Status.where.not(a: 1).joins(:b).merge(Account.where("n = '#{q}'"))`
/// is one node, and the label machinery may have picked any call in it as the
/// sink.  The synthesised sanitizer clears the whole node, so the proof must
/// cover the whole statement rather than one call:
///
/// * at least one AR query method (`where`, `order`, `group`, `having`,
///   `joins`, `pluck`) call must be present;
/// * every such call must have a safe arg 0 (hash, symbol, array, or a string
///   without interpolation) or no arguments at all (`where` followed by
///   `.not(hash)`; the `not` call is checked like `where`);
/// * no other SQL-labelled call (`find_by_sql`, `execute`, ...) may appear,
///   since the sanitizer would mask it.
///
/// Nested function literals (`do` blocks, lambdas) are separate CFG bodies and
/// are not walked.
pub(in crate::cfg) fn ruby_statement_ar_queries_safe(
    scope: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> bool {
    const AR_QUERY_METHODS: &[&str] = &["where", "order", "group", "having", "joins", "pluck"];
    const AR_FRAGMENT_METHODS: &[&str] = &[
        "update_all",
        "delete_all",
        "destroy_all",
        "reorder",
        "rewhere",
        "select",
        "from",
        "lock",
        "calculate",
        "sum",
        "average",
        "minimum",
        "maximum",
        "count",
        "find_by",
        "exists?",
        "left_joins",
        "left_outer_joins",
    ];
    let mut seen_ar = false;
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        if n.fkind() == "call" {
            let method = n
                .child_by_field_name("method")
                .and_then(|m| text_of(m, code));
            let is_not_on_where = method.as_deref() == Some("not")
                && n.child_by_field_name("receiver")
                    .map(unwrap_parens)
                    .and_then(|r| {
                        (r.fkind() == "call")
                            .then(|| r.child_by_field_name("method"))
                            .flatten()
                    })
                    .and_then(|m| text_of(m, code))
                    .as_deref()
                    == Some("where");
            let ar_method = method
                .as_deref()
                .filter(|m| AR_QUERY_METHODS.contains(m))
                .or(is_not_on_where.then_some("not"));
            if let Some(m) = ar_method {
                seen_ar = true;
                if let Some((kind, has_interp)) = arg0_kind_and_interpolation(n) {
                    let lookup_name = if m == "not" { "where" } else { m };
                    if !crate::labels::ruby::ar_query_safe_shape(lookup_name, &kind, has_interp)
                        && !ruby_arg0_is_inert_value(n, code)
                    {
                        return false;
                    }
                }
            } else if let Some(m) = method {
                // Relation methods that take a SQL fragment but are not in
                // the proven set: `where(a: 1).update_all(params[:set])`.
                // Their calls do not classify as sinks (the receiver
                // segment is the inner `where`), so check the argument
                // shape directly.
                if AR_FRAGMENT_METHODS.contains(&m.as_str())
                    && let Some((kind, has_interp)) = arg0_kind_and_interpolation(n)
                    && !crate::labels::ruby::ar_query_safe_shape("where", &kind, has_interp)
                    && !ruby_arg0_is_inert_value(n, code)
                {
                    return false;
                }
                // Name the call by its own method and the nearest receiver
                // segment only.  `call_ident_of` would fold the whole
                // receiver chain in, so `where(a: 1).delete_all` would read
                // as the AR call it wraps and trip this check.
                let seg = n
                    .child_by_field_name("receiver")
                    .map(unwrap_parens)
                    .and_then(|r| {
                        if r.fkind() == "call" {
                            r.child_by_field_name("method")
                                .and_then(|x| text_of(x, code))
                        } else {
                            text_of(r, code)
                        }
                    });
                // An AR query segment (`where(a: 1).reorder(nil)`) is already
                // judged by its own arg 0 above; folding it into the id would
                // make `where.reorder` match the `where` sink rule.
                let id = match seg {
                    Some(r) if !AR_QUERY_METHODS.contains(&r.as_str()) => format!("{r}.{m}"),
                    _ => m,
                };
                if crate::labels::classify_all("ruby", &id, extra)
                    .iter()
                    .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY)))
                {
                    return false;
                }
            }
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            if lookup("ruby", c.fkind()) != Kind::Function {
                stack.push(c);
            }
        }
    }
    seen_ar
}

/// Arg 0 of a Ruby call is a value that cannot carry a SQL fragment: a
/// `nil`/boolean/numeric literal (`reorder(nil)`, `select(1)`) or an Arel
/// expression built from `arel_table` / `Arel` (`reorder(T.arel_table[:n].asc)`),
/// which Active Record renders and quotes itself.
fn ruby_arg0_is_inert_value(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg0) = args.named_children(&mut cursor).next() else {
        return false;
    };
    let arg0 = unwrap_parens(arg0);
    if matches!(arg0.fkind(), "nil" | "true" | "false" | "integer" | "float") {
        return true;
    }
    if matches!(arg0.fkind(), "string" | "binary") && ruby_sql_text_is_static(arg0, code) {
        return true;
    }
    #[cfg(feature = "dynamic")]
    if subtree_has_interpolation(arg0) || !matches!(arg0.fkind(), "call" | "element_reference") {
        return false;
    }

    #[cfg(feature = "dynamic")]
    // Walk the receiver chain looking for `arel_table` or an `Arel` root.
    let mut cur = arg0;

    #[cfg(feature = "dynamic")]
    loop {
        match cur.fkind() {
            "call" => {
                if cur
                    .child_by_field_name("method")
                    .and_then(|m| text_of(m, code))
                    .as_deref()
                    == Some("arel_table")
                {
                    return true;
                }
                match cur.child_by_field_name("receiver") {
                    Some(r) => cur = unwrap_parens(r),
                    None => return false,
                }
            }
            "element_reference" => match cur.child_by_field_name("object") {
                Some(r) => cur = unwrap_parens(r),
                None => return false,
            },
            "scope_resolution" | "constant" => {
                return text_of(cur, code).is_some_and(|t| t == "Arel" || t.starts_with("Arel::"));
            }
            _ => return false,
        }
    }

    #[cfg(not(feature = "dynamic"))]
    if !matches!(arg0.fkind(), "call" | "element_reference") {
        return false;
    }

    #[cfg(not(feature = "dynamic"))]
    // Walk the receiver chain looking for `arel_table` or an `Arel` root.
    // Inside a class method `arel_table` is a bare receiver-less call, which
    // the grammar parses as an identifier.
    let mut cur = arg0;

    #[cfg(not(feature = "dynamic"))]
    let root = loop {
        match cur.fkind() {
            "call" => {
                if cur
                    .child_by_field_name("method")
                    .and_then(|m| text_of(m, code))
                    .as_deref()
                    == Some("arel_table")
                {
                    break ArelRoot::Table;
                }
                match cur.child_by_field_name("receiver") {
                    Some(r) => cur = unwrap_parens(r),
                    None => return false,
                }
            }
            "identifier" if text_of(cur, code).as_deref() == Some("arel_table") => {
                break ArelRoot::Table;
            }
            "element_reference" => match cur.child_by_field_name("object") {
                Some(r) => cur = unwrap_parens(r),
                None => return false,
            },
            "scope_resolution" | "constant" => {
                if text_of(cur, code).is_some_and(|t| t == "Arel" || t.starts_with("Arel::")) {
                    break ArelRoot::Arel;
                }
                return false;
            }
            _ => return false,
        }
    };

    #[cfg(not(feature = "dynamic"))]
    if !subtree_has_interpolation(arg0) {
        return true;
    }

    #[cfg(not(feature = "dynamic"))]
    {
        // A predicate built on a table attribute quotes its operands
        // (`arel_table[:code].matches("%#{q}%")`), so an interpolated operand is
        // a bound value.  Raw SQL nested anywhere (`Arel.sql("#{x}")`) is not.
        root == ArelRoot::Table && !subtree_calls_arel_sql(arg0, code)
    }
}

#[cfg(not(feature = "dynamic"))]
#[derive(PartialEq, Eq)]
enum ArelRoot {
    Table,
    Arel,
}

#[cfg(not(feature = "dynamic"))]
/// True when `n` contains a call that passes text through as raw SQL:
/// any `sql(..)` call (`Arel.sql`) or `Arel::Nodes::SqlLiteral.new(..)`.
fn subtree_calls_arel_sql(n: Node, code: &[u8]) -> bool {
    if n.fkind() == "call"
        && n.child_by_field_name("method")
            .and_then(|m| text_of(m, code))
            .is_some_and(|m| {
                m == "sql"
                    || (m == "new" && text_of(n, code).is_some_and(|t| t.contains("SqlLiteral")))
            })
    {
        return true;
    }
    let mut cursor = n.walk();
    n.named_children(&mut cursor)
        .any(|c| subtree_calls_arel_sql(c, code))
}

/// A `+` concatenation of string literals whose interpolations are all
/// `Const.table_name` / `Const.quoted_table_name` reads: SQL text built from
/// model metadata, with no request value in it.
fn ruby_sql_text_is_static(n: Node, code: &[u8]) -> bool {
    match n.fkind() {
        "string" => {
            let mut cursor = n.walk();
            n.named_children(&mut cursor).all(|c| match c.fkind() {
                "string_content" | "escape_sequence" => true,
                "interpolation" => {
                    let mut ic = c.walk();
                    let mut inner = c.named_children(&mut ic);
                    match (inner.next(), inner.next()) {
                        (Some(e), None) => ruby_is_table_name_read(e, code),
                        _ => false,
                    }
                }
                _ => false,
            })
        }
        "binary" => {
            n.child_by_field_name("operator")
                .is_some_and(|o| o.fkind() == "+")
                && n.child_by_field_name("left")
                    .zip(n.child_by_field_name("right"))
                    .is_some_and(|(l, r)| {
                        ruby_sql_text_is_static(unwrap_parens(l), code)
                            && ruby_sql_text_is_static(unwrap_parens(r), code)
                    })
        }
        _ => false,
    }
}

fn ruby_is_table_name_read(e: Node, code: &[u8]) -> bool {
    e.fkind() == "call"
        && e.child_by_field_name("arguments").is_none()
        && e.child_by_field_name("method")
            .and_then(|m| text_of(m, code))
            .is_some_and(|m| matches!(m.as_str(), "table_name" | "quoted_table_name"))
        && e.child_by_field_name("receiver")
            .is_some_and(|r| matches!(r.fkind(), "constant" | "scope_resolution"))
}

fn subtree_has_interpolation(n: Node) -> bool {
    if n.fkind() == "interpolation" || n.fkind() == "string_interpolation" {
        return true;
    }
    let mut cursor = n.walk();
    n.named_children(&mut cursor).any(subtree_has_interpolation)
}

/// Walk a JS/TS method-chain receiver-side to find an inner `call_expression`
/// whose member-property name matches one of `target_methods` (e.g. `query`,
/// `execute`).  Returns the `(kind, has_interp)` of that inner call's arg 0.
///
/// Used to recognise ORM-accessor chains where a labelled SQL sink sits on
/// the receiver side of a parameterised execute method:
/// `strapi.db.query('admin::api-token').findOne({...})`.  The outer call
/// (`findOne`) is the CFG node; the inner labelled `db.query` call carries
/// the literal model UID that proves the chain is parameterised.
///
/// Conservative: returns `None` when no matching inner call is found, so
/// callers fall through to the no-suppression path.
pub(in crate::cfg) fn js_chain_arg0_kind_for_method(
    expr: Node,
    target_methods: &[&str],
    code: &[u8],
) -> Option<(String, bool)> {
    let n = unwrap_parens(expr);
    // tree-sitter-typescript / -javascript: call_expression with fields
    // `function` (member_expression / identifier) and `arguments`.
    if n.fkind() == "call_expression" {
        // Check this call's callee: if its property name (or full text) ends
        // with one of `target_methods`, this is the inner labelled call.
        if let Some(function) = n.child_by_field_name("function") {
            // Property of a member_expression; falls back to the function
            // text itself for bare-identifier calls.
            let prop_text = function
                .child_by_field_name("property")
                .and_then(|p| text_of(p, code));
            let full_text = text_of(function, code);
            let leaf_text = full_text
                .as_ref()
                .map(|s| s.rsplit('.').next().unwrap_or(s).to_string());
            let matched = target_methods.iter().any(|m| {
                prop_text.as_deref() == Some(*m)
                    || leaf_text.as_deref() == Some(*m)
                    || full_text.as_deref() == Some(*m)
                    || full_text
                        .as_deref()
                        .is_some_and(|s| s.ends_with(&format!(".{m}")))
            });
            if matched {
                return arg0_kind_and_interpolation(n);
            }
            // Drill down the receiver spine: function.object is the prior
            // call in the chain.
            if let Some(object) = function.child_by_field_name("object")
                && let Some(found) = js_chain_arg0_kind_for_method(object, target_methods, code)
            {
                return Some(found);
            }
        }
    }
    None
}

/// Walk the receiver chain of a JS/TS call to count *non-execute* method
/// calls between the outer call and an inner labelled call to
/// `target_inner` (e.g. `query`, `execute`).  Returns the immediate outer
/// chain method name (e.g. `findOne`) when an inner-call to `target_inner`
/// exists somewhere on the receiver spine, otherwise `None`.
///
/// Used alongside [`js_chain_arg0_kind_for_method`] to verify the chain
/// shape `<inner>.query(LITERAL).<orm_method>(...)`, bare
/// `connection.query("SELECT ...")` returns `None` because there is no
/// outer chain method.
pub(in crate::cfg) fn js_chain_outer_method_for_inner<'a>(
    outer: Node<'a>,
    target_inner: &[&str],
    code: &'a [u8],
) -> Option<String> {
    let n = unwrap_parens(outer);
    if n.fkind() != "call_expression" {
        return None;
    }
    let function = n.child_by_field_name("function")?;
    let object = function.child_by_field_name("object")?;
    // If `object` itself is a call_expression whose property matches
    // `target_inner`, the immediate outer is `function.property`.
    if object.fkind() == "call_expression" {
        let inner_function = object.child_by_field_name("function");
        if let Some(inner_function) = inner_function {
            let prop_text = inner_function
                .child_by_field_name("property")
                .and_then(|p| text_of(p, code));
            let full_text = text_of(inner_function, code);
            let leaf_text = full_text
                .as_ref()
                .map(|s| s.rsplit('.').next().unwrap_or(s).to_string());
            let inner_matched = target_inner.iter().any(|m| {
                prop_text.as_deref() == Some(*m)
                    || leaf_text.as_deref() == Some(*m)
                    || full_text.as_deref() == Some(*m)
                    || full_text
                        .as_deref()
                        .is_some_and(|s| s.ends_with(&format!(".{m}")))
            });
            if inner_matched {
                return function
                    .child_by_field_name("property")
                    .and_then(|p| text_of(p, code));
            }
        }
        // Recurse: outer chain may have more depth (`a.b().c().d()` ,
        // d is outermost, c is next, target may be at b or further in).
        return js_chain_outer_method_for_inner(object, target_inner, code);
    }
    None
}

/// Bounded pre-order DFS over a node subtree for the ORM-accessor call
/// `<recv>.query(UID).<orm_method>(...)`, i.e. the outer call whose receiver
/// spine contains an inner `query` / `execute` call (matched by
/// [`js_chain_outer_method_for_inner`] against `target_inner`).
///
/// More robust than a fixed-depth `find_call_node_deep`, which loses the chain
/// when a wrapper (`(await ...)`, `... > 0`, `... as T`) pushes it past the
/// depth budget, or when a non-ORM outer call (`Promise.all([...])`) is found
/// first and shadows the ORM call nested in its arguments.  Pre-order returns
/// the outermost matching call (`findMany`) before descending into its inner
/// `query(...)` receiver, so the immediate outer ORM method is what surfaces.
/// `budget` bounds the walk so a large statement subtree cannot blow up.
pub(in crate::cfg) fn find_orm_query_chain_call<'a>(
    n: Node<'a>,
    target_inner: &[&str],
    code: &'a [u8],
    budget: &mut u32,
) -> Option<Node<'a>> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    if n.fkind() == "call_expression"
        && js_chain_outer_method_for_inner(n, target_inner, code).is_some()
    {
        return Some(n);
    }
    let mut cursor = n.walk();
    for c in n.children(&mut cursor) {
        if let Some(found) = find_orm_query_chain_call(c, target_inner, code, budget) {
            return Some(found);
        }
    }
    None
}

/// How a call's first argument relates to the parameterized-query shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cfg) enum ParamQueryShape {
    /// Not a `query-with-placeholders, params` call.
    NotParameterized,
    /// Arg 0 is constant query text with placeholders and a params argument
    /// follows.  The driver binds the params, so the sink is safe.
    ConstantQuery,
    /// Same shape, but the query text itself is interpolated
    /// (`f"... ORDER BY {sort} LIMIT ?"`, `"... #{q} ... = ?"`,
    /// `` `... ${t} ... $1` ``).  Binding the params does nothing for the
    /// interpolated part, so arg 0 is still a live injection point while the
    /// bind values are not.
    InterpolatedQuery,
}

/// Classify a call as a parameterized SQL query.
///
/// The call must have at least 2 arguments (query + params), and arg 0 must
/// be a string literal (a template string, an f-string or a Ruby `"#{..}"`
/// string counts) containing SQL placeholder patterns: `$1`..`$N`, `?`,
/// `%s`, or `:identifier`.  Placeholder characters that sit inside an
/// interpolation do not count.
///
/// If arg 0 is a variable, a concatenation or any other expression the result
/// is `NotParameterized`.
pub(in crate::cfg) fn parameterized_query_shape(call_node: Node, code: &[u8]) -> ParamQueryShape {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return ParamQueryShape::NotParameterized;
    };
    let mut cursor = args.walk();
    let named: Vec<_> = args.named_children(&mut cursor).collect();
    // Need at least 2 arguments: query string + params
    if named.len() < 2 {
        return ParamQueryShape::NotParameterized;
    }
    let first_arg = named[0];
    let dynamic = match first_arg.fkind() {
        "string" | "string_literal" | "interpreted_string_literal" | "raw_string_literal" => {
            has_string_interpolation(first_arg)
        }
        "template_string" => {
            let mut c = first_arg.walk();
            first_arg
                .named_children(&mut c)
                .any(|ch| ch.fkind() == "template_substitution")
        }
        // Python implicit concatenation: "SELECT" "..." f"{x}" is one node
        // whose parts are plain or f-strings.
        "concatenated_string" => {
            let mut c = first_arg.walk();
            first_arg
                .named_children(&mut c)
                .any(has_string_interpolation)
        }
        _ => return ParamQueryShape::NotParameterized, // not a literal
    };
    let Some(qt) = text_of(first_arg, code) else {
        return ParamQueryShape::NotParameterized;
    };
    let qt = if dynamic {
        mask_interpolations(first_arg, &qt)
    } else {
        qt
    };
    if !has_sql_placeholders(&qt) {
        return ParamQueryShape::NotParameterized;
    }
    if dynamic {
        ParamQueryShape::InterpolatedQuery
    } else {
        ParamQueryShape::ConstantQuery
    }
}

/// Blank out the source text of every interpolation inside `node`, so a `?`
/// or `:name` that belongs to an embedded expression (`{a if b else c}`,
/// `${x ? y : z}`) is not mistaken for a SQL placeholder.  `text` is the
/// text of `node` itself; offsets are relative to its start byte.
fn mask_interpolations(node: Node, text: &str) -> String {
    fn walk(n: Node, base: usize, out: &mut Vec<(usize, usize)>) {
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            if ch.fkind().contains("interpolation") || ch.fkind() == "template_substitution" {
                out.push((ch.start_byte() - base, ch.end_byte() - base));
            } else {
                walk(ch, base, out);
            }
        }
    }
    let mut spans = Vec::new();
    walk(node, node.start_byte(), &mut spans);
    let mut bytes = text.as_bytes().to_vec();
    for (s, e) in spans {
        if let Some(slice) = bytes.get_mut(s..e.min(text.len())) {
            slice.fill(b' ');
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| text.to_string())
}

/// Check whether a string contains SQL parameterized-query placeholders.
///
/// Recognised patterns:
/// - `$1`, `$2`, …, `$N` (PostgreSQL positional)
/// - `?` (MySQL / SQLite positional)
/// - `%s` (Python DB-API / psycopg2)
/// - `:identifier` (Oracle / named parameters), requires the colon to be
///   preceded by a space or `=` (to avoid matching JS ternary / object
///   literals).
pub(in crate::cfg) fn has_sql_placeholders(s: &str) -> bool {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        match bytes[i] {
            b'$' if i + 1 < len && bytes[i + 1].is_ascii_digit() && bytes[i + 1] != b'0' => {
                // $N where N is 1..9 (at minimum)
                return true;
            }
            b'?' => return true,
            b'%' if i + 1 < len && bytes[i + 1] == b's' => {
                return true;
            }
            b':' if i > 0
                && (bytes[i - 1] == b' '
                    || bytes[i - 1] == b'='
                    || bytes[i - 1] == b'('
                    || bytes[i - 1] == b',')
                && i + 1 < len
                && bytes[i + 1].is_ascii_alphabetic() =>
            {
                // :identifier, must be preceded by whitespace/= to avoid
                // false positives on object literals or ternary operators.
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}
