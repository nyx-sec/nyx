use super::call_nodes::find_call_node;
use super::rust_macros::extract_rust_format_macro_named_idents_in;
use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::helpers::{
    RmwAssign, collect_array_pattern_bindings_indexed, collect_assign_targets, collect_idents,
    collect_idents_with_paths, collect_rhs_array_literal_elements, find_condition_subtree,
    for_each_parts, rmw_assignment, rmw_target_define, rmw_target_reads,
};
use crate::labels::Kind;
use smallvec::SmallVec;
use tree_sitter::Node;

/// `(defines, uses)` of a read-modify-write assignment (`x += y`, `x ||= y`,
/// `i++`).  The target is both the define and a use, and its reads come first
/// in `uses` so SSA lowering sees `x' = op(x, y)` with the old value as the
/// left operand.  A plain `x = y` takes the other `def_use` paths and never
/// lists its target as a use.
fn rmw_def_use(rmw: &RmwAssign, code: &[u8]) -> (Option<String>, Vec<String>) {
    let defs = rmw_target_define(rmw.target, code);
    let mut uses = rmw_target_reads(rmw.target, code);
    if let Some(rhs) = rmw.value {
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        collect_idents_with_paths(rhs, code, &mut idents, &mut paths);
        uses.extend(paths);
        uses.extend(idents);
        uses.extend(extract_rust_format_macro_named_idents_in(rhs, code));
    }
    (defs, uses)
}

/// A bare PHP variable selecting literal strings contributes no bytes. Keep all
/// reads when another operand uses a variable that could alias the selector.
fn assignment_value_uses(
    rhs: Node,
    lang: &str,
    code: &[u8],
    idents: &mut Vec<String>,
    paths: &mut Vec<String>,
) {
    let concatenate = |node: Node| {
        node.fkind() == "binary_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|op| op.fkind() == ".")
    };
    // Parser recovery can leave extra operands outside the left and right fields.
    if lang != "php" || rhs.has_error() || !concatenate(crate::cfg::conditions::unwrap_parens(rhs))
    {
        collect_idents_with_paths(rhs, code, idents, paths);
        return;
    }
    let initial_idents = idents.len();
    let initial_paths = paths.len();
    let mut skipped_selector = false;
    let mut pending: SmallVec<[Node; 8]> = smallvec::smallvec![rhs];
    while let Some(operand) = pending.pop() {
        let node = crate::cfg::conditions::unwrap_parens(operand);
        if concatenate(node)
            && let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            )
        {
            pending.push(right);
            pending.push(left);
            continue;
        }
        if let Some((condition, yes, no)) = crate::cfg::conditions::ternary_parts(node)
            && condition.fkind() == "variable_name"
            && [yes, no].iter().all(|arm| {
                arm.fkind() == "string" && super::constant_values::is_syntactic_literal(*arm, code)
            })
        {
            skipped_selector = true;
            continue;
        }
        collect_idents_with_paths(node, code, idents, paths);
    }
    if skipped_selector && (idents.len() != initial_idents || paths.len() != initial_paths) {
        idents.truncate(initial_idents);
        paths.truncate(initial_paths);
        collect_idents_with_paths(rhs, code, idents, paths);
    }
}

/// Primary define and extra defines of a Java / PHP assignment LHS (see
/// [`collect_assign_targets`]).
fn assign_targets(lhs: Node, code: &[u8]) -> (Option<String>, Vec<String>) {
    let mut targets = Vec::new();
    collect_assign_targets(lhs, code, &mut targets);
    let mut it = targets.into_iter();
    (it.next(), it.collect())
}

/// Return `(defines, uses, extra_defines, array_pattern_indices,
/// rhs_array_elements)` for the AST fragment `ast`.
///
/// `extra_defines` captures additional bindings from destructuring patterns
/// beyond the primary define. `array_pattern_indices`, when non-empty, gives
/// the source-order position of each binding in `iter::once(defines).chain(
/// extra_defines)` for `array_pattern` / `tuple_pattern` LHS shapes. Empty
/// for non-array destructures and for non-skip array patterns where callers
/// can derive sequential 0..N indices implicitly.
///
/// `rhs_array_elements`, when non-empty, gives source-order RHS slots for
/// destructure-from-array-literal shapes (`const [a, b] = [safe, tainted]`,
/// `let (a, b) = (safe, tainted)`, Python `a, b = safe, tainted`). Each slot
/// is `Some(ident)` for a bare-ident element or `None` for a syntactic
/// literal. Empty when RHS isn't an array-literal shape or any element is
/// too complex; callers fall back to scalar union in that case.
#[allow(clippy::type_complexity)]
pub(in crate::cfg) fn def_use(
    ast: Node,
    lang: &str,
    code: &[u8],
    extra_labels: Option<&[crate::labels::RuntimeLabelRule]>,
) -> (
    Option<String>,
    Vec<String>,
    Vec<String>,
    SmallVec<[usize; 4]>,
    SmallVec<[crate::cfg::RhsArraySlot; 4]>,
) {
    // Java / PHP member and subscript LHS are split into whole targets
    // (`o.cmd`, `this.fh`, `arr`) instead of being flattened into their
    // component identifiers, which made `o.cmd = x` also redefine a local
    // `cmd` and `$this->fh = ..` define `this`.  Other languages keep their
    // existing split.
    let java_or_php = matches!(lang, "java" | "php");
    match lookup_node(lang, ast) {
        // Declaration wrappers (let, var, short_var_declaration, etc.)
        Kind::CallWrapper => {
            let mut defs = None;
            let mut extra_defs = Vec::new();
            let mut uses = Vec::new();
            let mut pattern_indices: SmallVec<[usize; 4]> = SmallVec::new();
            let mut rhs_array_elements: SmallVec<[crate::cfg::RhsArraySlot; 4]> = SmallVec::new();

            // Try direct field names first (Rust `let_declaration`, Go `short_var_declaration`)
            let def_node = ast
                .child_by_field_name("pattern")
                .or_else(|| ast.child_by_field_name("name"))
                .or_else(|| ast.child_by_field_name("left"))
                // Python `with_item`: value is `as_pattern` whose `alias` holds the target
                .or_else(|| {
                    ast.child_by_field_name("value")
                        .and_then(|v| v.child_by_field_name("alias"))
                });

            let val_node = ast
                .child_by_field_name("value")
                .or_else(|| ast.child_by_field_name("right"));

            if def_node.is_some() || val_node.is_some() {
                if let Some(pat) = def_node {
                    let bindings = collect_array_pattern_bindings_indexed(pat, code);
                    if !bindings.is_empty() {
                        let mut iter = bindings.into_iter();
                        if let Some((first_name, first_idx)) = iter.next() {
                            defs = Some(first_name);
                            pattern_indices.push(first_idx);
                        }
                        for (name, idx) in iter {
                            extra_defs.push(name);
                            pattern_indices.push(idx);
                        }
                    } else if java_or_php {
                        let (d, extra) = assign_targets(pat, code);
                        defs = d;
                        extra_defs.extend(extra);
                    } else {
                        let mut idents = Vec::new();
                        let mut paths = Vec::new();
                        collect_idents_with_paths(pat, code, &mut idents, &mut paths);
                        let first = paths.pop().or_else(|| idents.first().cloned());
                        // Remaining idents are extra defines (for destructuring)
                        for ident in &idents {
                            if first.as_ref() != Some(ident) {
                                extra_defs.push(ident.clone());
                            }
                        }
                        defs = first;
                    }
                }
                if let Some(val) = val_node {
                    let mut idents = Vec::new();
                    let mut paths = Vec::new();
                    assignment_value_uses(val, lang, code, &mut idents, &mut paths);
                    uses.extend(paths);
                    uses.extend(idents);
                    // Rust format-string named-arg capture: `let q =
                    // format!("...{x}...")` reads `x`, but `x` lives in
                    // the format-string bytes, not as a separate AST
                    // argument node, so collect_idents misses it.
                    uses.extend(extract_rust_format_macro_named_idents_in(val, code));
                    // When the LHS is a recognised destructure pattern AND
                    // the RHS is a bare array-literal shape (no call), record
                    // per-element idents so the SSA destructure rewrite can
                    // map each binding to its specific RHS slot.
                    if !pattern_indices.is_empty() {
                        rhs_array_elements =
                            collect_rhs_array_literal_elements(val, lang, code, extra_labels);
                    }
                }
            } else {
                // Try nested declarator pattern (JS/TS `lexical_declaration` → `variable_declarator`,
                // Java `local_variable_declaration` → `variable_declarator`,
                // C/C++ `declaration` → `init_declarator`,
                // Python/Ruby `expression_statement` → `assignment`)
                let mut cursor = ast.walk();
                for child in ast.children(&mut cursor) {
                    // Only use left/right fields for actual assignment nodes, binary
                    // expressions also have left/right but are not definitions.
                    let is_assign = matches!(lookup_node(lang, child), Kind::Assignment);
                    // `x += y;` / `x++;` wrapped in an expression statement.
                    if is_assign
                        && defs.is_none()
                        && let Some(rmw) = rmw_assignment(child)
                    {
                        let (d, u) = rmw_def_use(&rmw, code);
                        defs = d;
                        uses.extend(u);
                        continue;
                    }
                    let child_name = child
                        .child_by_field_name("name")
                        .or_else(|| child.child_by_field_name("declarator"))
                        .or_else(|| {
                            if is_assign {
                                child.child_by_field_name("left")
                            } else {
                                None
                            }
                        });
                    let child_value = child.child_by_field_name("value").or_else(|| {
                        if is_assign {
                            child.child_by_field_name("right")
                        } else {
                            None
                        }
                    });

                    // Only treat this child as a declarator if it has BOTH a name
                    // and a value (or at least a value). This prevents method_invocation
                    // nodes (which have a `name` field) from being misinterpreted.
                    if child_value.is_some() {
                        if let Some(name_node) = child_name
                            && defs.is_none()
                        {
                            let bindings = collect_array_pattern_bindings_indexed(name_node, code);
                            if !bindings.is_empty() {
                                let mut iter = bindings.into_iter();
                                if let Some((first_name, first_idx)) = iter.next() {
                                    defs = Some(first_name);
                                    pattern_indices.push(first_idx);
                                }
                                for (name, idx) in iter {
                                    extra_defs.push(name);
                                    pattern_indices.push(idx);
                                }
                            } else if java_or_php {
                                let (d, extra) = assign_targets(name_node, code);
                                defs = d;
                                extra_defs.extend(extra);
                            } else {
                                let mut idents = Vec::new();
                                let mut paths = Vec::new();
                                collect_idents_with_paths(name_node, code, &mut idents, &mut paths);
                                let first = paths.pop().or_else(|| idents.first().cloned());
                                for ident in &idents {
                                    if first.as_ref() != Some(ident) {
                                        extra_defs.push(ident.clone());
                                    }
                                }
                                defs = first;
                            }
                        }
                        if let Some(val_node) = child_value {
                            let mut idents = Vec::new();
                            let mut paths = Vec::new();
                            assignment_value_uses(val_node, lang, code, &mut idents, &mut paths);
                            uses.extend(paths);
                            uses.extend(idents);
                            uses.extend(extract_rust_format_macro_named_idents_in(val_node, code));
                            if !pattern_indices.is_empty() && rhs_array_elements.is_empty() {
                                rhs_array_elements = collect_rhs_array_literal_elements(
                                    val_node,
                                    lang,
                                    code,
                                    extra_labels,
                                );
                            }
                        }
                    }
                }

                // Fallback: if still nothing found, collect all idents as uses.
                // This handles expression_statement wrappers.
                if defs.is_none() && uses.is_empty() {
                    let mut idents = Vec::new();
                    let mut paths = Vec::new();
                    collect_idents_with_paths(ast, code, &mut idents, &mut paths);
                    uses.extend(paths);
                    uses.extend(idents);
                    uses.extend(extract_rust_format_macro_named_idents_in(ast, code));
                }
            }
            (defs, uses, extra_defs, pattern_indices, rhs_array_elements)
        }

        // Plain assignment `x = y` or destructuring assignment such as
        // Python `a, b = await asyncio.gather(...)` whose LHS surfaces as
        // a `pattern_list` / `tuple_pattern`. When the LHS is a
        // destructure pattern that the indexed helper recognises, the
        // primary binding lands in `defs`, the rest land in `extra_defs`,
        // and `pattern_indices` carries source-order positions so the
        // SSA lowering's destructure-promise rewrite can paint each
        // binding from the matching combinator argument.
        Kind::Assignment => {
            if let Some(rmw) = rmw_assignment(ast) {
                let (defs, uses) = rmw_def_use(&rmw, code);
                return (defs, uses, Vec::new(), SmallVec::new(), SmallVec::new());
            }
            #[cfg(not(feature = "dynamic"))]
            // Ruby `h[k] = v` stores one element of `h`: the container keeps
            // its other elements, so it is a weak update of `h` (reads `h`
            // and `v`), never a redefinition by `v` alone.  The key selects
            // the slot and is not stored data, so it neither defines nor
            // taints `h`.
            if lang == "ruby"
                && let Some(lhs) = ast.child_by_field_name("left")
                && lhs.fkind() == "element_reference"
                && let Some(container) = lhs.child_by_field_name("object")
            {
                let store = RmwAssign {
                    target: container,
                    value: ast.child_by_field_name("right"),
                    op: "=",
                };
                let (defs, uses) = rmw_def_use(&store, code);
                return (defs, uses, Vec::new(), SmallVec::new(), SmallVec::new());
            }

            let mut defs = None;
            let mut extra_defs = Vec::new();
            let mut pattern_indices: SmallVec<[usize; 4]> = SmallVec::new();
            let mut rhs_array_elements: SmallVec<[crate::cfg::RhsArraySlot; 4]> = SmallVec::new();
            let mut uses = Vec::new();
            if let Some(lhs) = ast.child_by_field_name("left") {
                let bindings = collect_array_pattern_bindings_indexed(lhs, code);
                if !bindings.is_empty() {
                    let mut iter = bindings.into_iter();
                    if let Some((first_name, first_idx)) = iter.next() {
                        defs = Some(first_name);
                        pattern_indices.push(first_idx);
                    }
                    for (name, idx) in iter {
                        extra_defs.push(name);
                        pattern_indices.push(idx);
                    }
                } else if java_or_php {
                    let (d, extra) = assign_targets(lhs, code);
                    defs = d;
                    extra_defs.extend(extra);
                } else {
                    let mut idents = Vec::new();
                    let mut paths = Vec::new();
                    collect_idents_with_paths(lhs, code, &mut idents, &mut paths);
                    if let Some(path) = paths.pop() {
                        // Member-expression LHS (`obj.field = ...`): the dotted
                        // path is the sole define; the bare idents it decomposed
                        // into are receiver components, not defines.
                        defs = Some(path);
                    } else if !idents.is_empty() {
                        // Bare multi-target assignment `a, b = rhs` whose LHS is a
                        // plain identifier list — Go's `expression_list` (e.g.
                        // `handle, err = os.Open(p)`). The FIRST identifier is the
                        // primary define and the rest are `extra_defs`, mirroring
                        // the `:=` / CallWrapper arm. Picking the LAST ident
                        // (`idents.pop()`) bound the resource-lifecycle handle to
                        // Go's trailing `err` return — an error value is never a
                        // closeable resource, so every `handle, err = open()`
                        // reported a false `resource-leak` on `err` — and dropped
                        // the real handle (and any taint on it) from the def set
                        // entirely (`val, ok = os.LookupEnv(); sink(val)` lost the
                        // flow to `val`).
                        defs = Some(idents[0].clone());
                        for ident in &idents[1..] {
                            extra_defs.push(ident.clone());
                        }
                    }
                }
            }
            if let Some(rhs) = ast.child_by_field_name("right") {
                let mut idents = Vec::new();
                let mut paths = Vec::new();
                assignment_value_uses(rhs, lang, code, &mut idents, &mut paths);
                uses.extend(paths);
                uses.extend(idents);
                uses.extend(extract_rust_format_macro_named_idents_in(rhs, code));
                // When the LHS is a recognised destructure pattern AND the
                // RHS is a bare array-literal shape, record per-element
                // idents so the SSA destructure rewrite can map each
                // binding to its specific RHS slot.
                if !pattern_indices.is_empty() {
                    rhs_array_elements =
                        collect_rhs_array_literal_elements(rhs, lang, code, extra_labels);
                }
            }
            (defs, uses, extra_defs, pattern_indices, rhs_array_elements)
        }

        // if‑let / while‑let, the `let_condition` binds a variable from
        // the value expression.  E.g. `if let Ok(cmd) = env::var("CMD")`
        // defines `cmd` and uses `env`, `var`, `CMD`.
        Kind::If | Kind::While => {
            let cond = find_condition_subtree(ast, lang);
            if let Some(c) = cond
                && c.fkind() == "let_condition"
            {
                let mut defs = None;
                let mut uses = Vec::new();

                if let Some(pat) = c.child_by_field_name("pattern") {
                    let mut tmp = Vec::<String>::new();
                    collect_idents(pat, code, &mut tmp);
                    // The first plain identifier in the pattern is the binding.
                    // Skip type identifiers (e.g. "Ok" in Ok(cmd)), take the
                    // last ident which is the inner binding name.
                    defs = tmp.into_iter().last();
                }
                if let Some(val) = c.child_by_field_name("value") {
                    collect_idents(val, code, &mut uses);
                }
                return (defs, uses, vec![], SmallVec::new(), SmallVec::new());
            }

            // C / C++ `if ((x = getenv("V")) == NULL)` and
            // `while ((c = getc(f)) != EOF)`: the condition assigns, so the
            // header defines the target like the assignment statement would.
            if matches!(lang, "c" | "cpp")
                && let Some(c) = cond
                && let Some(assign) = condition_assignment(c)
            {
                // The target is overwritten, so only the assignment's own
                // reads flow into it: a stale taint on `x` must not survive
                // `if ((x = safe) == NULL)`.
                return def_use(assign, lang, code, extra_labels);
            }

            // The header reads its condition only: the branches and the loop
            // body are lowered as nodes of their own.
            (
                None,
                header_uses(cond, code),
                vec![],
                SmallVec::new(),
                SmallVec::new(),
            )
        }

        Kind::InfiniteLoop => (None, vec![], vec![], SmallVec::new(), SmallVec::new()),

        // for-in / for-of / Python `for x in iter:` ─────────────────────────
        //
        // A for-each loop defines its binding from the iterable
        // (`for_each_parts` maps every grammar's field layout, including Go's
        // `range_clause`, Java `enhanced_for_statement` and PHP `foreach`).
        // Without the define, taint entering the iterable never reaches the
        // body's references to the binding (`for (const [a, b] of obj) {
        // sink(a) }`, OWASP's `for (Cookie c : req.getCookies())`,
        // CVE-2026-41422 daptin's Go `range c.QueryArray("col")`).
        //
        // A C-style three-clause loop has neither part.  Its header reads the
        // init / condition / update clauses but never the body: Go's
        // `for_clause` and Java's `init` are not lowered as nodes of their
        // own, so their identifiers stay on the header.
        Kind::For => {
            let (left, right) = for_each_parts(ast, lang);
            if left.is_none() && right.is_none() {
                let body = ast.child_by_field_name("body");
                let mut idents = Vec::new();
                let mut paths = Vec::new();
                let mut cursor = ast.walk();
                for child in ast.named_children(&mut cursor) {
                    if Some(child) == body || lookup_node(lang, child) == Kind::Block {
                        continue;
                    }
                    collect_idents_with_paths(child, code, &mut idents, &mut paths);
                }
                let mut uses = paths;
                uses.extend(idents);
                return (None, uses, vec![], SmallVec::new(), SmallVec::new());
            }

            let mut defs: Option<String> = None;
            let mut extra_defs: Vec<String> = Vec::new();
            let mut uses: Vec<String> = Vec::new();

            if let Some(pat) = left {
                let mut idents = Vec::new();
                let mut paths = Vec::new();
                collect_idents_with_paths(pat, code, &mut idents, &mut paths);
                let first = paths.pop().or_else(|| idents.first().cloned());
                for ident in &idents {
                    if first.as_ref() != Some(ident) {
                        extra_defs.push(ident.clone());
                    }
                }
                defs = first;
            }
            if let Some(val) = right {
                let mut idents = Vec::new();
                let mut paths = Vec::new();
                collect_idents_with_paths(val, code, &mut idents, &mut paths);
                uses.extend(paths);
                uses.extend(idents);
            }
            (defs, uses, extra_defs, SmallVec::new(), SmallVec::new())
        }

        // Python `elif` / PHP `elseif` guard nodes (their grammar kind maps
        // to `Kind::Block`): the guard reads its condition, not its body.
        _ if matches!(ast.fkind(), "elif_clause" | "else_if_clause") => (
            None,
            header_uses(ast.child_by_field_name("condition"), code),
            vec![],
            SmallVec::new(),
            SmallVec::new(),
        ),

        // everything else – no definition, but may read vars
        _ => {
            // A short-circuit operand of a C / C++ condition that assigns:
            // `(x = getenv("V")) == NULL` inside `a && (x = f()) != NULL`.
            if matches!(lang, "c" | "cpp")
                && matches!(
                    ast.fkind(),
                    "binary_expression" | "parenthesized_expression" | "unary_expression"
                )
                && let Some(assign) = condition_assignment(ast)
            {
                return def_use(assign, lang, code, extra_labels);
            }
            let mut idents = Vec::new();
            let mut paths = Vec::new();
            collect_idents_with_paths(ast, code, &mut idents, &mut paths);
            let mut uses = paths;
            uses.extend(idents);
            (None, uses, vec![], SmallVec::new(), SmallVec::new())
        }
    }
}

/// The plain assignment a C / C++ condition evaluates for its value:
/// `(x = f())`, `(x = f()) == NULL`, `NULL != (x = f())`, `!(x = f())`.
/// Compound assignments (`x += y`) are not matched.
pub(in crate::cfg) fn condition_assignment(cond: Node) -> Option<Node> {
    fn unwrap(mut n: Node) -> Node {
        while n.fkind() == "parenthesized_expression" {
            match n.named_child(0) {
                Some(c) => n = c,
                None => break,
            }
        }
        n
    }
    let n = unwrap(cond);
    match n.fkind() {
        "assignment_expression" => {
            let op = n.child_by_field_name("operator")?;
            (op.fkind() == "=").then_some(n)
        }
        "binary_expression" => {
            let op = n.child_by_field_name("operator")?.fkind();
            if !matches!(op, "==" | "!=" | "<" | ">" | "<=" | ">=") {
                return None;
            }
            [
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ]
            .into_iter()
            .flatten()
            .map(unwrap)
            .find_map(|o| {
                let op = o.child_by_field_name("operator")?;
                (o.fkind() == "assignment_expression" && op.fkind() == "=").then_some(o)
            })
        }
        "unary_expression" => {
            let op = n.child_by_field_name("operator")?;
            if op.fkind() != "!" {
                return None;
            }
            condition_assignment(n.child_by_field_name("argument")?)
        }
        _ => None,
    }
}

/// The call on the right-hand side of the assignment a C / C++ condition
/// evaluates, looking through parentheses and casts.
pub(in crate::cfg) fn condition_assigned_call<'a>(cond: Node<'a>, lang: &str) -> Option<Node<'a>> {
    let mut rhs = condition_assignment(cond)?.child_by_field_name("right")?;
    for _ in 0..8 {
        match rhs.fkind() {
            "parenthesized_expression" => rhs = rhs.named_child(0)?,
            "cast_expression" => rhs = rhs.child_by_field_name("value")?,
            _ => break,
        }
    }
    match lookup_node(lang, rhs) {
        Kind::CallFn | Kind::CallMethod | Kind::CallMacro => Some(rhs),
        _ => find_call_node(rhs, lang),
    }
}

/// Uses of a branch or loop header: the dotted paths and identifiers of its
/// condition, none when it has no condition.
fn header_uses(cond: Option<Node>, code: &[u8]) -> Vec<String> {
    let Some(cond) = cond else {
        return Vec::new();
    };
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    collect_idents_with_paths(cond, code, &mut idents, &mut paths);
    paths.extend(idents);
    paths
}
