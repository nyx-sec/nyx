use crate::cfg::expressions::assignments::assignment_rhs;
use crate::cfg::*;

#[derive(Default)]
pub(in crate::cfg) struct ConditionFacts {
    pub(in crate::cfg) text: Option<String>,
    pub(in crate::cfg) vars: Vec<String>,
    pub(in crate::cfg) negated: bool,
    pub(in crate::cfg) html_token_guard: Option<Box<str>>,
    pub(in crate::cfg) arithmetic: Option<CondArith>,
    pub(in crate::cfg) null_check: Option<NullCheck>,
    pub(in crate::cfg) tested_vars: Option<Vec<String>>,
    #[cfg(not(feature = "dynamic"))]
    pub(in crate::cfg) ptr_equality: Option<Box<PtrEquality>>,
}

/// Extract conditions from if nodes and flat elif clauses, which lower to
/// guards even though their grammar kind is a block.
pub(in crate::cfg) fn condition_facts(ast: Node, lang: &str, code: &[u8]) -> ConditionFacts {
    if lookup_node(lang, ast) != Kind::If
        && !matches!(ast.fkind(), "elif_clause" | "else_if_clause")
    {
        return ConditionFacts::default();
    }
    let Some(cond) = find_condition_subtree(ast, lang) else {
        return ConditionFacts::default();
    };

    let (inner, negated) = detect_negation(cond, ast, lang);
    let mut vars = Vec::new();
    collect_idents(inner, code, &mut vars);
    vars.sort();
    vars.dedup();
    vars.truncate(MAX_COND_VARS);

    // Ruby unless swaps the CFG edges. Skip facts whose polarity assumes
    // that the True edge corresponds to a true condition.
    let branch_matches_condition = ast.fkind() != "unless";
    let text = text_of(cond, code)
        .map(|text| truncate_at_char_boundary(&text, MAX_CONDITION_TEXT_LEN).to_string());
    #[cfg(not(feature = "dynamic"))]
    let ptr_equality = (text.is_some() && branch_matches_condition)
        .then(|| extract_ptr_equality(cond, lang, code))
        .flatten()
        .map(Box::new);
    ConditionFacts {
        text,
        vars,
        negated,
        html_token_guard: js_html_token_guard(inner, lang, code),
        arithmetic: branch_matches_condition
            .then(|| build_cond_arith(cond, lang, code, 0))
            .flatten(),
        null_check: branch_matches_condition
            .then(|| extract_null_check(cond, lang, code))
            .flatten(),
        tested_vars: tested_condition_vars(inner, lang, code),
        #[cfg(not(feature = "dynamic"))]
        ptr_equality,
    }
}

/// A full-match regex over literal ASCII tokens constrains the string passed
/// to `test`. `String(x)` constrains `x` itself only when it is a primitive
/// string and `String` resolves to the built-in conversion.
fn js_html_token_guard(condition: Node, lang: &str, code: &[u8]) -> Option<Box<str>> {
    use crate::cfg::literals::{is_unshadowed_string, js_known_string_receiver};

    if !matches!(lang, "javascript" | "typescript" | "tsx") {
        return None;
    }
    let condition = super::super::conditions::unwrap_parens(condition);
    let member = condition
        .child_by_field_name("function")
        .filter(|node| node.fkind() == "member_expression")?;
    if member
        .child_by_field_name("property")?
        .utf8_text(code)
        .ok()?
        != "test"
        || member.child_by_field_name("optional_chain").is_some()
    {
        return None;
    }
    let regex = member.child_by_field_name("object")?;
    if regex.fkind() != "regex" || regex.child_by_field_name("flags").is_some() {
        return None;
    }
    let pattern = regex.child_by_field_name("pattern")?.utf8_text(code).ok()?;
    let body = pattern.strip_prefix('^')?.strip_suffix('$')?;
    let valid_token = |token: &str| {
        !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let group = body
        .strip_prefix("(?:")
        .or_else(|| body.strip_prefix('('))
        .and_then(|inner| inner.strip_suffix(')'));
    if !valid_token(body) && !group.is_some_and(|group| group.split('|').all(valid_token)) {
        return None;
    }
    let conversion = sole_js_argument(condition)?;
    let callee = conversion.child_by_field_name("function")?;
    let subject = sole_js_argument(conversion)?;
    if callee.fkind() != "identifier"
        || callee.utf8_text(code).ok()? != "String"
        || subject.fkind() != "identifier"
        || !is_unshadowed_string(callee, code)
        || !js_known_string_receiver(subject, code)
    {
        return None;
    }
    Some(subject.utf8_text(code).ok()?.into())
}

fn sole_js_argument(call: Node) -> Option<Node> {
    if call.fkind() != "call_expression" || call.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut args = arguments
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let argument = args.next()?;
    args.next().is_none().then_some(argument)
}

/// Sorted, deduped [`collect_tested_idents`] of a condition, capped like
/// `condition_vars`.
pub(in crate::cfg) fn tested_condition_vars(
    cond: Node,
    lang: &str,
    code: &[u8],
) -> Option<Vec<String>> {
    if cfg!(feature = "dynamic") && !crate::cfg::lower::stores::is_js_ts_lang(lang) {
        return None;
    }
    let mut tested = Vec::new();
    collect_tested_idents(cond, lang, code, &mut tested);
    tested.sort();
    tested.dedup();
    tested.truncate(MAX_COND_VARS);
    Some(tested)
}

/// Detect leading negation and return the inner expression.
///
/// Handles:
/// - `!expr` (unary_expression / prefix_unary_expression with `!` operator)
/// - `not expr` (Python `not_operator`, Ruby)
///
/// NOTE: Ruby `unless` is NOT handled here. The CFG builder already swaps
/// True/False edges for `unless` (cfg.rs lines 2076-2085), so the edge labels
/// encode the correct branch semantics. Setting `condition_negated=true` here
/// would cause a double-negation in `compute_succ_states`, applying validation
/// to the wrong branch.
pub(in crate::cfg) fn detect_negation<'a>(
    cond: Node<'a>,
    _if_ast: Node<'a>,
    _lang: &str,
) -> (Node<'a>, bool) {
    // Unwrap parenthesized_expression, JS/Java/PHP wrap if-conditions in parens.
    // This lets us detect negation inside: `if (!expr)` → cond is `(!expr)`.
    let cond = if cond.fkind() == "parenthesized_expression" {
        cond.child_by_field_name("expression")
            .or_else(|| {
                let mut cursor = cond.walk();
                cond.children(&mut cursor)
                    .find(|c| c.fkind() != "(" && c.fkind() != ")")
            })
            .unwrap_or(cond)
    } else {
        cond
    };

    // `!expr` appears as unary_expression, not_operator, or prefix_unary_expression
    // with a `!` or `not` operator child.  PHP's tree-sitter grammar emits
    // `unary_op_expression` for unary `!` (and `-`/`+`/`~`) — without it,
    // `if (!validate($x))` carries `condition_negated=false` and the
    // True branch is treated as the validated path even though it is the
    // rejection path, leaving downstream sinks unsuppressed.
    let is_negation_wrapper = matches!(
        cond.fkind(),
        "unary_expression"
            | "not_operator"
            | "prefix_unary_expression"
            | "unary_not"
            | "unary_op_expression"
    );

    if is_negation_wrapper {
        // Check if the first child is a `!` or `not` operator.
        let has_not = cond
            .child(0)
            .is_some_and(|c| c.fkind() == "!" || c.fkind() == "not");

        if has_not {
            // Return the operand (inner expression after the `!` / `not`).
            let inner = cond
                .child_by_field_name("argument")
                .or_else(|| cond.child_by_field_name("operand"))
                .or_else(|| {
                    // Last non-operator child.
                    let mut cursor = cond.walk();
                    cond.children(&mut cursor)
                        .filter(|c| c.fkind() != "!" && c.fkind() != "not")
                        .last()
                })
                .unwrap_or(cond);
            return (inner, true);
        }
    }

    (cond, false)
}

pub(in crate::cfg) fn extract_bin_op(ast: Node, lang: &str) -> Option<BinOp> {
    // Find the binary expression node: either ast itself or immediate child.
    let bin_expr = find_single_binary_expr(ast, lang)?;

    // Walk children to find the operator token (anonymous node between operands).
    let mut cursor = bin_expr.walk();
    for child in bin_expr.children(&mut cursor) {
        if child.is_named() {
            continue; // Skip named children (operands)
        }
        let kind = child.fkind();
        return match kind {
            "+" => Some(BinOp::Add),
            "-" => Some(BinOp::Sub),
            "*" => Some(BinOp::Mul),
            "/" => Some(BinOp::Div),
            "%" => Some(BinOp::Mod),
            // Bitwise (single-char tokens, no conflict with && / ||)
            "&" => Some(BinOp::BitAnd),
            "|" => Some(BinOp::BitOr),
            "^" => Some(BinOp::BitXor),
            "<<" => Some(BinOp::LeftShift),
            ">>" => Some(BinOp::RightShift),
            // Comparison (=== / !== are JS/TS strict equality)
            "==" | "===" => Some(BinOp::Eq),
            "!=" | "!==" => Some(BinOp::NotEq),
            "<" => Some(BinOp::Lt),
            "<=" => Some(BinOp::LtEq),
            ">" => Some(BinOp::Gt),
            ">=" => Some(BinOp::GtEq),
            _ => None, // Boolean (&&, ||), assignment ops, etc.
        };
    }
    None
}

/// Arithmetic operator of a read-modify-write assignment, taken from its
/// operator token and never from a binary expression inside the right-hand
/// side (`s += a - b` is an `Add`, not a `Sub`).
///
/// `None` for operators without an integer `BinOp` (`.=`, `||=`, `??=`,
/// `**=`, `>>>=`, `//=`) and for operators Python and Ruby overload on
/// strings, paths and collections: `*=` (repetition), `%=` (formatting),
/// `/=` (`pathlib` join), `|=` / `&=` / `^=` (set and dict merge) and Ruby
/// `<<=` (append).  A `BinOp` other than `Add` types the result `Int`,
/// which would hide a string payload from type-suppressible sinks.
pub(in crate::cfg) fn rmw_bin_op(op: &str, lang: &str) -> Option<BinOp> {
    let overloaded = matches!(lang, "python" | "ruby");
    match op {
        "+=" | "++" => Some(BinOp::Add),
        "-=" | "--" => Some(BinOp::Sub),
        ">>=" => Some(BinOp::RightShift),
        "<<=" if lang != "ruby" => Some(BinOp::LeftShift),
        _ if overloaded => None,
        "*=" => Some(BinOp::Mul),
        "/=" => Some(BinOp::Div),
        "%=" => Some(BinOp::Mod),
        "&=" => Some(BinOp::BitAnd),
        "|=" => Some(BinOp::BitOr),
        "^=" => Some(BinOp::BitXor),
        _ => None,
    }
}

/// Integer operand of a read-modify-write assignment: `1` for `++` / `--`,
/// otherwise an integer-literal right-hand side.  Only meaningful when
/// [`rmw_bin_op`] yields an operator.
pub(in crate::cfg) fn rmw_bin_op_const(rmw: &RmwAssign, code: &[u8]) -> Option<i64> {
    let rhs = match rmw.value {
        None => return Some(1),
        Some(rhs) => rhs,
    };
    // Go wraps both sides of `x += 1` in a one-element `expression_list`.
    let rhs = if rhs.fkind() == "expression_list" && rhs.named_child_count() == 1 {
        rhs.named_child(0)?
    } else {
        rhs
    };
    parse_int_literal(unwrap_parens(rhs), code)
}

/// Parse an integer literal node to its `i64` value, honouring hex / octal /
/// binary radix prefixes and Java/Rust digit separators (`1_000`).  Returns
/// `None` for floats, non-literals, or values that overflow `i64`.
pub(in crate::cfg) fn parse_int_literal(node: Node, code: &[u8]) -> Option<i64> {
    let kind = node.fkind();
    let is_int = matches!(
        kind,
        "integer"
            | "integer_literal"
            | "int_literal"
            | "number"
            | "number_literal"
            | "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
    );
    if !is_int {
        return None;
    }
    let raw = slice_str(code, node.start_byte(), node.end_byte())?.trim();
    // Strip Java long suffix and digit separators.
    let cleaned: String = raw
        .trim_end_matches(['l', 'L'])
        .chars()
        .filter(|c| *c != '_')
        .collect();
    if let Ok(v) = cleaned.parse::<i64>() {
        return Some(v);
    }
    if let Some(h) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        return i64::from_str_radix(h, 16).ok();
    }
    if let Some(o) = cleaned
        .strip_prefix("0o")
        .or_else(|| cleaned.strip_prefix("0O"))
    {
        return i64::from_str_radix(o, 8).ok();
    }
    if let Some(b) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        return i64::from_str_radix(b, 2).ok();
    }
    None
}

/// Map the operator token of a binary expression node to a [`BinOp`].
/// Scans for the single anonymous operator child (operands are named).
/// Returns `None` for boolean operators (`&&` / `||`), assignment, or any
/// token not in the arithmetic / bitwise / comparison set — those make the
/// enclosing [`CondArith`] build bail.
fn binary_op_token(node: Node) -> Option<BinOp> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.is_named() {
            continue;
        }
        return match child.fkind() {
            "+" => Some(BinOp::Add),
            "-" => Some(BinOp::Sub),
            "*" => Some(BinOp::Mul),
            "/" => Some(BinOp::Div),
            "%" => Some(BinOp::Mod),
            "&" => Some(BinOp::BitAnd),
            "|" => Some(BinOp::BitOr),
            "^" => Some(BinOp::BitXor),
            "<<" => Some(BinOp::LeftShift),
            ">>" => Some(BinOp::RightShift),
            "==" | "===" => Some(BinOp::Eq),
            "!=" | "!==" => Some(BinOp::NotEq),
            "<" => Some(BinOp::Lt),
            "<=" => Some(BinOp::LtEq),
            ">" => Some(BinOp::Gt),
            ">=" => Some(BinOp::GtEq),
            _ => None,
        };
    }
    None
}

/// Build a [`CondArith`] tree from a condition AST subtree, or `None` if the
/// condition is not a pure integer-arithmetic + comparison expression.  Uses
/// the real tree-sitter node so operator precedence and parentheses are
/// already encoded in the tree shape — no text parsing.  Conservative by
/// construction: any unrecognised node kind (call, field access, string,
/// boolean `&&`/`||`, unary `!`) returns `None`, which disables folding for
/// that branch (never a wrong fold).  Depth-bounded to guard against
/// pathological nesting.
pub(in crate::cfg) fn build_cond_arith(
    node: Node,
    lang: &str,
    code: &[u8],
    depth: u32,
) -> Option<CondArith> {
    if depth > 64 {
        return None;
    }
    let kind = node.fkind();

    // Unwrap parentheses (transparent to value).
    if matches!(
        kind,
        "parenthesized_expression" | "parenthesized" | "parenthesized_statement"
    ) {
        let inner = node.named_child(0)?;
        return build_cond_arith(inner, lang, code, depth + 1);
    }

    if let Some(n) = parse_int_literal(node, code) {
        return Some(CondArith::Lit(n));
    }

    // Bare identifier (reject dotted paths / field access — those are not
    // captured here; only a plain local whose const value we can resolve).
    if matches!(kind, "identifier" | "simple_identifier") {
        let name = text_of(node, code)?;
        if !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
        {
            return Some(CondArith::Var(name));
        }
        return None;
    }

    // Unary `-` only (boolean `!` / `not` is intentionally unsupported: its
    // operand would be a boolean, which `CondArith::eval` rejects, so folding
    // a negated condition is left to the conservative `None` path).
    if matches!(
        kind,
        "unary_expression" | "unary_operator" | "prefix_unary_expression" | "unary"
    ) {
        let operand = node.named_child(0)?;
        let mut cursor = node.walk();
        let is_neg = node
            .children(&mut cursor)
            .any(|c| !c.is_named() && c.fkind() == "-");
        if is_neg {
            return Some(CondArith::Neg(Box::new(build_cond_arith(
                operand,
                lang,
                code,
                depth + 1,
            )?)));
        }
        return None;
    }

    // Binary arithmetic / comparison: exactly two operands + one operator.
    if is_binary_expr_kind(kind, lang) {
        if node.named_child_count() != 2 {
            return None; // chained comparison (Python `a < b < c`) etc.
        }
        let op = binary_op_token(node)?;
        let lhs = build_cond_arith(node.named_child(0)?, lang, code, depth + 1)?;
        let rhs = build_cond_arith(node.named_child(1)?, lang, code, depth + 1)?;
        return Some(CondArith::Bin(op, Box::new(lhs), Box::new(rhs)));
    }

    None
}

/// Extract the numeric literal operand from a binary expression.
///
/// When a binary expression has one identifier operand (captured in `uses`)
/// and one numeric literal operand, this returns the parsed literal value.
/// Used for abstract-domain transfer when the SSA only has the identifier use.
pub(in crate::cfg) fn extract_bin_op_const(ast: Node, lang: &str, code: &[u8]) -> Option<i64> {
    let bin_expr = find_single_binary_expr(ast, lang)?;
    // Look for a numeric literal child
    let left = bin_expr.named_child(0)?;
    let right = bin_expr.named_child(1)?;

    fn try_parse_number(n: Node, code: &[u8]) -> Option<i64> {
        let kind = n.fkind();
        if kind == "number"
            || kind == "integer"
            || kind == "integer_literal"
            || kind == "number_literal"
            || kind == "float"
        {
            let text = slice_str(code, n.start_byte(), n.end_byte())?.trim();
            // Try standard decimal parse first
            if let Ok(v) = text.parse::<i64>() {
                return Some(v);
            }
            // Try hex (0x...), octal (0o...), binary (0b...) prefixed literals
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                return i64::from_str_radix(hex, 16).ok();
            }
            if let Some(oct) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
                return i64::from_str_radix(oct, 8).ok();
            }
            if let Some(bin) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
                return i64::from_str_radix(bin, 2).ok();
            }
            None
        } else {
            None
        }
    }

    // Try left, then right, one of them should be a literal
    try_parse_number(left, code).or_else(|| try_parse_number(right, code))
}

/// Detect whether the expression(s) in `ast` produce a boolean-only result
/// rooted in equality/inequality comparisons against literals.
///
/// True when `ast` is (or wraps) either:
/// - a direct equality comparison (`==` / `!=` / `===` / `!==`) with exactly
///   one literal operand, or
/// - a compound boolean expression (`&&`, `||`, `!`, `and`, `or`, `not`)
///   whose every leaf is a qualifying equality comparison.
///
/// Covers JS/TS `binary_expression`, Python `comparison_operator`, Ruby
/// `binary`, and languages that share the `binary_expression` kind (Java, Go,
/// PHP, C/C++, Rust). Compound chains like `a === 'x' || b === 'y'` qualify
/// because their result is provably a boolean even though the taint engine
/// sees all leaf operands on a single CFG Assign node.
///
/// The SSA taint transfer uses this flag to suppress propagation of operand
/// taint into the boolean result: the outcome carries no attacker-controlled
/// data, so downstream ternaries/branches should not inherit operand caps.
pub(in crate::cfg) fn detect_eq_with_const(ast: Node, lang: &str) -> bool {
    // Prefer inspecting the RHS of assignment-like wrappers, so flags on e.g.
    // `var ok = a === 'x' || b === 'y'` examine the full right-hand side.
    let target = assignment_rhs(ast).unwrap_or(ast);
    is_boolean_eq_const_tree(target, lang)
}

/// Recursive predicate: does `node` evaluate to a boolean whose value is
/// determined solely by equality comparisons against literals, joined by
/// boolean operators? Parentheses, `!`/`not`, and `&&`/`||`/`and`/`or` are
/// transparent; every leaf must be a direct equality-with-constant.
fn is_boolean_eq_const_tree(node: Node, lang: &str) -> bool {
    match node.fkind() {
        "parenthesized_expression" => node
            .named_child(0)
            .is_some_and(|c| is_boolean_eq_const_tree(c, lang)),
        "unary_expression" | "not_operator" => {
            // `!` / `not`, operator is an anonymous child; operand is the
            // single named child.
            let mut w = node.walk();
            let mut op_is_not = false;
            for child in node.children(&mut w) {
                if !child.is_named() && matches!(child.fkind(), "!" | "not") {
                    op_is_not = true;
                    break;
                }
            }
            if !op_is_not {
                return false;
            }
            node.named_child(0)
                .is_some_and(|c| is_boolean_eq_const_tree(c, lang))
        }
        "boolean_operator" => {
            // Python `and`/`or`, operands are named children.
            let l = node.named_child(0);
            let r = node.named_child(1);
            l.is_some_and(|n| is_boolean_eq_const_tree(n, lang))
                && r.is_some_and(|n| is_boolean_eq_const_tree(n, lang))
        }
        _ => {
            if !is_binary_expr_kind(node.fkind(), lang) {
                return false;
            }
            let op = binary_operator_token(node);
            match op.as_deref() {
                Some("&&") | Some("||") | Some("and") | Some("or") => {
                    node.named_child(0)
                        .is_some_and(|l| is_boolean_eq_const_tree(l, lang))
                        && node
                            .named_child(1)
                            .is_some_and(|r| is_boolean_eq_const_tree(r, lang))
                }
                Some("==") | Some("===") | Some("!=") | Some("!==") => {
                    let Some(left) = node.named_child(0) else {
                        return false;
                    };
                    let Some(right) = node.named_child(1) else {
                        return false;
                    };
                    let left_lit = is_equality_literal_kind(left.fkind());
                    let right_lit = is_equality_literal_kind(right.fkind());
                    // Exactly one side literal. Both-literal is constant-fold
                    // territory; neither-literal is a generic identity check
                    // whose operands may both be tainted.
                    left_lit ^ right_lit
                }
                _ => false,
            }
        }
    }
}

/// Return the anonymous operator token text of a binary expression node.
fn binary_operator_token(node: Node) -> Option<String> {
    let mut w = node.walk();
    for child in node.children(&mut w) {
        if !child.is_named() {
            return Some(child.fkind().to_string());
        }
    }
    None
}

/// Literal kinds accepted for equality-with-constant detection. Conservatively
/// limited to scalar literals across the supported tree-sitter grammars.
fn is_equality_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        // Strings
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "encapsed_string"
            // Numbers
            | "number"
            | "integer"
            | "float"
            | "integer_literal"
            | "float_literal"
            | "number_literal"
            | "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "decimal_floating_point_literal"
            | "hex_floating_point_literal"
            // Null / nil / none / undefined
            | "null"
            | "null_literal"
            | "nil"
            | "none"
            | "undefined"
            // Booleans
            | "true"
            | "false"
            | "boolean_literal"
    )
}

/// Find a single binary expression node at or directly under `ast`.
///
/// Returns `None` if there are zero or multiple binary expressions
/// (ambiguous). Only descends one level into assignment/expression wrappers.
fn find_single_binary_expr<'a>(ast: Node<'a>, lang: &str) -> Option<Node<'a>> {
    let ast_kind = ast.fkind();

    // Check if ast itself is a binary expression
    if is_binary_expr_kind(ast_kind, lang) {
        // Verify it has exactly 2 named children (left, right), no nesting
        let named_count = ast.named_child_count();
        if named_count == 2 {
            // Ensure neither child is itself a binary expression (that would
            // mean the operator is for a compound expression like `a + b * c`)
            let left = ast.named_child(0);
            let right = ast.named_child(1);
            let left_is_bin = left.is_some_and(|n| is_binary_expr_kind(n.fkind(), lang));
            let right_is_bin = right.is_some_and(|n| is_binary_expr_kind(n.fkind(), lang));
            if !left_is_bin && !right_is_bin {
                return Some(ast);
            }
        }
        return None; // Nested or complex
    }

    // Check one level down for assignment wrappers, expression statements, etc.
    let wrapper_kinds = [
        "expression_statement",
        "assignment_expression",
        "assignment",
        "variable_declaration",
        "variable_declarator",
        "short_var_declaration",
        "lexical_declaration",
    ];
    if wrapper_kinds.contains(&ast_kind) || ast_kind.ends_with("_statement") {
        let mut found: Option<Node<'a>> = None;
        let mut cursor = ast.walk();
        for child in ast.named_children(&mut cursor) {
            if is_binary_expr_kind(child.fkind(), lang) {
                if found.is_some() {
                    return None; // Multiple binary expressions → ambiguous
                }
                // Same check: must have exactly 2 non-binary named children
                if child.named_child_count() == 2 {
                    let l = child.named_child(0);
                    let r = child.named_child(1);
                    let l_bin = l.is_some_and(|n| is_binary_expr_kind(n.fkind(), lang));
                    let r_bin = r.is_some_and(|n| is_binary_expr_kind(n.fkind(), lang));
                    if !l_bin && !r_bin {
                        found = Some(child);
                    }
                }
            } else if wrapper_kinds.contains(&child.fkind()) {
                // Recurse one more level into nested wrappers (e.g.,
                // variable_declaration → variable_declarator → binary_expression)
                let mut inner_cursor = child.walk();
                for grandchild in child.named_children(&mut inner_cursor) {
                    if is_binary_expr_kind(grandchild.fkind(), lang) {
                        if found.is_some() {
                            return None;
                        }
                        if grandchild.named_child_count() == 2 {
                            let l = grandchild.named_child(0);
                            let r = grandchild.named_child(1);
                            let l_bin = l.is_some_and(|n| is_binary_expr_kind(n.fkind(), lang));
                            let r_bin = r.is_some_and(|n| is_binary_expr_kind(n.fkind(), lang));
                            if !l_bin && !r_bin {
                                found = Some(grandchild);
                            }
                        }
                    }
                }
            }
        }
        return found;
    }

    None
}

/// Check if an AST node kind is a binary expression in the given language.
///
/// Python uses `binary_operator` for arithmetic/bitwise and
/// `comparison_operator` for comparisons. Chained Python comparisons
/// (`a < b < c`) have 3+ named children and are rejected by the
/// `named_child_count() == 2` guard in `find_single_binary_expr`.
fn is_binary_expr_kind(kind: &str, lang: &str) -> bool {
    match lang {
        "python" => kind == "binary_operator" || kind == "comparison_operator",
        "ruby" => kind == "binary",
        _ => kind == "binary_expression",
    }
}
