//! Java HTML encoders written as a character loop.
//!
//! Projects often carry their own HTML escaper instead of a library one:
//!
//! ```java
//! StringBuilder buf = new StringBuilder(text.length() + 64);
//! for (int i = 0; i < text.length(); i++) {
//!     char ch = text.charAt(i);
//!     if (ch == '<') buf.append("&lt;");
//!     else if (ch == '>') buf.append("&gt;");
//!     ...
//!     else buf.append(ch);
//! }
//! return buf.toString();
//! ```
//!
//! [`to_string_is_html_encoded`] proves, from the method's AST, that a local
//! builder only ever receives string or number literals and characters that
//! were compared unequal to every HTML metacharacter (`<`, `>`, `&`, `"`,
//! `'`) on the way to the append.  The builder's `toString()` then holds no
//! markup the input controls, so the call gets a same-node
//! `Sanitizer(HTML_ESCAPE)`.  Other caps are left alone: the text can still
//! carry SQL or shell metacharacters.
//!
//! The proof is about the builder alone.  It does not need the method to
//! return the builder, and any other value the method returns keeps its
//! own taint.

use super::helpers::node_str;
use crate::cfg::fast_kind::FastKind;
use tree_sitter::Node;

/// The characters a value must have been compared unequal to before it is
/// appended raw: the HTML metacharacters of element and quoted attribute
/// contexts.
const HTML_METACHARS: [char; 5] = ['<', '>', '&', '"', '\''];

/// Whether `call` is `b.toString()` on a local `StringBuilder` /
/// `StringBuffer` `b` whose every use in the enclosing method appends only
/// literals and HTML-safe characters (see the module docs).
pub(super) fn to_string_is_html_encoded(call: Node, code: &[u8]) -> bool {
    if call.fkind() != "method_invocation"
        || call
            .child_by_field_name("name")
            .and_then(|n| node_str(n, code))
            != Some("toString")
        || call
            .child_by_field_name("arguments")
            .is_none_or(|a| a.named_child_count() != 0)
    {
        return false;
    }
    let Some(object) = call.child_by_field_name("object") else {
        return false;
    };
    if object.fkind() != "identifier" {
        return false;
    }
    let Some(builder) = node_str(object, code) else {
        return false;
    };
    let Some(method) = enclosing_method(call) else {
        return false;
    };
    builder_is_html_encoded(method, builder, code)
}

/// The method or constructor declaration that holds `node`.
fn enclosing_method(node: Node) -> Option<Node> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        match n.fkind() {
            "method_declaration" | "constructor_declaration" => return Some(n),
            "class_body" | "interface_body" | "enum_body" | "program" => return None,
            _ => cur = n.parent(),
        }
    }
    None
}

/// Every identifier node in `root` spelled `name`, in source order.
fn identifiers_named<'t>(root: Node<'t>, name: &str, code: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.fkind() == "identifier" {
            if node_str(n, code) == Some(name) {
                out.push(n);
            }
            continue;
        }
        let mut cursor = n.walk();
        for child in n.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    out.sort_by_key(|n| n.start_byte());
    out
}

/// Whether `n` is the `field` of a `this.x` / `obj.x` access rather than a
/// reference to a local.
fn is_member_name(n: Node) -> bool {
    n.parent().is_some_and(|p| {
        p.fkind() == "field_access"
            && p.child_by_field_name("field")
                .is_some_and(|f| f.id() == n.id())
    })
}

fn builder_is_html_encoded(method: Node, builder: &str, code: &[u8]) -> bool {
    let mut declared = 0usize;
    for ident in identifiers_named(method, builder, code) {
        if is_member_name(ident) {
            continue;
        }
        let Some(parent) = ident.parent() else {
            return false;
        };
        let is_field = |p: Node, f: &str| {
            p.child_by_field_name(f)
                .is_some_and(|c| c.id() == ident.id())
        };
        match parent.fkind() {
            "variable_declarator" if is_field(parent, "name") => {
                if !builder_declaration_is_empty(parent, code) {
                    return false;
                }
                declared += 1;
            }
            "method_invocation" if is_field(parent, "object") => {
                if !builder_chain_is_safe(parent, method, code) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    declared == 1
}

/// `StringBuilder b = new StringBuilder(<capacity>)`, a local declaration of
/// an empty builder.
fn builder_declaration_is_empty(declarator: Node, code: &[u8]) -> bool {
    let Some(decl) = declarator.parent() else {
        return false;
    };
    if decl.fkind() != "local_variable_declaration" {
        return false;
    }
    let Some(value) = declarator.child_by_field_name("value") else {
        return false;
    };
    if value.fkind() != "object_creation_expression" {
        return false;
    }
    let builder_type = |n: Option<Node>| {
        n.and_then(|t| node_str(t, code)).is_some_and(|t| {
            let leaf = t.rsplit('.').next().unwrap_or(t);
            matches!(leaf, "StringBuilder" | "StringBuffer")
        })
    };
    let declared_type = decl.child_by_field_name("type");
    if !(builder_type(declared_type)
        || declared_type.and_then(|t| node_str(t, code)) == Some("var"))
    {
        return false;
    }
    if !builder_type(value.child_by_field_name("type")) {
        return false;
    }
    // A class body (`new StringBuilder() { ... }`) could override append.
    if value
        .named_children(&mut value.walk())
        .any(|c| c.fkind() == "class_body")
    {
        return false;
    }
    let Some(args) = value.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let all_capacity = args
        .named_children(&mut cursor)
        .all(|a| is_capacity_expr(a, code));
    all_capacity && args.named_child_count() <= 1
}

/// An initial capacity: integer literals and `x.length()` / `x.size()`
/// combined with arithmetic.  A bare identifier is refused, since
/// `new StringBuilder(s)` copies a string.
fn is_capacity_expr(n: Node, code: &[u8]) -> bool {
    match n.fkind() {
        "decimal_integer_literal" | "hex_integer_literal" => true,
        "parenthesized_expression" => n.named_child(0).is_some_and(|c| is_capacity_expr(c, code)),
        "binary_expression" => {
            let op = n
                .child_by_field_name("operator")
                .and_then(|o| node_str(o, code));
            matches!(op, Some("+" | "-" | "*" | "/"))
                && n.child_by_field_name("left")
                    .is_some_and(|l| is_capacity_expr(l, code))
                && n.child_by_field_name("right")
                    .is_some_and(|r| is_capacity_expr(r, code))
        }
        "method_invocation" => {
            let name = n
                .child_by_field_name("name")
                .and_then(|m| node_str(m, code));
            matches!(name, Some("length" | "size"))
                && n.child_by_field_name("arguments")
                    .is_some_and(|a| a.named_child_count() == 0)
        }
        _ => false,
    }
}

/// A use `b.m1(..).m2(..)...` of the builder: every link is an `append` of
/// a safe operand, except that the chain may end in `toString()` or
/// `length()`.  A chain that ends in `append` must be a discarded
/// statement, so the builder does not escape through its return value.
fn builder_chain_is_safe(first: Node, method: Node, code: &[u8]) -> bool {
    let mut call = first;
    loop {
        let name = call
            .child_by_field_name("name")
            .and_then(|n| node_str(n, code));
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        match name {
            Some("append") => {
                if args.named_child_count() != 1 {
                    return false;
                }
                let Some(arg) = args.named_child(0) else {
                    return false;
                };
                if !append_operand_is_safe(arg, method, code) {
                    return false;
                }
            }
            Some("toString" | "length") if args.named_child_count() == 0 => {
                return call.parent().is_none_or(|p| !is_chain_link(p, call));
            }
            _ => return false,
        }
        match call.parent() {
            Some(p) if is_chain_link(p, call) => call = p,
            Some(p) => return p.fkind() == "expression_statement",
            None => return false,
        }
    }
}

/// Whether `parent` is a method call on the value of `call`.
fn is_chain_link(parent: Node, call: Node) -> bool {
    parent.fkind() == "method_invocation"
        && parent
            .child_by_field_name("object")
            .is_some_and(|o| o.id() == call.id())
}

/// An appended operand that carries no input-controlled markup: a literal,
/// a choice or concatenation of literals, or a character variable proven
/// unequal to every HTML metacharacter at the append.
fn append_operand_is_safe(n: Node, method: Node, code: &[u8]) -> bool {
    match n.fkind() {
        "string_literal"
        | "character_literal"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "true"
        | "false"
        | "null_literal" => true,
        "parenthesized_expression" => n
            .named_child(0)
            .is_some_and(|c| append_operand_is_safe(c, method, code)),
        "ternary_expression" => {
            n.child_by_field_name("consequence")
                .is_some_and(|c| append_operand_is_safe(c, method, code))
                && n.child_by_field_name("alternative")
                    .is_some_and(|c| append_operand_is_safe(c, method, code))
        }
        "binary_expression" => {
            n.child_by_field_name("operator")
                .and_then(|o| node_str(o, code))
                == Some("+")
                && n.child_by_field_name("left")
                    .is_some_and(|c| append_operand_is_safe(c, method, code))
                && n.child_by_field_name("right")
                    .is_some_and(|c| append_operand_is_safe(c, method, code))
        }
        "cast_expression" => n
            .child_by_field_name("value")
            .is_some_and(|c| append_operand_is_safe(c, method, code)),
        "identifier" => {
            node_str(n, code).is_some_and(|name| char_is_html_safe_at(name, n, method, code))
        }
        _ => false,
    }
}

/// Whether the character variable `name`, read at `at`, has been compared
/// unequal to every HTML metacharacter on each path to `at`.
fn char_is_html_safe_at(name: &str, at: Node, method: Node, code: &[u8]) -> bool {
    let Some(scope) = single_char_local(name, method, code) else {
        return false;
    };
    let mut excluded: Vec<char> = Vec::new();
    let mut prev = at;
    let mut cur = at.parent();
    while let Some(node) = cur {
        if node.id() == method.id() {
            break;
        }
        // Facts are only about the local: a test outside its scope reads
        // another variable of the same name.
        let in_scope = scope.holds(node);
        match node.fkind() {
            "if_statement" if in_scope => {
                let cond = node
                    .child_by_field_name("condition")
                    .map(|c| unwrap_parens(c));
                if let Some(cond) = cond {
                    if node
                        .child_by_field_name("alternative")
                        .is_some_and(|a| a.id() == prev.id())
                    {
                        equal_chars(cond, name, code, &mut excluded);
                    } else if node
                        .child_by_field_name("consequence")
                        .is_some_and(|c| c.id() == prev.id())
                    {
                        unequal_chars(cond, name, code, &mut excluded);
                    }
                }
            }
            "block" | "switch_block_statement_group" if scope.contains(node) => {
                exiting_tests_before(node, prev, scope.after, name, code, &mut excluded);
                if in_scope && node.fkind() == "switch_block_statement_group" {
                    default_group_exclusions(node, name, code, &mut excluded);
                }
            }
            "switch_rule" if in_scope => default_rule_exclusions(node, name, code, &mut excluded),
            _ => {}
        }
        prev = node;
        cur = node.parent();
    }
    HTML_METACHARS.iter().all(|c| excluded.contains(c))
}

/// The scope node of the method's only local named `name`, when it is a
/// character or integer that is never assigned after its declaration:
/// `char ch = ...;` (the enclosing block) or `for (char ch : ...)` (the
/// loop).
fn single_char_local<'t>(name: &str, method: Node<'t>, code: &[u8]) -> Option<ScopeNode<'t>> {
    let mut scope = None;
    for ident in identifiers_named(method, name, code) {
        if is_member_name(ident) {
            continue;
        }
        let parent = ident.parent()?;
        let is_field = |f: &str| {
            parent
                .child_by_field_name(f)
                .is_some_and(|c| c.id() == ident.id())
        };
        match parent.fkind() {
            "variable_declarator" if is_field("name") => {
                let decl = parent.parent()?;
                if decl.fkind() != "local_variable_declaration"
                    || !is_char_type(decl.child_by_field_name("type")?, code)
                    || scope.is_some()
                {
                    return None;
                }
                scope = Some(ScopeNode {
                    node: decl.parent()?,
                    after: decl.start_byte(),
                });
            }
            "enhanced_for_statement" if is_field("name") => {
                if !is_char_type(parent.child_by_field_name("type")?, code) || scope.is_some() {
                    return None;
                }
                scope = Some(ScopeNode {
                    node: parent,
                    after: parent.start_byte(),
                });
            }
            "formal_parameter" | "catch_formal_parameter" | "inferred_parameters" => return None,
            "lambda_expression" if is_field("parameters") => return None,
            "assignment_expression" if is_field("left") => return None,
            "update_expression" => return None,
            _ => {}
        }
    }
    scope
}

/// Where a local is visible: inside `node`, after byte `after`.
#[derive(Clone, Copy)]
struct ScopeNode<'t> {
    node: Node<'t>,
    after: usize,
}

impl ScopeNode<'_> {
    /// `n` lies inside the scope node.
    fn contains(&self, n: Node) -> bool {
        n.start_byte() >= self.node.start_byte() && n.end_byte() <= self.node.end_byte()
    }

    /// `n` lies inside the scope node and after the declaration, so every
    /// mention of the name in it reads the local.
    fn holds(&self, n: Node) -> bool {
        self.contains(n) && n.start_byte() > self.after
    }
}

fn is_char_type(ty: Node, code: &[u8]) -> bool {
    match ty.fkind() {
        "integral_type" => true,
        "type_identifier" => node_str(ty, code) == Some("Character"),
        _ => false,
    }
}

fn unwrap_parens(mut n: Node) -> Node {
    while n.fkind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

/// Characters `c` must differ from when `cond` is false: the literals of
/// `c == 'x'` tests joined by `||` (each disjunct is false on its own).
fn equal_chars(cond: Node, name: &str, code: &[u8], out: &mut Vec<char>) {
    let cond = unwrap_parens(cond);
    match cond.fkind() {
        "binary_expression" => match operator(cond, code) {
            Some("||") => {
                for f in ["left", "right"] {
                    if let Some(side) = cond.child_by_field_name(f) {
                        equal_chars(side, name, code, out);
                    }
                }
            }
            Some("==") => out.extend(compared_char(cond, name, code)),
            _ => {}
        },
        "unary_expression" if operator(cond, code) == Some("!") => {
            if let Some(inner) = cond.child_by_field_name("operand") {
                unequal_chars(inner, name, code, out);
            }
        }
        _ => {}
    }
}

/// Characters `c` must differ from when `cond` is true: the literals of
/// `c != 'x'` tests joined by `&&`.
fn unequal_chars(cond: Node, name: &str, code: &[u8], out: &mut Vec<char>) {
    let cond = unwrap_parens(cond);
    match cond.fkind() {
        "binary_expression" => match operator(cond, code) {
            Some("&&") => {
                for f in ["left", "right"] {
                    if let Some(side) = cond.child_by_field_name(f) {
                        unequal_chars(side, name, code, out);
                    }
                }
            }
            Some("!=") => out.extend(compared_char(cond, name, code)),
            _ => {}
        },
        "unary_expression" if operator(cond, code) == Some("!") => {
            if let Some(inner) = cond.child_by_field_name("operand") {
                equal_chars(inner, name, code, out);
            }
        }
        _ => {}
    }
}

fn operator<'c>(n: Node, code: &'c [u8]) -> Option<&'c str> {
    n.child_by_field_name("operator")
        .and_then(|o| node_str(o, code))
}

/// The character literal compared with the variable `name` in a binary
/// comparison (`name OP 'x'` or `'x' OP name`).
fn compared_char(cmp: Node, name: &str, code: &[u8]) -> Option<char> {
    let left = unwrap_parens(cmp.child_by_field_name("left")?);
    let right = unwrap_parens(cmp.child_by_field_name("right")?);
    let is_var = |n: Node| n.fkind() == "identifier" && node_str(n, code) == Some(name);
    let lit = if is_var(left) {
        right
    } else if is_var(right) {
        left
    } else {
        return None;
    };
    if lit.fkind() != "character_literal" {
        return None;
    }
    decode_char_literal(node_str(lit, code)?)
}

/// The value of a Java character literal such as `'<'`, `'\''` or
/// `'\u003c'`.
fn decode_char_literal(text: &str) -> Option<char> {
    let inner = text.strip_prefix('\'')?.strip_suffix('\'')?;
    let mut chars = inner.chars();
    let first = chars.next()?;
    if first != '\\' {
        return chars.next().is_none().then_some(first);
    }
    let rest: String = chars.collect();
    match rest.as_str() {
        "'" => Some('\''),
        "\"" => Some('"'),
        "\\" => Some('\\'),
        "n" => Some('\n'),
        "r" => Some('\r'),
        "t" => Some('\t'),
        "b" => Some('\u{8}'),
        "f" => Some('\u{c}'),
        "s" => Some(' '),
        "0" => Some('\0'),
        r => {
            let hex = r.trim_start_matches('u');
            (hex.len() == 4 && r.starts_with('u'))
                .then(|| u32::from_str_radix(hex, 16).ok().and_then(char::from_u32))
                .flatten()
        }
    }
}

/// For a block, the characters ruled out by earlier statements of the same
/// block that test the variable and leave the block when the test holds:
/// `if (c == '<') { ...; continue; }` means `c != '<'` afterwards.  Only
/// statements after byte `after` (the declaration) count.
fn exiting_tests_before(
    block: Node,
    upto: Node,
    after: usize,
    name: &str,
    code: &[u8],
    out: &mut Vec<char>,
) {
    let mut cursor = block.walk();
    for stmt in block.named_children(&mut cursor) {
        if stmt.start_byte() >= upto.start_byte() {
            break;
        }
        if stmt.start_byte() <= after
            || stmt.fkind() != "if_statement"
            || stmt.child_by_field_name("alternative").is_some()
        {
            continue;
        }
        let exits = stmt
            .child_by_field_name("consequence")
            .is_some_and(always_leaves);
        if exits && let Some(cond) = stmt.child_by_field_name("condition") {
            equal_chars(cond, name, code, out);
        }
    }
}

/// Whether running `stmt` to completion always leaves the enclosing block
/// (it ends in `continue`, `break`, `return`, `throw` or `yield`).
fn always_leaves(stmt: Node) -> bool {
    match stmt.fkind() {
        "continue_statement" | "break_statement" | "return_statement" | "throw_statement"
        | "yield_statement" => true,
        "block" => last_named_child(stmt).is_some_and(always_leaves),
        _ => false,
    }
}

fn last_named_child(n: Node) -> Option<Node> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor).last()
}

/// The switch on `name` that holds `member` (a group or rule) directly, if
/// any.
fn switch_on<'t>(member: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let block = member.parent()?;
    if block.fkind() != "switch_block" {
        return None;
    }
    let switch = block.parent()?;
    let cond = unwrap_parens(switch.child_by_field_name("condition")?);
    (cond.fkind() == "identifier" && node_str(cond, code) == Some(name)).then_some(block)
}

/// Whether a group or rule is labelled `default` alone.
fn is_default_only(member: Node, code: &[u8]) -> bool {
    let mut cursor = member.walk();
    let labels: Vec<Node> = member
        .named_children(&mut cursor)
        .filter(|c| c.fkind() == "switch_label")
        .collect();
    !labels.is_empty() && labels.iter().all(|l| node_str(*l, code) == Some("default"))
}

/// The character literals of every `case` label in `block`.
fn case_chars(block: Node, code: &[u8], out: &mut Vec<char>) {
    let mut cursor = block.walk();
    for member in block.named_children(&mut cursor) {
        let mut inner = member.walk();
        for label in member
            .named_children(&mut inner)
            .filter(|c| c.fkind() == "switch_label")
        {
            let mut lc = label.walk();
            for lit in label.named_children(&mut lc) {
                if lit.fkind() == "character_literal"
                    && let Some(c) = node_str(lit, code).and_then(decode_char_literal)
                {
                    out.push(c);
                }
            }
        }
    }
}

/// `default:` group of a `switch (c)` that no other group falls into: `c`
/// matched none of the case labels.
fn default_group_exclusions(group: Node, name: &str, code: &[u8], out: &mut Vec<char>) {
    let Some(block) = switch_on(group, name, code) else {
        return;
    };
    if !is_default_only(group, code) {
        return;
    }
    if let Some(prev) = group.prev_named_sibling() {
        let falls_through = !last_named_child(prev).is_some_and(always_leaves);
        if falls_through {
            return;
        }
    }
    case_chars(block, code, out);
}

/// `default ->` rule of a `switch (c)`: arrow rules never fall through.
fn default_rule_exclusions(rule: Node, name: &str, code: &[u8], out: &mut Vec<char>) {
    if let Some(block) = switch_on(rule, name, code)
        && is_default_only(rule, code)
    {
        case_chars(block, code, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_to_string(src: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_java::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let code = src.as_bytes();
        let mut stack = vec![tree.root_node()];
        let mut found = Vec::new();
        while let Some(n) = stack.pop() {
            if n.kind() == "method_invocation"
                && n.child_by_field_name("name")
                    .and_then(|m| m.utf8_text(code).ok())
                    == Some("toString")
            {
                found.push(n);
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        assert_eq!(found.len(), 1, "one toString call in the probe");
        to_string_is_html_encoded(found[0], code)
    }

    const IF_CHAIN: &str = r#"
class U {
    static String escape(String text) {
        if (text == null) return null;
        StringBuilder buf = new StringBuilder(text.length() + 64);
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch == '\n')
                buf.append("<br>");
            else if (ch == '<')
                buf.append("&lt;");
            else if (ch == '>')
                buf.append("&gt;");
            else if (ch == '&')
                buf.append("&amp;");
            else if (ch == '"')
                buf.append("&quot;");
            else if (ch == '\'')
                buf.append("&#039;");
            else if (ch == ' ') {
                char nextCh = i + 1 < text.length() ? text.charAt(i + 1) : 0;
                buf.append(nextCh == ' ' ? "&nbsp;" : " ");
            }
            else
                buf.append(ch);
        }
        return buf.toString();
    }
}"#;

    #[test]
    fn if_else_chain_escaper_is_recognised() {
        assert!(first_to_string(IF_CHAIN));
    }

    #[test]
    fn escaper_missing_a_metachar_is_not_recognised() {
        let src = IF_CHAIN.replace(
            "else if (ch == '\\'')\n                buf.append(\"&#039;\");\n",
            "",
        );
        assert_ne!(src, IF_CHAIN);
        assert!(!first_to_string(&src));
    }

    #[test]
    fn raw_input_append_is_not_recognised() {
        let src = IF_CHAIN.replace("buf.append(\"&lt;\");", "buf.append(text);");
        assert!(!first_to_string(&src));
        let seeded = IF_CHAIN.replace(
            "new StringBuilder(text.length() + 64)",
            "new StringBuilder(text)",
        );
        assert!(!first_to_string(&seeded));
    }

    #[test]
    fn escaping_builder_is_not_recognised() {
        let src = IF_CHAIN.replace(
            "return buf.toString();",
            "helper(buf);\n        return buf.toString();",
        );
        assert!(!first_to_string(&src));
    }

    #[test]
    fn reassigned_char_is_not_recognised() {
        let src = IF_CHAIN.replace(
            "buf.append(ch);",
            "{ ch = text.charAt(0); buf.append(ch); }",
        );
        assert!(!first_to_string(&src));
    }

    #[test]
    fn switch_and_continue_escapers_are_recognised() {
        let switch = r#"
class U {
    String enc(String s) {
        StringBuilder o = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<': o.append("&lt;"); break;
                case '>': o.append("&gt;"); break;
                case '&': o.append("&amp;"); break;
                case '"': o.append("&quot;"); break;
                case '\'': o.append("&#x27;"); break;
                default: o.append(c);
            }
        }
        return o.toString();
    }
}"#;
        assert!(first_to_string(switch));
        let fallthrough = switch.replace(
            "case '\\'': o.append(\"&#x27;\"); break;",
            "case '\\'': o.append(\"&#x27;\");",
        );
        assert!(!first_to_string(&fallthrough));

        let cont = r#"
class U {
    String enc(String s) {
        StringBuilder o = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '<' || c == '>') { o.append(c == '<' ? "&lt;" : "&gt;"); continue; }
            if (c == '&') { o.append("&amp;"); continue; }
            if (c == '"' || c == '\'') { o.append("&quot;"); continue; }
            o.append(c);
        }
        return o.toString();
    }
}"#;
        assert!(first_to_string(cont));
    }
}
