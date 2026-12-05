//! Java-specific AST match filtering.

#[cfg(feature = "dynamic")]
/// A `execute*` call on an instance receiver is judged JDBC.  With no
/// receiver or a class-name receiver, the concatenation must contain a string
/// literal that starts like a SQL statement.
pub(super) fn java_execute_concat_may_be_sql(call: tree_sitter::Node, bytes: &[u8]) -> bool {
    let class_like = |t: &str| {
        let mut ch = t.chars();
        ch.next().is_some_and(|c| c.is_ascii_uppercase())
            && ch
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if let Some(o) = call.child_by_field_name("object") {
        let Ok(t) = o.utf8_text(bytes) else {
            return true;
        };
        if !class_like(t) {
            return true;
        }
    }
    let Some(arg) = call
        .child_by_field_name("arguments")
        .and_then(|a| a.named_child(0))
    else {
        return true;
    };
    let mut stack = vec![arg];
    while let Some(n) = stack.pop() {
        if n.kind() == "string_literal"
            && let Ok(t) = n.utf8_text(bytes)
        {
            let t = t.trim_matches('"').trim_start().to_ascii_lowercase();
            if [
                "select ",
                "insert ",
                "update ",
                "delete ",
                "drop ",
                "create ",
                "alter ",
                "call ",
                "merge ",
                "with ",
                "replace ",
                "truncate ",
            ]
            .iter()
            .any(|k| t.starts_with(k))
            {
                return true;
            }
        }
        let mut w = n.walk();
        stack.extend(n.named_children(&mut w));
    }
    false
}
#[cfg(not(feature = "dynamic"))]
/// A `execute*` call on an instance receiver is judged JDBC.  With no
/// receiver or a class-name receiver, the concatenation must contain a string
/// literal that starts like a SQL statement and is not the head of a command
/// line for a CLI tool ([`java_execute_arg_is_command_line`]).
pub(super) fn java_execute_concat_may_be_sql(call: tree_sitter::Node, bytes: &[u8]) -> bool {
    let class_like = |t: &str| {
        let mut ch = t.chars();
        ch.next().is_some_and(|c| c.is_ascii_uppercase())
            && ch
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if let Some(o) = call.child_by_field_name("object") {
        let Ok(t) = o.utf8_text(bytes) else {
            return true;
        };
        if !class_like(t) {
            return true;
        }
    }
    let Some(arg) = call
        .child_by_field_name("arguments")
        .and_then(|a| a.named_child(0))
    else {
        return true;
    };
    let mut literals = Vec::new();
    let mut stack = vec![arg];
    while let Some(n) = stack.pop() {
        if n.kind() == "string_literal" {
            literals.push(n);
            continue;
        }
        let mut w = n.walk();
        stack.extend(n.named_children(&mut w));
    }
    let command_head = java_execute_arg_is_command_line(arg, &literals, bytes).map(|h| h.id());
    literals.iter().any(|lit| {
        lit.utf8_text(bytes).is_ok_and(|raw| {
            let t = java_string_literal_text(raw).to_ascii_lowercase();
            let t = t.trim_start();
            [
                "select ",
                "insert ",
                "update ",
                "delete ",
                "drop ",
                "create ",
                "alter ",
                "call ",
                "merge ",
                "with ",
                "replace ",
                "truncate ",
            ]
            .iter()
            .any(|k| t.starts_with(k))
                && command_head != Some(lit.id())
        })
    })
}

#[cfg(not(feature = "dynamic"))]
/// The characters a Java string literal's source text `raw` stands for, with
/// the surrounding quotes removed and the common escapes (`\"`, `\'`, `\\`,
/// `\n`, `\t`, `\r`) decoded, the whitespace ones to a space.  Other escapes
/// are kept as written.
fn java_string_literal_text(raw: &str) -> String {
    let delimiter = if raw.starts_with(r#"""""#) {
        r#"""""#
    } else {
        r#"""#
    };
    let inner = raw
        .strip_prefix(delimiter)
        .and_then(|s| s.strip_suffix(delimiter))
        .unwrap_or(raw);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(e @ ('"' | '\'' | '\\')) => out.push(e),
            Some('n' | 't' | 'r') => out.push(' '),
            Some(e) => {
                out.push('\\');
                out.push(e);
            }
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn java_decodes_a_quoted_label_at_the_end_of_a_literal() {
    assert_eq!(java_string_literal_text(r#""say \"hi\"""#), r#"say "hi""#);
    assert_eq!(java_string_literal_text(r#""""#), "");
    assert_eq!(
        java_string_literal_text("\"\"\"\nlabel\n\"\"\""),
        "\nlabel\n"
    );
}

#[cfg(not(feature = "dynamic"))]
/// Whether the source text of a Java string literal may hold a line break:
/// a text block, a raw line break, or a `\n`, `\r`, octal or unicode escape.
fn java_literal_may_break_line(raw: &str) -> bool {
    if raw.starts_with("\"\"\"") || raw.contains(['\n', '\r']) {
        return true;
    }
    let b = raw.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'\\' {
            if matches!(b[i + 1], b'n' | b'r' | b'u' | b'0'..=b'7') {
                return true;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

#[cfg(not(feature = "dynamic"))]
/// The operands of the `+` chain `e`, left to right, with parentheses around
/// inner `+` chains removed.
fn java_concat_leaves<'t>(e: tree_sitter::Node<'t>, out: &mut Vec<tree_sitter::Node<'t>>) {
    let mut e = e;
    while e.kind() == "parenthesized_expression"
        && let Some(inner) = e.named_child(0)
        && inner.kind() == "binary_expression"
    {
        e = inner;
    }
    let is_plus = e.kind() == "binary_expression"
        && e.child_by_field_name("operator")
            .is_some_and(|o| o.kind() == "+");
    match (
        is_plus,
        e.child_by_field_name("left"),
        e.child_by_field_name("right"),
    ) {
        (true, Some(l), Some(r)) => {
            java_concat_leaves(l, out);
            java_concat_leaves(r, out);
        }
        _ => out.push(e),
    }
}

#[cfg(not(feature = "dynamic"))]
/// Whether `w` is a long command-line option: `--name` or `--name=value`,
/// where `name` has two or more letters, digits or dashes and starts with a
/// letter.
fn java_is_long_option(w: &str) -> bool {
    w.strip_prefix("--").is_some_and(|long| {
        let name = long.split('=').next().unwrap_or("");
        name.len() >= 2
            && name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

#[cfg(not(feature = "dynamic"))]
/// Whether operand `e` of a `+` chain opens with a long option
/// ([`java_is_long_option`]) on every path: its leftmost operand is a
/// literal whose first word is one, or it is a conditional whose branches
/// both open so.
fn java_operand_opens_with_option(e: tree_sitter::Node, bytes: &[u8], depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let mut e = e;
    while e.kind() == "parenthesized_expression"
        && let Some(inner) = e.named_child(0)
    {
        e = inner;
    }
    if e.kind() == "ternary_expression" {
        return ["consequence", "alternative"].iter().all(|f| {
            e.child_by_field_name(f)
                .is_some_and(|b| java_operand_opens_with_option(b, bytes, depth - 1))
        });
    }
    let mut leaves = Vec::new();
    java_concat_leaves(e, &mut leaves);
    let Some(&first) = leaves.first() else {
        return false;
    };
    if first.kind() == "string_literal" {
        first.utf8_text(bytes).is_ok_and(|raw| {
            java_string_literal_text(raw)
                .split_whitespace()
                .next()
                .is_some_and(java_is_long_option)
        })
    } else {
        first.id() != e.id() && java_operand_opens_with_option(first, bytes, depth - 1)
    }
}

#[cfg(not(feature = "dynamic"))]
/// The command-line proof behind [`java_execute_concat_may_be_sql`]: the
/// head literal of `arg` when the whole argument reads as a command line for
/// a CLI tool and cannot be the text of a SQL statement.  `literals` holds
/// every string literal of `arg`.  All of these must hold:
///
/// * the leftmost operand of the `+` chain is a literal whose text starts
///   with `create`, `drop`, `alter`, `update` or `delete` (verbs such tools
///   use as subcommands) and a space;
/// * no literal of the argument may hold a line break, and none holds what
///   the SQL statement needs next: the word `SET` for UPDATE, `FROM` or
///   `WHERE` for DELETE, a `(` or `;` for CREATE / DROP / ALTER;
/// * the word after the verb is a resource path (`clients/`,
///   `users/1/groups`), which no SQL statement has in that place; or, before
///   any concatenated value, at most one plain word follows the verb and then
///   a long option (`--config`, `--realm=x`), written in the head literal or
///   opening every branch of the operand right after it.  Read as SQL, the
///   text from `--` to the end of the line is a comment, so the statement
///   would be the incomplete `VERB [word]` with every concatenated value
///   inside that comment.
///
/// `"create clients --config '" + f` and `"delete groups/" + id` are command
/// lines.  `"UPDATE \"user\" SET a = '" + n`, `"DROP TABLE t_" + n + " --x"`
/// and `"create table " + n` are not.
fn java_execute_arg_is_command_line<'t>(
    arg: tree_sitter::Node<'t>,
    literals: &[tree_sitter::Node<'t>],
    bytes: &[u8],
) -> Option<tree_sitter::Node<'t>> {
    let mut leaves = Vec::new();
    java_concat_leaves(arg, &mut leaves);
    let head = *leaves.first()?;
    if head.kind() != "string_literal" {
        return None;
    }
    let mut texts = Vec::with_capacity(literals.len());
    for lit in literals {
        let raw = lit.utf8_text(bytes).ok()?;
        if java_literal_may_break_line(raw) {
            return None;
        }
        texts.push(java_string_literal_text(raw).to_ascii_lowercase());
    }
    let head_text = java_string_literal_text(head.utf8_text(bytes).ok()?).to_ascii_lowercase();
    let t = head_text.trim_start();
    let verb = ["create", "drop", "alter", "update", "delete"]
        .into_iter()
        .find(|v| t.strip_prefix(v).is_some_and(|r| r.starts_with(' ')))?;
    let has_word = |word: &str| {
        texts.iter().any(|t| {
            t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|w| w == word)
        })
    };
    let continues_sql = match verb {
        "update" => has_word("set"),
        "delete" => has_word("from") || has_word("where"),
        _ => texts.iter().any(|t| t.contains(['(', ';'])),
    };
    if continues_sql {
        return None;
    }
    let rest = &t[verb.len()..];
    let words: Vec<&str> = rest.split_whitespace().collect();
    let starts_alpha = |w: &str| w.starts_with(|c: char| c.is_ascii_alphabetic());
    let is_resource_path = |w: &str| {
        starts_alpha(w)
            && w.contains('/')
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.'))
    };
    let is_plain_word = |w: &str| {
        starts_alpha(w)
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    if words.first().is_some_and(|w| is_resource_path(w)) {
        return Some(head);
    }
    let skip = usize::from(words.first().is_some_and(|w| is_plain_word(w)));
    let opens_with_option = match words.get(skip) {
        Some(w) => java_is_long_option(w),
        None => {
            words.len() == skip
                && rest.ends_with(char::is_whitespace)
                && leaves
                    .get(1)
                    .is_some_and(|&next| java_operand_opens_with_option(next, bytes, 8))
        }
    };
    opens_with_option.then_some(head)
}

/// Whether a Java `x.invoke(..)` call can be `java.lang.reflect.Method.invoke`
/// (or its `MethodHandle` sibling), judged from what the call itself shows:
///
/// * A lambda or method reference in the first slot cannot be an `Object`
///   argument, so the callee takes a functional interface.
/// * A receiver declared as any other type (`OperationInvoker invoker`,
///   `MBeanServer server`, `Invocation inv`) is not a `Method`: `Method` is
///   final, so no subclass or user wrapper can stand in for it.  The
///   declaration is resolved the way the CFG resolves Java receivers
///   (formals, locals, `for` / `catch` / `try` bindings, fields).
/// * A bare class name (`Stapler.invoke(..)`, an unresolved UpperCamelCase
///   identifier) is a static call, and `Method.invoke` is an instance method.
/// * `x.should().invoke(..)` and `verify(x).invoke(..)` are Mockito
///   verifications.
///
/// Anything the file does not settle (an inherited field, a `var` local, an
/// element of a collection, a chained call) is kept.
pub(super) fn java_invoke_may_be_reflective(call: tree_sitter::Node, bytes: &[u8]) -> bool {
    if call.kind() != "method_invocation" {
        return true;
    }
    if let Some(args) = call.child_by_field_name("arguments")
        && let Some(first) = args.named_child(0)
        && matches!(first.kind(), "lambda_expression" | "method_reference")
    {
        return false;
    }
    let Some(obj) = call.child_by_field_name("object") else {
        return true;
    };
    let mut recv = obj;
    while recv.kind() == "parenthesized_expression"
        && let Some(inner) = recv.named_child(0)
    {
        recv = inner;
    }
    match recv.kind() {
        "method_invocation" => !recv
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(bytes).ok())
            .is_some_and(|n| matches!(n, "should" | "verify")),
        "cast_expression" => recv
            .child_by_field_name("type")
            .and_then(|t| t.utf8_text(bytes).ok())
            .is_none_or(java_type_may_be_reflective_method),
        "identifier" | "field_access" => {
            match crate::cfg::java_receiver_declared_type(call, bytes) {
                Some(ty) => java_type_may_be_reflective_method(&ty),
                None => {
                    // A free UpperCamelCase identifier names a class.  Fields
                    // and locals are lowerCamelCase, constants UPPER_SNAKE.
                    let class_like = recv.kind() == "identifier"
                        && recv.utf8_text(bytes).is_ok_and(|t| {
                            t.starts_with(|c: char| c.is_ascii_uppercase())
                                && t.chars().any(|c| c.is_ascii_lowercase())
                        });
                    !class_like
                }
            }
        }
        _ => true,
    }
}

/// Whether a declared Java type text could hold a `java.lang.reflect.Method`
/// (or `MethodHandle`).  `var` and single-letter style type variables are
/// undecided and count as possible.
fn java_type_may_be_reflective_method(type_text: &str) -> bool {
    let leaf = crate::cfg::java_type_leaf(type_text);
    leaf == "var"
        || matches!(leaf, "Method" | "MethodHandle")
        || (leaf.len() <= 2
            && leaf
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
}

#[cfg(not(feature = "dynamic"))]
/// Whether a Java `m.invoke(..)` call runs a method the code fixes and
/// passes it no outside data, so neither the method that runs nor what it
/// receives can come from an outside value.  All of these must hold:
///
/// * the receiver is an inline `C.getMethod(N, ..)` / `C.getDeclaredMethod(N,
///   ..)`, or a local of the enclosing method, declared in a block that
///   encloses the call, whose every write there is `null` or such a lookup;
/// * the name `N` is a string literal, or a local or `for` element proven to
///   hold only string literals ([`java_expr_is_literal`]), and none of those
///   literals names a method the scanner models as a sink or that loads or
///   runs code ([`java_method_name_may_reach_sink`]);
/// * `C` is a class the code fixes ([`java_class_expr_is_fixed`]);
/// * every argument after the target object is a constant
///   ([`java_expr_is_constant_value`]).  The taint engine does not follow
///   values through `Method.invoke`, so a non-constant argument could carry
///   outside data into the invoked method unseen.
///
/// Fields, formals, and any other binding of the `Method` stay flagged.
pub(super) fn java_invoke_target_named_by_literal(
    call: tree_sitter::Node,
    bytes: &[u8],
    memo: &JavaMemo,
) -> bool {
    if call.kind() != "method_invocation" {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut w = args.walk();
    if !args
        .named_children(&mut w)
        .skip(1)
        .all(java_expr_is_constant_value)
    {
        return false;
    }
    let Some(mut recv) = call.child_by_field_name("object") else {
        return false;
    };
    while recv.kind() == "parenthesized_expression"
        && let Some(inner) = recv.named_child(0)
    {
        recv = inner;
    }
    match recv.kind() {
        "method_invocation" => java_is_literal_method_lookup(recv, bytes, memo),
        "identifier" => recv.utf8_text(bytes).is_ok_and(|name| {
            java_local_holds(call, name, JavaWriteCheck::MethodLookup, bytes, memo)
        }),
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// Whether Java expression `e` is a compile-time-known value: a literal,
/// `null`, a class literal, a cast or sign of one, or an array or object
/// creation (without an anonymous class body) whose arguments and elements
/// are all such values.
fn java_expr_is_constant_value(e: tree_sitter::Node) -> bool {
    let all_named = |n: tree_sitter::Node| {
        let mut w = n.walk();
        n.named_children(&mut w).all(java_expr_is_constant_value)
    };
    match e.kind() {
        "string_literal"
        | "character_literal"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal"
        | "decimal_floating_point_literal"
        | "hex_floating_point_literal"
        | "true"
        | "false"
        | "null_literal"
        | "class_literal" => true,
        "parenthesized_expression" => e.named_child(0).is_some_and(java_expr_is_constant_value),
        "cast_expression" => e
            .child_by_field_name("value")
            .is_some_and(java_expr_is_constant_value),
        "unary_expression" => e
            .child_by_field_name("operand")
            .is_some_and(java_expr_is_constant_value),
        "object_creation_expression" => {
            let mut w = e.walk();
            !e.named_children(&mut w).any(|c| c.kind() == "class_body")
                && e.child_by_field_name("arguments").is_some_and(all_named)
        }
        "array_creation_expression" => {
            let mut w = e.walk();
            e.children_by_field_name("dimensions", &mut w)
                .filter(|d| d.kind() == "dimensions_expr")
                .all(all_named)
                && e.child_by_field_name("value").is_none_or(all_named)
        }
        "array_initializer" => all_named(e),
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// What the memoised walk behind [`java_local_holds`] checks every write of
/// a local against.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum JavaWriteCheck {
    /// A `Method` local: `null` or [`java_is_literal_method_lookup`].
    MethodLookup,
    /// A `Class` local: `null` or [`java_class_expr_is_fixed`] with the
    /// given depth.
    FixedClass(u8),
    /// A `String` local: string literals that `JavaLiteralUse` allows.
    Literal(JavaLiteralUse),
    /// An array local that is only declared and iterated by enhanced `for`
    /// statements, with initialisers of allowed string literals.
    LiteralArray(JavaLiteralUse),
    /// A `ClassLoader` local: `null` or [`java_class_loader_is_ambient`].
    AmbientLoader,
    /// An object local: every write is `null` or a `new T(..)` creation.
    ConstructedObject,
}

#[cfg(not(feature = "dynamic"))]
/// What a constant string names, for the deny lists of
/// [`java_literal_allowed`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum JavaLiteralUse {
    MethodName,
    ClassName,
}

#[cfg(not(feature = "dynamic"))]
/// Per-file memo of the walks behind [`java_local_holds`], keyed by the
/// enclosing method's start byte, the variable name and the check.  The value
/// is the `(declaration end, block start, block end)` list of the local, or
/// `None` when the check fails.
type JavaLocalDeclMemo = std::collections::HashMap<
    (usize, Box<str>, JavaWriteCheck),
    Option<Vec<(usize, usize, usize)>>,
>;

#[cfg(not(feature = "dynamic"))]
#[derive(Default)]
pub(in crate::ast) struct JavaMemo {
    local_decls: std::cell::RefCell<JavaLocalDeclMemo>,
}

#[cfg(not(feature = "dynamic"))]
/// Whether `name`, read at `at`, is a local of the enclosing method whose
/// writes all pass `check` ([`java_local_write_decls`]).  The walk over the
/// method runs once per `(method, name, check)` and file.
fn java_local_holds(
    at: tree_sitter::Node,
    name: &str,
    check: JavaWriteCheck,
    bytes: &[u8],
    memo: &JavaMemo,
) -> bool {
    let Some(scope) = java_local_scope(at) else {
        return false;
    };
    java_memo_walk(scope, name, check, bytes, memo).is_some_and(|d| java_decl_reaches(&d, at))
}

#[cfg(not(feature = "dynamic"))]
/// The memoised walk of `scope` for `(name, check)`.
fn java_memo_walk(
    scope: tree_sitter::Node,
    name: &str,
    check: JavaWriteCheck,
    bytes: &[u8],
    memo: &JavaMemo,
) -> Option<Vec<(usize, usize, usize)>> {
    let key = (scope.start_byte(), Box::<str>::from(name), check);
    if let Some(hit) = memo.local_decls.borrow().get(&key) {
        return hit.clone();
    }
    // A provisional "unproven" entry makes a walk that reaches this same
    // key again (`cl = cl;`, two loader locals assigned from each other)
    // fail instead of recursing; the finished result replaces it below.
    memo.local_decls.borrow_mut().insert(key.clone(), None);
    // The walk may consult the memo for other locals, so no borrow is held
    // while it runs.
    let null_or = |v: tree_sitter::Node, ok: bool| {
        if v.kind() == "null_literal" {
            Some(false)
        } else {
            ok.then_some(true)
        }
    };
    let result = match check {
        JavaWriteCheck::MethodLookup => java_local_write_decls(scope, name, bytes, |v| {
            null_or(v, java_is_literal_method_lookup(v, bytes, memo))
        }),
        JavaWriteCheck::FixedClass(depth) => java_local_write_decls(scope, name, bytes, |v| {
            null_or(
                v,
                java_class_expr_is_fixed(v, bytes, depth.saturating_sub(1), memo),
            )
        }),
        JavaWriteCheck::Literal(usage) => java_local_write_decls(scope, name, bytes, |v| {
            (v.kind() == "string_literal" && java_literal_allowed(v, usage, bytes)).then_some(true)
        }),
        JavaWriteCheck::LiteralArray(usage) => {
            if java_local_only_iterated(scope, name, bytes) {
                java_local_write_decls(scope, name, bytes, |v| {
                    java_literal_array_allowed(v, usage, bytes).then_some(true)
                })
            } else {
                None
            }
        }
        JavaWriteCheck::AmbientLoader => java_local_write_decls(scope, name, bytes, |v| {
            null_or(v, java_class_loader_is_ambient(v, bytes, memo))
        }),
        JavaWriteCheck::ConstructedObject => java_local_write_decls(scope, name, bytes, |v| {
            null_or(
                v,
                java_peel_parens_and_casts(v)
                    .is_some_and(|v| v.kind() == "object_creation_expression"),
            )
        }),
    };
    memo.local_decls.borrow_mut().insert(key, result.clone());
    result
}

#[cfg(not(feature = "dynamic"))]
/// `C.getMethod(N, ..)` / `C.getDeclaredMethod(N, ..)` with a constant name
/// `N` that does not name a sink ([`java_expr_is_literal`]) on a fixed class
/// `C` ([`java_class_expr_is_fixed`]).
fn java_is_literal_method_lookup(n: tree_sitter::Node, bytes: &[u8], memo: &JavaMemo) -> bool {
    n.kind() == "method_invocation"
        && n.child_by_field_name("name")
            .and_then(|m| m.utf8_text(bytes).ok())
            .is_some_and(|m| matches!(m, "getMethod" | "getDeclaredMethod"))
        && n.child_by_field_name("object")
            .is_some_and(|c| java_class_expr_is_fixed(c, bytes, 2, memo))
        && n.child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .is_some_and(|a| java_expr_is_literal(a, n, JavaLiteralUse::MethodName, bytes, memo))
}

#[cfg(not(feature = "dynamic"))]
/// Whether a reflective lookup of the method `name` may reach what a direct
/// call of that name would: a method the scanner models as a sink (the
/// method segment of every built-in Java sink matcher), or a JDK method that
/// runs commands, evaluates or loads code, deserializes, exits or invokes
/// further.  Compared without case, as the Java sink matchers are.
fn java_method_name_may_reach_sink(name: &str) -> bool {
    use std::sync::OnceLock;
    static SINK_NAMES: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    const CODE_APIS: &[&str] = &[
        "exec",
        "start",
        "command",
        "eval",
        "evaluate",
        "compile",
        "parse",
        "parseexpression",
        "lookup",
        "forname",
        "loadclass",
        "findclass",
        "defineclass",
        "definehiddenclass",
        "addurl",
        "newinstance",
        "invoke",
        "invokeexact",
        "invokewitharguments",
        "load",
        "loadlibrary",
        "exit",
        "halt",
        "readobject",
        "readunshared",
        "getruntime",
        "setsecuritymanager",
        "createinterpolator",
        "execute",
        "executequery",
        "executeupdate",
    ];
    let n = name.trim().to_ascii_lowercase();
    CODE_APIS.contains(&n.as_str())
        || SINK_NAMES
            .get_or_init(|| crate::labels::builtin_sink_method_names("java"))
            .contains(&n)
}

#[cfg(not(feature = "dynamic"))]
/// Whether a class name (a class literal's type or a constant class name,
/// simple or qualified) is one whose own methods run commands, load or define
/// code, reflect further, evaluate scripts, deserialize or resolve names:
/// `Runtime`, `ProcessBuilder`, `System`, `Thread`, `Class`, `Method`,
/// `Constructor`, `MethodHandle(s)`, `Unsafe`, `ObjectInputStream`,
/// `XMLDecoder`, `GroovyShell`, the JNDI contexts, any `*ClassLoader` and
/// any `ScriptEngine*`.
fn java_class_name_runs_code(t: &str) -> bool {
    let t = t.trim();
    let leaf = t.rsplit(['.', '$']).next().unwrap_or(t);
    matches!(
        leaf,
        "Runtime"
            | "ProcessBuilder"
            | "System"
            | "Thread"
            | "Class"
            | "Method"
            | "Constructor"
            | "MethodHandle"
            | "MethodHandles"
            | "Unsafe"
            | "ObjectInputStream"
            | "XMLDecoder"
            | "GroovyShell"
            | "Context"
            | "DirContext"
            | "InitialContext"
            | "InitialDirContext"
            | "InitialLdapContext"
    ) || leaf.ends_with("ClassLoader")
        || leaf.starts_with("ScriptEngine")
}

#[cfg(not(feature = "dynamic"))]
/// Whether the string literal `lit` may stand as a constant of kind `usage`:
/// a method name that does not reach a sink, or a class name whose class
/// does not run code.
fn java_literal_allowed(lit: tree_sitter::Node, usage: JavaLiteralUse, bytes: &[u8]) -> bool {
    let Ok(raw) = lit.utf8_text(bytes) else {
        return false;
    };
    let text = java_string_literal_text(raw);
    match usage {
        JavaLiteralUse::MethodName => !java_method_name_may_reach_sink(&text),
        JavaLiteralUse::ClassName => !java_class_name_runs_code(&text),
    }
}

#[cfg(not(feature = "dynamic"))]
/// Whether `init` (an array creation or initialiser) lists one or more
/// string literals, each allowed for `usage`.
fn java_literal_array_allowed(
    init: tree_sitter::Node,
    usage: JavaLiteralUse,
    bytes: &[u8],
) -> bool {
    let init = if init.kind() == "array_creation_expression" {
        match init.child_by_field_name("value") {
            Some(v) => v,
            None => return false,
        }
    } else {
        init
    };
    let mut w = init.walk();
    init.kind() == "array_initializer"
        && init.named_child_count() > 0
        && init
            .named_children(&mut w)
            .all(|c| c.kind() == "string_literal" && java_literal_allowed(c, usage, bytes))
}

#[cfg(not(feature = "dynamic"))]
/// Whether every occurrence of the identifier `name` in `scope` is the name
/// of its declarator or the array an enhanced `for` iterates, so no alias,
/// element store or callee can change the array's elements.
fn java_local_only_iterated(scope: tree_sitter::Node, name: &str, bytes: &[u8]) -> bool {
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" && n.utf8_text(bytes).ok() == Some(name) {
            let Some(p) = n.parent() else {
                return false;
            };
            let field_is = |f: &str| p.child_by_field_name(f).is_some_and(|c| c.id() == n.id());
            let ok = match p.kind() {
                "variable_declarator" => field_is("name"),
                "enhanced_for_statement" => field_is("value"),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        let mut w = n.walk();
        stack.extend(n.named_children(&mut w));
    }
    true
}

#[cfg(not(feature = "dynamic"))]
/// Whether Java expression `e` names a class the code fixes, so that a
/// lookup on it cannot reach a class an outside value picks or a class whose
/// own methods run code ([`java_class_name_runs_code`]):
///
/// * a class literal (`Foo.class`);
/// * `getClass()` / `this.getClass()` / `super.getClass()`, `x.getClass()`
///   where `x` is a `new T(..)` creation or a local whose every write is one
///   ([`java_object_class_is_fixed`]), and `a.annotationType()` (an
///   annotation interface, whose methods return element values);
/// * `Class.forName(N)` / `L.loadClass(N)` / `L.findClass(N)` with a
///   constant class name `N` ([`java_expr_is_literal`]) and a loader `L`
///   that is the application's own ([`java_class_loader_is_ambient`]);
///   `forName(N, init, L)` with such an `L`;
/// * (up to `depth` steps) a local whose every write is one of these or
///   `null`.
///
/// A formal, a field, or a class loaded by a computed name or through a
/// loader the code builds is not settled.
fn java_class_expr_is_fixed(
    e: tree_sitter::Node,
    bytes: &[u8],
    depth: u8,
    memo: &JavaMemo,
) -> bool {
    let e = java_peel_parens_and_casts(e);
    let Some(e) = e else {
        return false;
    };
    match e.kind() {
        "class_literal" => e
            .named_child(0)
            .and_then(|t| t.utf8_text(bytes).ok())
            .is_some_and(|t| !java_class_name_runs_code(t)),
        "method_invocation" => {
            let Some(args) = e.child_by_field_name("arguments") else {
                return false;
            };
            let recv = e.child_by_field_name("object");
            match e
                .child_by_field_name("name")
                .and_then(|m| m.utf8_text(bytes).ok())
            {
                Some("getClass") => {
                    args.named_child_count() == 0
                        && recv.is_none_or(|o| java_object_class_is_fixed(o, bytes, memo))
                }
                Some("annotationType") => args.named_child_count() == 0,
                Some(m @ ("forName" | "loadClass" | "findClass")) => {
                    let loader_ok = if m == "forName" {
                        match args.named_child_count() {
                            1 => true,
                            3 => args
                                .named_child(2)
                                .is_some_and(|l| java_class_loader_is_ambient(l, bytes, memo)),
                            _ => false,
                        }
                    } else {
                        recv.is_some_and(|l| java_class_loader_is_ambient(l, bytes, memo))
                    };
                    loader_ok
                        && args.named_child(0).is_some_and(|a| {
                            java_expr_is_literal(a, e, JavaLiteralUse::ClassName, bytes, memo)
                        })
                }
                _ => false,
            }
        }
        "identifier" if depth > 0 => e.utf8_text(bytes).is_ok_and(|name| {
            java_local_holds(e, name, JavaWriteCheck::FixedClass(depth), bytes, memo)
        }),
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// `e` with enclosing parentheses and casts removed.
fn java_peel_parens_and_casts(mut e: tree_sitter::Node) -> Option<tree_sitter::Node> {
    loop {
        e = match e.kind() {
            "parenthesized_expression" => e.named_child(0)?,
            "cast_expression" => e.child_by_field_name("value")?,
            _ => return Some(e),
        };
    }
}

#[cfg(not(feature = "dynamic"))]
/// Whether class loader expression `l` is one the application already has
/// rather than one the code builds over some location: `getClassLoader()`,
/// `getContextClassLoader()`, `ClassLoader.getSystemClassLoader()` /
/// `getPlatformClassLoader()`, or a local whose every write is one of these
/// or `null`.  A `new URLClassLoader(..)`, a formal or a field is not.
fn java_class_loader_is_ambient(l: tree_sitter::Node, bytes: &[u8], memo: &JavaMemo) -> bool {
    let Some(l) = java_peel_parens_and_casts(l) else {
        return false;
    };
    match l.kind() {
        "method_invocation" => {
            l.child_by_field_name("arguments")
                .is_some_and(|a| a.named_child_count() == 0)
                && l.child_by_field_name("name")
                    .and_then(|m| m.utf8_text(bytes).ok())
                    .is_some_and(|m| {
                        matches!(
                            m,
                            "getClassLoader"
                                | "getContextClassLoader"
                                | "getSystemClassLoader"
                                | "getPlatformClassLoader"
                        )
                    })
        }
        "identifier" => l.utf8_text(bytes).is_ok_and(|name| {
            java_local_holds(l, name, JavaWriteCheck::AmbientLoader, bytes, memo)
        }),
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// Whether the runtime class of the object Java expression `o` yields is
/// fixed by the code: `this` or `super`, a `new T(..)` creation, or a local
/// of the method whose every write is one of those creations or `null`.  An
/// object from a formal, a field, a call or `newInstance()` may be of a class
/// an outside value picked elsewhere, so it is not settled.
fn java_object_class_is_fixed(o: tree_sitter::Node, bytes: &[u8], memo: &JavaMemo) -> bool {
    let Some(o) = java_peel_parens_and_casts(o) else {
        return false;
    };
    match o.kind() {
        "this" | "super" | "object_creation_expression" => true,
        "identifier" => o.utf8_text(bytes).is_ok_and(|name| {
            java_local_holds(o, name, JavaWriteCheck::ConstructedObject, bytes, memo)
        }),
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// Whether Java expression `e` (read at `at`) can only hold string literals
/// allowed for `usage` ([`java_literal_allowed`]): a literal, a local whose
/// every write is one, or the element of an enhanced `for` over an array
/// initialiser of such literals (inline, or a local array that is only
/// declared and iterated, [`java_local_only_iterated`]).
fn java_expr_is_literal(
    e: tree_sitter::Node,
    at: tree_sitter::Node,
    usage: JavaLiteralUse,
    bytes: &[u8],
    memo: &JavaMemo,
) -> bool {
    match e.kind() {
        "string_literal" => java_literal_allowed(e, usage, bytes),
        "identifier" => {
            let Ok(name) = e.utf8_text(bytes) else {
                return false;
            };
            // The nearest enhanced `for` binding `name` decides.
            let mut cur = at.parent();
            while let Some(n) = cur {
                if matches!(
                    n.kind(),
                    "method_declaration" | "constructor_declaration" | "lambda_expression"
                ) {
                    break;
                }
                if n.kind() == "enhanced_for_statement"
                    && n.child_by_field_name("name")
                        .and_then(|v| v.utf8_text(bytes).ok())
                        == Some(name)
                {
                    let Some(iter) = n.child_by_field_name("value") else {
                        return false;
                    };
                    // `for (String s : names) { s = other; .. }` rebinds it.
                    if n.child_by_field_name("body")
                        .is_some_and(|b| java_subtree_writes(b, name, bytes))
                    {
                        return false;
                    }
                    return match iter.kind() {
                        "array_creation_expression" | "array_initializer" => {
                            java_literal_array_allowed(iter, usage, bytes)
                        }
                        "identifier" => iter.utf8_text(bytes).is_ok_and(|arr| {
                            java_local_holds(
                                n,
                                arr,
                                JavaWriteCheck::LiteralArray(usage),
                                bytes,
                                memo,
                            )
                        }),
                        _ => false,
                    };
                }
                cur = n.parent();
            }
            java_local_holds(at, name, JavaWriteCheck::Literal(usage), bytes, memo)
        }
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// Whether `node`'s subtree assigns or increments the plain variable `name`.
fn java_subtree_writes(node: tree_sitter::Node, name: &str, bytes: &[u8]) -> bool {
    let ident_is = |n: Option<tree_sitter::Node>| {
        n.is_some_and(|n| n.kind() == "identifier" && n.utf8_text(bytes).ok() == Some(name))
    };
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "assignment_expression" if ident_is(n.child_by_field_name("left")) => return true,
            "update_expression" => {
                let mut w = n.walk();
                if n.named_children(&mut w).any(|c| ident_is(Some(c))) {
                    return true;
                }
            }
            _ => {}
        }
        let mut w = n.walk();
        stack.extend(n.named_children(&mut w));
    }
    false
}

#[cfg(not(feature = "dynamic"))]
/// The method, constructor or static initializer whose body holds `at`, or
/// `None` when `at` sits directly in a class body (a field initializer).
fn java_local_scope(at: tree_sitter::Node) -> Option<tree_sitter::Node> {
    let mut cur = at.parent();
    while let Some(n) = cur {
        match n.kind() {
            "method_declaration" | "constructor_declaration" | "static_initializer" => {
                return Some(n);
            }
            "class_body" | "enum_body" | "interface_body" | "program" => return None,
            _ => {}
        }
        cur = n.parent();
    }
    None
}

#[cfg(not(feature = "dynamic"))]
/// Whether one of the `(declaration end, block start, block end)` entries
/// declares the local before `at` in a block that encloses `at`, with no
/// class body (an anonymous or local class, whose inherited fields would
/// shadow the local) between that block and `at`.
fn java_decl_reaches(decls: &[(usize, usize, usize)], at: tree_sitter::Node) -> bool {
    decls.iter().any(|&(end, b_start, b_end)| {
        end <= at.start_byte()
            && b_start <= at.start_byte()
            && at.end_byte() <= b_end
            && !java_class_body_between(at, b_start)
    })
}

#[cfg(not(feature = "dynamic"))]
/// Whether an ancestor of `at` that starts at or after byte `from` is a
/// class body.
fn java_class_body_between(at: tree_sitter::Node, from: usize) -> bool {
    let mut cur = at.parent();
    while let Some(n) = cur {
        if n.start_byte() < from {
            return false;
        }
        if n.kind() == "class_body" {
            return true;
        }
        cur = n.parent();
    }
    false
}

#[cfg(not(feature = "dynamic"))]
/// Whether `n` is the identifier `name` bound by a pattern (`x instanceof T
/// name`, a type pattern, a record pattern component).
fn java_is_pattern_binding(n: tree_sitter::Node, name: &str, bytes: &[u8]) -> bool {
    let ident_is =
        |c: tree_sitter::Node| c.kind() == "identifier" && c.utf8_text(bytes).ok() == Some(name);
    match n.kind() {
        "instanceof_expression" => n.child_by_field_name("name").is_some_and(ident_is),
        "type_pattern" | "record_pattern_component" => {
            let mut w = n.walk();
            n.named_children(&mut w).any(ident_is)
        }
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// The walk behind [`java_local_holds`] over method `scope`: `None` when a
/// write of `name` is rejected by `accept`, `name` has another kind of
/// binding in the method, or no write counts; otherwise the
/// `local_variable_declaration`s of `name` as `(declaration end, block start,
/// block end)`.  `accept` returns `None` to reject a written value,
/// `Some(true)` for a value that counts as a definition, and `Some(false)`
/// for one that is allowed but does not count (such as `null`).
///
/// Any other binding of `name` in the method (a formal, a lambda, `catch`
/// or pattern variable, a `for` variable, a resource, a field of a local
/// class), an element store `name[i] = ..`, a compound assignment or an
/// increment makes the answer `None`.
fn java_local_write_decls(
    scope: tree_sitter::Node,
    name: &str,
    bytes: &[u8],
    accept: impl Fn(tree_sitter::Node) -> Option<bool>,
) -> Option<Vec<(usize, usize, usize)>> {
    let ident_is = |n: Option<tree_sitter::Node>| {
        n.is_some_and(|n| n.kind() == "identifier" && n.utf8_text(bytes).ok() == Some(name))
    };
    let mut decls = Vec::new();
    let mut counted = false;
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "variable_declarator" if ident_is(n.child_by_field_name("name")) => {
                let decl = n.parent()?;
                if decl.kind() != "local_variable_declaration" {
                    // A field of a local or anonymous class.
                    return None;
                }
                if let Some(b) = decl.parent() {
                    decls.push((decl.end_byte(), b.start_byte(), b.end_byte()));
                }
                if let Some(v) = n.child_by_field_name("value") {
                    counted |= accept(v)?;
                }
            }
            "formal_parameter"
            | "spread_parameter"
            | "catch_formal_parameter"
            | "enhanced_for_statement"
            | "resource"
                if ident_is(n.child_by_field_name("name")) =>
            {
                return None;
            }
            "instanceof_expression" | "type_pattern" | "record_pattern_component"
                if java_is_pattern_binding(n, name, bytes) =>
            {
                return None;
            }
            "lambda_expression" => {
                if let Some(p) = n.child_by_field_name("parameters")
                    && (ident_is(Some(p)) || {
                        let mut w = p.walk();
                        p.named_children(&mut w)
                            .any(|c| ident_is(Some(c)) || ident_is(c.child_by_field_name("name")))
                    })
                {
                    return None;
                }
            }
            "assignment_expression" => {
                let left = n.child_by_field_name("left");
                if ident_is(left) {
                    let op_is_plain = n
                        .child_by_field_name("operator")
                        .and_then(|o| o.utf8_text(bytes).ok())
                        .is_none_or(|o| o == "=");
                    let v = n.child_by_field_name("right").filter(|_| op_is_plain)?;
                    counted |= accept(v)?;
                } else if left.is_some_and(|l| {
                    l.kind() == "array_access" && ident_is(l.child_by_field_name("array"))
                }) {
                    return None;
                }
            }
            "update_expression" => {
                let mut w = n.walk();
                if n.named_children(&mut w).any(|c| ident_is(Some(c))) {
                    return None;
                }
            }
            _ => {}
        }
        let mut w = n.walk();
        stack.extend(n.named_children(&mut w));
    }
    counted.then_some(decls)
}

#[cfg(not(feature = "dynamic"))]
/// Per-file memo for [`java_readobject_receiver_is_format_reader`]: the
/// declared-type walk keyed by `(method start byte, name)`
/// ([`java_local_type_walk`]), and [`java_text_may_declare_type`] keyed by
/// type name, so many `readObject` calls in one method or file do not redo
/// either.
#[derive(Default)]
pub(in crate::ast) struct JavaReaderMemo {
    walks: std::cell::RefCell<std::collections::HashMap<(usize, Box<str>), Option<JavaLocalTypes>>>,
    declared: std::cell::RefCell<std::collections::HashMap<Box<str>, bool>>,
}

#[cfg(not(feature = "dynamic"))]
/// The type every binding of a local names (generic arguments dropped) and
/// the `(declaration end, encloser start, encloser end)` of each declaration.
type JavaLocalTypes = (String, Vec<(usize, usize, usize)>);

#[cfg(not(feature = "dynamic"))]
/// Whether a Java `x.readObject()` receiver is a local declared as a library
/// reader whose `readObject` parses its own format rather than Java
/// serialization: BouncyCastle `ASN1InputStream` / `ASN1StreamParser`
/// (ASN.1) and `PEMParser` (PEM), and JSON-P `JsonReader`.  No subclass of
/// these can be an `ObjectInputStream`.  All of these must hold:
///
/// * `x` is a plain identifier, and the enclosing method holds a
///   `local_variable_declaration` or `try` resource of `x` before the call,
///   in a block (or `try` statement) that encloses the call, with no class
///   body between them;
/// * every binding of `x` in the method is such a local or resource, and
///   all of them name the same type (so whichever binding the call sees, and
///   wherever pattern, `case` or lambda scopes begin, the type is that one);
/// * the type names the reader fully qualified, or by a single-type import
///   of it with no same-named class, interface, enum or record declared in
///   the file.
pub(super) fn java_readobject_receiver_is_format_reader(
    call: tree_sitter::Node,
    bytes: &[u8],
    memo: &JavaReaderMemo,
) -> bool {
    const FORMAT_READERS: &[&str] = &[
        "org.bouncycastle.asn1.ASN1InputStream",
        "org.bouncycastle.asn1.ASN1StreamParser",
        "org.bouncycastle.openssl.PEMParser",
        "javax.json.JsonReader",
        "jakarta.json.JsonReader",
    ];
    let Some(recv) = call.child_by_field_name("object") else {
        return false;
    };
    if recv.kind() != "identifier" {
        return false;
    }
    let Ok(name) = recv.utf8_text(bytes) else {
        return false;
    };
    let Some(ty) = java_local_declared_type(call, name, bytes, memo) else {
        return false;
    };
    if FORMAT_READERS.contains(&ty.as_str()) {
        return true;
    }
    let Some(fqn) = FORMAT_READERS
        .iter()
        .find(|f| f.rsplit('.').next() == Some(ty.as_str()))
    else {
        return false;
    };
    let mut root = call;
    while let Some(p) = root.parent() {
        root = p;
    }
    // Imports are direct children of the compilation unit.
    let mut w = root.walk();
    let imported = root.named_children(&mut w).any(|n| {
        n.kind() == "import_declaration" && {
            let path: String = n
                .utf8_text(bytes)
                .unwrap_or("")
                .trim_start_matches("import")
                .trim_end_matches(';')
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            path == *fqn
        }
    });
    imported && {
        let hit = memo.declared.borrow().get(ty.as_str()).copied();
        let declared = hit.unwrap_or_else(|| {
            let d = java_text_may_declare_type(bytes, &ty);
            memo.declared.borrow_mut().insert(ty.as_str().into(), d);
            d
        });
        !declared
    }
}

#[cfg(not(feature = "dynamic"))]
/// The declared type text (whitespace removed) shared by every binding of
/// the identifier `name` in the method that holds `call`, when each of them
/// is a `local_variable_declaration` or a `try` resource with an explicit
/// type, and one of them declares `name` before `call` in a block or `try`
/// statement that encloses it with no class body between.  `None` otherwise.
fn java_local_declared_type(
    call: tree_sitter::Node,
    name: &str,
    bytes: &[u8],
    memo: &JavaReaderMemo,
) -> Option<String> {
    let scope = java_local_scope(call)?;
    let key = (scope.start_byte(), Box::<str>::from(name));
    let hit = memo.walks.borrow().get(&key).cloned();
    let walked = hit.unwrap_or_else(|| {
        let w = java_local_type_walk(scope, name, bytes);
        memo.walks.borrow_mut().insert(key, w.clone());
        w
    });
    let (ty, decls) = walked?;
    let at = call.start_byte();
    decls
        .iter()
        .any(|&(decl_end, enc_start, enc_end)| {
            decl_end <= at
                && enc_start <= at
                && call.end_byte() <= enc_end
                && !java_class_body_between(call, enc_start)
        })
        .then_some(ty)
}

#[cfg(not(feature = "dynamic"))]
/// The call-independent part of [`java_local_declared_type`]: the walk of
/// method `scope` for the bindings of `name`.
fn java_local_type_walk(
    scope: tree_sitter::Node,
    name: &str,
    bytes: &[u8],
) -> Option<JavaLocalTypes> {
    let type_text = |t: tree_sitter::Node| -> Option<String> {
        Some(
            t.utf8_text(bytes)
                .ok()?
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect(),
        )
    };
    let mut ty: Option<String> = None;
    let mut decls = Vec::new();
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        let mut w = n.walk();
        stack.extend(n.named_children(&mut w));
        if n.kind() != "identifier" || n.utf8_text(bytes).ok() != Some(name) {
            continue;
        }
        let p = n.parent()?;
        let field_is = |f: &str| p.child_by_field_name(f).is_some_and(|c| c.id() == n.id());
        let (t, encloser, decl_end) = match p.kind() {
            "variable_declarator" if field_is("name") => {
                if p.child_by_field_name("dimensions").is_some() {
                    return None;
                }
                let decl = p.parent()?;
                if decl.kind() != "local_variable_declaration" {
                    return None;
                }
                (
                    type_text(decl.child_by_field_name("type")?)?,
                    decl.parent()?,
                    decl.end_byte(),
                )
            }
            "resource" if field_is("name") => {
                if p.child_by_field_name("dimensions").is_some() {
                    return None;
                }
                let stmt = p.parent().and_then(|s| s.parent())?;
                (
                    type_text(p.child_by_field_name("type")?)?,
                    stmt,
                    p.end_byte(),
                )
            }
            "formal_parameter" | "catch_formal_parameter" | "enhanced_for_statement"
                if field_is("name") =>
            {
                return None;
            }
            "instanceof_expression" | "type_pattern" | "record_pattern_component"
                if java_is_pattern_binding(p, name, bytes) =>
            {
                return None;
            }
            "inferred_parameters" => return None,
            "lambda_expression" if field_is("parameters") => return None,
            _ => continue,
        };
        if ty.as_ref().is_some_and(|prev| *prev != t) {
            return None;
        }
        ty = Some(t);
        decls.push((decl_end, encloser.start_byte(), encloser.end_byte()));
    }
    let ty = ty?;
    Some((ty.split('<').next().unwrap_or(&ty).to_string(), decls))
}

#[cfg(not(feature = "dynamic"))]
/// Whether the source text may declare a class, interface, enum or record
/// named `ty` anywhere (nested and local classes included).  Every textual
/// occurrence of `ty` preceded, across whitespace, by one of those keywords
/// or by the end of a comment counts, so the answer errs toward `true`.
fn java_text_may_declare_type(bytes: &[u8], ty: &str) -> bool {
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let needle = ty.as_bytes();
    if needle.is_empty() {
        return true;
    }
    let mut from = 0;
    while let Some(off) = bytes[from..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let at = from + off;
        from = at + 1;
        let end = at + needle.len();
        if (at > 0 && is_ident(bytes[at - 1])) || bytes.get(end).is_some_and(|&b| is_ident(b)) {
            continue;
        }
        let mut k = at;
        while k > 0 && bytes[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        if k == at {
            continue;
        }
        if k > 0 && bytes[k - 1] == b'/' {
            return true;
        }
        let mut b = k;
        while b > 0 && is_ident(bytes[b - 1]) {
            b -= 1;
        }
        if matches!(&bytes[b..k], b"class" | b"interface" | b"enum" | b"record") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests;
