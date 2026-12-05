//! Evidence used to classify a verified JWT result in Go session analysis.

use super::*;

/// The parser has a real signing key and its failure edge exits before any
/// token or claims read. A parse with an unknown key or control flow leaves
/// request provenance intact.
pub(crate) fn checked_session_token(stmt: Node, code: &[u8]) -> bool {
    checked_token(stmt, code).is_some()
}

fn checked_token(stmt: Node, code: &[u8]) -> Option<()> {
    if stmt.kind() != "short_var_declaration" {
        return None;
    }
    let list = stmt.child_by_field_name("right")?;
    let call = list.named_child(0)?;
    if list.named_child_count() != 1 || call.kind() != "call_expression" {
        return None;
    }
    let f = call.child_by_field_name("function")?;
    let method = f.child_by_field_name("field")?.utf8_text(code).ok()?;
    let key_pos = match method {
        "Parse" => 1,
        "ParseWithClaims" => 2,
        _ => return None,
    };
    let root = std::iter::successors(Some(stmt), |n| n.parent()).last()?;
    let scope = outer_function(call)?;
    if scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES {
        return None;
    }
    let imports = jwt_imports(root, code);
    let ctx = Ctx {
        scope,
        imports: &imports,
        code,
    };
    match ctx.parser_shape(f.child_by_field_name("operand")?)? {
        ParserShape::Package => {}
        ParserShape::Built {
            name: None,
            options,
        } if options.iter().all(|o| safe_option(&ctx, *o)) => {}
        _ => return None,
    }
    let args = call_args(call);
    if !args.iter().skip(key_pos + 1).all(|o| safe_option(&ctx, *o)) {
        return None;
    }
    if key_pos == 2 && !fresh_sdk_claims(&ctx, stmt, *args.get(1)?) {
        return None;
    }
    let keyfunc = args
        .get(key_pos)
        .copied()
        .filter(|n| n.kind() == "func_literal")?;
    let claims = (key_pos == 2).then(|| args[1]);
    callback_preserves_token(keyfunc, claims, code)?;
    let mut saw_key = false;
    for ret in
        descendants(keyfunc.child_by_field_name("body")?).filter(|n| n.kind() == "return_statement")
    {
        let values = list_items(ret.named_child(0)?);
        let [key, err] = values.as_slice() else {
            return None;
        };
        if key.kind() == "nil" {
            continue;
        }
        if err.kind() != "nil" || !server_key(&ctx, stmt, *key) {
            return None;
        }
        saw_key = true;
    }
    if !saw_key {
        return None;
    }
    let token = ctx.assigned_result(call, 0)??;
    let err = ctx.assigned_result(call, 1)??;
    let guard = std::iter::successors(stmt.next_named_sibling(), |n| n.next_named_sibling())
        .find(|n| !n.is_extra())?;
    if guard.kind() != "if_statement"
        || guard.child_by_field_name("initializer").is_some()
        || guard.child_by_field_name("alternative").is_some()
    {
        return None;
    }
    let cond = unparen(guard.child_by_field_name("condition")?);
    let is_error = |n: Node| {
        let n = unparen(n);
        n.kind() == "binary_expression"
            && n.child_by_field_name("operator")
                .is_some_and(|o| ctx.text(o) == "!=")
            && n.child_by_field_name("left")
                .is_some_and(|l| l.kind() == "identifier" && ctx.text(l) == err)
            && n.child_by_field_name("right")
                .is_some_and(|r| r.kind() == "nil")
    };
    let is_invalid = |n: Node| {
        let n = unparen(n);
        if n.kind() != "unary_expression"
            || !n
                .child_by_field_name("operator")
                .is_some_and(|o| ctx.text(o) == "!")
        {
            return false;
        }
        n.child_by_field_name("operand").is_some_and(|s| {
            s.kind() == "selector_expression"
                && s.child_by_field_name("operand")
                    .is_some_and(|o| o.kind() == "identifier" && ctx.text(o) == token)
                && s.child_by_field_name("field")
                    .is_some_and(|f| ctx.text(f) == "Valid")
        })
    };
    let rejects = is_error(cond)
        || (cond.kind() == "binary_expression"
            && cond
                .child_by_field_name("operator")
                .is_some_and(|o| ctx.text(o) == "||")
            && is_error(cond.child_by_field_name("left")?)
            && is_invalid(cond.child_by_field_name("right")?));
    if !rejects {
        return None;
    }
    let list = guard.child_by_field_name("consequence")?.named_child(0)?;
    let statements: SmallVec<[Node; 2]> = list
        .named_children(&mut list.walk())
        .filter(|n| !n.is_extra())
        .collect();
    let (exit, preceding) = statements.split_last()?;
    if exit.kind() != "return_statement" || exit.named_child_count() != 0 {
        return None;
    }
    match preceding {
        [] => Some(()),
        [prev] => {
            let call = prev.named_child(0)?;
            let (http, "Error") = ctx.method(call)? else {
                return None;
            };
            let args = call_args(call);
            let [writer, message, status] = args.as_slice() else {
                return None;
            };
            let is_http = |n: Node| {
                n.kind() == "identifier"
                    && crate::cfg::go_import_binding(ctx.text(n))
                        .is_some_and(|i| i.path == "net/http")
            };
            (is_http(http)
                && writer.kind() == "identifier"
                && message.kind() == "interpreted_string_literal"
                && (status.kind() == "int_literal"
                    || (status.kind() == "selector_expression"
                        && status.child_by_field_name("operand").is_some_and(is_http))))
            .then_some(())
        }
        _ => None,
    }
}

/// A key callback runs before the parser returns. It may change the token or
/// shared claims, and a deferred closure can replace a named return value.
fn callback_preserves_token(keyfunc: Node, claims: Option<Node>, code: &[u8]) -> Option<()> {
    let parameter = keyfunc.child_by_field_name("parameters")?.named_child(0)?;
    let token = parameter
        .child_by_field_name("name")
        .and_then(|name| name.utf8_text(code).ok());
    let claims = claims
        .filter(|n| n.kind() == "identifier")
        .and_then(|n| n.utf8_text(code).ok());
    let results = keyfunc.child_by_field_name("result")?;
    let mut protected: SmallVec<[&str; 3]> = SmallVec::new();
    protected.extend(claims);
    for decl in results.named_children(&mut results.walk()) {
        for name in decl.children_by_field_name("name", &mut decl.walk()) {
            protected.push(name.utf8_text(code).ok()?);
        }
    }
    for usage in
        descendants(keyfunc.child_by_field_name("body")?).filter(|n| n.kind() == "identifier")
    {
        let name = usage.utf8_text(code).ok()?;
        if name == "_" {
            continue;
        }
        if (protected.contains(&name) || token == Some(name)) && !read_only_key_use(usage, code) {
            return None;
        }
    }
    Some(())
}

/// Comparing a value or discarding the first result of a type assertion
/// cannot expose the token, its claims, or a reference to a named result.
fn read_only_key_use(mut value: Node, code: &[u8]) -> bool {
    let assertion = loop {
        let Some(parent) = value.parent() else {
            return false;
        };
        match parent.kind() {
            "selector_expression" | "index_expression" | "parenthesized_expression"
                if parent.named_child(0) == Some(value) =>
            {
                value = parent
            }
            "binary_expression" => {
                return parent
                    .child_by_field_name("operator")
                    .and_then(|op| op.utf8_text(code).ok())
                    .is_some_and(|op| matches!(op, "==" | "!="));
            }
            "type_assertion_expression" if parent.child_by_field_name("operand") == Some(value) => {
                break parent;
            }
            _ => return false,
        }
    };
    let Some(list) = assertion
        .parent()
        .filter(|n| n.kind() == "expression_list" && n.named_child_count() == 1)
    else {
        return false;
    };
    list.parent().is_some_and(|decl| {
        decl.kind() == "short_var_declaration"
            && decl.child_by_field_name("right") == Some(list)
            && decl.child_by_field_name("left").is_some_and(|left| {
                left.named_child_count() == 2
                    && left
                        .named_child(0)
                        .is_some_and(|n| n.utf8_text(code) == Ok("_"))
            })
    })
}

/// Custom or pre-filled claims can carry data independent of this token.
fn fresh_sdk_claims(ctx: &Ctx, statement: Node, arg: Node) -> bool {
    let literal = if arg.kind() == "identifier" {
        let Some(previous) =
            std::iter::successors(statement.prev_named_sibling(), |n| n.prev_named_sibling())
                .find(|n| !n.is_extra())
        else {
            return false;
        };
        if previous.kind() != "short_var_declaration"
            || !previous
                .child_by_field_name("left")
                .is_some_and(|l| l.named_child_count() == 1 && ctx.text(l) == ctx.text(arg))
        {
            return false;
        }
        let Some(node) = previous
            .child_by_field_name("right")
            .filter(|n| n.named_child_count() == 1)
            .and_then(|n| n.named_child(0))
        else {
            return false;
        };
        node
    } else {
        arg
    };
    let literal = strip_address(literal);
    literal.kind() == "composite_literal"
        && literal
            .child_by_field_name("body")
            .is_some_and(|n| n.named_child_count() == 0)
        && literal.child_by_field_name("type").is_some_and(|t| {
            ctx.is_jwt_type(t, "MapClaims") || ctx.is_jwt_type(t, "RegisteredClaims")
        })
}

fn safe_option(ctx: &Ctx, opt: Node) -> bool {
    let Some((recv, method)) = ctx.method(opt) else {
        return false;
    };
    if ctx.package(recv) != Some(Library::JwtGo) {
        return false;
    }
    let args = call_args(opt);
    match method {
        "WithExpirationRequired" => args.is_empty(),
        "WithValidMethods" => {
            let [literal] = args.as_slice() else {
                return false;
            };
            literal.kind() == "composite_literal"
                && literal
                    .child_by_field_name("type")
                    .is_some_and(|ty| ctx.text(ty) == "[]string")
                && literal.child_by_field_name("body").is_some_and(|body| {
                    body.named_child_count() > 0
                        && body
                            .named_children(&mut body.walk())
                            .all(|e| matches!(ctx.text(e), "\"HS256\"" | "\"HS384\"" | "\"HS512\""))
                })
        }
        _ => false,
    }
}

/// An inline environment key, or a fresh local slice used only by this callback.
/// Package variables may be modified in a different source file.
fn server_key(ctx: &Ctx, stmt: Node, key: Node) -> bool {
    if key.kind() != "identifier" {
        return env_key_bytes(ctx, key);
    }
    let name = ctx.text(key);
    if crate::cfg::go_private_keys::private_to_file(name) && ctx.bindings(name).is_empty() {
        let Some(root) = std::iter::successors(Some(key), |n| n.parent()).last() else {
            return false;
        };
        return private_package_key(ctx, root, key);
    }
    let mut references = descendants(ctx.scope).filter(|node| {
        node.kind() == "identifier" && node.id() != key.id() && ctx.text(*node) == ctx.text(key)
    });
    let Some(name) = references.next() else {
        return false;
    };
    if references.next().is_some() {
        return false;
    }
    let Some(lhs) = name.parent() else {
        return false;
    };
    let Some(decl) = lhs.parent() else {
        return false;
    };
    // A declaration in an earlier sibling block may shadow a package key.
    decl.kind() == "short_var_declaration"
        && lhs.named_child_count() == 1
        && decl
            .child_by_field_name("left")
            .is_some_and(|l| l.id() == lhs.id())
        && decl.parent() == stmt.parent()
        && decl.end_byte() <= stmt.start_byte()
        && decl
            .child_by_field_name("right")
            .filter(|r| r.named_child_count() == 1)
            .and_then(|r| r.named_child(0))
            .is_some_and(|v| env_key_bytes(ctx, v))
}

fn env_key_bytes(ctx: &Ctx, value: Node) -> bool {
    if value.kind() != "type_conversion_expression"
        || !value
            .child_by_field_name("type")
            .is_some_and(|t| ctx.text(t) == "[]byte")
    {
        return false;
    }
    let Some(call) = value.child_by_field_name("operand") else {
        return false;
    };
    let Some((pkg, "Getenv")) = ctx.method(call) else {
        return false;
    };
    pkg.kind() == "identifier"
        && crate::cfg::go_import_binding(ctx.text(pkg)).is_some_and(|i| i.path == "os")
        && matches!(call_args(call).as_slice(), [n] if n.kind() == "interpreted_string_literal")
}

/// The project index ruled out use in another file. Reject mutation, aliases
/// and unrelated callbacks within the file that declares the key.
fn private_package_key(ctx: &Ctx, root: Node, key: Node) -> bool {
    let name = ctx.text(key);
    let mut init = None;
    // Bound the per-call scan on generated files, which could have many parses.
    if root.end_byte() - root.start_byte() > MAX_SCOPE_BYTES {
        return false;
    }
    for node in descendants(root)
        .filter(|n| n.kind() == "identifier" && ctx.text(*n) == name && n.id() != key.id())
    {
        let Some(parent) = node.parent() else {
            return false;
        };
        let val = if parent.kind() == "var_spec"
            && parent
                .child_by_field_name("name")
                .is_some_and(|n| n.id() == node.id())
        {
            parent.child_by_field_name("value")
        } else if parent.kind() == "expression_list" && parent.named_child_count() == 1 {
            parent
                .parent()
                .filter(|p| {
                    p.kind() == "short_var_declaration"
                        && p.child_by_field_name("left")
                            .is_some_and(|l| l.id() == parent.id())
                })
                .and_then(|p| p.child_by_field_name("right"))
        } else {
            None
        };
        // A package key can serve several verified parser calls. A second
        // return is harmless only inside an actual SDK parser's key function.
        if val.is_none()
            && parent.kind() == "expression_list"
            && parent.named_child(0).is_some_and(|v| v.id() == node.id())
            && parent.named_child(1).is_some_and(|v| v.kind() == "nil")
            && parent
                .parent()
                .is_some_and(|v| v.kind() == "return_statement")
            && let Some(callback) =
                std::iter::successors(node.parent(), |n| n.parent()).find(|n| is_function(*n))
            && callback.kind() == "func_literal"
            && let Some(other_call) = callback
                .parent()
                .filter(|n| n.kind() == "argument_list")
                .and_then(|n| n.parent())
            && let Some((recv, method)) = ctx.method(other_call)
            && let Some(i) = match method {
                "Parse" => Some(1),
                "ParseWithClaims" => Some(2),
                _ => None,
            }
            && call_args(other_call)
                .get(i)
                .is_some_and(|arg| arg.id() == callback.id())
            && (jwt_package_at(recv, ctx.code)
                || (recv.kind() == "call_expression"
                    && ctx
                        .method(recv)
                        .is_some_and(|(pkg, m)| m == "NewParser" && jwt_package_at(pkg, ctx.code))))
        {
            continue;
        }
        let Some(value) = val
            .filter(|v| v.named_child_count() == 1)
            .and_then(|v| v.named_child(0))
        else {
            return false;
        };
        if init.is_some() || !env_key_bytes(ctx, value) {
            return false;
        }
        init = Some(value);
    }
    init.is_some()
}

// The other callback can be in a different function, with different import shadows.
fn jwt_package_at(recv: Node, code: &[u8]) -> bool {
    recv.kind() == "identifier"
        && crate::cfg::go_import_at(recv, code)
            .is_some_and(|import| library_for_path(&import.path) == Some(Library::JwtGo))
}
