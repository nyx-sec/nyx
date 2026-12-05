//! Go: role and admin tests on values the client sets.
//!
//! `if r.Header.Get("X-Role") != "admin" { 403; return }` lets through
//! anyone who sends the header.  A test counts when it compares a request
//! value with a privileged role literal, or tests an admin flag (a request
//! key or a bool local named for a privilege) for truth, and the side where
//! it fails answers 401 or 403.  The value is client data when it is read
//! by a request accessor of the Go source label tables on a request formal
//! whose package the file imports (`net/http`, gin, echo), a router path
//! parameter, a cookie value, or a claim of a token parsed without a
//! signature check (`go.auth.jwt_unverified_parse`).
//!
//! Locals are followed only while they have one binding in the function,
//! so a value reassigned on some path (`role = dbRole`) is never taken for
//! the request value.  Identity headers set by an authenticating proxy
//! (`X-Forwarded-User`, `X-Auth-Request-Groups`) and headers named by
//! configuration are trusted: the deployment decides who may set them.
//!
//! A decision the server has already settled is not reported: an earlier
//! guard that denies and leaves, or an enclosing `if`, checks a privilege
//! the server holds (`!user.IsAdmin`) or hands the client value to a check
//! (`!userHasRole(uid, role)`).  The client test then only narrows access.

use super::ownership::{
    binary_operands, binary_operator_text, branch_has_early_exit, chain_terms, go_exit_guard_body,
    unwrap_parens_local,
};
use super::{UnitState, named_children, span, string_literal_value, text};
use crate::auth_analysis::config::names_privileged_role;
use crate::auth_analysis::model::{ClientOrigin, ClientRoleDecision};
use crate::cfg::{go_import_at, go_package_names};
use crate::labels::{DataLabel, classify};
use crate::patterns::go_jwt::{self, Binding};
use tree_sitter::Node;

/// How many steps (a local, a negation, a case fold, a type assertion or an
/// index) a value is followed through.  Each step may walk the function, so
/// a deeply nested expression is not followed to its end.
const MAX_DEPTH: usize = 8;

/// A value the client controls.
struct ClientValue {
    origin: ClientOrigin,
    key: Option<String>,
}

impl ClientValue {
    /// Both read the same part of the request (or the same claim).
    fn same(&self, other: &ClientValue) -> bool {
        self.origin == other.origin && self.key == other.key
    }
}

/// A term of a condition that tests whether the client is privileged.
struct PrivilegeTest<'t> {
    value: ClientValue,
    /// The comparison that reads the value.
    node: Node<'t>,
    /// The term is true when the client claims the privilege.
    grants: bool,
}

/// Facts computed at most once per `if`.
#[derive(Default)]
struct Lazy {
    holders: Option<Vec<(String, usize)>>,
}

/// Record a decision when `if_node` grants or denies access on a privilege
/// test of a client value.
pub(super) fn detect_client_role_decision(if_node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let (Some(condition), Some(consequence)) = (
        if_node.child_by_field_name("condition"),
        if_node.child_by_field_name("consequence"),
    ) else {
        return;
    };
    // Every test reads a string literal or an admin-named local.
    let cond_text = &bytes[condition.start_byte()..condition.end_byte()];
    if !cond_text.iter().any(|b| matches!(b, b'"' | b'`' | b'!'))
        && !names_privileged_role(&text(condition, bytes))
    {
        return;
    }
    let mut lazy = Lazy::default();
    // `if <denied> { 403; return }` as a direct statement of a function
    // body: what follows runs only when the client claims the privilege.
    if let Some(body) = go_exit_guard_body(if_node, bytes)
        && let Some(test) = deciding_test(condition, "||", false, if_node, bytes, &mut lazy)
        && denies(consequence, bytes)
    {
        if !settled_by_server(if_node, &test.value, bytes, &mut lazy) {
            let granted = (if_node.end_byte(), body.end_byte());
            push_decision(state, test, granted, if_node, body, bytes);
        }
        return;
    }
    // `if <granted> { .. } else { 403 }`, or `if <granted> { ..; return }`
    // followed by the 403.  The test comes first: it rules out most `if`s
    // without walking the statements that follow.
    let Some(test) = deciding_test(condition, "&&", true, if_node, bytes, &mut lazy) else {
        return;
    };
    if denies(consequence, bytes) {
        return;
    }
    let refused = match if_node.child_by_field_name("alternative") {
        Some(alternative) => denies(alternative, bytes),
        None => branch_exits(consequence, bytes) && following_denies(if_node, bytes),
    };
    if refused && !settled_by_server(if_node, &test.value, bytes, &mut lazy) {
        push_decision(state, test, span(consequence), if_node, consequence, bytes);
    }
}

/// Whether the server settled the decision before it is taken: an earlier
/// guard that denies and leaves, or an `if` whose consequence holds the
/// decision, has a term that checks a privilege the server holds
/// (`!user.IsAdmin`) or hands the client value to a check
/// (`!userHasRole(uid, role)`).  The client test then only narrows access.
fn settled_by_server(
    if_node: Node<'_>,
    value: &ClientValue,
    bytes: &[u8],
    lazy: &mut Lazy,
) -> bool {
    let mut node = if_node;
    while let Some(parent) = node.parent() {
        if matches!(
            parent.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            break;
        }
        let mut prev = node.prev_named_sibling();
        while let Some(statement) = prev {
            if statement.kind() == "if_statement"
                && statement
                    .child_by_field_name("consequence")
                    .is_some_and(|c| branch_exits(c, bytes) && denies(c, bytes))
                && guard_settles(statement, "||", value, if_node, bytes, lazy)
            {
                return true;
            }
            prev = statement.prev_named_sibling();
        }
        if parent.kind() == "if_statement"
            && parent
                .child_by_field_name("consequence")
                .is_some_and(|c| c.id() == node.id())
            && guard_settles(parent, "&&", value, if_node, bytes, lazy)
        {
            return true;
        }
        node = parent;
    }
    false
}

/// A term of the condition of `guard`, split on `joiner`, or a value its
/// initializer binds (`if err := requireAdmin(u); err != nil`), settles
/// the decision on `value`.
fn guard_settles(
    guard: Node<'_>,
    joiner: &str,
    value: &ClientValue,
    at: Node<'_>,
    bytes: &[u8],
    lazy: &mut Lazy,
) -> bool {
    let mut terms = guard
        .child_by_field_name("condition")
        .map(|c| chain_terms(c, joiner, bytes))
        .unwrap_or_default();
    if let Some(right) = guard
        .child_by_field_name("initializer")
        .and_then(|i| i.child_by_field_name("right"))
    {
        terms.extend(named_children(right));
    }
    terms
        .into_iter()
        .any(|term| settles(term, value, at, bytes, lazy))
}

/// A guard term the server decides: a check that `value` is passed to, or
/// a privilege the server holds that no client value feeds.
fn settles(
    term: Node<'_>,
    value: &ClientValue,
    at: Node<'_>,
    bytes: &[u8],
    lazy: &mut Lazy,
) -> bool {
    let mut core = unwrap_parens_local(term);
    while core.kind() == "unary_expression" && text(core, bytes).starts_with('!') {
        match core.child_by_field_name("operand") {
            Some(operand) => core = unwrap_parens_local(operand),
            None => return false,
        }
    }
    if core.kind() == "call_expression" && checks_against_server(core, value, at, bytes, lazy) {
        return true;
    }
    names_privilege_state(term, bytes) && !reads_client_value(term, at, bytes, lazy)
}

/// `call` hands the client value to a check together with something the
/// server holds: another argument (`userHasRole(uid, role)`) or a receiver
/// value (`user.HasRole(role)`).  A check of the value alone
/// (`validRole(role)`) or a string helper looks at its form, not at who
/// sent it.
fn checks_against_server(
    call: Node<'_>,
    value: &ClientValue,
    at: Node<'_>,
    bytes: &[u8],
    lazy: &mut Lazy,
) -> bool {
    if matches!(package_call(call, bytes), Some(("strings", _))) {
        return false;
    }
    let mut passes_value = false;
    let mut other = call
        .child_by_field_name("function")
        .map(unwrap_parens_local)
        .filter(|f| f.kind() == "selector_expression")
        .and_then(|f| f.child_by_field_name("operand"))
        .is_some_and(|receiver| {
            receiver.kind() != "identifier" || go_import_at(receiver, bytes).is_none()
        });
    for arg in call_args(call) {
        let arg = unwrap_parens_local(arg);
        if resolve(arg, at, bytes, lazy, 0).is_some_and(|v| v.same(value)) {
            passes_value = true;
        } else if string_literal_value(arg, bytes).is_none()
            && !matches!(
                arg.kind(),
                "int_literal" | "float_literal" | "true" | "false" | "nil"
            )
        {
            other = true;
        }
    }
    passes_value && other
}

/// Some expression inside `term` is a client value, or a flag local bound
/// to a privilege test of one (`isAdmin := r.URL.Query().Get("admin") ==
/// "true"`).
fn reads_client_value(term: Node<'_>, at: Node<'_>, bytes: &[u8], lazy: &mut Lazy) -> bool {
    let mut stack = vec![term];
    while let Some(node) = stack.pop() {
        let client = match node.kind() {
            "identifier" => {
                resolve(node, at, bytes, lazy, 0).is_some()
                    || privilege_test(node, None, at, bytes, lazy, 0).is_some()
            }
            "selector_expression" | "index_expression" | "call_expression" => {
                resolve(node, at, bytes, lazy, 0).is_some()
            }
            _ => false,
        };
        if client {
            return true;
        }
        stack.extend(named_children(node));
    }
    false
}

fn push_decision(
    state: &mut UnitState,
    test: PrivilegeTest<'_>,
    granted: (usize, usize),
    if_node: Node<'_>,
    region: Node<'_>,
    bytes: &[u8],
) {
    let responds = region_responds(region, granted, if_node, bytes);
    state.client_role_decisions.push(ClientRoleDecision {
        span: span(test.node),
        test: text(test.node, bytes),
        origin: test.value.origin,
        key: test.value.key,
        granted,
        responds,
    });
}

/// The term of `condition`, split on `joiner`, that tests a client value
/// with the wanted polarity, when no other term checks a privilege the
/// server holds (`role != "admin" || !user.IsAdmin`).
fn deciding_test<'t>(
    condition: Node<'t>,
    joiner: &str,
    grants: bool,
    at: Node<'t>,
    bytes: &'t [u8],
    lazy: &mut Lazy,
) -> Option<PrivilegeTest<'t>> {
    let terms = chain_terms(condition, joiner, bytes);
    let mut found = None;
    for term in &terms {
        if found.is_none()
            && let Some(test) = grouped_test(*term, grants, at, bytes, lazy)
        {
            found = Some((term.id(), test));
        }
    }
    let (id, test) = found?;
    let server_check = terms
        .iter()
        .filter(|t| t.id() != id)
        .any(|t| settles(*t, &test.value, at, bytes, lazy));
    (!server_check).then_some(test)
}

/// A privilege test with the wanted polarity, alone or in a group joined by
/// the other operator.  One client test is enough when the others read
/// something else: in `role != "admin" && !user.IsAdmin` the client passes
/// by sending the role.  A group that also lets a plain role of the same
/// value through (`role != "admin" && role != "member"`) is no privilege
/// decision.
fn grouped_test<'t>(
    term: Node<'t>,
    grants: bool,
    at: Node<'t>,
    bytes: &'t [u8],
    lazy: &mut Lazy,
) -> Option<PrivilegeTest<'t>> {
    let inner = if grants { "||" } else { "&&" };
    let mut found: Option<PrivilegeTest<'t>> = None;
    let mut compared = Vec::new();
    for part in chain_terms(term, inner, bytes) {
        match privilege_test(part, None, at, bytes, lazy, 0) {
            Some(test) if test.grants == grants => {
                found.get_or_insert(test);
            }
            Some(_) => return None,
            None => compared.extend(compared_client_value(part, at, bytes, lazy)),
        }
    }
    let found = found?;
    (!compared.iter().any(|v| v.same(&found.value))).then_some(found)
}

/// The client value `part` compares with a string literal.
fn compared_client_value(
    part: Node<'_>,
    at: Node<'_>,
    bytes: &[u8],
    lazy: &mut Lazy,
) -> Option<ClientValue> {
    let part = unwrap_parens_local(part);
    if part.kind() != "binary_expression"
        || !matches!(
            binary_operator_text(part, bytes).as_deref(),
            Some("==" | "!=")
        )
    {
        return None;
    }
    let (left, right) = binary_operands(part)?;
    let (left, right) = (unwrap_parens_local(left), unwrap_parens_local(right));
    let other = match (
        string_literal_value(left, bytes).is_some(),
        string_literal_value(right, bytes).is_some(),
    ) {
        (true, false) => right,
        (false, true) => left,
        _ => return None,
    };
    resolve(other, at, bytes, lazy, 0)
}

/// `term` tests whether the client claims a privilege.  `flag_name` is the
/// bool local the term was bound to, when it was.
fn privilege_test<'t>(
    term: Node<'t>,
    flag_name: Option<&str>,
    at: Node<'t>,
    bytes: &'t [u8],
    lazy: &mut Lazy,
    depth: usize,
) -> Option<PrivilegeTest<'t>> {
    let term = unwrap_parens_local(term);
    match term.kind() {
        "unary_expression" if depth < MAX_DEPTH && text(term, bytes).starts_with('!') => {
            let operand = term.child_by_field_name("operand")?;
            let mut test = privilege_test(operand, flag_name, at, bytes, lazy, depth + 1)?;
            test.grants = !test.grants;
            Some(test)
        }
        "binary_expression" => {
            let grants = match binary_operator_text(term, bytes)?.as_str() {
                "==" => true,
                "!=" => false,
                _ => return None,
            };
            let (left, right) = binary_operands(term)?;
            compared_test(term, left, right, grants, flag_name, at, bytes, lazy, depth)
        }
        "call_expression" => {
            // `strings.EqualFold(role, "admin")`.
            if package_call(term, bytes)? != ("strings", "EqualFold") {
                return None;
            }
            let args = call_args(term);
            let [left, right] = args.as_slice() else {
                return None;
            };
            compared_test(term, *left, *right, true, flag_name, at, bytes, lazy, depth)
        }
        // `if !isAdmin`: a bool local named for a privilege, bound once.
        "identifier" if depth < MAX_DEPTH => {
            let name = text(term, bytes);
            if !names_privileged_role(&name) {
                return None;
            }
            match sole_binding(term, &name, at, bytes)? {
                // Reported where the client value is read.
                Binding::Value(value) => {
                    privilege_test(value, Some(&name), at, bytes, lazy, depth + 1)
                }
                // `isAdmin, _ := strconv.ParseBool(r.URL.Query().Get("admin"))`.
                Binding::Result(call, 0)
                    if package_call(call, bytes) == Some(("strconv", "ParseBool")) =>
                {
                    let arg = *call_args(call).first()?;
                    let value = resolve(arg, at, bytes, lazy, depth + 1)?;
                    Some(PrivilegeTest {
                        value,
                        node: call,
                        grants: true,
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// `value == literal` either way round: a privileged role, or a truthy
/// literal on an admin flag.
#[allow(clippy::too_many_arguments)]
fn compared_test<'t>(
    node: Node<'t>,
    left: Node<'t>,
    right: Node<'t>,
    grants: bool,
    flag_name: Option<&str>,
    at: Node<'t>,
    bytes: &'t [u8],
    lazy: &mut Lazy,
    depth: usize,
) -> Option<PrivilegeTest<'t>> {
    let (left, right) = (unwrap_parens_local(left), unwrap_parens_local(right));
    let (literal, other) = match (
        string_literal_value(left, bytes),
        string_literal_value(right, bytes),
    ) {
        (Some(l), None) => (l, right),
        (None, Some(r)) => (r, left),
        _ => return None,
    };
    let role = names_privileged_role(&literal);
    if !role && !is_truthy(&literal) {
        return None;
    }
    let value = resolve(other, at, bytes, lazy, depth)?;
    // A feature flag (`?debug=true`) is no privilege: the key or the local
    // must name one.
    if !role
        && !value.key.as_deref().is_some_and(names_privileged_role)
        && !flag_name.is_some_and(names_privileged_role)
    {
        return None;
    }
    Some(PrivilegeTest {
        value,
        node,
        grants,
    })
}

fn is_truthy(literal: &str) -> bool {
    matches!(
        literal.to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

/// The client value `expr` evaluates to.
fn resolve<'t>(
    expr: Node<'t>,
    at: Node<'t>,
    bytes: &'t [u8],
    lazy: &mut Lazy,
    depth: usize,
) -> Option<ClientValue> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let expr = unwrap_parens_local(expr);
    let value = match expr.kind() {
        "type_assertion_expression" => {
            return resolve(
                expr.child_by_field_name("operand")?,
                at,
                bytes,
                lazy,
                depth + 1,
            );
        }
        "call_expression" => {
            // Case and space folding keep the value the client sent.
            if let Some(("strings", f)) = package_call(expr, bytes) {
                if !matches!(f, "ToLower" | "ToUpper" | "TrimSpace" | "ToTitle") {
                    return None;
                }
                let arg = *call_args(expr).first()?;
                return resolve(arg, at, bytes, lazy, depth + 1);
            }
            request_accessor(expr, at, bytes)?
        }
        "index_expression" => {
            let operand = unwrap_parens_local(expr.child_by_field_name("operand")?);
            let key = expr
                .child_by_field_name("index")
                .and_then(|i| string_literal_value(i, bytes));
            if let Some(mut value) = request_accessor(operand, at, bytes) {
                // `r.Header["X-Role"]`, `mux.Vars(r)["role"]`.
                if value.key.is_none() {
                    value.key = key;
                }
                value
            } else if operand.kind() == "index_expression" {
                // `r.Header["X-Role"][0]`.
                return resolve(operand, at, bytes, lazy, depth + 1);
            } else {
                unverified_claim(operand, key?, at, bytes, lazy)?
            }
        }
        "selector_expression" => {
            let operand = unwrap_parens_local(expr.child_by_field_name("operand")?);
            let field = text(expr.child_by_field_name("field")?, bytes);
            if field == "Value"
                && let Some(value) = cookie_value(operand, at, bytes)
            {
                value
            } else {
                unverified_claim(operand, field, at, bytes, lazy)?
            }
        }
        "identifier" => {
            let name = text(expr, bytes);
            match sole_binding(expr, &name, at, bytes)? {
                Binding::Value(value) => return resolve(value, at, bytes, lazy, depth + 1),
                // `role, _ := claims["role"].(string)`, `role, err :=
                // c.Cookie("role")`.
                Binding::Result(value, 0) => {
                    let value = unwrap_parens_local(value);
                    // An `*http.Cookie`: only its `Value` is the string.
                    if value.kind() == "call_expression"
                        && request_accessor(value, at, bytes)
                            .is_some_and(|v| v.origin == ClientOrigin::Cookie)
                        && !returns_cookie_string(value, at, bytes)
                    {
                        return None;
                    }
                    return resolve(value, at, bytes, lazy, depth + 1);
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    (!trusted_by_deployment(&value)).then_some(value)
}

/// `cookie.Value` where `cookie` is bound once to the first result of a
/// cookie accessor returning `*http.Cookie` (`r.Cookie("role")`).
fn cookie_value(operand: Node<'_>, at: Node<'_>, bytes: &[u8]) -> Option<ClientValue> {
    if operand.kind() != "identifier" {
        return None;
    }
    let name = text(operand, bytes);
    let Binding::Result(call, 0) = sole_binding(operand, &name, at, bytes)? else {
        return None;
    };
    let call = unwrap_parens_local(call);
    let value = request_accessor(call, at, bytes)?;
    (value.origin == ClientOrigin::Cookie && !returns_cookie_string(call, at, bytes))
        .then_some(value)
}

/// gin's `c.Cookie(name)` returns the value itself; `net/http` and echo
/// return an `*http.Cookie`.
fn returns_cookie_string(call: Node<'_>, at: Node<'_>, bytes: &[u8]) -> bool {
    call_path(call, bytes)
        .and_then(|(root, segments)| {
            (segments.len() == 1)
                .then(|| request_root_prefix(root, at, bytes))
                .flatten()
        })
        .is_some_and(|prefix| prefix == "GinContext")
}

/// A claim read off a local holding the token or claims of an unverified
/// parse: `claims["role"]`, `claims.Role`, `token.Claims.(jwt.MapClaims)["role"]`.
fn unverified_claim(
    operand: Node<'_>,
    key: String,
    at: Node<'_>,
    bytes: &[u8],
    lazy: &mut Lazy,
) -> Option<ClientValue> {
    let mut root = operand;
    loop {
        root = unwrap_parens_local(root);
        root = match root.kind() {
            "identifier" => break,
            "selector_expression" | "index_expression" | "type_assertion_expression" => {
                root.child_by_field_name("operand")?
            }
            // `tok.PrivateClaims()`.
            "call_expression" if call_args(root).is_empty() => {
                root.child_by_field_name("function")?
            }
            _ => return None,
        };
    }
    let name = text(root, bytes);
    let holders = lazy
        .holders
        .get_or_insert_with(|| go_jwt::unverified_claim_holders(at, bytes));
    let holds = holders
        .iter()
        .any(|(holder, after)| *holder == name && *after <= root.start_byte());
    // A holder written again may hold something else by now.
    (holds && go_jwt::local_bindings(at, &name, bytes).is_some_and(|b| b.len() == 1)).then_some(
        ClientValue {
            origin: ClientOrigin::UnverifiedToken,
            key: Some(key),
        },
    )
}

/// The only binding of the local `name` used at `use_node`, when it comes
/// before the use in a scope that holds it.
fn sole_binding<'t>(
    use_node: Node<'t>,
    name: &str,
    at: Node<'t>,
    bytes: &'t [u8],
) -> Option<Binding<'t>> {
    let binding = go_jwt::sole_local_binding(at, name, bytes)?;
    let value = match binding {
        Binding::Value(v) | Binding::Result(v, _) => v,
        _ => return None,
    };
    // The statement binding it, and the block that statement sits in.
    let statement = std::iter::successors(value.parent(), |p| p.parent()).find(|p| {
        matches!(
            p.kind(),
            "short_var_declaration"
                | "assignment_statement"
                | "var_declaration"
                | "const_declaration"
        )
    })?;
    let scope = statement.parent()?;
    let before = statement.end_byte() <= use_node.start_byte();
    let inside =
        scope.start_byte() <= use_node.start_byte() && use_node.end_byte() <= scope.end_byte();
    (before && inside).then_some(binding)
}

/// Client data read by a request accessor the Go source label tables list:
/// `r.Header.Get("X-Role")`, `c.Query("admin")`, `mux.Vars(r)`, also
/// through a local bound once to part of the request (`q :=
/// r.URL.Query()` then `q.Get("admin")`, `vars := mux.Vars(r)`).
fn request_accessor(expr: Node<'_>, at: Node<'_>, bytes: &[u8]) -> Option<ClientValue> {
    if expr.kind() == "identifier" {
        let name = text(expr, bytes);
        let Binding::Value(value) = sole_binding(expr, &name, at, bytes)? else {
            return None;
        };
        let value = unwrap_parens_local(value);
        return (value.kind() != "identifier")
            .then(|| request_accessor(value, at, bytes))
            .flatten();
    }
    let (root, mut segments) = call_path(expr, bytes)?;
    let canonical = match go_import_at(root, bytes) {
        // A package function handed the request: `mux.Vars(r)`,
        // `chi.URLParam(r, "id")`.  Other package sources, such as
        // `os.Getenv`, read the deployment.
        Some(import) if segments.len() == 1 && expr.kind() == "call_expression" => {
            let request = call_args(expr).first().copied()?;
            if !reads_request(request, at, bytes, 0) {
                return None;
            }
            let package = go_package_names(&import.path).into_iter().next()?;
            format!("{package}.{}", segments[0])
        }
        Some(_) => return None,
        None => {
            let (prefix, mut fields) = request_base(root, at, bytes)?;
            fields.append(&mut segments);
            segments = fields;
            format!("{prefix}.{}", segments.join("."))
        }
    };
    if !matches!(classify("go", &canonical, None), Some(DataLabel::Source(_))) {
        return None;
    }
    let args = if expr.kind() == "call_expression" {
        call_args(expr)
    } else {
        Vec::new()
    };
    let last = *segments.last()?;
    let key_arg = if matches!(last, "URLParam" | "URLParamFromCtx") {
        args.get(1)
    } else {
        args.first()
    };
    Some(ClientValue {
        origin: origin_of(&segments),
        key: key_arg.and_then(|a| string_literal_value(*a, bytes)),
    })
}

/// The label prefix of the request formal a path starts at, and the fields
/// read before `root`: none for the formal itself, `[URL, Query]` for a
/// local bound once to `r.URL.Query()`.
fn request_base<'t>(
    root: Node<'t>,
    at: Node<'t>,
    bytes: &'t [u8],
) -> Option<(&'static str, Vec<&'t str>)> {
    if let Some(prefix) = request_root_prefix(root, at, bytes) {
        return Some((prefix, Vec::new()));
    }
    let name = text(root, bytes);
    let Binding::Value(value) = sole_binding(root, &name, at, bytes)? else {
        return None;
    };
    let value = unwrap_parens_local(value);
    if value.kind() == "call_expression" && !call_args(value).is_empty() {
        return None;
    }
    let (inner, fields) = call_path(value, bytes)?;
    Some((request_root_prefix(inner, at, bytes)?, fields))
}

/// `expr` is rooted at a request formal (`r`, `r.Context()`), directly or
/// through a local bound once (`ctx := r.Context()`).
fn reads_request(expr: Node<'_>, at: Node<'_>, bytes: &[u8], depth: usize) -> bool {
    let Some(root) = expression_root(unwrap_parens_local(expr)) else {
        return false;
    };
    if request_root_prefix(root, at, bytes).is_some() {
        return true;
    }
    if depth >= MAX_DEPTH {
        return false;
    }
    let name = text(root, bytes);
    match sole_binding(root, &name, at, bytes) {
        Some(Binding::Value(value)) => reads_request(value, at, bytes, depth + 1),
        _ => false,
    }
}

fn origin_of(segments: &[&str]) -> ClientOrigin {
    let has = |names: &[&str]| segments.iter().any(|s| names.contains(s));
    if has(&["Header", "GetHeader"]) {
        ClientOrigin::Header
    } else if has(&["Cookie", "Cookies"]) {
        ClientOrigin::Cookie
    } else if has(&[
        "Query",
        "QueryParam",
        "DefaultQuery",
        "GetQuery",
        "QueryArray",
        "GetQueryArray",
    ]) {
        ClientOrigin::Query
    } else if has(&[
        "Form",
        "PostForm",
        "FormValue",
        "PostFormValue",
        "DefaultPostForm",
        "GetPostForm",
        "PostFormArray",
        "GetPostFormArray",
    ]) {
        ClientOrigin::Form
    } else if has(&["Vars", "URLParam", "URLParamFromCtx", "Param", "PathValue"]) {
        ClientOrigin::PathParam
    } else {
        ClientOrigin::Request
    }
}

/// Root identifier and field names of a selector chain whose calls, but
/// the outermost, take no arguments: `r` and `[URL, Query, Get]` for
/// `r.URL.Query().Get("x")`.
fn call_path<'t>(expr: Node<'t>, bytes: &'t [u8]) -> Option<(Node<'t>, Vec<&'t str>)> {
    let mut segments = Vec::new();
    let mut node = unwrap_parens_local(expr);
    if node.kind() == "call_expression" {
        node = unwrap_parens_local(node.child_by_field_name("function")?);
    }
    loop {
        match node.kind() {
            "selector_expression" => {
                let field = node.child_by_field_name("field")?;
                segments.push(field.utf8_text(bytes).ok()?);
                node = unwrap_parens_local(node.child_by_field_name("operand")?);
            }
            "call_expression" if call_args(node).is_empty() => {
                node = unwrap_parens_local(node.child_by_field_name("function")?);
            }
            "identifier" => break,
            _ => return None,
        }
    }
    if segments.is_empty() {
        return None;
    }
    segments.reverse();
    Some((node, segments))
}

/// The label prefix of a request formal named by `root`, when every binding
/// of the name in the function is such a formal: `Request` for
/// `*http.Request`, `GinContext` for `*gin.Context`, `EchoContext` for
/// `echo.Context`.
fn request_root_prefix(root: Node<'_>, at: Node<'_>, bytes: &[u8]) -> Option<&'static str> {
    let name = text(root, bytes);
    let bindings = go_jwt::local_bindings(at, &name, bytes)?;
    let mut prefix = None;
    for binding in &bindings {
        let Binding::Param(ty) = binding else {
            return None;
        };
        let p = framework_type(*ty, bytes)?;
        if prefix.is_some_and(|q| q != p) {
            return None;
        }
        prefix = Some(p);
    }
    prefix
}

/// The label prefix of a request type, resolved through the file's imports.
fn framework_type(ty: Node<'_>, bytes: &[u8]) -> Option<&'static str> {
    let (path, name) = imported_type(ty, bytes)?;
    match (path.as_str(), name.as_str()) {
        ("net/http", "Request") => Some("Request"),
        ("github.com/gin-gonic/gin", "Context") => Some("GinContext"),
        (p, "Context") if is_echo_import(p) => Some("EchoContext"),
        _ => None,
    }
}

/// Import path and type name of `pkg.T` or `*pkg.T`.
fn imported_type(ty: Node<'_>, bytes: &[u8]) -> Option<(String, String)> {
    let mut ty = ty;
    while ty.kind() == "pointer_type" {
        ty = ty.named_child(0)?;
    }
    if ty.kind() != "qualified_type" {
        return None;
    }
    let package = ty.child_by_field_name("package")?;
    let name = text(ty.child_by_field_name("name")?, bytes);
    Some((go_import_at(package, bytes)?.path, name))
}

/// The `(package path's name, function)` of a call of an imported package
/// function: `("strings", "EqualFold")`.
fn package_call<'t>(call: Node<'t>, bytes: &'t [u8]) -> Option<(&'t str, &'t str)> {
    let function = unwrap_parens_local(call.child_by_field_name("function")?);
    if function.kind() != "selector_expression" {
        return None;
    }
    let operand = function.child_by_field_name("operand")?;
    if operand.kind() != "identifier" {
        return None;
    }
    let path = go_import_at(operand, bytes)?.path;
    let package = match path.as_str() {
        "strings" => "strings",
        "strconv" => "strconv",
        _ => return None,
    };
    Some((
        package,
        function
            .child_by_field_name("field")?
            .utf8_text(bytes)
            .ok()?,
    ))
}

fn call_args(call: Node<'_>) -> Vec<Node<'_>> {
    call.child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n.kind() != "comment")
        .collect()
}

/// A header the deployment, not the client, decides: one an authenticating
/// proxy sets after it has signed the user in, or one named by
/// configuration rather than a literal.  A credential compared with a
/// literal is a hard-coded secret, not a role.
fn trusted_by_deployment(value: &ClientValue) -> bool {
    let Some(key) = value.key.as_deref() else {
        return value.origin == ClientOrigin::Header;
    };
    let lower = key.to_ascii_lowercase();
    let credential = [
        "authorization",
        "token",
        "key",
        "secret",
        "password",
        "signature",
    ]
    .iter()
    .any(|word| lower.contains(word));
    // `X-Requested-By: admin-console` marks a request as sent by script, as
    // a guard against cross-site requests; it names no identity.
    let marker = lower.starts_with("x-requested-");
    credential
        || (value.origin == ClientOrigin::Header && (marker || is_proxy_identity_header(&lower)))
}

/// Identity headers of authenticating proxies and gateways: oauth2-proxy,
/// Authelia, Pomerium, Google IAP, Azure App Service, Cloudflare Access,
/// AWS ALB, Kong, Apache and nginx `REMOTE_USER` setups.
fn is_proxy_identity_header(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "x-remote-",
        "remote-",
        "x-forwarded-user",
        "x-forwarded-email",
        "x-forwarded-groups",
        "x-forwarded-preferred-username",
        "x-auth-request-",
        "x-authenticated-",
        "x-webauth-",
        "x-pomerium-",
        "x-goog-authenticated-",
        "x-goog-iap-",
        "x-ms-client-principal",
        "cf-access-",
        "x-amzn-oidc-",
        "x-authentik-",
        "x-vouch-",
        "x-consumer-",
        "x-userinfo",
        "x-endpoint-api-userinfo",
        "x-apigateway-api-userinfo",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// A bare name or field in `term` that says it holds a privilege the
/// server knows: `user.IsAdmin`, `perms`, `hasRole(..)`.
fn names_privilege_state(term: Node<'_>, bytes: &[u8]) -> bool {
    let mut stack = vec![term];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "identifier" | "field_identifier") {
            let name = text(node, bytes);
            let lower = name.to_ascii_lowercase();
            if names_privileged_role(&name)
                || [
                    "role", "perm", "authoriz", "scope", "polic", "allow", "grant",
                ]
                .iter()
                .any(|w| lower.contains(w))
            {
                return true;
            }
        }
        stack.extend(named_children(node));
    }
    false
}

/// A denial is an HTTP status written by the handler, or an HTTP error
/// returned by it. A code used as an ordinary value does not deny access.
fn denies(branch: Node<'_>, bytes: &[u8]) -> bool {
    let mut stack = vec![branch];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "block"
            | "statement_list"
            | "expression_statement"
            | "return_statement"
            | "expression_list"
            | "parenthesized_expression" => stack.extend(named_children(node)),
            "call_expression" if writes_denied_status(node, bytes) => return true,
            "selector_expression" if returned_echo_error(node, bytes) => return true,
            _ => {}
        }
    }
    false
}

fn returned_echo_error(node: Node<'_>, bytes: &[u8]) -> bool {
    let Some(field) = node.child_by_field_name("field") else {
        return false;
    };
    if !matches!(
        field.utf8_text(bytes),
        Ok("ErrForbidden" | "ErrUnauthorized")
    ) {
        return false;
    }
    node.child_by_field_name("operand")
        .and_then(|pkg| go_import_at(pkg, bytes))
        .is_some_and(|pkg| is_echo_import(&pkg.path))
}

fn is_echo_import(path: &str) -> bool {
    path == "github.com/labstack/echo"
        || path
            .strip_prefix("github.com/labstack/echo/v")
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()))
}

/// Resolve only a local's unique earlier binding. This keeps a status code
/// in another scope, a reassignment or an argument expression from counting.
fn denied_status<'t>(mut value: Node<'t>, bytes: &'t [u8]) -> bool {
    for _ in 0..MAX_DEPTH {
        value = unwrap_parens_local(value);
        match value.kind() {
            "int_literal" => return matches!(value.utf8_text(bytes), Ok("401" | "403")),
            "selector_expression" => {
                return value.child_by_field_name("field").is_some_and(|field| {
                    matches!(
                        field.utf8_text(bytes),
                        Ok("StatusForbidden" | "StatusUnauthorized")
                    )
                }) && value
                    .child_by_field_name("operand")
                    .and_then(|pkg| go_import_at(pkg, bytes))
                    .is_some_and(|pkg| pkg.path == "net/http");
            }
            "identifier" => {
                let Some(Binding::Value(origin)) =
                    sole_binding(value, &text(value, bytes), value, bytes)
                else {
                    return false;
                };
                value = origin;
            }
            _ => return false,
        }
    }
    false
}

fn writes_denied_status(call: Node<'_>, bytes: &[u8]) -> bool {
    let Some(selector) = call.child_by_field_name("function") else {
        return false;
    };
    let (Some(receiver), Some(method)) = (
        selector.child_by_field_name("operand"),
        selector.child_by_field_name("field"),
    ) else {
        return false;
    };
    let method = method.utf8_text(bytes).unwrap_or_default();
    let args = call_args(call);
    let slot = match method {
        "Error" => 2,
        "WriteHeader"
        | "AbortWithStatus"
        | "AbortWithStatusJSON"
        | "AbortWithError"
        | "Status"
        | "JSON"
        | "String"
        | "NoContent"
        | "HTML"
        | "Blob"
        | "NewHTTPError" => 0,
        _ => return false,
    };
    if !args.get(slot).is_some_and(|&arg| denied_status(arg, bytes)) {
        return false;
    }
    if method == "Error" {
        return go_import_at(receiver, bytes).is_some_and(|pkg| pkg.path == "net/http")
            && args
                .first()
                .is_some_and(|&writer| response_type(writer, bytes) == Some("ResponseWriter"));
    }
    if method == "NewHTTPError" {
        return go_import_at(receiver, bytes).is_some_and(|pkg| is_echo_import(&pkg.path))
            && call
                .parent()
                .and_then(|n| n.parent())
                .is_some_and(|n| n.kind() == "return_statement");
    }
    matches!(
        (response_type(receiver, bytes), method),
        (Some("ResponseWriter"), "WriteHeader")
            | (
                Some("GinContext"),
                "AbortWithStatus"
                    | "AbortWithStatusJSON"
                    | "AbortWithError"
                    | "Status"
                    | "JSON"
                    | "String"
                    | "HTML"
            )
            | (
                Some("EchoContext"),
                "NoContent" | "JSON" | "String" | "HTML" | "Blob"
            )
    )
}

fn response_type<'t>(mut name: Node<'t>, bytes: &'t [u8]) -> Option<&'static str> {
    for _ in 0..MAX_DEPTH {
        name = unwrap_parens_local(name);
        if name.kind() != "identifier" {
            return None;
        }
        match go_jwt::sole_local_binding(name, &text(name, bytes), bytes)? {
            Binding::Param(ty) => {
                return framework_type(ty, bytes).or_else(|| {
                    imported_type(ty, bytes)
                        .is_some_and(|(path, ty)| path == "net/http" && ty == "ResponseWriter")
                        .then_some("ResponseWriter")
                });
            }
            Binding::Value(_) => {
                let Binding::Value(origin) = sole_binding(name, &text(name, bytes), name, bytes)?
                else {
                    return None;
                };
                name = origin;
            }
            _ => return None,
        }
    }
    None
}

/// The block leaves the function.
fn branch_exits(block: Node<'_>, bytes: &[u8]) -> bool {
    let statements = match named_children(block).as_slice() {
        [list] if list.kind() == "statement_list" => *list,
        _ => block,
    };
    branch_has_early_exit(statements, bytes)
}

/// The statements after `if_node`, up to the first `return`, answer 401 or
/// 403.
fn following_denies(if_node: Node<'_>, bytes: &[u8]) -> bool {
    let mut next = if_node.next_named_sibling();
    while let Some(statement) = next {
        if denies(statement, bytes) {
            return true;
        }
        if statement.kind() == "return_statement" {
            return false;
        }
        next = statement.next_named_sibling();
    }
    false
}

/// Whether `region` holds, inside `granted`, a call that answers the
/// request or hands it on: one on or passing the response writer, the
/// request or the framework context (`json.NewEncoder(w)`, `c.JSON(..)`,
/// `next.ServeHTTP(w, r)`).
fn region_responds(region: Node<'_>, granted: (usize, usize), at: Node<'_>, bytes: &[u8]) -> bool {
    let mut known: Vec<(String, bool)> = Vec::new();
    let mut is_handle = |ident: Node<'_>| -> bool {
        let name = text(ident, bytes);
        if let Some((_, yes)) = known.iter().find(|(n, _)| *n == name) {
            return *yes;
        }
        let yes = go_jwt::local_bindings(at, &name, bytes).is_some_and(|bindings| {
            !bindings.is_empty()
                && bindings.iter().all(|b| match b {
                    Binding::Param(ty) => is_handle_type(*ty, bytes),
                    _ => false,
                })
        });
        known.push((name, yes));
        yes
    };
    let mut stack = vec![region];
    while let Some(node) = stack.pop() {
        if node.end_byte() <= granted.0 || node.start_byte() >= granted.1 {
            continue;
        }
        if node.kind() == "call_expression" && node.start_byte() >= granted.0 {
            let function = node.child_by_field_name("function");
            let roots = function
                .into_iter()
                .chain(call_args(node))
                .filter_map(|n| expression_root(n));
            for root in roots {
                if is_handle(root) {
                    return true;
                }
            }
        }
        stack.extend(named_children(node));
    }
    false
}

/// The response writer, the request or a framework context.
fn is_handle_type(ty: Node<'_>, bytes: &[u8]) -> bool {
    framework_type(ty, bytes).is_some()
        || imported_type(ty, bytes)
            .is_some_and(|(path, name)| path == "net/http" && name == "ResponseWriter")
}

/// Leftmost identifier of a selector or call chain.
fn expression_root(node: Node<'_>) -> Option<Node<'_>> {
    let mut node = node;
    loop {
        node = match node.kind() {
            "identifier" => return Some(node),
            "selector_expression" | "index_expression" | "type_assertion_expression" => {
                node.child_by_field_name("operand")?
            }
            "call_expression" => node.child_by_field_name("function")?,
            "parenthesized_expression" | "unary_expression" => node.named_child(0)?,
            _ => return None,
        };
    }
}
