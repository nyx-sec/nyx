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

/// How many locals a value is followed through.
const MAX_DEPTH: usize = 4;

/// A value the client controls.
struct ClientValue {
    origin: ClientOrigin,
    key: Option<String>,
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
        let granted = (if_node.end_byte(), body.end_byte());
        push_decision(state, test, granted, if_node, body, bytes);
        return;
    }
    // `if <granted> { .. } else { 403 }`, or `if <granted> { ..; return }`
    // followed by the 403.
    if denies(consequence, bytes) {
        return;
    }
    let refused = match if_node.child_by_field_name("alternative") {
        Some(alternative) => denies(alternative, bytes),
        None => branch_exits(consequence, bytes) && following_denies(if_node, bytes),
    };
    if refused && let Some(test) = deciding_test(condition, "&&", true, if_node, bytes, &mut lazy) {
        push_decision(state, test, span(consequence), if_node, consequence, bytes);
    }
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
        .any(|t| names_privilege_state(*t, bytes));
    (!server_check).then_some(test)
}

/// A privilege test with the wanted polarity, alone or in a group joined by
/// the other operator.  One client test is enough when the others read
/// something else: in `role != "admin" && !user.IsAdmin` the client passes
/// by sending the role.  A group that also lets a plain role through
/// (`role != "admin" && role != "member"`) is no privilege decision.
fn grouped_test<'t>(
    term: Node<'t>,
    grants: bool,
    at: Node<'t>,
    bytes: &'t [u8],
    lazy: &mut Lazy,
) -> Option<PrivilegeTest<'t>> {
    let inner = if grants { "||" } else { "&&" };
    let mut found = None;
    for part in chain_terms(term, inner, bytes) {
        match privilege_test(part, None, at, bytes, lazy, 0) {
            Some(test) if test.grants == grants => {
                found.get_or_insert(test);
            }
            Some(_) => return None,
            None if compares_client_value(part, at, bytes, lazy) => return None,
            None => {}
        }
    }
    found
}

/// `part` compares a client value with any string literal.
fn compares_client_value(part: Node<'_>, at: Node<'_>, bytes: &[u8], lazy: &mut Lazy) -> bool {
    let part = unwrap_parens_local(part);
    if part.kind() != "binary_expression"
        || !matches!(
            binary_operator_text(part, bytes).as_deref(),
            Some("==" | "!=")
        )
    {
        return false;
    }
    let Some((left, right)) = binary_operands(part) else {
        return false;
    };
    let (left, right) = (unwrap_parens_local(left), unwrap_parens_local(right));
    let other = match (
        string_literal_value(left, bytes).is_some(),
        string_literal_value(right, bytes).is_some(),
    ) {
        (true, false) => right,
        (false, true) => left,
        _ => return false,
    };
    resolve(other, at, bytes, lazy, 0).is_some()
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
        "unary_expression" if text(term, bytes).starts_with('!') => {
            let operand = term.child_by_field_name("operand")?;
            let mut test = privilege_test(operand, flag_name, at, bytes, lazy, depth)?;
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
    let expr = unwrap_parens_local(expr);
    let value = match expr.kind() {
        "type_assertion_expression" => {
            return resolve(expr.child_by_field_name("operand")?, at, bytes, lazy, depth);
        }
        "call_expression" => {
            // Case and space folding keep the value the client sent.
            if let Some(("strings", f)) = package_call(expr, bytes) {
                if !matches!(f, "ToLower" | "ToUpper" | "TrimSpace" | "ToTitle") {
                    return None;
                }
                let arg = *call_args(expr).first()?;
                return resolve(arg, at, bytes, lazy, depth);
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
                return resolve(operand, at, bytes, lazy, depth);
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
        "identifier" if depth < MAX_DEPTH => {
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
            "short_var_declaration" | "assignment_statement" | "var_spec"
        )
    })?;
    let scope = statement.parent()?;
    let before = statement.end_byte() <= use_node.start_byte();
    let inside =
        scope.start_byte() <= use_node.start_byte() && use_node.end_byte() <= scope.end_byte();
    (before && inside).then_some(binding)
}

/// Client data read by a request accessor the Go source label tables list:
/// `r.Header.Get("X-Role")`, `c.Query("admin")`, `mux.Vars(r)`.
fn request_accessor(expr: Node<'_>, at: Node<'_>, bytes: &[u8]) -> Option<ClientValue> {
    let (root, segments) = call_path(expr, bytes)?;
    let canonical = match go_import_at(root, bytes) {
        // A package function: `mux.Vars(r)`, `chi.URLParam(r, "id")`.
        Some(import) if segments.len() == 1 && expr.kind() == "call_expression" => {
            let package = go_package_names(&import.path).into_iter().next()?;
            format!("{package}.{}", segments[0])
        }
        Some(_) => return None,
        None => format!(
            "{}.{}",
            request_root_prefix(root, at, bytes)?,
            segments.join(".")
        ),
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
        (p, "Context")
            if p == "github.com/labstack/echo" || p.starts_with("github.com/labstack/echo/v") =>
        {
            Some("EchoContext")
        }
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
    credential || (value.origin == ClientOrigin::Header && is_proxy_identity_header(&lower))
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

/// The branch answers 401 or 403.
fn denies(branch: Node<'_>, bytes: &[u8]) -> bool {
    let mut stack = vec![branch];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "identifier" | "field_identifier" | "type_identifier" => {
                if matches!(
                    text(node, bytes).as_str(),
                    "StatusForbidden" | "StatusUnauthorized" | "ErrForbidden" | "ErrUnauthorized"
                ) {
                    return true;
                }
            }
            "int_literal" => {
                if matches!(text(node, bytes).as_str(), "401" | "403") {
                    return true;
                }
            }
            _ => stack.extend(named_children(node)),
        }
    }
    false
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
