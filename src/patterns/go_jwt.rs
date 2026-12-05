//! Go JWT verification misuse.
//!
//! Covers the jwt-go API family (`github.com/golang-jwt/jwt` v3 to v5,
//! `github.com/dgrijalva/jwt-go`, `github.com/form3tech-oss/jwt-go`) and the
//! unverified parse of `github.com/lestrrat-go/jwx`.  The queries only find
//! the call shape; [`confirms`] resolves the package through the file's
//! imports (any alias, never a local that shadows it) and judges the call.
//!
//! Each rule reports one contract:
//!
//! * `go.auth.jwt_unverified_parse`: a token is parsed without a signature
//!   check (`Parser.ParseUnverified`, jwx `ParseInsecure` or
//!   `WithVerify(false)`), the function reads its subject, token id or a
//!   private claim, or passes the claims on, and it never verifies a token.
//!   Reading only the header (`kid`, `alg`) or the time, issuer and audience
//!   claims (a key lookup, a client checking expiry) is not reported, nor is
//!   a parse helper that returns the token or claims to its caller.
//! * `go.auth.jwt_none_algorithm`: a keyfunc returns
//!   `UnsafeAllowNoneSignatureType`, so unsigned `alg: none` tokens pass.
//! * `go.auth.jwt_parse_error_ignored`: the error of `Parse` or
//!   `ParseWithClaims` is discarded and the token or claims are read without
//!   `token.Valid`.  Both are filled in when the signature check fails.
//! * `go.auth.jwt_unpinned_algorithm`: the keyfunc returns a key without
//!   looking at `token.Method` or the `alg` header, and the parser has no
//!   `WithValidMethods` / `ValidMethods`, so the token chooses its own
//!   verification algorithm (HMAC with a public key, for one).
//!
//! When a value the check needs cannot be seen in the file (a keyfunc or
//! parser passed in or handed out, options spread from a slice, a verified
//! token handed to code that may read `token.Valid`) the rule stays silent.

use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use smallvec::SmallVec;
use tree_sitter::Node;

mod session;
pub(crate) use session::checked_session_token;

pub(crate) const UNVERIFIED_PARSE: &str = "go.auth.jwt_unverified_parse";
pub(crate) const NONE_ALGORITHM: &str = "go.auth.jwt_none_algorithm";
pub(crate) const PARSE_ERROR_IGNORED: &str = "go.auth.jwt_parse_error_ignored";
pub(crate) const UNPINNED_ALGORITHM: &str = "go.auth.jwt_unpinned_algorithm";

pub(super) const UNVERIFIED_PARSE_PATTERN: Pattern = Pattern {
    id: UNVERIFIED_PARSE,
    description: "JWT claims are read from a token whose signature is never checked",
    query: r#"(call_expression
                 function: (selector_expression
                   field: (field_identifier) @f
                   (#match? @f "^(ParseUnverified|ParseInsecure|WithVerify)$")))
               @vuln"#,
    severity: Severity::High,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::Medium,
};

pub(super) const NONE_ALGORITHM_PATTERN: Pattern = Pattern {
    id: NONE_ALGORITHM,
    description: "JWT keyfunc returns UnsafeAllowNoneSignatureType, so unsigned tokens are accepted",
    query: r#"(selector_expression
                 field: (field_identifier) @f
                 (#eq? @f "UnsafeAllowNoneSignatureType"))
               @vuln"#,
    severity: Severity::High,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::High,
};

pub(super) const PARSE_ERROR_IGNORED_PATTERN: Pattern = Pattern {
    id: PARSE_ERROR_IGNORED,
    description: "JWT parse error is discarded and the token is used without checking token.Valid",
    query: r#"(call_expression
                 function: (selector_expression
                   field: (field_identifier) @f
                   (#match? @f "^(Parse|ParseWithClaims)$")))
               @vuln"#,
    severity: Severity::High,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::High,
};

pub(super) const UNPINNED_ALGORITHM_PATTERN: Pattern = Pattern {
    id: UNPINNED_ALGORITHM,
    description: "JWT keyfunc returns a key without checking the signing method",
    query: r#"(call_expression
                 function: (selector_expression
                   field: (field_identifier) @f
                   (#match? @f "^(Parse|ParseWithClaims)$")))
               @vuln"#,
    severity: Severity::Medium,
    tier: PatternTier::B,
    category: PatternCategory::Crypto,
    confidence: Confidence::Medium,
};

/// Size limit of the function a call is judged in.
const MAX_SCOPE_BYTES: usize = 64 * 1024;

/// Whether `rule_id` is one of the rules gated by [`confirms`].
pub(crate) fn is_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        UNVERIFIED_PARSE | NONE_ALGORITHM | PARSE_ERROR_IGNORED | UNPINNED_ALGORITHM
    )
}

/// Whether the `@vuln` node of a match of `rule_id` breaks the rule's
/// contract (see the module docs).
pub(crate) fn confirms(rule_id: &str, vuln: Node, code: &[u8]) -> bool {
    let Some(root) = std::iter::successors(Some(vuln), |n| n.parent()).last() else {
        return false;
    };
    let imports = jwt_imports(root, code);
    if imports.is_empty() {
        return false;
    }
    let scope = outer_function(vuln).unwrap_or(root);
    // Each check walks the enclosing function a few times, once per call it
    // judges.  A function this large is generated code; the rules stay
    // silent there rather than go quadratic.
    if scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES {
        return false;
    }
    let ctx = Ctx {
        code,
        imports: &imports,
        scope,
    };
    match rule_id {
        UNVERIFIED_PARSE => ctx.unverified_parse(vuln),
        NONE_ALGORITHM => ctx.none_algorithm(vuln),
        PARSE_ERROR_IGNORED => ctx.parse_error_ignored(vuln),
        UNPINNED_ALGORITHM => ctx.unpinned_algorithm(vuln),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Library {
    /// golang-jwt, dgrijalva/jwt-go and form3tech-oss/jwt-go share one API.
    JwtGo,
    /// lestrrat-go/jwx `jwt` subpackage.
    Jwx,
}

fn library_for_path(path: &str) -> Option<Library> {
    // `github.com/golang-jwt/jwt/v5` and `gopkg.in/dgrijalva/jwt-go.v3` keep
    // the package name `jwt` across major versions.
    let major = |rest: &str| {
        rest.is_empty()
            || rest
                .strip_prefix("/v")
                .or_else(|| rest.strip_prefix(".v"))
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    for module in [
        "github.com/golang-jwt/jwt",
        "github.com/dgrijalva/jwt-go",
        "github.com/form3tech-oss/jwt-go",
        "gopkg.in/dgrijalva/jwt-go",
    ] {
        if let Some(rest) = path.strip_prefix(module)
            && major(rest)
        {
            return Some(Library::JwtGo);
        }
    }
    let jwx = path.strip_prefix("github.com/lestrrat-go/jwx")?;
    let rest = jwx.strip_suffix("/jwt")?;
    major(rest).then_some(Library::Jwx)
}

type Imports = SmallVec<[(String, Library); 2]>;

/// Local names of the JWT packages the file imports.  Kept in this one
/// function so a shared Go import view can replace it.
fn jwt_imports(root: Node, code: &[u8]) -> Imports {
    let mut out = Imports::new();
    let mut cursor = root.walk();
    for decl in root.named_children(&mut cursor) {
        if decl.kind() != "import_declaration" {
            continue;
        }
        let mut specs: SmallVec<[Node; 8]> = SmallVec::new();
        let mut dw = decl.walk();
        for child in decl.named_children(&mut dw) {
            match child.kind() {
                "import_spec" => specs.push(child),
                "import_spec_list" => {
                    let mut lw = child.walk();
                    specs.extend(
                        child
                            .named_children(&mut lw)
                            .filter(|s| s.kind() == "import_spec"),
                    );
                }
                _ => {}
            }
        }
        for spec in specs {
            let Some(path) = spec
                .child_by_field_name("path")
                .and_then(|p| p.utf8_text(code).ok())
            else {
                continue;
            };
            let Some(lib) = library_for_path(path.trim_matches(|c| c == '"' || c == '`')) else {
                continue;
            };
            // `_` and `.` imports give no qualifier to match.
            let local = match spec.child_by_field_name("name") {
                Some(n) if n.kind() == "package_identifier" => n.utf8_text(code).ok(),
                Some(_) => None,
                None => Some("jwt"),
            };
            if let Some(local) = local {
                out.push((local.to_string(), lib));
            }
        }
    }
    out
}

fn is_function(n: Node) -> bool {
    matches!(
        n.kind(),
        "function_declaration" | "method_declaration" | "func_literal"
    )
}

/// The outermost function around `n`: closures share their enclosing
/// function's locals, so bindings are looked up there.
fn outer_function(n: Node) -> Option<Node> {
    std::iter::successors(n.parent(), |p| p.parent())
        .filter(|p| is_function(*p))
        .last()
}

/// Named nodes under `root` (itself included) in document order, walked with
/// one cursor: the rules walk a function once per question asked.
pub(crate) fn descendants(root: Node) -> impl Iterator<Item = Node> {
    let mut cursor = root.walk();
    let mut done = false;
    std::iter::from_fn(move || {
        while !done {
            let node = cursor.node();
            if !cursor.goto_first_child() {
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        done = true;
                        break;
                    }
                }
            }
            if node.is_named() {
                return Some(node);
            }
        }
        None
    })
}

pub(crate) fn unparen(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

fn list_items(list: Node) -> SmallVec<[Node; 4]> {
    if list.kind() == "expression_list" {
        list.named_children(&mut list.walk()).collect()
    } else {
        SmallVec::from_slice(&[list])
    }
}

fn call_args(call: Node) -> SmallVec<[Node; 4]> {
    call.child_by_field_name("arguments")
        .map(|a| {
            a.named_children(&mut a.walk())
                .filter(|c| !c.is_extra())
                .collect()
        })
        .unwrap_or_default()
}

/// `x` for `&x` and `(x)`.
fn strip_address(n: Node) -> Node {
    let n = unparen(n);
    if n.kind() == "unary_expression" {
        n.child_by_field_name("operand").map_or(n, unparen)
    } else {
        n
    }
}

/// The selector expression `n` is the operand of (`n.field`).
fn selector_of(n: Node) -> Option<Node> {
    n.parent().filter(|p| {
        p.kind() == "selector_expression"
            && p.child_by_field_name("operand").map(|o| o.id()) == Some(n.id())
    })
}

/// Fields and methods of a claims value that read the registered time,
/// issuer or audience claims (jwt-go claims types and the jwx token).  The
/// jwt-go v3/v4 `Verify*` claim checks among them look at no signature.
const ROUTING_CLAIMS: &[&str] = &[
    "Audience",
    "Expiration",
    "ExpiresAt",
    "GetAudience",
    "GetExpirationTime",
    "GetIssuedAt",
    "GetIssuer",
    "GetNotBefore",
    "IssuedAt",
    "Issuer",
    "NotBefore",
    "Valid",
    "VerifyAudience",
    "VerifyExpiresAt",
    "VerifyIssuedAt",
    "VerifyIssuer",
    "VerifyNotBefore",
];

/// The same claims as map keys.
const ROUTING_CLAIM_KEYS: &[&str] = &["aud", "exp", "iat", "iss", "nbf"];

/// How a claims value is used.
enum ClaimsUse<'a> {
    /// A routing claim is read, or the value is compared with nil.
    Ignored,
    /// Returned whole to the caller.
    Returned,
    /// Another claim is read, or the value is passed on or stored.
    Read,
    /// Copied to a local, whose uses after the byte count instead.
    Copy(&'a str, usize),
}

/// How a token or claims value is used as a whole.
enum WholeUse {
    /// Compared with nil.
    Ignored,
    /// Returned to the caller.
    Returned,
    Other,
}

/// What a name is bound to inside the scope.
#[derive(Clone, Copy)]
pub(crate) enum Binding<'t> {
    /// `x := v`, `var x = v`, `x = v`.
    Value(Node<'t>),
    /// `var x T` without a value.
    Declared(Node<'t>),
    /// Result `i` of the one value on the right: `x, err := f()`, the
    /// comma-ok `x, ok := v.(T)` and `x, ok := m[k]`.
    Result(Node<'t>, usize),
    /// A formal with its declared type.
    Param(Node<'t>),
    /// A variadic formal, a range or receive target, a type switch alias.
    Opaque,
}

/// Every binding of the Go local `name` in the outermost function around
/// `at`, closures included, as the JWT rules see it.  `None` outside a
/// function or in one too large to walk.
pub(crate) fn local_bindings<'t>(
    at: Node<'t>,
    name: &str,
    code: &'t [u8],
) -> Option<SmallVec<[Binding<'t>; 2]>> {
    with_scope(at, code, |ctx| ctx.bindings(name))
}

/// The one binding of the Go local `name` in the outermost function around
/// `at`, when nothing writes through its address either.
pub(crate) fn sole_local_binding<'t>(
    at: Node<'t>,
    name: &str,
    code: &'t [u8],
) -> Option<Binding<'t>> {
    with_scope(at, code, |ctx| ctx.sole_value(name)).flatten()
}

/// The only binding of the local `name` used at `use_node`, when it comes
/// before the use in a scope that holds it.
pub(crate) fn sole_binding<'t>(
    use_node: Node<'t>,
    name: &str,
    at: Node<'t>,
    bytes: &'t [u8],
) -> Option<Binding<'t>> {
    let binding = sole_local_binding(at, name, bytes)?;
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

fn with_scope<'t, R>(at: Node<'t>, code: &'t [u8], f: impl FnOnce(&Ctx<'t, 't>) -> R) -> Option<R> {
    let scope = outer_function(at)?;
    if scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES {
        return None;
    }
    // Binding lookups never resolve a package.
    static NO_IMPORTS: std::sync::OnceLock<Imports> = std::sync::OnceLock::new();
    Some(f(&Ctx {
        code,
        imports: NO_IMPORTS.get_or_init(Imports::new),
        scope,
    }))
}

/// Locals of the outermost function around `at` that hold the token or the
/// claims of a parse `go.auth.jwt_unverified_parse` reports, each with the
/// byte after which it holds them.  Empty when no such parse is in view.
pub(crate) fn unverified_claim_holders(at: Node, code: &[u8]) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let Some(root) = std::iter::successors(Some(at), |n| n.parent()).last() else {
        return out;
    };
    let imports = jwt_imports(root, code);
    let Some(scope) = outer_function(at) else {
        return out;
    };
    if imports.is_empty() || scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES {
        return out;
    }
    let ctx = Ctx {
        code,
        imports: &imports,
        scope,
    };
    for call in descendants(scope).filter(|n| n.kind() == "call_expression") {
        if !ctx
            .method(call)
            .is_some_and(|(_, m)| matches!(m, "ParseUnverified" | "ParseInsecure" | "WithVerify"))
        {
            continue;
        }
        let mut holders = SmallVec::new();
        if ctx.unverified_parse_with(call, Some(&mut holders)) {
            out.extend(holders.into_iter().map(|(n, after)| (n.to_string(), after)));
        }
    }
    out
}

/// The request text passed to ParseUnverified and the uses which may have
/// occurred by the time the projected claim is stored.
pub(crate) struct ClaimInput<'t> {
    pub raw: Node<'t>,
    scope: Node<'t>,
    before: usize,
}

impl<'t> ClaimInput<'t> {
    pub fn uses_allowed(
        &self,
        name: Node,
        code: &[u8],
        after: usize,
        allowed: impl Fn(Node<'t>) -> bool,
    ) -> bool {
        let body = self.scope.child_by_field_name("body").unwrap_or(self.scope);
        descendants(body)
            .filter(|n| {
                n.kind() == "identifier"
                    && n.start_byte() >= after
                    && n.start_byte() < self.before
                    && n.utf8_text(code) == name.utf8_text(code)
            })
            .all(|n| n == name || allowed(n))
    }
}

/// A short declaration or local var declaration that is in scope at a read.
pub(crate) fn declared_before(value: Node, read: Node) -> bool {
    let Some(decl) = std::iter::successors(value.parent(), |p| p.parent()).find(|p| {
        matches!(
            p.kind(),
            "short_var_declaration" | "var_declaration" | "statement_list"
        )
    }) else {
        return false;
    };
    decl.parent().is_some_and(|scope| {
        decl.kind() != "statement_list"
            && scope.kind() == "statement_list"
            && decl.end_byte() <= read.start_byte()
            && scope.start_byte() <= read.start_byte()
            && read.end_byte() <= scope.end_byte()
    })
}

/// Project a concrete JWT SDK claim map from the first result of a parser call.
fn token_map_projection<'t>(
    holder: Node<'t>,
    ctx: &Ctx<'t, 't>,
) -> Option<(Node<'t>, Node<'t>, Node<'t>)> {
    let claims = if holder.kind() == "type_assertion_expression" {
        holder
    } else {
        match ctx.sole_value(ctx.text(holder))? {
            Binding::Value(v) | Binding::Result(v, 0) => unparen(v),
            _ => return None,
        }
    };
    let field = claims.child_by_field_name("operand")?;
    let token = field.child_by_field_name("operand")?;
    if claims.kind() != "type_assertion_expression"
        || !ctx.is_jwt_type(claims.child_by_field_name("type")?, "MapClaims")
        || field.kind() != "selector_expression"
        || ctx.text(field.child_by_field_name("field")?) != "Claims"
        || token.kind() != "identifier"
    {
        return None;
    }
    let Binding::Result(parse, 0) = ctx.sole_value(ctx.text(token))? else {
        return None;
    };
    Some((claims, token, parse))
}

/// The separate claim rule follows the raw token and its verification guards.
/// A project method with the same name or a different asserted map type still
/// has ordinary value flow.
pub(crate) fn unverified_session_map(holder: Node, code: &[u8]) -> bool {
    fn resolved(holder: Node, code: &[u8]) -> Option<()> {
        let scope = outer_function(holder)?;
        if scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES
            || !scope.utf8_text(code).ok()?.contains("ParseUnverified")
        {
            return None;
        }
        let root = std::iter::successors(Some(scope), |n| n.parent()).last()?;
        let imports = jwt_imports(root, code);
        let ctx = Ctx {
            code,
            imports: &imports,
            scope,
        };
        let (claims, token, parse) = token_map_projection(holder, &ctx)?;
        if !declared_before(parse, token) || (claims != holder && !declared_before(claims, holder))
        {
            return None;
        }
        let (recv, name) = ctx.method(parse)?;
        (name == "ParseUnverified"
            && matches!(ctx.parser_shape(recv), Some(ParserShape::Built { .. })))
        .then_some(())
    }
    resolved(holder, code).is_some()
}

pub(crate) fn unverified_map_input(
    holder: Node,
    code: &[u8],
    session_slot: impl Fn(Node) -> bool,
    accepts: impl FnOnce(&ClaimInput) -> bool,
) -> Option<()> {
    let scope = outer_function(holder)?;
    if scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES
        || !scope.utf8_text(code).ok()?.contains("ParseUnverified")
    {
        return None;
    }
    let root = std::iter::successors(Some(scope), |n| n.parent()).last()?;
    let imports = jwt_imports(root, code);
    let ctx = Ctx {
        code,
        imports: &imports,
        scope,
    };
    let (claims, token, parse) = token_map_projection(holder, &ctx)?;
    let (parser, method) = ctx.method(parse)?;
    let args = call_args(parse);
    let [raw, map] = args.as_slice() else {
        return None;
    };
    if !declared_before(parse, token)
        || !declared_before(claims, holder)
        || method != "ParseUnverified"
    {
        return None;
    }
    let ParserShape::Built { name, .. } = ctx.parser_shape(parser)? else {
        return None;
    };
    if let Some(name) = name {
        let (Binding::Value(value) | Binding::Declared(value)) = ctx.sole_value(name)? else {
            return None;
        };
        if !declared_before(value, parser) {
            return None;
        }
    }
    // Later source text can execute before this write on a back edge or
    // through a closure. Keep the whole-function check in those cases.
    let before = if descendants(scope).any(|n| {
        matches!(
            n.kind(),
            "for_statement" | "goto_statement" | "func_literal"
        )
    }) {
        scope.end_byte()
    } else {
        holder.end_byte()
    };
    if map.kind() != "composite_literal"
        || !ctx.is_jwt_type(map.child_by_field_name("type")?, "MapClaims")
        || map.child_by_field_name("body")?.named_child_count() != 0
        || ctx.verifies_before(parse, before)
    {
        return None;
    }
    for usage in ctx
        .uses_after(ctx.text(token), parse.end_byte())
        .into_iter()
        .take_while(|n| n.start_byte() < before)
    {
        if usage != token
            && !usage.parent().is_some_and(|p| {
                p.kind() == "binary_expression"
                    && p.named_children(&mut p.walk()).any(|n| n.kind() == "nil")
            })
        {
            return None;
        }
    }
    for usage in ctx
        .uses_after(ctx.text(holder), claims.end_byte())
        .into_iter()
        .take_while(|n| n.start_byte() < before)
    {
        let lookup = usage.parent()?;
        if lookup.kind() != "index_expression"
            || lookup.child_by_field_name("operand") != Some(usage)
            || !lookup.child_by_field_name("index").is_some_and(|n| {
                matches!(
                    n.kind(),
                    "raw_string_literal" | "interpreted_string_literal"
                )
            })
        {
            return None;
        }
        // A local copy can be authenticated or compared with a trusted
        // value before the store. Only allow prior direct session writes.
        let values = lookup.parent()?;
        let stmt = values.parent()?;
        let targets = list_items(stmt.child_by_field_name("left")?);
        if values.kind() != "expression_list"
            || stmt.child_by_field_name("right") != Some(values)
            || stmt.kind() != "assignment_statement"
            || !matches!(targets.as_slice(), [target] if session_slot(*target))
        {
            return None;
        }
    }
    accepts(&ClaimInput {
        raw: *raw,
        scope,
        before,
    })
    .then_some(())
}

/// Names holding an unverified token or its claims, with the byte after
/// which they hold them.
type Holders<'a> = SmallVec<[(&'a str, usize); 4]>;

struct Ctx<'a, 't> {
    code: &'a [u8],
    imports: &'a Imports,
    scope: Node<'t>,
}

/// What a parser receiver is known to be.
enum ParserShape<'t> {
    /// The jwt package itself: `jwt.Parse(s, kf, opts...)`.
    Package,
    /// A parser value built in view; the nodes are its options or the
    /// keyed fields of its literal, and the name it is bound to.
    Built {
        options: SmallVec<[Node<'t>; 4]>,
        name: Option<&'t str>,
    },
}

impl<'a, 't> Ctx<'a, 't>
where
    'a: 't,
{
    fn text(&self, n: Node<'t>) -> &'a str {
        n.utf8_text(self.code).unwrap_or("")
    }

    /// The library `n` names when it is an identifier for an imported JWT
    /// package that no binding in the scope shadows.
    fn package(&self, n: Node<'t>) -> Option<Library> {
        if n.kind() != "identifier" {
            return None;
        }
        let name = self.text(n);
        let lib = self
            .imports
            .iter()
            .find(|(local, _)| local == name)
            .map(|(_, lib)| *lib)?;
        self.bindings(name).is_empty().then_some(lib)
    }

    /// A type `<jwt>.<name>`, pointer or not.  `new(jwt.Parser)` parses its
    /// argument as a selector expression, a declaration as a qualified type.
    fn is_jwt_type(&self, t: Node<'t>, name: &str) -> bool {
        let t = if t.kind() == "pointer_type" {
            match t.named_child(0) {
                Some(inner) => inner,
                None => return false,
            }
        } else {
            t
        };
        let (pkg, ty) = match t.kind() {
            "qualified_type" => (
                t.child_by_field_name("package"),
                t.child_by_field_name("name"),
            ),
            "selector_expression" => (
                t.child_by_field_name("operand"),
                t.child_by_field_name("field"),
            ),
            _ => return false,
        };
        ty.is_some_and(|n| self.text(n) == name)
            && pkg.is_some_and(|p| {
                let pkg = self.text(p);
                self.imports.iter().any(|(local, lib)| {
                    local == pkg && *lib == Library::JwtGo && self.bindings(pkg).is_empty()
                })
            })
    }

    /// Every binding of `name` in the scope, its formals and receiver
    /// included.  A nested closure's formal of the same name counts too,
    /// which keeps the outer name unresolved rather than wrong.
    fn bindings(&self, name: &str) -> SmallVec<[Binding<'t>; 2]> {
        let mut out = SmallVec::new();
        for n in descendants(self.scope) {
            match n.kind() {
                "parameter_declaration" | "variadic_parameter_declaration" => {
                    let mut w = n.walk();
                    if n.children_by_field_name("name", &mut w)
                        .any(|id| self.text(id) == name)
                    {
                        out.push(match n.child_by_field_name("type") {
                            Some(t) if n.kind() == "parameter_declaration" => Binding::Param(t),
                            _ => Binding::Opaque,
                        });
                    }
                }
                "inc_statement" | "dec_statement"
                    if n.named_child(0)
                        .is_some_and(|t| self.text(unparen(t)) == name) =>
                {
                    out.push(Binding::Opaque)
                }
                "short_var_declaration" | "assignment_statement" => {
                    let (Some(left), right) = (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    ) else {
                        continue;
                    };
                    let plain = n.kind() == "short_var_declaration"
                        || n.child_by_field_name("operator")
                            .is_some_and(|op| self.text(op) == "=");
                    let targets = list_items(left);
                    let values = right.map(list_items).unwrap_or_default();
                    for (i, t) in targets.iter().enumerate() {
                        if unparen(*t).kind() != "identifier" || self.text(unparen(*t)) != name {
                            continue;
                        }
                        out.push(match values.as_slice() {
                            _ if !plain => Binding::Opaque,
                            [one] if targets.len() > 1 => Binding::Result(*one, i),
                            _ if values.len() == targets.len() => Binding::Value(values[i]),
                            _ => Binding::Opaque,
                        });
                    }
                }
                "var_spec" | "const_spec" => {
                    let mut w = n.walk();
                    let names: SmallVec<[Node; 2]> =
                        n.children_by_field_name("name", &mut w).collect();
                    let values = n
                        .child_by_field_name("value")
                        .map(list_items)
                        .unwrap_or_default();
                    for (i, id) in names.iter().enumerate() {
                        if self.text(*id) != name {
                            continue;
                        }
                        out.push(if values.len() == names.len() {
                            Binding::Value(values[i])
                        } else if let [one] = values.as_slice() {
                            Binding::Result(*one, i)
                        } else if values.is_empty()
                            && let Some(t) = n.child_by_field_name("type")
                        {
                            Binding::Declared(t)
                        } else {
                            Binding::Opaque
                        });
                    }
                }
                "range_clause" | "receive_statement" => {
                    if let Some(left) = n.child_by_field_name("left")
                        && list_items(left)
                            .iter()
                            .any(|t| t.kind() == "identifier" && self.text(*t) == name)
                    {
                        out.push(Binding::Opaque);
                    }
                }
                "type_switch_statement" => {
                    let mut w = n.walk();
                    if n.children_by_field_name("alias", &mut w)
                        .flat_map(list_items)
                        .any(|t| self.text(t) == name)
                    {
                        out.push(Binding::Opaque);
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// The single value `name` is bound to in the scope, if it has exactly
    /// one binding and nothing writes through its address.
    fn sole_value(&self, name: &str) -> Option<Binding<'t>> {
        let b = self.bindings(name);
        if b.len() != 1 || self.address_taken(name) {
            return None;
        }
        Some(b[0])
    }

    fn address_taken(&self, name: &str) -> bool {
        descendants(self.scope).any(|n| {
            n.kind() == "unary_expression"
                && n.child_by_field_name("operator")
                    .is_some_and(|op| self.text(op) == "&")
                && n.child_by_field_name("operand")
                    .map(unparen)
                    .is_some_and(|o| o.kind() == "identifier" && self.text(o) == name)
        })
    }

    /// Identifier uses of `name` in the scope that start after `after`.
    fn uses_after(&self, name: &str, after: usize) -> SmallVec<[Node<'t>; 4]> {
        descendants(self.scope)
            .filter(|n| {
                n.kind() == "identifier" && n.start_byte() >= after && self.text(*n) == name
            })
            .collect()
    }

    /// What the receiver of a `.Parse` style call is.
    fn parser_shape(&self, receiver: Node<'t>) -> Option<ParserShape<'t>> {
        let receiver = unparen(receiver);
        if self.package(receiver) == Some(Library::JwtGo) {
            return Some(ParserShape::Package);
        }
        if receiver.kind() == "identifier" {
            let name = self.text(receiver);
            let options = match self.sole_value(name)? {
                Binding::Value(v) => self.built_parser(v)?,
                // `var p jwt.Parser`: the zero parser accepts every method.
                Binding::Declared(t) if self.is_jwt_type(t, "Parser") => SmallVec::new(),
                _ => return None,
            };
            return Some(ParserShape::Built {
                options,
                name: Some(name),
            });
        }
        Some(ParserShape::Built {
            options: self.built_parser(receiver)?,
            name: None,
        })
    }

    /// Options of a parser built by `jwt.NewParser(opts...)`,
    /// `new(jwt.Parser)` or a `jwt.Parser{...}` literal (its keyed fields).
    fn built_parser(&self, v: Node<'t>) -> Option<SmallVec<[Node<'t>; 4]>> {
        let mut v = unparen(v);
        if v.kind() == "unary_expression"
            && v.child_by_field_name("operator")
                .is_some_and(|op| self.text(op) == "&")
        {
            v = unparen(v.child_by_field_name("operand")?);
        }
        match v.kind() {
            "call_expression" => {
                let f = unparen(v.child_by_field_name("function")?);
                if f.kind() == "selector_expression"
                    && f.child_by_field_name("field")
                        .is_some_and(|x| self.text(x) == "NewParser")
                    && f.child_by_field_name("operand")
                        .is_some_and(|o| self.package(o) == Some(Library::JwtGo))
                {
                    return Some(call_args(v));
                }
                let args = call_args(v);
                (f.kind() == "identifier"
                    && self.text(f) == "new"
                    && args.len() == 1
                    && self.is_jwt_type(args[0], "Parser"))
                .then(SmallVec::new)
            }
            "composite_literal" => {
                if !self.is_jwt_type(v.child_by_field_name("type")?, "Parser") {
                    return None;
                }
                let body = v.child_by_field_name("body")?;
                Some(
                    body.named_children(&mut body.walk())
                        .filter(|c| c.kind() == "keyed_element")
                        .collect(),
                )
            }
            _ => None,
        }
    }

    /// The selector callee of `call` and its receiver, field name.
    fn method(&self, call: Node<'t>) -> Option<(Node<'t>, &'a str)> {
        let f = unparen(call.child_by_field_name("function")?);
        if f.kind() != "selector_expression" {
            return None;
        }
        Some((
            f.child_by_field_name("operand")?,
            self.text(f.child_by_field_name("field")?),
        ))
    }

    // ── go.auth.jwt_unverified_parse ────────────────────────────────────

    fn unverified_parse(&self, call: Node<'t>) -> bool {
        self.unverified_parse_with(call, None)
    }

    /// [`Self::unverified_parse`], also collecting into `holders` the locals
    /// that hold the token or its claims.
    fn unverified_parse_with(&self, call: Node<'t>, holders: Option<&mut Holders<'a>>) -> bool {
        let Some((receiver, method)) = self.method(call) else {
            return false;
        };
        let (parse_call, jwt_go_token) = match method {
            "ParseUnverified" => {
                // The name is unique to the jwt-go Parser; a receiver that is
                // not built in view (a field, a formal) still counts when the
                // file imports jwt-go.
                let known = match self.parser_shape(receiver) {
                    Some(ParserShape::Built { .. }) => true,
                    Some(ParserShape::Package) => false,
                    None => self.package(unparen(receiver)).is_none(),
                };
                if !known || !self.imports.iter().any(|(_, l)| *l == Library::JwtGo) {
                    return false;
                }
                (call, true)
            }
            "ParseInsecure" if self.package(unparen(receiver)) == Some(Library::Jwx) => {
                (call, false)
            }
            "WithVerify" => {
                // jwx v2 `jwt.Parse(buf, jwt.WithVerify(false))`.  The v1
                // `WithVerify(alg, key)` turns verification on.
                if !self.is_verify_off(call) {
                    return false;
                }
                let Some(outer) = call
                    .parent()
                    .filter(|p| p.kind() == "argument_list")
                    .and_then(|p| p.parent())
                    .filter(|p| p.kind() == "call_expression")
                else {
                    return false;
                };
                (outer, false)
            }
            _ => return false,
        };
        if self.verifies_before(parse_call, self.scope.end_byte()) {
            return false;
        }
        let claims_arg = (method == "ParseUnverified")
            .then(|| call_args(parse_call).get(1).copied())
            .flatten();
        self.claims_trusted(parse_call, jwt_go_token, claims_arg, holders)
    }

    /// Whether the scope verifies a token by some other call: a jwt-go style
    /// `Parse(s, keyfunc)`, a jwx parse with options, or a `*verif*` call.
    /// Another unverified parse and the jwt-go claim checks
    /// (`VerifyExpiresAt` and kin) verify nothing.
    fn verifies_before(&self, unverified: Node<'t>, before: usize) -> bool {
        descendants(self.scope).any(|n| {
            // The unverified call itself, its options and the calls around it.
            if n.kind() != "call_expression"
                || n.start_byte() >= before
                || (n.start_byte() < unverified.end_byte()
                    && unverified.start_byte() < n.end_byte())
            {
                return false;
            }
            let Some(f) = n.child_by_field_name("function").map(unparen) else {
                return false;
            };
            let leaf = match f.kind() {
                "selector_expression" => f.child_by_field_name("field").map(|x| self.text(x)),
                "identifier" => Some(self.text(f)),
                _ => None,
            };
            let Some(leaf) = leaf else {
                return false;
            };
            let lower = leaf.to_ascii_lowercase();
            if lower.contains("verif") {
                return !lower.contains("unverif")
                    && leaf != "WithVerify"
                    && !ROUTING_CLAIMS.contains(&leaf);
            }
            matches!(leaf, "Parse" | "ParseWithClaims" | "ParseString")
                && call_args(n).len() >= 2
                && !call_args(n).iter().any(|a| self.is_verify_off(*a))
        })
    }

    /// A jwx v2 `<jwt>.WithVerify(false)` option.
    fn is_verify_off(&self, arg: Node<'t>) -> bool {
        let arg = unparen(arg);
        arg.kind() == "call_expression"
            && self.method(arg).is_some_and(|(receiver, method)| {
                method == "WithVerify" && self.package(unparen(receiver)) == Some(Library::Jwx)
            })
            && matches!(call_args(arg).as_slice(), [a] if unparen(*a).kind() == "false")
    }

    /// Whether the function trusts claims of the unverified token `call`
    /// produces: it reads the subject, the token id or a private claim.
    /// Header fields (a key lookup by `kid`) and the registered time, issuer
    /// and audience claims (a client checking expiry, a key picked by
    /// issuer) do not count.  When the token or its claims are returned
    /// whole, the function is a parse helper and its caller decides, so the
    /// rule stays silent.
    ///
    /// `jwt_go_token` says the first result is a jwt-go `*Token`, whose
    /// claims sit in its `Claims` field; a jwx token is its own claims.
    fn claims_trusted(
        &self,
        call: Node<'t>,
        jwt_go_token: bool,
        claims_arg: Option<Node<'t>>,
        mut holders: Option<&mut Holders<'a>>,
    ) -> bool {
        let end = call.end_byte();
        // Names holding the token or its claims, whether each is a jwt-go
        // token, and the byte after which their uses count.
        let mut pending: SmallVec<[(&'a str, bool, usize); 4]> = SmallVec::new();
        if let Some(arg) = claims_arg.map(strip_address)
            && arg.kind() == "identifier"
        {
            pending.push((self.text(arg), false, end));
        }
        match self.assigned_result(call, 0) {
            Some(Some(token)) => pending.push((token, jwt_go_token, end)),
            Some(None) => {}
            // Dropped as a statement: only the claims argument is left.
            None if call
                .parent()
                .is_some_and(|p| p.kind() == "expression_statement") => {}
            // Returned or passed on whole.
            None => return false,
        }
        let mut trusted = false;
        let mut seen: SmallVec<[&str; 4]> = SmallVec::new();
        while let Some((name, token, after)) = pending.pop() {
            // Copies of copies are followed a few levels deep.
            if seen.contains(&name) || seen.len() >= 8 {
                continue;
            }
            seen.push(name);
            if let Some(holders) = holders.as_deref_mut() {
                holders.push((name, after));
            }
            for u in self.uses_after(name, after) {
                let value = if token {
                    let Some(sel) = selector_of(u) else {
                        match self.whole_use(u) {
                            WholeUse::Ignored => {}
                            WholeUse::Returned => return false,
                            WholeUse::Other => match self.copy_target(u) {
                                Some(Some((local, after))) => pending.push((local, true, after)),
                                Some(None) => {}
                                None => trusted = true,
                            },
                        }
                        continue;
                    };
                    match sel.child_by_field_name("field").map(|f| self.text(f)) {
                        Some("Claims") => sel,
                        Some("Header" | "Method" | "Raw" | "Signature" | "Valid") => continue,
                        _ => {
                            trusted = true;
                            continue;
                        }
                    }
                } else {
                    u
                };
                match self.claims_use(value) {
                    ClaimsUse::Ignored => {}
                    ClaimsUse::Returned => return false,
                    ClaimsUse::Read => trusted = true,
                    ClaimsUse::Copy(local, after) => pending.push((local, false, after)),
                }
            }
        }
        trusted
    }

    /// How a claims value `e` (a claims local, or `token.Claims`) is used.
    fn claims_use(&self, e: Node<'t>) -> ClaimsUse<'a> {
        let mut w = e;
        loop {
            // `claims.(jwt.MapClaims)`, `(claims)`.
            while let Some(p) = w.parent().filter(|p| {
                p.kind() == "parenthesized_expression"
                    || (p.kind() == "type_assertion_expression"
                        && p.child_by_field_name("operand").map(|o| o.id()) == Some(w.id()))
            }) {
                w = p;
            }
            if let Some(sel) = selector_of(w) {
                let field = sel
                    .child_by_field_name("field")
                    .map_or("", |f| self.text(f));
                if matches!(field, "RegisteredClaims" | "StandardClaims") {
                    // An embedded claims struct: look at what is read from it.
                    w = sel;
                    continue;
                }
                return if ROUTING_CLAIMS.contains(&field) {
                    ClaimsUse::Ignored
                } else {
                    ClaimsUse::Read
                };
            }
            break;
        }
        let Some(parent) = w.parent() else {
            return ClaimsUse::Read;
        };
        if parent.kind() == "index_expression"
            && parent.child_by_field_name("operand").map(|o| o.id()) == Some(w.id())
        {
            let routing = parent.child_by_field_name("index").is_some_and(|i| {
                matches!(
                    i.kind(),
                    "interpreted_string_literal" | "raw_string_literal"
                ) && ROUTING_CLAIM_KEYS
                    .contains(&self.text(i).trim_matches(|c| c == '"' || c == '`'))
            });
            return if routing {
                ClaimsUse::Ignored
            } else {
                ClaimsUse::Read
            };
        }
        match self.whole_use(w) {
            WholeUse::Ignored => return ClaimsUse::Ignored,
            WholeUse::Returned => return ClaimsUse::Returned,
            WholeUse::Other => {}
        }
        match self.copy_target(w) {
            Some(Some((local, after))) => ClaimsUse::Copy(local, after),
            Some(None) => ClaimsUse::Ignored,
            None => ClaimsUse::Read,
        }
    }

    /// The local `w` is copied to by `x := w`, `x = w`, `var x = w` or a
    /// comma-ok `x, ok := w.(T)`, with the end of that statement.
    /// `Some(None)` when it goes to `_`, `None` when `w` is not such a value
    /// or goes to a field or an element.
    fn copy_target(&self, w: Node<'t>) -> Option<Option<(&'a str, usize)>> {
        let parent = w.parent().filter(|p| p.kind() == "expression_list")?;
        let stmt = parent.parent()?;
        let (targets, values) = match stmt.kind() {
            "short_var_declaration" | "assignment_statement"
                if stmt.child_by_field_name("right").map(|r| r.id()) == Some(parent.id()) =>
            {
                (
                    list_items(stmt.child_by_field_name("left")?),
                    list_items(parent),
                )
            }
            "var_spec" => {
                let mut cw = stmt.walk();
                (
                    stmt.children_by_field_name("name", &mut cw).collect(),
                    list_items(parent),
                )
            }
            _ => return None,
        };
        let i = values.iter().position(|v| v.id() == w.id())?;
        let comma_ok = values.len() == 1 && w.kind() == "type_assertion_expression";
        let t = (values.len() == targets.len() || (comma_ok && i == 0))
            .then(|| targets.get(i))
            .flatten()
            .filter(|t| t.kind() == "identifier")?;
        let name = self.text(*t);
        Some((name != "_").then_some((name, stmt.end_byte())))
    }

    /// A use of the token or claims value as a whole.
    fn whole_use(&self, w: Node<'t>) -> WholeUse {
        let mut w = w;
        while let Some(p) = w.parent().filter(|p| {
            p.kind() == "parenthesized_expression"
                || (p.kind() == "unary_expression"
                    && p.child_by_field_name("operator")
                        .is_some_and(|op| matches!(self.text(op), "&" | "*")))
        }) {
            w = p;
        }
        let Some(parent) = w.parent() else {
            return WholeUse::Other;
        };
        // `token == nil` reads nothing.
        if parent.kind() == "binary_expression"
            && parent
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(self.text(op), "==" | "!="))
            && parent
                .named_children(&mut parent.walk())
                .any(|c| c.kind() == "nil")
        {
            return WholeUse::Ignored;
        }
        let returned = parent.kind() == "return_statement"
            || (parent.kind() == "expression_list"
                && parent
                    .parent()
                    .is_some_and(|g| g.kind() == "return_statement"));
        if returned {
            WholeUse::Returned
        } else {
            WholeUse::Other
        }
    }

    /// The name result `i` of `call` is assigned to.  `None` when the call
    /// is not the sole right side of an assignment, `Some(None)` when that
    /// result goes to `_` or nowhere.
    fn assigned_result(&self, call: Node<'t>, i: usize) -> Option<Option<&'a str>> {
        let list = call.parent().filter(|p| p.kind() == "expression_list")?;
        if list.named_child_count() != 1 {
            return None;
        }
        let stmt = list
            .parent()
            .filter(|p| matches!(p.kind(), "short_var_declaration" | "assignment_statement"))?;
        if stmt.child_by_field_name("right").map(|r| r.id()) != Some(list.id()) {
            return None;
        }
        let targets = list_items(stmt.child_by_field_name("left")?);
        Some(
            targets
                .get(i)
                .filter(|t| t.kind() == "identifier")
                .map(|t| self.text(*t))
                .filter(|t| *t != "_"),
        )
    }

    // ── go.auth.jwt_none_algorithm ──────────────────────────────────────

    fn none_algorithm(&self, sel: Node<'t>) -> bool {
        if !sel
            .child_by_field_name("operand")
            .is_some_and(|o| self.package(o) == Some(Library::JwtGo))
        {
            return false;
        }
        // Returned as the key, first value of a `return`.
        let Some(list) = sel.parent().filter(|p| p.kind() == "expression_list") else {
            return false;
        };
        if list.named_child(0).map(|c| c.id()) != Some(sel.id())
            || list.parent().is_none_or(|p| p.kind() != "return_statement")
        {
            return false;
        }
        // From a keyfunc: the enclosing function takes a `*jwt.Token`.
        let Some(func) =
            std::iter::successors(list.parent(), |p| p.parent()).find(|p| is_function(*p))
        else {
            return false;
        };
        func.child_by_field_name("parameters")
            .and_then(|ps| {
                ps.named_children(&mut ps.walk())
                    .find(|p| p.kind() == "parameter_declaration")
            })
            .and_then(|p| p.child_by_field_name("type"))
            .is_some_and(|t| self.is_jwt_type(t, "Token"))
    }

    // ── go.auth.jwt_parse_error_ignored ─────────────────────────────────

    fn parse_error_ignored(&self, call: Node<'t>) -> bool {
        let Some((receiver, method)) = self.method(call) else {
            return false;
        };
        let args = call_args(call);
        let with_claims = method == "ParseWithClaims";
        if args.len() < if with_claims { 3 } else { 2 } {
            return false;
        }
        let token = match self.assigned_result(call, 0) {
            Some(token) => {
                // The error must go to `_`.
                if !matches!(self.assigned_result(call, 1), Some(None)) {
                    return false;
                }
                token
            }
            None if call
                .parent()
                .is_some_and(|p| p.kind() == "expression_statement") =>
            {
                None
            }
            None => return false,
        };
        // The call shape is checked first: resolving the receiver walks the
        // function.
        if self.parser_shape(receiver).is_none() {
            return false;
        }
        let end = call.end_byte();
        // `ParseWithClaims` fills the claims value even when the check fails.
        let mut read = with_claims && {
            let arg = strip_address(args[1]);
            arg.kind() == "identifier" && !self.uses_after(self.text(arg), end).is_empty()
        };
        let Some(token) = token else {
            return read;
        };
        for u in self.uses_after(token, end) {
            let parent = u.parent();
            let field = parent
                .filter(|p| p.kind() == "selector_expression")
                .filter(|p| p.child_by_field_name("operand").map(|o| o.id()) == Some(u.id()))
                .and_then(|p| p.child_by_field_name("field"))
                .map(|f| self.text(f));
            match field {
                Some("Valid") => return false,
                Some(_) => read = true,
                // `token == nil` reads nothing; any other bare use hands the
                // token on, where its validity may be checked.
                None if parent.is_some_and(|p| {
                    p.kind() == "binary_expression"
                        && p.named_children(&mut p.walk()).any(|c| c.kind() == "nil")
                }) => {}
                None => return false,
            }
        }
        read
    }

    // ── go.auth.jwt_unpinned_algorithm ──────────────────────────────────

    fn unpinned_algorithm(&self, call: Node<'t>) -> bool {
        let Some((receiver, method)) = self.method(call) else {
            return false;
        };
        let args = call_args(call);
        let kf_index = if method == "ParseWithClaims" { 2 } else { 1 };
        let Some(&keyfunc) = args.get(kf_index) else {
            return false;
        };
        if !matches!(unparen(keyfunc).kind(), "func_literal" | "identifier") {
            return false;
        }
        let Some(shape) = self.parser_shape(receiver) else {
            return false;
        };
        let mut options: SmallVec<[Node<'t>; 4]> = args[kf_index + 1..].iter().copied().collect();
        if let ParserShape::Built {
            options: built,
            name,
        } = &shape
        {
            options.extend(built.iter().copied());
            // v4 `p.ValidMethods = []string{...}` after construction, or the
            // parser handed to code that may set it.
            if let Some(name) = name
                && self
                    .uses_after(name, 0)
                    .iter()
                    .any(|u| match selector_of(*u) {
                        Some(sel) => sel
                            .child_by_field_name("field")
                            .is_some_and(|f| self.text(f) == "ValidMethods"),
                        None => self.parser_escapes(*u),
                    })
            {
                return false;
            }
        }
        if !self.options_known_unpinned(&options) {
            return false;
        }
        let Some(func) = self.resolve_keyfunc(keyfunc) else {
            return false;
        };
        !self.keyfunc_checks_method(func)
    }

    /// Whether a bare use of a parser name may let other code change the
    /// parser: passed, returned, copied or stored.  Its own binding and a
    /// nil comparison do not.
    fn parser_escapes(&self, u: Node<'t>) -> bool {
        let Some(parent) = u.parent() else {
            return false;
        };
        match parent.kind() {
            "var_spec" => false,
            "expression_list" => parent.parent().is_none_or(|stmt| {
                !(matches!(
                    stmt.kind(),
                    "short_var_declaration" | "assignment_statement"
                ) && stmt.child_by_field_name("left").map(|l| l.id()) == Some(parent.id()))
            }),
            _ => !matches!(self.whole_use(u), WholeUse::Ignored),
        }
    }

    /// Every option is visible and none pins the accepted methods.
    fn options_known_unpinned(&self, options: &[Node<'t>]) -> bool {
        options.iter().all(|o| match o.kind() {
            // `jwt.Parser{ValidMethods: ...}`.
            "keyed_element" => !o
                .child_by_field_name("key")
                .or_else(|| o.named_child(0))
                .is_some_and(|k| self.text(k).trim() == "ValidMethods"),
            "call_expression" => o
                .child_by_field_name("function")
                .map(unparen)
                .filter(|f| f.kind() == "selector_expression")
                .and_then(|f| f.child_by_field_name("field"))
                .is_some_and(|f| self.text(f) != "WithValidMethods"),
            // A spread slice or an option value built elsewhere.
            _ => false,
        })
    }

    /// The function a keyfunc argument evaluates to, when it is a literal,
    /// a local bound once to a literal, or a function of this file.
    fn resolve_keyfunc(&self, arg: Node<'t>) -> Option<Node<'t>> {
        let arg = unparen(arg);
        match arg.kind() {
            "func_literal" => Some(arg),
            "identifier" => {
                let name = self.text(arg);
                let bindings = self.bindings(name);
                if bindings.is_empty() {
                    let root = std::iter::successors(Some(arg), |n| n.parent()).last()?;
                    let mut cursor = root.walk();
                    let mut found = root
                        .named_children(&mut cursor)
                        .filter(|d| d.kind() == "function_declaration")
                        .filter(|d| {
                            d.child_by_field_name("name")
                                .is_some_and(|n| self.text(n) == name)
                        });
                    let f = found.next()?;
                    return found.next().is_none().then_some(f);
                }
                match self.sole_value(name)? {
                    Binding::Value(v) if unparen(v).kind() == "func_literal" => Some(unparen(v)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Whether the keyfunc reads `token.Method`, the `alg` header, or hands
    /// the token to code that might.
    fn keyfunc_checks_method(&self, func: Node<'t>) -> bool {
        let Some(param) = func.child_by_field_name("parameters").and_then(|ps| {
            ps.named_children(&mut ps.walk())
                .find(|p| p.kind() == "parameter_declaration")
        }) else {
            return false;
        };
        let Some(token) = param
            .child_by_field_name("name")
            .map(|n| self.text(n))
            .filter(|n| *n != "_")
        else {
            return false;
        };
        let Some(body) = func.child_by_field_name("body") else {
            return true;
        };
        descendants(body)
            .filter(|n| n.kind() == "identifier" && self.text(*n) == token)
            .any(|u| {
                let Some(sel) = u.parent().filter(|p| {
                    p.kind() == "selector_expression"
                        && p.child_by_field_name("operand").map(|o| o.id()) == Some(u.id())
                }) else {
                    // The token itself is passed or stored.
                    return true;
                };
                match sel.child_by_field_name("field").map(|f| self.text(f)) {
                    Some("Method") => true,
                    Some("Header") => {
                        let Some(index) = sel
                            .parent()
                            .filter(|p| p.kind() == "index_expression")
                            .and_then(|p| p.child_by_field_name("index"))
                        else {
                            // The whole header map is passed on.
                            return true;
                        };
                        let key = self.text(index).trim_matches(|c| c == '"' || c == '`');
                        !matches!(
                            index.kind(),
                            "interpreted_string_literal" | "raw_string_literal"
                        ) || key == "alg"
                    }
                    _ => false,
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_paths_across_major_versions() {
        for p in [
            "github.com/golang-jwt/jwt",
            "github.com/golang-jwt/jwt/v4",
            "github.com/golang-jwt/jwt/v5",
            "github.com/dgrijalva/jwt-go",
            "github.com/form3tech-oss/jwt-go",
            "gopkg.in/dgrijalva/jwt-go.v3",
        ] {
            assert!(library_for_path(p) == Some(Library::JwtGo), "{p}");
        }
        for p in [
            "github.com/lestrrat-go/jwx/jwt",
            "github.com/lestrrat-go/jwx/v2/jwt",
        ] {
            assert!(library_for_path(p) == Some(Library::Jwx), "{p}");
        }
        for p in [
            "github.com/golang-jwt/jwt/v5/request",
            "github.com/golang-jwt/jwtx",
            "github.com/lestrrat-go/jwx/v2/jws",
            "example.com/jwt",
        ] {
            assert!(library_for_path(p).is_none(), "{p}");
        }
    }
}
