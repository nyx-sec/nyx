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
//! * `go.auth.jwt_unverified_parse`: the claims of a token parsed without a
//!   signature check (`Parser.ParseUnverified`, jwx `ParseInsecure` or
//!   `WithVerify(false)`) are read, and the function never verifies a token.
//!   Reading only the header (`kid`, `alg`) to pick a key is not reported.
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
//! parser passed in, options spread from a slice, a token handed to another
//! function) the rule stays silent.

use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use smallvec::SmallVec;
use tree_sitter::Node;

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
    let ctx = Ctx {
        code,
        imports: &imports,
        scope: outer_function(vuln).unwrap_or(root),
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

fn descendants(root: Node) -> impl Iterator<Item = Node> {
    let mut pending = vec![root];
    std::iter::from_fn(move || {
        let node = pending.pop()?;
        pending.extend(node.named_children(&mut node.walk()));
        Some(node)
    })
}

fn unparen(mut n: Node) -> Node {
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

/// What a name is bound to inside the scope.
#[derive(Clone, Copy)]
enum Binding<'t> {
    /// `x := v`, `var x = v`, `x = v`.
    Value(Node<'t>),
    /// `var x T` without a value.
    Declared(Node<'t>),
    /// A formal, a range or receive target, a multi-value call result.
    Opaque,
}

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
                        out.push(Binding::Opaque);
                    }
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
                        if t.kind() != "identifier" || self.text(*t) != name {
                            continue;
                        }
                        let value = (plain && values.len() == targets.len())
                            .then(|| values.get(i).copied())
                            .flatten();
                        out.push(value.map_or(Binding::Opaque, Binding::Value));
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
        let Some((receiver, method)) = self.method(call) else {
            return false;
        };
        let (parse_call, header_only_ok) = match method {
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
            "WithVerify" if self.package(unparen(receiver)) == Some(Library::Jwx) => {
                // jwx v2 `jwt.Parse(buf, jwt.WithVerify(false))`.  The v1
                // `WithVerify(alg, key)` turns verification on.
                let args = call_args(call);
                if args.len() != 1 || unparen(args[0]).kind() != "false" {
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
        if self.verifies_elsewhere(parse_call) {
            return false;
        }
        let claims_arg = (method == "ParseUnverified")
            .then(|| call_args(parse_call).get(1).copied())
            .flatten();
        self.result_read(parse_call, header_only_ok, claims_arg)
    }

    /// Whether the scope verifies a token by some other call: a jwt-go style
    /// `Parse(s, keyfunc)`, a jwx parse with options, or any `*verif*` call.
    fn verifies_elsewhere(&self, unverified: Node<'t>) -> bool {
        descendants(self.scope).any(|n| {
            // The unverified call itself, its options and the calls around it.
            if n.kind() != "call_expression"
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
            leaf.to_ascii_lowercase().contains("verif")
                || (matches!(leaf, "Parse" | "ParseWithClaims" | "ParseString")
                    && call_args(n).len() >= 2)
        })
    }

    /// Whether the token or claims that `call` produces are read.  With
    /// `header_only_ok`, uses of `token.Header`, `token.Method` and
    /// `token.Raw` do not count: a key lookup by `kid` reads only those.
    fn result_read(
        &self,
        call: Node<'t>,
        header_only_ok: bool,
        claims_arg: Option<Node<'t>>,
    ) -> bool {
        let end = call.end_byte();
        if let Some(arg) = claims_arg.map(unparen) {
            let arg = if arg.kind() == "unary_expression" {
                arg.child_by_field_name("operand")
                    .map(unparen)
                    .unwrap_or(arg)
            } else {
                arg
            };
            if arg.kind() == "identifier" && !self.uses_after(self.text(arg), end).is_empty() {
                return true;
            }
        }
        let Some(token) = self.assigned_result(call, 0) else {
            // Not bound to names: returned, passed on, or used in place.
            return call
                .parent()
                .is_none_or(|p| p.kind() != "expression_statement");
        };
        let Some(token) = token else {
            return false;
        };
        self.uses_after(token, end).iter().any(|u| {
            let field = u
                .parent()
                .filter(|p| p.kind() == "selector_expression")
                .filter(|p| p.child_by_field_name("operand").map(|o| o.id()) == Some(u.id()))
                .and_then(|p| p.child_by_field_name("field"))
                .map(|f| self.text(f));
            !(header_only_ok && matches!(field, Some("Header" | "Method" | "Raw")))
        })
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
        if args.len() < if with_claims { 3 } else { 2 } || self.parser_shape(receiver).is_none() {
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
        let end = call.end_byte();
        // `ParseWithClaims` fills the claims value even when the check fails.
        let mut read = with_claims && {
            let arg = unparen(args[1]);
            let arg = if arg.kind() == "unary_expression" {
                arg.child_by_field_name("operand")
                    .map(unparen)
                    .unwrap_or(arg)
            } else {
                arg
            };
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
            // v4 `p.ValidMethods = []string{...}` after construction.
            if let Some(name) = name
                && self.uses_after(name, 0).iter().any(|u| {
                    u.parent().is_some_and(|p| {
                        p.kind() == "selector_expression"
                            && p.child_by_field_name("field")
                                .is_some_and(|f| self.text(f) == "ValidMethods")
                    })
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
