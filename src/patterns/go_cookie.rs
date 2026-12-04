//! Go cookies sent without the Secure or HttpOnly attribute.
//!
//! Covers `net/http` cookies (an `http.Cookie` literal, `new(http.Cookie)`
//! or `var c http.Cookie`) sent with `http.SetCookie`, echo
//! `Context.SetCookie`, gin `Context.SetCookieData` or a `Set-Cookie` header
//! holding `cookie.String()`; gin `Context.SetCookie(name, value, maxAge,
//! path, domain, secure, httpOnly)`; the `sessions.Options` of gorilla and
//! gin-contrib session stores; and a `Set-Cookie` header written as a
//! string.  The queries find the shape only; packages are resolved through
//! the file's imports, never by the qualifier's spelling.
//!
//! * `go.config.insecure_cookie_secure`: the cookie is sent without
//!   `Secure`, so the browser also sends it over plain HTTP.  Every cookie
//!   counts, `SameSite=None` ones included.
//! * `go.config.insecure_cookie_httponly`: a session or auth cookie (its
//!   name says session, sid, auth, token, jwt or remember, or it is a
//!   session store's cookie) is sent without `HttpOnly`, so page scripts can
//!   read it.  CSRF double-submit tokens and preference cookies must stay
//!   readable, and a name the file does not spell out is not judged.
//!
//! A flag is missing when the field is absent or a constant `false` (a
//! literal, a `const`, or a field of a local struct literal that nothing
//! writes).  Any other value (`cfg.Secure`, `r.TLS != nil`, a parameter)
//! may be true and stays silent.  Deletion cookies (negative `MaxAge`,
//! `Expires` in the past, `Max-Age=0`) and cookies with an empty value carry
//! nothing to protect.  A cookie held in a local is judged after every field
//! write the function makes on it; when the local is passed anywhere but a
//! sender, returned or stored, other code may still set the flags and the
//! rules stay silent.  So do `sessions.Options` stored where a later write
//! in the file sets the flag (`store.Options.Secure = true`).

use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use smallvec::SmallVec;
use tree_sitter::Node;

pub(crate) const SECURE: &str = "go.config.insecure_cookie_secure";
pub(crate) const HTTP_ONLY: &str = "go.config.insecure_cookie_httponly";

/// Cookie constructions, `Set-Cookie` header writes and gin `SetCookie`.
/// The first capture of every pattern is `@cookie_site`, the reported node.
const QUERY: &str = r#"
((composite_literal type: (qualified_type name: (type_identifier) @cookie_site)) @vuln
  (#match? @cookie_site "^(Cookie|Options)$"))
((call_expression function: (identifier) @cookie_site
   arguments: (argument_list . [(qualified_type) (selector_expression)] .)) @vuln
  (#eq? @cookie_site "new"))
((var_spec type: (qualified_type name: (type_identifier) @cookie_site)) @vuln
  (#eq? @cookie_site "Cookie"))
((call_expression function: (selector_expression field: (field_identifier) @cookie_site)) @vuln
  (#eq? @cookie_site "SetCookie"))
((call_expression
   function: (selector_expression field: (field_identifier) @cookie_site)
   arguments: (argument_list . (interpreted_string_literal) @cookie_header)) @vuln
  (#match? @cookie_site "^(Set|Add)$")
  (#match? @cookie_header "^\"(?i)set-cookie\"$"))
"#;

pub(super) const SECURE_PATTERN: Pattern = Pattern {
    id: SECURE,
    description: "Cookie is sent without the Secure attribute",
    query: QUERY,
    severity: Severity::Low,
    tier: PatternTier::A,
    category: PatternCategory::InsecureConfig,
    confidence: Confidence::High,
};

pub(super) const HTTP_ONLY_PATTERN: Pattern = Pattern {
    id: HTTP_ONLY,
    description: "Session or auth cookie is sent without the HttpOnly attribute",
    query: QUERY,
    severity: Severity::Low,
    tier: PatternTier::A,
    category: PatternCategory::InsecureConfig,
    confidence: Confidence::Medium,
};

/// Size limit of the function a cookie is judged in.  Each judgement walks
/// it a few times; a larger function is generated code.
const MAX_SCOPE_BYTES: usize = 64 * 1024;

/// How deep `const` and struct field references are followed.
const MAX_RESOLVE_DEPTH: u8 = 4;

/// Whether `rule_id` is one of the rules gated by [`confirms`].
pub(crate) fn is_rule(rule_id: &str) -> bool {
    matches!(rule_id, SECURE | HTTP_ONLY)
}

/// Whether the `@vuln` node of a match of `rule_id` sends a cookie that
/// breaks the rule's contract (see the module docs).
pub(crate) fn confirms(rule_id: &str, vuln: Node, code: &[u8]) -> bool {
    let Some(verdict) = judge(vuln, code) else {
        return false;
    };
    match rule_id {
        SECURE => verdict.secure_missing,
        HTTP_ONLY => verdict.http_only_missing,
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pkg {
    Http,
    Sessions,
    Gin,
    Echo,
    Time,
    Fmt,
}

type Imports = SmallVec<[(String, Pkg); 4]>;

fn pkg_for_path(path: &str) -> Option<Pkg> {
    // echo moved to `/v4` and `/v5` module paths; the package stays `echo`.
    let echo = path
        .strip_prefix("github.com/labstack/echo")
        .is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .strip_prefix("/v")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        });
    match path {
        "net/http" => Some(Pkg::Http),
        "github.com/gorilla/sessions" | "github.com/gin-contrib/sessions" => Some(Pkg::Sessions),
        "github.com/gin-gonic/gin" => Some(Pkg::Gin),
        "time" => Some(Pkg::Time),
        "fmt" => Some(Pkg::Fmt),
        _ if echo => Some(Pkg::Echo),
        _ => None,
    }
}

/// Local names of the packages the rules know.  Kept in this one function
/// so a shared Go import view can replace it.
fn cookie_imports(root: Node, code: &[u8]) -> Imports {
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
            let Some(pkg) = pkg_for_path(path.trim_matches(|c| c == '"' || c == '`')) else {
                continue;
            };
            // `_` and `.` imports give no qualifier to match.
            let local = match spec.child_by_field_name("name") {
                Some(n) if n.kind() == "package_identifier" => n.utf8_text(code).ok(),
                Some(_) => None,
                None => Some(match pkg {
                    Pkg::Http => "http",
                    Pkg::Sessions => "sessions",
                    Pkg::Gin => "gin",
                    Pkg::Echo => "echo",
                    Pkg::Time => "time",
                    Pkg::Fmt => "fmt",
                }),
            };
            if let Some(local) = local {
                out.push((local.to_string(), pkg));
            }
        }
    }
    out
}

/// What a cookie construction builds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `http.Cookie`.
    Cookie,
    /// `sessions.Options`, the cookie attributes of a session store.
    Options,
}

/// Whether a flag can be on.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Flag {
    /// Absent or a constant `false`.
    #[default]
    Off,
    /// `true`, or a value that may be true.
    On,
}

/// What a cookie name says about the cookie.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    Session,
    Other,
    Unknown,
}

/// Attributes of one sent cookie.
#[derive(Default)]
struct Attrs {
    secure: Flag,
    http_only: Flag,
    /// Proven to delete the cookie.
    deletion: bool,
    /// The construction gives the value as the empty string.
    empty_literal: bool,
    /// A field write sets the value to the empty string.
    empty_write: bool,
    /// A field write sets the value to something else.
    value_written: bool,
    /// Every name the cookie may be given.
    names: SmallVec<[Name; 2]>,
}

struct Verdict {
    secure_missing: bool,
    http_only_missing: bool,
}

impl Attrs {
    fn verdict(&self, kind: Kind) -> Verdict {
        let empty = self.empty_write || (self.empty_literal && !self.value_written);
        let quiet = self.deletion || empty;
        let session = kind == Kind::Options
            || (!self.names.is_empty() && self.names.iter().all(|n| *n == Name::Session));
        Verdict {
            secure_missing: !quiet && self.secure == Flag::Off,
            http_only_missing: !quiet && session && self.http_only == Flag::Off,
        }
    }
}

/// Names of session and auth cookies.  CSRF tokens are read by page
/// scripts on purpose (double-submit), so they never count.
fn is_session_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.contains("csrf") || lower.contains("xsrf") {
        return false;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| {
            seg.starts_with("sess")
                || seg.contains("session")
                || seg.ends_with("sid")
                || seg.starts_with("auth")
                || seg.contains("token")
                || seg.contains("jwt")
                || seg.starts_with("remember")
        })
}

/// How a cookie construction or the local holding it is used.
enum Use<'t> {
    /// Handed to a sender; the `store.Options` it is stored in, if any.
    Sent(Option<Node<'t>>),
    /// A field is read.
    Read,
    /// A field is written; the value when it is a plain `=`.
    Write(&'t str, Option<Node<'t>>),
    /// Passed on, returned, stored or reassigned.
    Lost,
}

/// Where a construction goes.
enum Fate<'t> {
    /// Handed to a sender; the `store.Options` it is stored in, if any.
    Sent(Option<Node<'t>>),
    /// Bound to a local; the identifier that declares it.
    Held(Node<'t>),
    Lost,
}

/// Role of an identifier with the name being followed.
enum Role {
    Declaration,
    /// The key of a keyed literal element (`Secure:`), not a variable.
    Key,
    Reference,
}

fn judge(vuln: Node, code: &[u8]) -> Option<Verdict> {
    let root = std::iter::successors(Some(vuln), |n| n.parent()).last()?;
    let scope = outer_function(vuln)?;
    if scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES {
        return None;
    }
    let imports = cookie_imports(root, code);
    let ctx = Ctx {
        code,
        imports: &imports,
        root,
    };
    match vuln.kind() {
        "composite_literal" | "var_spec" => ctx.construction(vuln),
        "call_expression" => ctx.call(vuln),
        _ => None,
    }
}

fn is_function(n: Node) -> bool {
    matches!(
        n.kind(),
        "function_declaration" | "method_declaration" | "func_literal"
    )
}

/// The outermost function around `n`.
fn outer_function(n: Node) -> Option<Node> {
    std::iter::successors(n.parent(), |p| p.parent())
        .filter(|p| is_function(*p))
        .last()
}

/// The innermost function around `n`.
fn inner_function(n: Node) -> Option<Node> {
    std::iter::successors(n.parent(), |p| p.parent()).find(|p| is_function(*p))
}

/// Named nodes under `root` (itself included) in document order, walked with
/// one cursor.
fn descendants(root: Node) -> impl Iterator<Item = Node> {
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

fn unparen(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

fn is_unary(n: Node, op: &str) -> bool {
    n.kind() == "unary_expression"
        && n.child_by_field_name("operator")
            .is_some_and(|o| o.kind() == op)
}

fn same(a: Node, b: Node) -> bool {
    a.id() == b.id()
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

fn list_items(list: Node) -> SmallVec<[Node; 4]> {
    list.named_children(&mut list.walk())
        .filter(|c| !c.is_extra())
        .collect()
}

/// Index of `item` in the expression list `list`.
fn index_in(list: Node, item: Node) -> Option<usize> {
    list_items(list).iter().position(|c| same(*c, item))
}

/// `e` with the parentheses and `&` around it: the expression its parent
/// sees.
fn outermost(mut e: Node) -> Node {
    while let Some(p) = e.parent() {
        if p.kind() == "parenthesized_expression" || is_unary(p, "&") {
            e = p;
        } else {
            break;
        }
    }
    e
}

/// Whether `list` is the target list of an assignment statement.
fn is_assignment_target(list: Node) -> bool {
    list.kind() == "expression_list"
        && list.parent().is_some_and(|p| {
            p.kind() == "assignment_statement"
                && p.child_by_field_name("left").is_some_and(|l| same(l, list))
        })
}

/// The right-hand value written to target `target` of an assignment, when
/// the statement is a plain `=` with as many values as targets.
fn assigned_value<'t>(target: Node<'t>) -> Option<Node<'t>> {
    let left = target.parent()?;
    let stmt = left.parent()?;
    if stmt
        .child_by_field_name("operator")
        .is_none_or(|o| o.kind() != "=")
    {
        return None;
    }
    let right = list_items(stmt.child_by_field_name("right")?);
    let left_items = list_items(left);
    if right.len() != left_items.len() {
        return None;
    }
    let i = left_items.iter().position(|c| same(*c, target))?;
    right.get(i).copied()
}

fn role(ident: Node) -> Role {
    let Some(p) = ident.parent() else {
        return Role::Reference;
    };
    match p.kind() {
        // Values and types sit in their own fields; a direct identifier
        // child is a declared name.
        "var_spec" | "const_spec" | "parameter_declaration" | "variadic_parameter_declaration" => {
            Role::Declaration
        }
        "expression_list" => {
            let Some(gp) = p.parent() else {
                return Role::Reference;
            };
            let is_left = gp.child_by_field_name("left").is_some_and(|l| same(l, p));
            let defines = || {
                let mut cursor = gp.walk();
                gp.children(&mut cursor).any(|c| c.kind() == ":=")
            };
            match gp.kind() {
                "short_var_declaration" if is_left => Role::Declaration,
                "range_clause" | "receive_statement" if is_left && defines() => Role::Declaration,
                "type_switch_statement"
                    if gp.child_by_field_name("alias").is_some_and(|a| same(a, p)) =>
                {
                    Role::Declaration
                }
                _ => Role::Reference,
            }
        }
        "literal_element"
            if p.parent().is_some_and(|k| {
                k.kind() == "keyed_element"
                    && k.child_by_field_name("key").is_some_and(|key| same(key, p))
            }) =>
        {
            Role::Key
        }
        _ => Role::Reference,
    }
}

/// Whether reference `r` only reads a field (`r.F`): no write, no address,
/// no method call that may change it.
fn is_field_read(r: Node) -> bool {
    let Some(sel) = r.parent().filter(|p| {
        p.kind() == "selector_expression"
            && p.child_by_field_name("operand").is_some_and(|o| same(o, r))
    }) else {
        return false;
    };
    sel.parent().is_none_or(|sp| match sp.kind() {
        "expression_list" => !is_assignment_target(sp),
        "inc_statement" | "dec_statement" => false,
        "unary_expression" => !is_unary(sp, "&"),
        "call_expression" => sp
            .child_by_field_name("function")
            .is_none_or(|f| !same(f, sel)),
        _ => true,
    })
}

/// Whether `e` is the literal `""`.
fn is_empty_string(e: Node) -> bool {
    let e = unparen(e);
    matches!(
        e.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) && e.end_byte() - e.start_byte() == 2
}

/// Whether `e` is a negative number written as `-n` or starts with one
/// (`-1 * time.Hour`).
fn starts_negative(e: Node) -> bool {
    let mut e = unparen(e);
    loop {
        if is_unary(e, "-") {
            return true;
        }
        match e.kind() {
            "binary_expression" => match e.child_by_field_name("left") {
                Some(left) => e = unparen(left),
                None => return false,
            },
            _ => return false,
        }
    }
}

struct Ctx<'t> {
    code: &'t [u8],
    imports: &'t Imports,
    root: Node<'t>,
}

impl<'t> Ctx<'t> {
    fn text(&self, n: Node<'t>) -> &'t str {
        n.utf8_text(self.code).unwrap_or("")
    }

    fn package(&self, name: &str) -> Option<Pkg> {
        self.imports
            .iter()
            .find(|(local, _)| local == name)
            .map(|(_, pkg)| *pkg)
    }

    /// `pkg.Name` in a type position: a qualified type, or the selector
    /// `new(http.Cookie)` may parse its argument as.
    fn named_type(&self, t: Node<'t>) -> Option<(Pkg, &'t str)> {
        let (pkg, name) = match t.kind() {
            "qualified_type" => (
                t.child_by_field_name("package")?,
                t.child_by_field_name("name")?,
            ),
            "selector_expression" => {
                let operand = t.child_by_field_name("operand")?;
                if operand.kind() != "identifier" {
                    return None;
                }
                (operand, t.child_by_field_name("field")?)
            }
            _ => return None,
        };
        Some((self.package(self.text(pkg))?, self.text(name)))
    }

    /// `(package, function)` of a call `pkg.F(..)` whose qualifier is an
    /// import no local declaration shadows.
    fn package_call(&self, call: Node<'t>) -> Option<(Pkg, &'t str)> {
        let (pkg, function) = crate::labels::go_package_call(call, self.code)?;
        Some((self.package(pkg)?, function))
    }

    /// Calls `visit` with every reference to `name` in `scope` and returns
    /// the identifier that declares it when `scope` declares it exactly
    /// once, so every reference means that variable.
    fn references(
        &self,
        scope: Node<'t>,
        name: &str,
        mut visit: impl FnMut(Node<'t>),
    ) -> Option<Node<'t>> {
        let mut declaration = None;
        let mut count = 0usize;
        for node in descendants(scope) {
            if node.kind() != "identifier" || self.text(node) != name {
                continue;
            }
            match role(node) {
                Role::Declaration => {
                    count += 1;
                    declaration = Some(node);
                }
                Role::Key => {}
                Role::Reference => visit(node),
            }
        }
        declaration.filter(|_| count == 1)
    }

    /// The value a declaring identifier is initialised with
    /// (`x := v`, `var x = v`, `const x = v`).
    fn declared_value(&self, decl: Node<'t>) -> Option<Node<'t>> {
        let parent = decl.parent()?;
        match parent.kind() {
            "expression_list" => {
                let stmt = parent.parent()?;
                if stmt.kind() != "short_var_declaration" {
                    return None;
                }
                let i = index_in(parent, decl)?;
                let right = list_items(stmt.child_by_field_name("right")?);
                (right.len() == list_items(parent).len())
                    .then(|| right.get(i).copied())
                    .flatten()
            }
            "var_spec" | "const_spec" => {
                let mut cursor = parent.walk();
                let names: SmallVec<[Node; 2]> =
                    parent.children_by_field_name("name", &mut cursor).collect();
                let i = names.iter().position(|n| same(*n, decl))?;
                let values = list_items(parent.child_by_field_name("value")?);
                (values.len() == names.len())
                    .then(|| values.get(i).copied())
                    .flatten()
            }
            _ => None,
        }
    }

    /// Keyed fields of a struct literal, `None` when an element is
    /// positional.
    fn keyed_fields(&self, lit: Node<'t>) -> Option<SmallVec<[(&'t str, Node<'t>); 8]>> {
        let body = lit.child_by_field_name("body")?;
        let mut out = SmallVec::new();
        let mut cursor = body.walk();
        for element in body.named_children(&mut cursor) {
            match element.kind() {
                "keyed_element" => {
                    let key = element.child_by_field_name("key")?.named_child(0)?;
                    let value = element.child_by_field_name("value")?.named_child(0)?;
                    if key.kind() != "identifier" {
                        return None;
                    }
                    out.push((self.text(key), value));
                }
                "comment" => {}
                _ => return None,
            }
        }
        Some(out)
    }

    /// The constant `v` stands for: a literal, a `const`, or a field of a
    /// local struct literal that is only ever read.
    fn constant(&self, v: Node<'t>, depth: u8) -> Option<Node<'t>> {
        if depth > MAX_RESOLVE_DEPTH {
            return None;
        }
        let v = unparen(v);
        match v.kind() {
            "true"
            | "false"
            | "int_literal"
            | "interpreted_string_literal"
            | "raw_string_literal" => Some(v),
            "unary_expression"
                if is_unary(v, "-")
                    && v.child_by_field_name("operand")
                        .is_some_and(|o| o.kind() == "int_literal") =>
            {
                Some(v)
            }
            "identifier" => self.const_value(v, depth),
            "selector_expression" => self.struct_field(v, depth),
            _ => None,
        }
    }

    /// The value of the `const` an identifier names: a local one when the
    /// function declares the name once as a constant, else a package one.
    fn const_value(&self, ident: Node<'t>, depth: u8) -> Option<Node<'t>> {
        let name = self.text(ident);
        if let Some(scope) = outer_function(ident) {
            let mut count = 0usize;
            let mut local = None;
            for node in descendants(scope) {
                if node.kind() == "identifier"
                    && self.text(node) == name
                    && matches!(role(node), Role::Declaration)
                {
                    count += 1;
                    local = Some(node);
                }
            }
            match (count, local) {
                (0, _) => {}
                (1, Some(decl)) if decl.parent().is_some_and(|p| p.kind() == "const_spec") => {
                    return self.constant(self.declared_value(decl)?, depth + 1);
                }
                _ => return None,
            }
        }
        let mut cursor = self.root.walk();
        for decl in self.root.named_children(&mut cursor) {
            if decl.kind() != "const_declaration" {
                continue;
            }
            let mut dw = decl.walk();
            for spec in decl.named_children(&mut dw) {
                let mut sw = spec.walk();
                let named = spec
                    .children_by_field_name("name", &mut sw)
                    .find(|n| self.text(*n) == name);
                if let Some(n) = named {
                    return self.constant(self.declared_value(n)?, depth + 1);
                }
            }
        }
        None
    }

    /// `opts.F` where `opts` is declared once in the function as a keyed
    /// struct literal and every reference only reads a field: the value the
    /// literal gives `F`.  A field the literal leaves out may be promoted
    /// from an embedded struct, so it is not resolved.
    fn struct_field(&self, sel: Node<'t>, depth: u8) -> Option<Node<'t>> {
        let operand = sel.child_by_field_name("operand")?;
        if operand.kind() != "identifier" {
            return None;
        }
        let field = self.text(sel.child_by_field_name("field")?);
        let scope = inner_function(sel)?;
        let mut read_only = true;
        let decl = self.references(scope, self.text(operand), |r| {
            read_only &= is_field_read(r);
        })?;
        if !read_only {
            return None;
        }
        let mut lit = unparen(self.declared_value(decl)?);
        if is_unary(lit, "&") {
            lit = unparen(lit.child_by_field_name("operand")?);
        }
        if lit.kind() != "composite_literal" {
            return None;
        }
        let (_, value) = self
            .keyed_fields(lit)?
            .into_iter()
            .find(|(key, _)| *key == field)?;
        self.constant(value, depth + 1)
    }

    /// `Off` for a constant `false`; anything else may be true.
    fn flag(&self, v: Node<'t>) -> Flag {
        match self.constant(v, 0) {
            Some(n) if n.kind() == "false" => Flag::Off,
            _ => Flag::On,
        }
    }

    fn const_string(&self, v: Node<'t>) -> Option<&'t str> {
        let n = self.constant(v, 0)?;
        if !matches!(
            n.kind(),
            "interpreted_string_literal" | "raw_string_literal"
        ) {
            return None;
        }
        let text = self.text(n);
        text.get(1..text.len().checked_sub(1)?)
    }

    fn is_negative(&self, v: Node<'t>) -> bool {
        self.constant(v, 0).is_some_and(|n| is_unary(n, "-"))
    }

    /// `Expires` set to a fixed instant (`time.Unix(0, 0)`) or to a time
    /// moved back (`time.Now().Add(-time.Hour)`, `AddDate(-1, 0, 0)`).
    fn is_past(&self, v: Node<'t>) -> bool {
        let v = unparen(v);
        if v.kind() != "call_expression" {
            return false;
        }
        let args = call_args(v);
        if let Some((Pkg::Time, f)) = self.package_call(v) {
            return matches!(f, "Unix" | "UnixMilli" | "UnixMicro")
                && !args.is_empty()
                && args.iter().all(|a| {
                    self.constant(*a, 0)
                        .is_some_and(|n| !matches!(n.kind(), "true" | "false"))
                });
        }
        let method = v
            .child_by_field_name("function")
            .filter(|f| f.kind() == "selector_expression")
            .and_then(|f| f.child_by_field_name("field"))
            .map(|f| self.text(f));
        matches!(method, Some("Add" | "AddDate")) && args.iter().any(|a| starts_negative(*a))
    }

    fn name_of(&self, v: Node<'t>) -> Name {
        match self.const_string(v) {
            Some(name) if is_session_name(name) => Name::Session,
            Some(_) => Name::Other,
            None => Name::Unknown,
        }
    }

    /// Attributes a cookie or options literal spells out.
    fn literal_attrs(&self, lit: Node<'t>) -> Option<Attrs> {
        let mut attrs = Attrs::default();
        for (key, value) in self.keyed_fields(lit)? {
            match key {
                "Secure" => attrs.secure = self.flag(value),
                "HttpOnly" => attrs.http_only = self.flag(value),
                "MaxAge" => attrs.deletion |= self.is_negative(value),
                "Expires" => attrs.deletion |= self.is_past(value),
                // An empty value is spelled out where it is set.
                "Value" => attrs.empty_literal = is_empty_string(value),
                "Name" => attrs.names.push(self.name_of(value)),
                _ => {}
            }
        }
        Some(attrs)
    }

    /// Folds a field write into `attrs`.  The function may run it on any
    /// path, so a write can only make the cookie safer, except that a
    /// constant `false` keeps a missing flag missing.
    fn apply_write(&self, field: &str, value: Option<Node<'t>>, attrs: &mut Attrs) {
        let flag = || value.map_or(Flag::On, |v| self.flag(v));
        match field {
            "Secure" if flag() == Flag::On => attrs.secure = Flag::On,
            "HttpOnly" if flag() == Flag::On => attrs.http_only = Flag::On,
            "MaxAge" => attrs.deletion |= value.is_some_and(|v| self.is_negative(v)),
            "Expires" => attrs.deletion |= value.is_some_and(|v| self.is_past(v)),
            "Value" if value.is_some_and(is_empty_string) => attrs.empty_write = true,
            "Value" => attrs.value_written = true,
            "Name" => attrs
                .names
                .push(value.map_or(Name::Unknown, |v| self.name_of(v))),
            _ => {}
        }
    }

    /// The value written to a `Set-Cookie` response header by `call`
    /// (`w.Header().Set("Set-Cookie", v)` or `.Add`).
    fn set_cookie_header_value(&self, call: Node<'t>) -> Option<Node<'t>> {
        let function = call.child_by_field_name("function")?;
        if function.kind() != "selector_expression"
            || !matches!(
                self.text(function.child_by_field_name("field")?),
                "Set" | "Add"
            )
        {
            return None;
        }
        // `Header()` is the response writer's method; a request or client
        // response header is a field.
        let header = unparen(function.child_by_field_name("operand")?);
        if header.kind() != "call_expression"
            || !call_args(header).is_empty()
            || header
                .child_by_field_name("function")
                .filter(|f| f.kind() == "selector_expression")
                .and_then(|f| f.child_by_field_name("field"))
                .is_none_or(|f| self.text(f) != "Header")
        {
            return None;
        }
        let args = call_args(call);
        if args.len() != 2 {
            return None;
        }
        self.const_string(args[0])?
            .eq_ignore_ascii_case("set-cookie")
            .then_some(args[1])
    }

    /// Whether the innermost function around `recv` that has it as a
    /// parameter declares it with type `pkg.Context` (a pointer when
    /// `pointer`), and nothing else in that function declares the name.
    fn receiver_is(&self, recv: Node<'t>, pkg: Pkg, pointer: bool) -> bool {
        if recv.kind() != "identifier" {
            return false;
        }
        let name = self.text(recv);
        let declares = |f: &Node<'t>| {
            ["receiver", "parameters"].iter().any(|field| {
                f.child_by_field_name(field).is_some_and(|list| {
                    let mut cursor = list.walk();
                    list.named_children(&mut cursor).any(|p| {
                        let mut pw = p.walk();
                        p.children_by_field_name("name", &mut pw)
                            .any(|n| self.text(n) == name)
                    })
                })
            })
        };
        let Some(function) = std::iter::successors(recv.parent(), |p| p.parent())
            .filter(|p| is_function(*p))
            .find(declares)
        else {
            return false;
        };
        if function.end_byte() - function.start_byte() > MAX_SCOPE_BYTES {
            return false;
        }
        let Some(param) = self
            .references(function, name, |_| {})
            .and_then(|decl| decl.parent())
            .filter(|p| p.kind() == "parameter_declaration")
        else {
            return false;
        };
        let Some(mut ty) = param.child_by_field_name("type") else {
            return false;
        };
        if pointer {
            match ty.named_child(0) {
                Some(inner) if ty.kind() == "pointer_type" => ty = inner,
                _ => return false,
            }
        }
        self.named_type(ty) == Some((pkg, "Context"))
    }

    /// Whether `call` sends the cookie or options `arg` it is given.
    fn is_sender(&self, call: Node<'t>, arg: Node<'t>, kind: Kind) -> bool {
        let args = call_args(call);
        let Some(function) = call
            .child_by_field_name("function")
            .filter(|f| f.kind() == "selector_expression")
        else {
            return false;
        };
        let method = function
            .child_by_field_name("field")
            .map_or("", |f| self.text(f));
        match kind {
            Kind::Cookie => {
                if args.len() == 2 && same(args[1], arg) {
                    return self.package_call(call) == Some((Pkg::Http, "SetCookie"));
                }
                if args.len() != 1 || !same(args[0], arg) {
                    return false;
                }
                let Some(recv) = function.child_by_field_name("operand").map(unparen) else {
                    return false;
                };
                match method {
                    "SetCookie" => self.receiver_is(recv, Pkg::Echo, false),
                    "SetCookieData" => self.receiver_is(recv, Pkg::Gin, true),
                    _ => false,
                }
            }
            // gin-contrib `store.Options(opts)` and `session.Options(opts)`.
            Kind::Options => method == "Options" && args.len() == 1 && same(args[0], arg),
        }
    }

    /// How the expression `e` (parentheses and `&` already included) is
    /// used by its parent.
    fn use_of(&self, e: Node<'t>, kind: Kind) -> Use<'t> {
        let Some(parent) = e.parent() else {
            return Use::Lost;
        };
        match parent.kind() {
            "argument_list" => match parent.parent() {
                Some(call) if self.is_sender(call, e, kind) => Use::Sent(None),
                _ => Use::Lost,
            },
            "selector_expression"
                if parent
                    .child_by_field_name("operand")
                    .is_some_and(|o| same(o, e)) =>
            {
                self.field_use(parent, kind)
            }
            // `store.Options = opts`: the store sends the options.
            "expression_list" if kind == Kind::Options => {
                let Some(stmt) = parent.parent().filter(|s| {
                    s.kind() == "assignment_statement"
                        && s.child_by_field_name("right")
                            .is_some_and(|r| same(r, parent))
                }) else {
                    return Use::Lost;
                };
                let target = stmt.child_by_field_name("left").and_then(|left| {
                    let targets = list_items(left);
                    let i = index_in(parent, e)?;
                    (targets.len() == list_items(parent).len())
                        .then(|| targets.get(i).copied())
                        .flatten()
                });
                match target {
                    Some(t)
                        if t.kind() == "selector_expression"
                            && t.child_by_field_name("field")
                                .is_some_and(|f| self.text(f) == "Options")
                            && assigned_value(t).is_some_and(|v| same(v, e)) =>
                    {
                        Use::Sent(Some(t))
                    }
                    _ => Use::Lost,
                }
            }
            // `&sessions.CookieStore{Options: opts}`.
            "literal_element" if kind == Kind::Options => {
                let keyed = parent.parent().filter(|k| {
                    k.kind() == "keyed_element"
                        && k.child_by_field_name("value")
                            .is_some_and(|v| same(v, parent))
                });
                match keyed
                    .and_then(|k| k.child_by_field_name("key"))
                    .and_then(|k| k.named_child(0))
                {
                    Some(key) if self.text(key) == "Options" => Use::Sent(None),
                    _ => Use::Lost,
                }
            }
            "binary_expression"
                if parent
                    .child_by_field_name("operator")
                    .is_some_and(|o| matches!(o.kind(), "==" | "!=")) =>
            {
                Use::Read
            }
            _ => Use::Lost,
        }
    }

    /// Use of the selector `sel` (`c.F`) on a cookie or options value.
    fn field_use(&self, sel: Node<'t>, kind: Kind) -> Use<'t> {
        let field = sel
            .child_by_field_name("field")
            .map_or("", |f| self.text(f));
        let Some(parent) = sel.parent() else {
            return Use::Read;
        };
        match parent.kind() {
            "expression_list" if is_assignment_target(parent) => {
                Use::Write(field, assigned_value(sel))
            }
            "inc_statement" | "dec_statement" => Use::Write(field, None),
            "unary_expression" if is_unary(parent, "&") => Use::Write(field, None),
            "call_expression"
                if parent
                    .child_by_field_name("function")
                    .is_some_and(|f| same(f, sel)) =>
            {
                // `http.Cookie` has two methods, `String` and `Valid`, and
                // neither changes it.
                match (kind, field) {
                    (Kind::Cookie, "String") if self.is_set_cookie_value(parent) => Use::Sent(None),
                    (Kind::Cookie, "String" | "Valid") => Use::Read,
                    _ => Use::Lost,
                }
            }
            _ => Use::Read,
        }
    }

    /// Whether `call` is the value of a `Set-Cookie` header write.
    fn is_set_cookie_value(&self, call: Node<'t>) -> bool {
        outermost(call)
            .parent()
            .filter(|p| p.kind() == "argument_list")
            .and_then(|p| p.parent())
            .and_then(|header| self.set_cookie_header_value(header))
            .is_some_and(|v| same(unparen(v), unparen(call)) || same(v, outermost(call)))
    }

    /// Where a construction goes: straight to a sender, into a local, or
    /// elsewhere.
    fn fate(&self, cons: Node<'t>, kind: Kind) -> Fate<'t> {
        let e = outermost(cons);
        let Some(parent) = e.parent() else {
            return Fate::Lost;
        };
        if parent.kind() == "expression_list"
            && let Some(stmt) = parent.parent()
        {
            let names: SmallVec<[Node; 4]> = match stmt.kind() {
                "short_var_declaration"
                    if stmt
                        .child_by_field_name("right")
                        .is_some_and(|r| same(r, parent)) =>
                {
                    stmt.child_by_field_name("left")
                        .map(list_items)
                        .unwrap_or_default()
                }
                "var_spec" => {
                    let mut cursor = stmt.walk();
                    stmt.children_by_field_name("name", &mut cursor).collect()
                }
                _ => SmallVec::new(),
            };
            if !names.is_empty() {
                let target = index_in(parent, e)
                    .filter(|_| names.len() == list_items(parent).len())
                    .and_then(|i| names.get(i).copied());
                return match target {
                    Some(t) if t.kind() == "identifier" && self.text(t) != "_" => Fate::Held(t),
                    _ => Fate::Lost,
                };
            }
        }
        match self.use_of(e, kind) {
            Use::Sent(store) => Fate::Sent(store),
            _ => Fate::Lost,
        }
    }

    /// Writes in the file to the options a store got from `target`
    /// (`store.Options = &sessions.Options{..}`, then
    /// `store.Options.Secure = true`).
    fn late_writes(&self, target: Node<'t>, attrs: &mut Attrs) {
        let Some(store) = target.child_by_field_name("operand").map(|o| self.text(o)) else {
            return;
        };
        for node in descendants(self.root) {
            if node.kind() != "assignment_statement" {
                continue;
            }
            let Some(left) = node.child_by_field_name("left") else {
                continue;
            };
            for t in list_items(left) {
                let Some(options) = t
                    .child_by_field_name("operand")
                    .filter(|_| t.kind() == "selector_expression")
                    .filter(|o| o.kind() == "selector_expression")
                else {
                    continue;
                };
                if options
                    .child_by_field_name("field")
                    .is_some_and(|f| self.text(f) == "Options")
                    && options
                        .child_by_field_name("operand")
                        .is_some_and(|o| self.text(o) == store)
                    && let Some(field) = t.child_by_field_name("field")
                {
                    self.apply_write(self.text(field), assigned_value(t), attrs);
                }
            }
        }
    }

    /// Follows the local `decl` holds a construction in: every field write
    /// is folded into `attrs`.  `None` unless the local reaches a sender and
    /// goes nowhere else.
    fn follow(&self, decl: Node<'t>, kind: Kind, attrs: &mut Attrs) -> Option<()> {
        let scope = inner_function(decl)?;
        if scope.end_byte() - scope.start_byte() > MAX_SCOPE_BYTES {
            return None;
        }
        let mut uses: SmallVec<[Use<'t>; 8]> = SmallVec::new();
        let declared = self.references(scope, self.text(decl), |r| {
            uses.push(self.use_of(outermost(r), kind));
        })?;
        if !same(declared, decl) {
            return None;
        }
        let mut sent = false;
        for u in uses {
            match u {
                Use::Lost => return None,
                Use::Read => {}
                Use::Sent(store) => {
                    sent = true;
                    if let Some(target) = store {
                        self.late_writes(target, attrs);
                    }
                }
                Use::Write(field, value) => self.apply_write(field, value, attrs),
            }
        }
        sent.then_some(())
    }

    /// A cookie or options construction: a literal, `new(http.Cookie)` or
    /// `var c http.Cookie`.
    fn construction(&self, vuln: Node<'t>) -> Option<Verdict> {
        let (kind, mut attrs, fate) = match vuln.kind() {
            "composite_literal" => {
                let kind = match self.named_type(vuln.child_by_field_name("type")?)? {
                    (Pkg::Http, "Cookie") => Kind::Cookie,
                    (Pkg::Sessions, "Options") => Kind::Options,
                    _ => return None,
                };
                (kind, self.literal_attrs(vuln)?, self.fate(vuln, kind))
            }
            "call_expression" => {
                let args = call_args(vuln);
                let [ty] = args.as_slice() else {
                    return None;
                };
                if self.named_type(*ty)? != (Pkg::Http, "Cookie") {
                    return None;
                }
                (
                    Kind::Cookie,
                    Attrs::default(),
                    self.fate(vuln, Kind::Cookie),
                )
            }
            "var_spec" => {
                if vuln.child_by_field_name("value").is_some()
                    || self.named_type(vuln.child_by_field_name("type")?)? != (Pkg::Http, "Cookie")
                {
                    return None;
                }
                let mut cursor = vuln.walk();
                let names: SmallVec<[Node; 2]> =
                    vuln.children_by_field_name("name", &mut cursor).collect();
                let [name] = names.as_slice() else {
                    return None;
                };
                (Kind::Cookie, Attrs::default(), Fate::Held(*name))
            }
            _ => return None,
        };
        match fate {
            Fate::Lost => return None,
            Fate::Sent(store) => {
                if let Some(target) = store {
                    self.late_writes(target, &mut attrs);
                }
            }
            Fate::Held(decl) => self.follow(decl, kind, &mut attrs)?,
        }
        Some(attrs.verdict(kind))
    }

    fn call(&self, call: Node<'t>) -> Option<Verdict> {
        let function = call.child_by_field_name("function")?;
        match function.kind() {
            "identifier" if self.text(function) == "new" => self.construction(call),
            "selector_expression" => match self.text(function.child_by_field_name("field")?) {
                "SetCookie" => self.gin_set_cookie(call, function),
                "Set" | "Add" => self.header_string(call),
                _ => None,
            },
            _ => None,
        }
    }

    /// gin `c.SetCookie(name, value, maxAge, path, domain, secure, httpOnly)`.
    fn gin_set_cookie(&self, call: Node<'t>, function: Node<'t>) -> Option<Verdict> {
        let args = call_args(call);
        if args.len() != 7 || args.iter().any(|a| a.kind() == "variadic_argument") {
            return None;
        }
        let recv = unparen(function.child_by_field_name("operand")?);
        if !self.receiver_is(recv, Pkg::Gin, true) {
            return None;
        }
        let mut attrs = Attrs::default();
        attrs.names.push(self.name_of(args[0]));
        attrs.empty_literal = is_empty_string(args[1]);
        attrs.deletion = self.is_negative(args[2]);
        attrs.secure = self.flag(args[5]);
        attrs.http_only = self.flag(args[6]);
        Some(attrs.verdict(Kind::Cookie))
    }

    /// Appends the text of a string expression to `out`, with a NUL for
    /// each part that is not a constant.
    fn string_text(&self, e: Node<'t>, out: &mut String, depth: u8) -> Option<()> {
        if depth > 16 || out.len() > 4096 {
            return None;
        }
        let e = unparen(e);
        if e.kind() == "binary_expression"
            && e.child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "+")
        {
            self.string_text(e.child_by_field_name("left")?, out, depth + 1)?;
            return self.string_text(e.child_by_field_name("right")?, out, depth + 1);
        }
        if e.kind() == "call_expression" && self.package_call(e) == Some((Pkg::Fmt, "Sprintf")) {
            let format = self.const_string(*call_args(e).first()?)?;
            let mut chars = format.chars().peekable();
            while let Some(c) = chars.next() {
                if c != '%' {
                    out.push(c);
                } else if chars.peek() == Some(&'%') {
                    chars.next();
                    out.push('%');
                } else {
                    // Flags, width and precision up to the verb letter.
                    for v in chars.by_ref() {
                        if v.is_ascii_alphabetic() {
                            break;
                        }
                    }
                    out.push('\0');
                }
            }
            return Some(());
        }
        match self.const_string(e) {
            Some(s) => out.push_str(s),
            None => out.push('\0'),
        }
        Some(())
    }

    /// A `Set-Cookie` header written as a string: `name=value` followed by
    /// constant attributes.  Attributes that are not constant are unknown.
    fn header_string(&self, call: Node<'t>) -> Option<Verdict> {
        let value = self.set_cookie_header_value(call)?;
        let mut text = String::new();
        self.string_text(value, &mut text, 0)?;
        let (head, tail) = match text.split_once(';') {
            Some((head, tail)) => (head, tail),
            None => (text.as_str(), ""),
        };
        let (name, value) = head.split_once('=')?;
        // One part that is not constant is the value; a second one, or one
        // among the attributes, may add attributes.
        if tail.contains('\0') || value.matches('\0').count() > 1 {
            return None;
        }
        let name = name.trim();
        let mut attrs = Attrs::default();
        attrs.names.push(if name.is_empty() || name.contains('\0') {
            Name::Unknown
        } else if is_session_name(name) {
            Name::Session
        } else {
            Name::Other
        });
        attrs.empty_literal = value.trim().is_empty();
        for attribute in tail.split(';') {
            let (key, v) = attribute.split_once('=').unwrap_or((attribute, ""));
            let v = v.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "secure" => attrs.secure = Flag::On,
                "httponly" => attrs.http_only = Flag::On,
                "max-age" => {
                    attrs.deletion |=
                        v.starts_with('-') || (!v.is_empty() && v.bytes().all(|b| b == b'0'));
                }
                "expires" => attrs.deletion |= v.contains("1970"),
                _ => {}
            }
        }
        Some(attrs.verdict(Kind::Cookie))
    }
}
