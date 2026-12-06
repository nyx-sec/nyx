//! Server request types and request extractors of the Rust web frameworks.
//!
//! A formal whose declared type is a framework's inbound request
//! (`http::Request`, actix `HttpRequest`, `tide::Request`, ...) is typed
//! [`crate::ssa::type_facts::TypeKind::Request`], so its accessors resolve to
//! the type-qualified `Request.<accessor>` source rules in
//! `labels/rust.rs`.  A formal whose type is a request extractor
//! (`Path<T>`, `Query<T>`, `web::Json<T>`, ...) is request data as a whole.
//!
//! The type is resolved through the file's own `use` declarations, never by
//! its leaf name alone: projects often define their own `Request` (an
//! outbound client request, a DTO, a test double), and that type must stay
//! untyped.  A path written out in full (`hyper::Request<Incoming>`) needs no
//! import.

use crate::labels::Cap;
use crate::rust_resolve::RustUseMap;
use crate::utils::project::DetectedFramework;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Tree};

/// Inbound request types of the server frameworks, by fully qualified path
/// (including the re-exports the frameworks document).
const SERVER_REQUEST_TYPES: &[&str] = &[
    // http, and hyper / axum, which re-export it.
    "http::Request",
    "http::request::Request",
    "hyper::Request",
    "hyper::http::Request",
    "axum::extract::Request",
    "axum::http::Request",
    "axum_core::extract::Request",
    "lambda_http::Request",
    "lambda_http::http::Request",
    // actix-web, including the middleware view of a request.
    "actix_web::HttpRequest",
    "actix_web::dev::ServiceRequest",
    "ntex::web::HttpRequest",
    "ntex::web::WebRequest",
    "tide::Request",
    "poem::Request",
    "salvo::Request",
    "salvo::http::Request",
    "salvo::prelude::Request",
    "salvo_core::Request",
    "salvo_core::http::Request",
    "salvo_core::prelude::Request",
    "rocket::Request",
    "rocket::request::Request",
    "tonic::Request",
];

/// Request extractors: a handler formal of one of these types holds request
/// data (path segments, query, body, headers, multipart parts).  Extractors
/// of server state (`State`, `Extension`, `web::Data`, poem `Data`,
/// `ConnectInfo`, `MatchedPath`) are deliberately absent, as are `Bytes`,
/// `String` and `HeaderMap`, which are plain types outside a handler.
const REQUEST_EXTRACTOR_TYPES: &[&str] = &[
    "axum::extract::Path",
    "axum::extract::Query",
    "axum::extract::Json",
    "axum::extract::Form",
    "axum::extract::RawQuery",
    "axum::extract::RawForm",
    "axum::extract::RawPathParams",
    "axum::extract::Multipart",
    "axum::extract::OriginalUri",
    "axum::Json",
    "axum::Form",
    "axum_extra::TypedHeader",
    "axum_extra::typed_header::TypedHeader",
    "axum_extra::extract::Query",
    "axum_extra::extract::Form",
    "axum_extra::extract::Multipart",
    "axum_extra::extract::CookieJar",
    "actix_web::web::Path",
    "actix_web::web::Query",
    "actix_web::web::Json",
    "actix_web::web::Form",
    "actix_web::web::Payload",
    "actix_web::web::Header",
    "actix_multipart::Multipart",
    "actix_multipart::form::MultipartForm",
    "ntex::web::types::Path",
    "ntex::web::types::Query",
    "ntex::web::types::Json",
    "ntex::web::types::Form",
    "ntex::web::types::Payload",
    "poem::web::Path",
    "poem::web::Query",
    "poem::web::Json",
    "poem::web::Form",
    "poem::web::Multipart",
    "poem::web::TypedHeader",
    "poem::web::cookie::CookieJar",
    "salvo::oapi::extract::QueryParam",
    "salvo::oapi::extract::PathParam",
    "salvo::oapi::extract::HeaderParam",
    "salvo::oapi::extract::CookieParam",
    "salvo::oapi::extract::JsonBody",
    "salvo::oapi::extract::FormBody",
    "rocket::serde::json::Json",
    "rocket::form::Form",
    "rocket::fs::TempFile",
];

/// The request extractors that hold headers or cookies, where a credential
/// (`Authorization`, a session cookie) can arrive.
const CREDENTIAL_EXTRACTOR_TYPES: &[&str] = &[
    "axum_extra::TypedHeader",
    "axum_extra::typed_header::TypedHeader",
    "axum_extra::extract::CookieJar",
    "actix_web::web::Header",
    "poem::web::TypedHeader",
    "poem::web::cookie::CookieJar",
    "salvo::oapi::extract::HeaderParam",
    "salvo::oapi::extract::CookieParam",
];

#[derive(Default)]
struct FileScope {
    uses: RustUseMap,
    conditional_uses: BTreeSet<String>,
    inline_uses: BTreeMap<usize, RustUseMap>,
    may_shadow_format: bool,
    text_fields: BTreeSet<(String, String)>,
    /// Names of the types and modules the file defines itself, in any of its
    /// inline modules.  Such a name shadows a glob import of the same name,
    /// and a path that starts at one of the file's modules is the project's
    /// own.
    own_items: BTreeSet<String>,
    /// The project manifest names actix-web, so an `HttpRequest` that no
    /// `use` binds is taken to be actix's (reached through a prelude glob
    /// or a re-export).
    manifest_actix: bool,
    /// The manifest names rocket, or the file imports it: `<name>` segments
    /// of a route attribute bind request data.
    rocket: bool,
}

thread_local! {
    static FILE_SCOPE: RefCell<FileScope> = RefCell::new(FileScope::default());
}

/// Read the file's `use` declarations, its own type and module names, and
/// the manifest's frameworks.  Replaces the previous file's scope.
pub(super) fn populate(tree: &Tree, code: &[u8], frameworks: Option<&[DetectedFramework]>) {
    let mut conditional_uses = BTreeSet::new();
    let uses = crate::rust_resolve::parse_scope_uses_tracking_conditions(
        code,
        tree.root_node(),
        Some(&mut conditional_uses),
    );
    let has = |fw| frameworks.is_some_and(|f| f.contains(&fw));
    let rocket = has(DetectedFramework::Rocket)
        || uses
            .aliases
            .values()
            .chain(uses.wildcards.iter())
            .any(|p| p == "rocket" || p.starts_with("rocket::"));
    let mut own_items = BTreeSet::new();
    let mut inline_uses = BTreeMap::new();
    collect_own_items(tree.root_node(), code, &mut own_items, &mut inline_uses);
    let mut scope = FileScope {
        text_fields: BTreeSet::new(),
        may_shadow_format: !uses.wildcards.is_empty()
            || uses.aliases.contains_key("format")
            || code.windows(11).any(|w| w == b"macro_rules")
            || code.windows(9).any(|w| w == b"macro_use"),
        manifest_actix: has(DetectedFramework::ActixWeb),
        rocket,
        conditional_uses,
        uses,
        own_items,
        inline_uses,
    };
    scope.text_fields = request_string_fields(tree.root_node(), code, &scope);
    FILE_SCOPE.with(|c| *c.borrow_mut() = scope);
}

/// Fields of locally declared request wrappers that contain standard string
/// values. A project collection can implement a same-named getter that returns
/// a fixed value independently of its receiver.
fn request_string_fields(root: Node, code: &[u8], scope: &FileScope) -> BTreeSet<(String, String)> {
    let mut fields = BTreeSet::new();
    let mut cursor = root.walk();
    for item in root
        .named_children(&mut cursor)
        .filter(|n| n.kind() == "struct_item")
    {
        let Some(owner) = item
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(code).ok())
            .filter(|n| n.ends_with("Request"))
        else {
            continue;
        };
        let Some(body) = item.child_by_field_name("body") else {
            continue;
        };
        let mut cursor = body.walk();
        for field in body.named_children(&mut cursor) {
            let Some(ty) = field.child_by_field_name("type") else {
                continue;
            };
            let Some(name) = field
                .child_by_field_name("name")
                .and_then(|n| n.utf8_text(code).ok())
            else {
                continue;
            };
            if string_field_type(ty, code, scope) {
                fields.insert((owner.to_owned(), name.to_owned()));
            }
        }
    }
    fields
}

fn string_field_type(ty: Node, code: &[u8], scope: &FileScope) -> bool {
    let string = |n: Node| {
        n.utf8_text(code)
            .ok()
            .is_some_and(super::language::rust_returns::standard_string_type)
    };
    if string(ty) {
        return true;
    }
    let Some(head) = ty
        .child_by_field_name("type")
        .and_then(|n| n.utf8_text(code).ok())
    else {
        return false;
    };
    let Some(args) = ty.child_by_field_name("type_arguments") else {
        return false;
    };
    match args.named_child_count() {
        1 => {
            args.named_child(0).is_some_and(string)
                && (resolves_to(
                    scope,
                    &scope.uses,
                    head,
                    &["std::option::Option", "core::option::Option"],
                ) || head == "Option"
                    && !scope.own_items.contains(head)
                    && !scope.uses.aliases.contains_key(head))
        }
        2 => {
            args.named_child(1).is_some_and(string)
                && resolves_to(
                    scope,
                    &scope.uses,
                    head,
                    &["std::collections::HashMap", "std::collections::BTreeMap"],
                )
        }
        _ => false,
    }
}

pub(super) fn has_string_field(owner: &str, field: &str) -> bool {
    FILE_SCOPE.with_borrow(|scope| {
        scope
            .text_fields
            .contains(&(owner.to_owned(), field.to_owned()))
    })
}

/// Imports of known concrete request types cannot introduce an extension
/// trait. Unknown imports can change how a match scrutinee or arm is read.
pub(super) fn known_match_import(path: &str) -> bool {
    let Some((root, _)) = path.split_once("::") else {
        return false;
    };
    FILE_SCOPE.with(|c| {
        let scope = c.borrow();
        !scope.own_items.contains(root)
            && (REQUEST_EXTRACTOR_TYPES.contains(&path)
                || SERVER_REQUEST_TYPES.contains(&path)
                || matches!(
                    path,
                    "std::string::String"
                        | "alloc::string::String"
                        | "std::format"
                        | "alloc::format"
                ))
    })
}

pub(super) fn unshadowed_format(node: Node<'_>, code: &[u8]) -> bool {
    node.kind() == "macro_invocation"
        && !FILE_SCOPE.with(|c| c.borrow().may_shadow_format)
        && super::rust_std_names::match_format_available()
        && node
            .child_by_field_name("macro")
            .and_then(|n| n.utf8_text(code).ok())
            == Some("format")
}

/// A single `format!("...{}...", value)`. The macro identifier occupies
/// no operand position and the format string reads no implicit variable.
pub(super) fn plain_format_macro(node: Node<'_>, code: &[u8]) -> bool {
    if !unshadowed_format(node, code) {
        return false;
    }
    let Some(tokens) = node.named_child(1).filter(|n| n.kind() == "token_tree") else {
        return false;
    };
    if tokens.named_child_count() != 2 {
        return false;
    }
    let Some(literal) = tokens
        .named_child(0)
        .filter(|n| n.kind() == "string_literal")
        .and_then(|n| n.utf8_text(code).ok())
    else {
        return false;
    };
    let Some(arg) = tokens
        .named_child(1)
        .filter(|n| n.kind() == "identifier")
        .and_then(|n| n.utf8_text(code).ok())
    else {
        return false;
    };
    let Some((left, right)) = literal.split_once("{}") else {
        return false;
    };
    arg != "format" && !left.contains(['{', '}', '\\']) && !right.contains(['{', '}', '\\'])
}

/// Names of the type and module items declared in `scope` and in the inline
/// modules below it.
fn collect_own_items(
    scope: Node<'_>,
    code: &[u8],
    out: &mut BTreeSet<String>,
    inline_uses: &mut BTreeMap<usize, RustUseMap>,
) {
    let mut cursor = scope.walk();
    for item in scope.named_children(&mut cursor) {
        if !matches!(
            item.kind(),
            "struct_item" | "enum_item" | "union_item" | "type_item" | "trait_item" | "mod_item"
        ) {
            continue;
        }
        if let Some(name) = item
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(code).ok())
        {
            out.insert(name.to_string());
        }
        if let Some(body) = item.child_by_field_name("body")
            && item.kind() == "mod_item"
        {
            inline_uses.insert(
                body.start_byte(),
                crate::rust_resolve::parse_scope_uses(code, body),
            );
            collect_own_items(body, code, out, inline_uses);
        }
    }
}

pub(super) fn clear() {
    FILE_SCOPE.with(|c| *c.borrow_mut() = FileScope::default());
}

/// Does `rocket` route-attribute binding apply in this file?
pub(super) fn rocket_in_scope() -> bool {
    FILE_SCOPE.with(|c| c.borrow().rocket)
}

/// The path of a type with references, lifetimes, `mut` and generic
/// arguments removed: `&'a mut tide::Request<State>` is `tide::Request`.
fn type_head(t: &str) -> &str {
    let s = super::params::rust_peel_wrappers(t);
    let s = s.split('<').next().unwrap_or(s).trim();
    s.strip_prefix("::").unwrap_or(s)
}

/// Is the type path `head`, as written in this file, one of `known`?  The
/// first segment is resolved through the file's `use` aliases, a single
/// segment also through its glob imports; a path no `use` binds is taken as
/// written.  A name the file defines itself (`struct Request`, `mod http`)
/// is never a framework's.
fn resolves_to(scope: &FileScope, uses: &RustUseMap, head: &str, known: &[&str]) -> bool {
    if head.is_empty() {
        return false;
    }
    let (first, rest) = match head.split_once("::") {
        Some((f, r)) => (f, Some(r)),
        None => (head, None),
    };
    if let Some(full) = uses.aliases.get(first) {
        // `use http::Request;` beside `mod http;` names the file's module.
        if full
            .split("::")
            .next()
            .is_some_and(|root| scope.own_items.contains(root))
        {
            return false;
        }
        let resolved = match rest {
            Some(r) => format!("{full}::{r}"),
            None => full.clone(),
        };
        return known.contains(&resolved.as_str());
    }
    if scope.own_items.contains(first) {
        return false;
    }
    if rest.is_some() {
        return known.contains(&head);
    }
    let leaf = format!("::{head}");
    uses.wildcards.iter().any(|w| {
        known
            .iter()
            .any(|k| k.strip_prefix(w.as_str()) == Some(leaf.as_str()))
    })
}

/// Is a formal of declared type `type_text` an inbound request of a server
/// framework?  This is the known-type recognition; it reads the scope of the
/// file whose CFG is being built.
pub(crate) fn is_server_request_type(type_text: &str, function: Option<Node>) -> bool {
    let head = type_head(type_text);
    FILE_SCOPE.with(|c| {
        let scope = c.borrow();
        let uses = function.map_or(&scope.uses, |f| scope.handler_uses(f));
        resolves_to(&scope, uses, head, SERVER_REQUEST_TYPES)
            || (head == "HttpRequest"
                && scope.manifest_actix
                && !uses.aliases.contains_key("HttpRequest")
                && !scope.own_items.contains("HttpRequest"))
    })
}

impl FileScope {
    /// Imports in a sibling inline module have no bearing on this signature.
    fn handler_uses(&self, function: Node) -> &RustUseMap {
        if !self.inline_uses.is_empty() {
            for parent in std::iter::successors(function.parent(), |n| n.parent()) {
                if parent.kind() == "declaration_list"
                    && let Some(uses) = self.inline_uses.get(&parent.start_byte())
                {
                    return uses;
                }
            }
        }
        &self.uses
    }
}

/// A server handler may use its project's own request and response wrappers.
pub(crate) fn has_handler_shape(function: Node<'_>, code: &[u8]) -> bool {
    if function.kind() != "function_item" {
        return false;
    }
    let is_response = |ty: Node<'_>| {
        ty.utf8_text(code)
            .is_ok_and(|name| is_handler_response_type(function, name))
    };
    if function
        .child_by_field_name("return_type")
        .is_some_and(is_response)
    {
        return true;
    }
    if let Some(params) = function.child_by_field_name("parameters") {
        let mut cursor = params.walk();
        if params
            .named_children(&mut cursor)
            .filter_map(|p| p.child_by_field_name("type"))
            .any(is_response)
        {
            return true;
        }
    }
    let mut sibling = function.prev_named_sibling();
    while let Some(node) = sibling {
        match node.kind() {
            "line_comment" | "block_comment" => {}
            "attribute_item" => {
                let name = node
                    .named_child(0)
                    .and_then(|a| a.named_child(0))
                    .and_then(|path| path.utf8_text(code).ok());
                if name.is_some_and(|attr| is_server_route_attribute(function, attr)) {
                    return true;
                }
            }
            _ => break,
        }
        sibling = node.prev_named_sibling();
    }
    false
}

/// Expand a module alias even when a second import passed through it.
/// An alias cycle or an unusually long chain supplies no type evidence.
fn expand_import(uses: &RustUseMap, path: &str, opaque: impl Fn(&str) -> bool) -> Option<String> {
    let mut current = path.to_owned();
    for _ in 0..8 {
        let (root, rest) = current
            .split_once("::")
            .map_or((current.as_str(), ""), |(root, rest)| (root, rest));
        if opaque(root) {
            return None;
        }
        let Some(origin) = uses.aliases.get(root) else {
            return Some(current);
        };
        if origin == root {
            return Some(current);
        }
        current = if rest.is_empty() {
            origin.clone()
        } else {
            format!("{origin}::{rest}")
        };
    }
    None
}

fn is_server_route_attribute(function: Node, path: &str) -> bool {
    fn server_macro(path: &str) -> bool {
        let Some((module, name)) = path.rsplit_once("::") else {
            return false;
        };
        match module {
            "actix_web" | "actix_web_codegen" | "rocket" | "rocket_codegen" => matches!(
                name,
                "route" | "get" | "post" | "put" | "delete" | "patch" | "head" | "options"
            ),
            "poem" | "salvo" | "salvo::prelude" | "salvo_core" | "salvo_core::prelude" => {
                name == "handler"
            }
            _ => false,
        }
    }
    FILE_SCOPE.with(|cell| {
        let scope = cell.borrow();
        let uses = scope.handler_uses(function);
        let Some(resolved) = expand_import(uses, path, |_| false) else {
            return false;
        };
        let root = resolved.split("::").next().unwrap_or_default();
        if scope.own_items.contains(root) {
            return false;
        }
        server_macro(&resolved)
            || (!resolved.contains("::")
                && !uses.aliases.contains_key(path)
                && ((scope.manifest_actix && server_macro(&format!("actix_web::{resolved}")))
                    || (scope.rocket && server_macro(&format!("rocket::{resolved}")))))
            || (!resolved.contains("::")
                && uses
                    .wildcards
                    .iter()
                    .any(|w| server_macro(&format!("{w}::{resolved}"))))
    })
}

/// Resolve the name first so a client type imported under a local alias stays outbound.
fn has_http_type_name(function: Node, text: &str, accepts: impl Fn(&str) -> bool) -> bool {
    fn client_path(path: &str) -> bool {
        matches!(
            path.split("::").next(),
            Some(
                "reqwest" | "surf" | "ureq" | "awc" | "isahc" | "hyper_util" | "reqwest_middleware"
            )
        )
    }
    let head = type_head(text);
    if head.is_empty()
        || !head
            .split("::")
            .all(|s| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
    {
        return false;
    }
    FILE_SCOPE.with(|cell| {
        let scope = cell.borrow();
        let uses = scope.handler_uses(function);
        let Some(resolved) = expand_import(uses, head, |_| false) else {
            return false;
        };
        if client_path(&resolved)
            || (!head.contains("::")
                && !uses.aliases.contains_key(head)
                && !scope.own_items.contains(head)
                && uses.wildcards.iter().any(|path| client_path(path)))
        {
            return false;
        }
        accepts(resolved.rsplit("::").next().unwrap_or_default())
    })
}

pub(super) fn type_parameter_shadows(function: Node, name: &str, code: &[u8]) -> bool {
    let root = name.split("::").next().unwrap_or_default();
    function
        .child_by_field_name("type_parameters")
        .is_some_and(|params| {
            params.named_children(&mut params.walk()).any(|param| {
                param
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(code).ok())
                    .is_some_and(|n| n.trim_start_matches("r#") == root.trim_start_matches("r#"))
            })
        })
}

pub(super) fn html_responder(function: Node, name: &str, code: &[u8]) -> bool {
    let known = ["axum::response::Html", "rocket::response::content::RawHtml"];
    let root = name.split("::").next().unwrap_or_default();
    if type_parameter_shadows(function, name, code) {
        return false;
    }
    FILE_SCOPE.with_borrow(|scope| {
        let uses = scope.handler_uses(function);
        if !matches!(name.rsplit("::").next(), Some("Html" | "RawHtml"))
            && !uses.aliases.contains_key(root)
        {
            return false;
        }
        expand_import(uses, name, |root| {
            let raw = format!("r#{root}");
            scope.own_items.contains(root)
                || scope.own_items.contains(&raw)
                || scope.conditional_uses.contains(root)
                || uses.aliases.contains_key(&raw)
        })
        .is_some_and(|resolved| known.contains(&resolved.as_str()))
    })
}

pub(super) fn is_handler_response_type(function: Node, text: &str) -> bool {
    has_http_type_name(
        function,
        text.strip_prefix("impl ").unwrap_or(text),
        |leaf| leaf.ends_with("Response") || leaf.ends_with("Responder") || leaf.ends_with("Reply"),
    )
}

pub(super) fn is_handler_request_type(function: Node, text: &str) -> bool {
    has_http_type_name(function, text, |leaf| leaf.ends_with("Request"))
}

/// Source capabilities of a formal of declared type `type_text` when it is a
/// request extractor, `None` when it is not.  Path, query, body, form and
/// multipart data is the user's own, so passing it on in an outbound request
/// is not data exfiltration, the rule a `req.body()` read already gets from
/// its source kind; a header or cookie extractor keeps that capability.
pub(super) fn request_extractor_caps(type_text: &str) -> Option<Cap> {
    let head = type_head(type_text);
    FILE_SCOPE.with(|c| {
        let scope = c.borrow();
        if !resolves_to(&scope, &scope.uses, head, REQUEST_EXTRACTOR_TYPES) {
            return None;
        }
        Some(
            if resolves_to(&scope, &scope.uses, head, CREDENTIAL_EXTRACTOR_TYPES) {
                Cap::all()
            } else {
                Cap::all().difference(Cap::DATA_EXFIL)
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_file<R>(src: &str, manifest: &[DetectedFramework], f: impl FnOnce() -> R) -> R {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        populate(&tree, src.as_bytes(), Some(manifest));
        let out = f();
        clear();
        out
    }

    #[test]
    fn framework_request_types_resolve_through_imports() {
        let cases: &[(&str, &str)] = &[
            ("use hyper::{Body, Request};", "Request<Body>"),
            ("use http::Request;", "&mut Request<B>"),
            ("use axum::extract::Request;", "Request"),
            ("use actix_web::{web, HttpRequest};", "&HttpRequest"),
            ("use actix_web::dev::ServiceRequest;", "ServiceRequest"),
            ("use tide::Request;", "Request<State>"),
            ("use poem::{handler, Request};", "&Request"),
            ("use salvo::prelude::*;", "&mut Request"),
            ("use rocket::request::Request;", "&'r Request<'_>"),
            (
                "use tonic::{Request, Response, Status};",
                "Request<HelloRequest>",
            ),
            ("use lambda_http::{run, Request};", "Request"),
            ("use ntex::web::{self, HttpRequest};", "HttpRequest"),
            ("", "hyper::Request<Incoming>"),
            ("", "&tide::Request<State>"),
            ("", "actix_web::HttpRequest"),
            ("use actix_web as aw;", "aw::HttpRequest"),
            ("use actix_web::{self as aw};", "aw::HttpRequest"),
            ("use poem::*;", "&Request"),
        ];
        for (uses, ty) in cases {
            assert!(
                with_file(uses, &[], || is_server_request_type(ty, None)),
                "{uses} / {ty}"
            );
        }
    }

    #[test]
    fn own_and_client_request_types_stay_untyped() {
        let cases: &[(&str, &str)] = &[
            // No import binds the name: a project's own type.
            ("", "Request<Body>"),
            ("", "&Request"),
            ("", "HttpRequest"),
            ("use crate::api::Request;", "Request"),
            ("use reqwest::Request;", "Request"),
            ("use awc::ClientRequest;", "ClientRequest"),
            ("use surf::Request;", "Request"),
            ("use hyper::Request;", "RequestBuilder"),
            ("use hyper::Request;", "GetPostRequest"),
            ("use crate::Request;\nuse salvo::prelude::*;", "Request"),
            // A type the file defines shadows the glob import, and a path
            // into one of the file's own modules is the project's.
            (
                "use salvo::prelude::*;\npub struct Request { pub path: String }",
                "&Request",
            ),
            (
                "use poem::*;\nmod inner { pub enum Request { Get } }",
                "Request",
            ),
            (
                "mod http { pub struct Request; }\nuse http::Request;",
                "Request",
            ),
            ("mod tide { pub struct Request; }", "tide::Request"),
        ];
        for (uses, ty) in cases {
            assert!(
                !with_file(uses, &[], || is_server_request_type(ty, None)),
                "{uses} / {ty}"
            );
        }
    }

    #[test]
    fn manifest_actix_types_an_unimported_http_request_only() {
        let actix = [DetectedFramework::ActixWeb];
        assert!(with_file("", &actix, || is_server_request_type(
            "&HttpRequest",
            None
        )));
        assert!(!with_file("use crate::HttpRequest;", &actix, || {
            is_server_request_type("&HttpRequest", None)
        }));
        assert!(!with_file("pub struct HttpRequest;", &actix, || {
            is_server_request_type("&HttpRequest", None)
        }));
        assert!(!with_file("", &[], || is_server_request_type(
            "&HttpRequest",
            None
        )));
    }

    #[test]
    fn extractors_resolve_and_state_does_not() {
        let src = "use axum::{extract::{Path, Query, State}, Extension, Json};\n\
                   use actix_web::web;\n";
        with_file(src, &[], || {
            for t in [
                "Path<String>",
                "Query<HashMap<String, String>>",
                "Json<Payload>",
                "web::Json<Info>",
                "web::Path<(u32, String)>",
                "Option<Query<Params>>",
            ] {
                assert!(request_extractor_caps(t).is_some(), "{t}");
            }
            for t in [
                "State<AppState>",
                "Extension<Arc<Db>>",
                "web::Data<Pool>",
                "web::Bytes",
                "String",
            ] {
                assert!(request_extractor_caps(t).is_none(), "{t}");
            }
        });
        // `Path` with no framework import is `std::path::Path` or the
        // project's own.
        assert!(
            with_file("use std::path::Path;", &[], || {
                request_extractor_caps("&Path")
            })
            .is_none()
        );
        assert!(with_file("", &[], || request_extractor_caps("Json<T>")).is_none());
    }

    #[test]
    fn plain_extractors_are_not_exfiltration_sources() {
        let src = "use axum::{extract::Query, Json};\n\
                   use axum_extra::{TypedHeader, extract::CookieJar};\n";
        with_file(src, &[], || {
            for t in ["Json<Value>", "Query<Params>"] {
                let caps = request_extractor_caps(t).unwrap();
                assert!(!caps.contains(Cap::DATA_EXFIL), "{t}");
                assert!(caps.contains(Cap::SSRF | Cap::FILE_IO), "{t}");
            }
            for t in ["TypedHeader<Authorization<Bearer>>", "CookieJar"] {
                assert_eq!(request_extractor_caps(t), Some(Cap::all()), "{t}");
            }
        });
    }
}
