use super::*;

#[test]
fn anon_fn_named_from_var_declarator_js() {
    let src = b"var handler = function(x) { child_process.exec(x); };";
    let names = js_body_names(src);
    assert!(
        names.iter().any(|n| n == "handler"),
        "expected body named `handler` from var declarator, got: {:?}",
        names
    );
}

#[test]
fn anon_arrow_named_from_const_declarator_js() {
    let src = b"const run = (x) => { eval(x); };";
    let names = js_body_names(src);
    assert!(
        names.iter().any(|n| n == "run"),
        "expected body named `run` from const arrow declarator, got: {:?}",
        names
    );
}

#[test]
fn anon_fn_named_from_member_assignment_js() {
    let src = b"this.run = function(x) { eval(x); };";
    let names = js_body_names(src);
    assert!(
        names.iter().any(|n| n == "run"),
        "expected body named `run` from member assignment, got: {:?}",
        names
    );
}

#[test]
fn anon_fn_passed_as_arg_stays_anonymous_js() {
    // Function literal passed directly as argument has no stable
    // syntactic binding → must remain a synthetic anon name.
    let src = b"apply(function(x) { eval(x); });";
    let names = js_body_names(src);
    let kinds = js_body_kinds(src);
    assert!(
        kinds.contains(&BodyKind::AnonymousFunction),
        "expected at least one AnonymousFunction body, got: {:?}",
        kinds
    );
    assert!(
        names.iter().any(|n| is_anon_fn_name(n)),
        "expected synthetic anon name on FuncKey for call-argument fn literal, got: {:?}",
        names
    );
    assert!(
        !names.iter().any(|n| n == "apply"),
        "must not leak callee name onto its argument function, got: {:?}",
        names
    );
}

#[test]
fn named_fn_declaration_unchanged_js() {
    let src = b"function real_name(x) { eval(x); }";
    let names = js_body_names(src);
    assert!(
        names.iter().any(|n| n == "real_name"),
        "named declaration must retain its name, got: {:?}",
        names
    );
}

#[test]
fn anon_fn_named_from_short_var_decl_go() {
    let src = b"package main\nfunc main() { run := func(x string) { exec(x) }; run(\"hi\") }";
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "go", ts_lang);
    let names: Vec<String> = file_cfg
        .bodies
        .iter()
        .filter_map(|b| b.meta.func_key.as_ref().map(|k| k.name.clone()))
        .collect();
    assert!(
        names.iter().any(|n| n == "run"),
        "expected func literal body keyed as `run` via Go short-var decl, got: {:?}",
        names
    );
}

#[test]
fn iife_callee_resolves_to_anon_body_js() {
    // `(function(arg){eval(arg);})(q)`, the CallFn arm must produce
    // a synthetic anon callee name so that taint can match the
    // inline body's FuncKey.
    let src = b"(function(arg){ eval(arg); })(q);";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let top = &file_cfg.bodies[0];
    let callee_names: Vec<String> = top
        .graph
        .node_indices()
        .filter_map(|i| top.graph[i].call.callee.clone())
        .collect();
    assert!(
        callee_names.iter().any(|c| is_anon_fn_name(c)),
        "IIFE call site should record synthetic anon callee, got: {:?}",
        callee_names
    );
}

/// Phase 15 chained-shape closure: a Java local of the form
/// `Session sess = sf.openSession();` registers `(fn_start, "sess")`
/// → `TypeKind::HibernateSession` in the per-file local-receiver-types
/// map, so `find_classifiable_inner_call` can rewrite the chained
/// inner `sess.createNativeQuery(...)` to
/// `HibernateSession.createNativeQuery` when the legacy literal-
/// receiver classify misses.
#[test]
fn java_hibernate_session_open_registers_local_receiver_type() {
    let src = br#"
class Foo {
    void bar(SessionFactory sf, String sql) {
        Session sess = sf.openSession();
        sess.createNativeQuery(sql).getResultList();
    }
}
"#;
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let _ = parse_to_file_cfg(src, "java", ts_lang);
    // The TLS map is cleared at the end of `build_cfg`, but the
    // public lookup helper consults it during construction.  Re-run
    // population manually for the assertion.
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_java::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src.as_slice(), None).unwrap();
    crate::cfg::populate_local_receiver_types(&tree, "java", src);
    // Walk to find the function body's start_byte.
    fn find_method_start(node: tree_sitter::Node<'_>) -> Option<usize> {
        if node.kind() == "method_declaration" {
            return Some(node.start_byte());
        }
        let mut c = node.walk();
        for child in node.children(&mut c) {
            if let Some(s) = find_method_start(child) {
                return Some(s);
            }
        }
        None
    }
    let fn_start = find_method_start(tree.root_node()).expect("method_declaration in fixture");
    let got = crate::cfg::lookup_local_receiver_type(fn_start, "sess");
    assert_eq!(
        got,
        Some(crate::ssa::type_facts::TypeKind::HibernateSession),
        "local `Session sess = sf.openSession()` should bind to HibernateSession"
    );
    // Cleanup so the TLS state doesn't leak into other tests.
    crate::cfg::LOCAL_RECEIVER_TYPES.with(|cell| cell.borrow_mut().clear());
}

/// Same Java per-file map: a local whose RHS is unrelated (no
/// `constructor_type` match) must NOT register.  Confirms the
/// recogniser is anchored on `constructor_type`'s callee classifier
/// rather than the declared receiver type, so a generic
/// `Session foo = computeFoo()` doesn't bleed an unrelated method
/// into the type-qualified pool.
#[test]
fn java_unrecognised_rhs_does_not_register_local_receiver_type() {
    let src = br#"
class Foo {
    void bar() {
        Session sess = computeSomethingUnrelated();
        sess.doSomething();
    }
}
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_java::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src.as_slice(), None).unwrap();
    crate::cfg::populate_local_receiver_types(&tree, "java", src);
    fn find_method_start(node: tree_sitter::Node<'_>) -> Option<usize> {
        if node.kind() == "method_declaration" {
            return Some(node.start_byte());
        }
        let mut c = node.walk();
        for child in node.children(&mut c) {
            if let Some(s) = find_method_start(child) {
                return Some(s);
            }
        }
        None
    }
    let fn_start = find_method_start(tree.root_node()).expect("method_declaration in fixture");
    let got = crate::cfg::lookup_local_receiver_type(fn_start, "sess");
    assert_eq!(
        got, None,
        "unrecognised RHS `computeSomethingUnrelated()` must not register a receiver-type"
    );
    crate::cfg::LOCAL_RECEIVER_TYPES.with(|cell| cell.borrow_mut().clear());
}

#[test]
fn rust_constant_helper_requires_an_active_unshadowed_binding() {
    let helper = r#"fn choose(v: &str) -> &str { if v.is_empty() { "blue" } else { "green" } }"#;
    for (source, marked) in [
        (
            format!("#[inline] {helper} fn caller(input: &str) {{ observe(choose(input)); }}"),
            true,
        ),
        (
            format!(
                "{helper} fn caller(input: &str) {{ let r#choose = |v| v; observe(choose(input)); }}"
            ),
            false,
        ),
        (
            format!(
                "use colors::*; fn caller(input: &str) {{ #[cfg(any())] /* reason */ #[inline] {helper} observe(choose(input)); }}"
            ),
            false,
        ),
    ] {
        let file = parse_to_file_cfg(source.as_bytes(), "rust", tree_sitter_rust::LANGUAGE.into());
        let input_excluded = file
            .bodies
            .iter()
            .flat_map(|b| b.graph.node_weights())
            .any(|n| n.call.constant_call_uses.iter().any(|name| name == "input"));
        assert_eq!(input_excluded, marked, "{source}");
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn flask_schema_fields_bind_only_loaded_keyword_formals() {
    let source = r#"
from flask import Blueprint
from flask_apispec import use_kwargs as parse
from marshmallow import fields as f
from webargs.flaskparser import use_kwargs as parse_query, use_args
from local_services import other_parser, local, config, wrap_service
bp = Blueprint("reports", __name__)

@bp.route("/one")
@parse({"title": f.Str(required=True), "fixed": f.Constant("daily"), "stamp": f.Str(dump_only=True)})
def report(title, fixed=None, stamp=None, service=None):
    return title

@bp.get("/two")
@parse_query({"name": f.String(), "NAME": f.String(dump_only=True)}, location="query")
def search(*, name=None, NAME=None):
    return name

@bp.route("/three")
@parse({"setting": f.Str()})
def positional(setting=None, /, **extra):
    return setting

@parse({"value": f.Str()})
@bp.route("/four")
def reversed_order(value=None):
    return value

@bp.route("/five")
@parse({"value": f.Str()})
@wrap_service
def wrapped(value=None):
    return value

@bp.route("/six")
@parse({"value": f.Str()}, apply=False)
def disabled(value=None):
    return value

@local.route("/seven")
@parse({"value": f.Str()})
def unrelated_router(value=None):
    return value

@bp.route("/eight")
@parse_query({"value": f.Str()}, req=config)
def alternate_request(value=None):
    return value

@bp.route("/expanded")
@use_args({"value": f.Str()}, as_kwargs=True)
def expanded(value=None):
    return value

@bp.route("/mapping")
@use_args({"value": f.Str()})
def mapping(value=None):
    return value

parse = other_parser
@bp.route("/nine")
@parse({"value": f.Str()})
def shadowed(value=None):
    return value
"#;
    let cfg = parse_to_file_cfg(
        source.as_bytes(),
        "python",
        tree_sitter_python::LANGUAGE.into(),
    );
    let bound = |name: &str| {
        let body = cfg
            .bodies
            .iter()
            .find(|body| body.meta.name.as_deref() == Some(name))
            .unwrap();
        body.meta
            .params
            .iter()
            .zip(&body.meta.param_route_capture)
            .filter_map(|(param, &flag)| flag.then_some(param.as_str()))
            .collect::<Vec<_>>()
    };
    assert_eq!(bound("report"), ["title"]);
    assert_eq!(bound("expanded"), ["value"]);
    assert_eq!(bound("search"), ["name"]);
    for name in [
        "positional",
        "reversed_order",
        "wrapped",
        "disabled",
        "unrelated_router",
        "alternate_request",
        "mapping",
        "shadowed",
    ] {
        assert!(bound(name).is_empty(), "{name}");
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn flask_schema_parser_and_formatter_overrides() {
    for (setup, decorator, body, bound, html) in [
        ("", "api", "name", true, false),
        ("", "api", "f'page {name}'", true, false),
        ("", "api", "'page ' + name", true, false),
        ("app.json.mimetype = 'text/html'", "api", "name", true, true),
        (
            "",
            "api",
            "name, 200, {'Content-Type': 'text/html'}",
            true,
            true,
        ),
        ("", "api", "redirect(name)", true, false),
        (
            "app.config.update(APISPEC_FORMAT_RESPONSE=None)",
            "api",
            "name",
            true,
            true,
        ),
        (
            "settings = app.config\nsettings['APISPEC_WEBARGS_PARSER'] = local",
            "api",
            "name",
            false,
            true,
        ),
        ("app.config.from_object(local)", "api", "name", false, true),
        (
            "app.config.update(APISPEC_WEBARGS_PARSER=local)",
            "query",
            "name",
            true,
            true,
        ),
        (
            "@engine.location_loader('query')\ndef load(req, schema): return {}",
            "query",
            "name",
            false,
            true,
        ),
        (
            "@engine.location_loader('cookies')\ndef load(req, schema): return {}",
            "query",
            "name",
            true,
            true,
        ),
        ("engine.parse = local", "query", "name", false, true),
        (
            "fields.Str._deserialize = local",
            "query",
            "name",
            false,
            true,
        ),
        ("local.parse = local", "query", "name", true, true),
    ] {
        let parser = if decorator == "api" {
            "api({'name': fields.Str()})"
        } else {
            "query({'name': fields.Str()}, location='query')"
        };
        let source = format!(
            "from flask import Flask, redirect\nfrom marshmallow import fields\nfrom flask_apispec import use_kwargs as api\nfrom webargs.flaskparser import use_kwargs as query, parser as engine\nfrom catalog import local\napp = Flask(__name__)\n{setup}\n@app.get('/report')\n@{parser}\ndef report(name=None):\n    return {body}\n"
        );
        let cfg = parse_to_file_cfg(
            source.as_bytes(),
            "python",
            tree_sitter_python::LANGUAGE.into(),
        );
        let handler = cfg
            .bodies
            .iter()
            .find(|b| b.meta.name.as_deref() == Some("report"))
            .unwrap();
        assert_eq!(handler.meta.param_route_capture, [bound], "{source}");
        assert_eq!(
            handler
                .graph
                .node_weights()
                .any(|node| node.call.callee.as_deref() == Some("__flask_html_body__")),
            html,
            "{source}"
        );
    }
}
