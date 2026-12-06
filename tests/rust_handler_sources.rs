mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

#[test]
fn handler_signatures_classify_request_accessors() {
    let fixtures = [
        (
            "returned",
            "fn handle(r: &local::WebRequest) -> local::Reply",
            "r.param(\"note\")",
            true,
        ),
        (
            "argument",
            "fn handle(r: &local::WebRequest, reply: &mut local::WebResponse)",
            "r.param(\"note\")",
            true,
        ),
        (
            "trait_return",
            "fn handle(r: &local::WebRequest) -> impl local::Responder",
            "r.param(\"note\")",
            true,
        ),
        (
            "route",
            "#[actix_web::get(\"/notes\")]\nfn handle(r: &local::WebRequest)",
            "r.param(\"note\")",
            true,
        ),
        (
            "client_annotation",
            "#[reqwest_compat::get(\"/notes\")]\nfn fetch(r: &local::WebRequest)",
            "r.param(\"note\")",
            false,
        ),
        (
            "aliased_client_module",
            "use reqwest as client; use client::blocking::Request as ApiRequest;\nfn handle(r: &ApiRequest) -> local::Reply",
            "r.param(\"note\")",
            false,
        ),
        (
            "imported_route",
            "use actix_web::get as read_page;\n#[read_page(\"/notes\")]\nfn handle(r: &local::WebRequest)",
            "r.param(\"note\")",
            true,
        ),
        (
            "outbound",
            "use reqwest::Request as WebRequest;\nfn handle(r: &WebRequest) -> local::Reply",
            "r.param(\"note\")",
            false,
        ),
        (
            "client_response",
            "use reqwest::Response as Out;\nfn convert(r: &local::WebRequest) -> Out",
            "r.param(\"note\")",
            false,
        ),
        (
            "unrelated",
            "fn persist(r: &local::WebRequest) -> local::Entry",
            "r.param(\"note\")",
            false,
        ),
        (
            "builder",
            "fn handle(r: &local::RequestBuilder) -> local::Reply",
            "r.param(\"note\")",
            false,
        ),
        (
            "field",
            "fn handle(r: &local::WebRequest) -> local::Reply",
            "r.notes.clone()",
            false,
        ),
    ];
    let directory = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, signature, value, inbound) in fixtures {
        let file = format!("{name}.rs");
        let code =
            format!("{signature} {{ let path = {value}; std::fs::read(path); unimplemented!() }}");
        std::fs::write(directory.path().join(&file), code).unwrap();
        if inbound {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(directory.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn formatted_paths_require_a_fixed_directory_and_a_checked_string() {
    // The charset permits a parent component. Checking its lexical value
    // exercises the path interpretation without performing a filesystem read.
    assert_eq!(
        std::path::Path::new("/srv/notes/..")
            .components()
            .next_back(),
        Some(std::path::Component::ParentDir)
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("wire.rs"),
        r#"
        pub struct PageRequest;
        pub struct PageResponse;
        impl PageRequest {
            pub fn param(&self, name: &str) -> String { name.to_owned() }
        }
        pub struct TokenRequest;
        pub struct Token(String);
        impl Token {
            pub fn as_str(&self) -> &str { "/srv/guide" }
            pub fn contains(&self, _: impl ToString) -> bool { false }
        }
        impl std::fmt::Display for Token {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
        }
        impl TokenRequest {
            pub fn param(&self, _: &str) -> Token { unimplemented!() }
        }"#,
    )
    .unwrap();
    let code = r#"
        pub fn handle(r: &super::wire::PageRequest) -> super::wire::PageResponse {
            let location = r.param("shelf");
            let page = r.param("page");
            let shelves = ["/srv/guide", "/opt/notes"];
            if !shelves.contains(&location.as_str()) { return unimplemented!(); }
            if page.contains("..") || page.contains('/') || page.contains('\\') { return unimplemented!(); }
            let path = format!("{}/{}", location, page);
            std::fs::read_to_string(&path);
            unimplemented!()
        }"#;
    let directory_guard =
        r#"if !shelves.contains(&location.as_str()) { return unimplemented!(); }"#;
    let cases = [
        ("checked", code.to_owned(), false),
        (
            "wrong_leaf",
            code.replace("page.contains(\"..\")", "location.contains(\"..\")"),
            true,
        ),
        (
            "transformed_leaf",
            code.replace(
                "page.contains(\"..\")",
                "page.trim_matches('.').contains(\"..\")",
            ),
            true,
        ),
        (
            "custom_contains",
            format!("use support::DirectoryFilter;\n{code}"),
            true,
        ),
        (
            "conditional_return",
            code.replace(
                "return unimplemented!(); }",
                "if enabled() { return unimplemented!(); } }",
            ),
            true,
        ),
        (
            "dotted_leaf",
            r#"
            pub fn handle(r: &super::wire::PageRequest) -> super::wire::PageResponse {
                let page = r.param("page");
                let root = "/srv/notes";
                let valid = page.chars().all(|c| c.is_alphanumeric() || c == '.');
                if !valid || page.is_empty() { return unimplemented!(); }
                let path = format!("{}/{}", root, page);
                std::fs::read_to_string(path);
                unimplemented!()
            }"#
            .to_owned(),
            true,
        ),
        (
            "unknown_display",
            code.replace("PageRequest", "TokenRequest"),
            true,
        ),
        ("missing_guard", code.replace(directory_guard, ""), true),
        (
            "wrong_root",
            code.replace("location.as_str()", "page.as_str()"),
            true,
        ),
        (
            "rebound_root",
            code.replace(
                directory_guard,
                &format!("{directory_guard} let location = r.param(\"alternative\");"),
            ),
            true,
        ),
        (
            "conditional_guard",
            code.replace(
                directory_guard,
                &format!("if enabled() {{ {directory_guard} }}"),
            ),
            true,
        ),
        (
            "unchecked_leaf",
            code.replace(r#"page.contains("..") || "#, ""),
            true,
        ),
        (
            "traversing_root",
            code.replace("/srv/guide", "/srv/../guide"),
            true,
        ),
        (
            "directory_operation",
            code.replace(
                "let location = r.param(\"shelf\");",
                "let location = \"/srv/guide\";",
            )
            .replace("page.contains(\"..\") || ", "")
            .replace("std::fs::read_to_string", "std::fs::remove_dir_all"),
            true,
        ),
    ];
    let mut expected = BTreeSet::new();
    for (name, body, reports) in cases {
        let file = format!("{name}.rs");
        std::fs::write(dir.path().join(&file), body).unwrap();
        if reports {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn inline_modules_resolve_their_own_request_aliases() {
    let dir = tempfile::tempdir().unwrap();
    for (name, ty, local) in [
        ("service", "crate::protocol::PageRequest", "Envelope"),
        ("client", "reqwest::blocking::Request", "OutboundRequest"),
        ("shadow", "reqwest::blocking::Request", "Request"),
    ] {
        let code = format!(
            "use hyper::Request; mod {name} {{ use {ty} as {local}; fn process(r: &{local}) -> crate::Reply {{ std::fs::read(r.url().path()); unimplemented!() }} }}"
        );
        std::fs::write(dir.path().join(format!("{name}.rs")), code).unwrap();
    }
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .collect::<Vec<_>>();
    assert!(!findings.is_empty());
    assert!(findings.iter().all(|d| d.path.ends_with("service.rs")));
}

#[test]
fn returned_sql_text_uses_the_request_operand() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("wire.rs"),
        r#"
        pub struct Presets;
        impl Presets { fn get(&self, _: &str) -> Option<&String> { None } }
        pub struct NoteRequest { pub term: String, tags: std::collections::HashMap<String, String>, presets: Presets }
        impl NoteRequest {
            pub fn param(&self, _: &str) -> String { self.term.clone() }
            pub fn cookie(&self, key: &str) -> String { self.tags.get(key).cloned().unwrap_or_default() }
            pub fn body_string(&self) -> String { self.term.len().to_string() }
            pub fn uri(&self, key: &str) -> String { self.presets.get(key).cloned().unwrap_or_default() }
            pub fn header(&self, _: &str) -> String { "sample".to_owned() }
            pub fn Param(&self, _: &str) -> String { String::new() }
        }
        pub struct NoteReply(String);
        impl NoteReply {
            pub fn new(body: &str) -> Self { Self(body.len().to_string()) }
            pub fn from(_: &str) -> Self { Self(String::new()) }
            pub fn ok(body: &str) -> Self { Self(body.to_owned()) }
        }
    "#,
    )
    .unwrap();
    let signature = "fn render(req: &super::wire::NoteRequest) -> super::wire::NoteReply";
    let read = r#"let needle = req.param("q");"#;
    let text = r#"let preview = format!("select title from notes where tag = '{}'", needle);"#;
    let reply = "super::wire::NoteReply::ok(&preview)";
    let cases = [
        (
            "project_getter",
            format!("let needle = req.uri(\"tag\");\n{text}\n{reply}"),
        ),
        (
            "field_lookup",
            format!("let needle = req.cookie(\"tag\");\n{text}\n{reply}"),
        ),
        (
            "field_length",
            format!("let needle = req.body_string();\n{text}\n{reply}"),
        ),
        (
            "response_length",
            format!("{read}\n{text}\nsuper::wire::NoteReply::new(&preview)"),
        ),
        (
            "discarded",
            format!("{read}\n{text}\nsuper::wire::NoteReply::from(&preview)"),
        ),
        (
            "constant_accessor",
            format!("let needle: String = req.header(\"q\");\n{text}\n{reply}"),
        ),
        (
            "nested_alias",
            format!(
                "{read}\nlet preview = format!(\"INSERT INTO archive (num) VALUES ((SELECT 1 AS {{}}))\", needle);\n{reply}"
            ),
        ),
        (
            "capture",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE owner = ? AND tag = '{{needle}}';\");\n{reply}"
            ),
        ),
        (
            "inline",
            format!(
                "{read}\nreturn super::wire::NoteReply::ok(&format!(\"SELECT title FROM notes WHERE tag = '{{}}' /* selected */\", needle));"
            ),
        ),
        ("plain", format!("{read}\n{text}\n{reply}")),
        (
            "wrapped",
            format!(
                "{read}\n{text}\nsuper::wire::NoteReply::ok(&format!(\"Showing {{}}\", preview))"
            ),
        ),
        (
            "log",
            format!(
                "{read}\n{text}\nprintln!(\"{{}}\", preview); super::wire::NoteReply::ok(\"ok\")"
            ),
        ),
        (
            "executed",
            format!("{read}\n{text}\nsqlx::query(&preview); {reply}"),
        ),
        (
            "bound",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE tag = ? [bound {{}}]\", needle);\n{reply}"
            ),
        ),
        (
            "comment",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE id = 1 /* tag = {{}} */\", needle);\n{reply}"
            ),
        ),
        (
            "typed",
            format!("let needle = req.param(\"q\").parse::<u32>().unwrap();\n{text}\n{reply}"),
        ),
        (
            "allowed",
            format!(
                "{read}\nif ![\"one\", \"two\"].contains(&needle.as_str()) {{ return super::wire::NoteReply::ok(\"\"); }}\n{text}\n{reply}"
            ),
        ),
        (
            "case",
            format!("let needle: String = req.Param(\"q\");\n{text}\n{reply}"),
        ),
        ("fixed", format!("let needle = \"safe\";\n{text}\n{reply}")),
        (
            "argument",
            format!(
                "{read}\nlet preview = format!(\"SELECT title FROM notes WHERE tag = '{{}}'\", needle.len());\n{reply}"
            ),
        ),
        ("shadow", format!("{read}\n{text}\n{reply}")),
        ("unrelated", format!("{read}\n{text}\n{reply}")),
    ];
    for (name, body) in cases {
        let file = match name {
            "shadow" => format!(
                "macro_rules! format {{ ($($t:tt)*) => {{ String::new() }} }}\n{signature} {{\n{body}\n}}"
            ),
            "unrelated" => {
                format!("fn render(req: &Other) -> super::wire::NoteReply {{\n{body}\n}}")
            }
            _ => format!("{signature} {{\n{body}\n}}"),
        };
        std::fs::write(root.join(format!("{name}.rs")), file).unwrap();
    }
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let mut found = Vec::new();
    for d in &diagnostics {
        if d.id != "rs.sql.request_text" {
            continue;
        }
        let evidence = d.evidence.as_ref().unwrap();
        assert_eq!(d.line, 3);
        assert_eq!(evidence.source.as_ref().unwrap().line, 2);
        assert_eq!(evidence.sink.as_ref().unwrap().kind, "construction");
        assert_eq!(evidence.sink_caps, 0);
        #[cfg(feature = "dynamic")]
        assert!(nyx_scanner::dynamic::spec::HarnessSpec::from_finding_opts(d, true).is_err());
        found.push(
            std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap(),
        );
    }
    found.sort_unstable();
    assert_eq!(
        found,
        ["capture", "field_lookup", "inline", "plain", "wrapped"]
    );
    assert!(diagnostics.iter().any(|d| {
        d.path.ends_with("executed.rs")
            && d.id.starts_with("taint-unsanitised-flow")
            && d.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & nyx_scanner::labels::Cap::SQL_QUERY.bits() != 0)
    }));
}

#[test]
fn html_text_requires_a_request_value_in_the_returned_body() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("web.rs"),
        r#"
pub struct InboxRequest { value: String }
impl InboxRequest {
    pub fn param(&self, _: &str) -> String { self.value.clone() }
    pub fn header(&self, _: &str) -> String { String::new() }
}
pub struct PageResponse { pub status: u16, pub body: String }
impl PageResponse {
    pub fn ok(value: &str) -> Self { Self {status: 200,body: value.to_owned()} }
    pub fn empty(value: &str) -> Self { Self {status: 204,body: value.to_owned()} }
}
pub struct LabelResponse { pub body: &'static str, pub label: String }
impl LabelResponse {
    pub fn ok(value: &str) -> Self { Self {body: "ok",label: value.to_owned()} }
}
"#,
    )
    .unwrap();
    for (name, getter, template, ty, method) in [
        (
            "markup",
            "param",
            "<article><p>Hi {}</p></article>",
            "PageResponse",
            "ok",
        ),
        (
            "ordinary",
            "param",
            "Return value: {}",
            "PageResponse",
            "ok",
        ),
        ("literal", "header", "<div>{}</div>", "PageResponse", "ok"),
        (
            "metadata",
            "param",
            "<strong>{}</strong>",
            "LabelResponse",
            "ok",
        ),
        ("empty", "param", "<p>{}</p>", "PageResponse", "empty"),
        (
            "encoded",
            "param",
            "&lt;div&gt;{}&lt;/div&gt;",
            "PageResponse",
            "ok",
        ),
    ] {
        let code = format!(
            "fn render(req: &super::web::InboxRequest) -> super::web::{ty} {{\nlet value = req.{getter}(\"note\");\nlet page = format!(\"{template}\",value);\nsuper::web::{ty}::{method}(&page)\n}}"
        );
        std::fs::write(root.join(format!("{name}.rs")), code).unwrap();
    }
    let markup = std::fs::read_to_string(root.join("markup.rs")).unwrap();
    std::fs::write(
        root.join("data.rs"),
        markup
            .replace("super::web::PageResponse", "Draft")
            .replace("InboxRequest)", "InboxRequest, _response: &super::web::PageResponse)")
            + "\nstruct Draft { body: String }\nimpl Draft { fn ok(body: &str) -> Self { Self { body: body.to_owned() } } }",
    ).unwrap();
    std::fs::write(
        root.join("generic.rs"),
        markup.replace("super::web::PageResponse", "LocalReply")
            .replace("fn render(", "fn render<LocalReply: super::service::Create>(")
            + "\nstruct LocalReply { body: String }\nimpl LocalReply { fn ok(body: &str) -> Self { Self { body: body.to_owned() } } }",
    ).unwrap();
    std::fs::write(
        root.join("service.rs"),
        "pub trait Create { fn ok(body: &str) -> Self; }",
    )
    .unwrap();
    std::fs::write(
        root.join("extension.rs"),
        markup
            .replace("super::web::InboxRequest", "actix_web::HttpRequest")
            .replace("let value =", "let value: String =")
            + r#"
trait Param { fn param(&self, key: &str) -> String; }
impl Param for actix_web::HttpRequest { fn param(&self, _: &str) -> String { "local".to_owned() } }
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("text.rs"),
        markup.replace("super::web::PageResponse", "TextResponse")
            + "\npub struct TextResponse { pub body: String }\nimpl TextResponse { fn ok(body: &str) -> Self { Self { body: body.to_owned() } } }",
    ).unwrap();
    std::fs::write(
        root.join("adapter.rs"),
        r#"impl axum::response::IntoResponse for super::text::TextResponse {
    fn into_response(self) -> axum::response::Response {
        axum::response::IntoResponse::into_response(self.body)
    }
}"#,
    )
    .unwrap();
    std::fs::write(root.join("inherited.rs"), &markup).unwrap();
    std::fs::write(root.join("conditional.rs"), &markup).unwrap();
    let local_macro = r#"macro_rules! format { ($($t:tt)*) => { String::new() } }"#;
    std::fs::write(root.join("names.inc"), local_macro).unwrap();
    std::fs::write(root.join("macros.rs"), local_macro).unwrap();
    std::fs::write(
        root.join("included.rs"),
        format!("include!(\"names.inc\");\n{markup}"),
    )
    .unwrap();
    std::fs::write(
        root.join("lib.rs"),
        r#"mod web;
mod markup;
mod included;
#[cfg_attr(all(), macro_use)] mod macros;
mod conditional;
macro_rules! format { ($($t:tt)*) => { String::new() } }
mod inherited;"#,
    )
    .unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let actual: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.id == "rs.html.request_markup")
        .map(|d| {
            let evidence = d.evidence.as_ref().unwrap();
            (
                std::path::Path::new(&d.path)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap(),
                evidence.source.as_ref().unwrap().line,
                d.line,
            )
        })
        .collect();
    assert_eq!(actual, [("markup.rs", 2, 3)]);
}

#[test]
fn request_selected_refresh_requires_a_framework_html_response() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("web.rs"),
        r#"
pub struct InboxRequest { value: String }
impl InboxRequest {
    pub fn param(&self, _: &str) -> String { self.value.clone() }
    pub fn header(&self, _: &str) -> String { String::new() }
}
"#,
    )
    .unwrap();
    for (file, wrapper, template, getter) in [
        (
            "rocket",
            "rocket::response::content::RawHtml",
            "<META CONTENT='15; uRL={value}' HTTP-EQUIV=Refresh>",
            "param",
        ),
        (
            "axum",
            "axum::response::Html",
            "<meta http-equiv='refresh' content='0;url={value}'>",
            "param",
        ),
        (
            "fixed_origin",
            "axum::response::Html",
            "<meta http-equiv=refresh content='0; url=/list/{value}'>",
            "param",
        ),
        (
            "after_tag",
            "axum::response::Html",
            "<meta data-note=preview> http-equiv=refresh content='0;url={value}'>",
            "param",
        ),
        (
            "quoted",
            "axum::response::Html",
            "<meta hidden content=\"0.5; URL='{value}'\" http-equiv=refresh>",
            "param",
        ),
        (
            "different_equiv",
            "axum::response::Html",
            "<meta http-equiv=other content='0;url={value}'>",
            "param",
        ),
        (
            "comment",
            "axum::response::Html",
            "<!-- <meta http-equiv=refresh content='0;url={value}'> -->",
            "param",
        ),
        (
            "text",
            "super::mock::PlainResponse",
            "<meta http-equiv=refresh content='0;url={value}'>",
            "param",
        ),
        (
            "constant",
            "axum::response::Html",
            "<meta http-equiv=refresh content='0;url={value}'>",
            "header",
        ),
    ] {
        let code = format!(
            "fn page(req: &super::web::InboxRequest) -> {wrapper}<String> {{\nlet value = req.{getter}(\"return\");\n{wrapper}(format!(r#\"{template}\"#))\n}}"
        );
        std::fs::write(root.join(format!("{file}.rs")), code).unwrap();
    }
    let source = std::fs::read_to_string(root.join("axum.rs")).unwrap();
    for (name, imports, constructor, signature) in [
        (
            "alias",
            "use axum as framework; use framework::response::Html as Page;",
            "Page",
            "fn page",
        ),
        (
            "project",
            "use crate::mock as axum; use axum::response::Html as Page;",
            "Page",
            "fn page",
        ),
        (
            "generic",
            "use axum::response as View;",
            "View::Html",
            "fn page<View: super::mock::Render>",
        ),
        (
            "conditional",
            "#[cfg(all())] use crate::mock::response::Html as Page; #[cfg(any())] use axum::response::Html as Page;",
            "Page",
            "fn page",
        ),
        (
            "raw_alias",
            "use crate::mock as r#axum;",
            "axum::response::Html",
            "fn page",
        ),
        (
            "local_macro",
            "macro_rules! format { ($($x:tt)*) => { String::new() } }",
            "axum::response::Html",
            "fn page",
        ),
    ] {
        let code = source
            .replace("axum::response::Html(", &format!("{constructor}("))
            .replace("fn page", signature)
            .replace(
                "-> axum::response::Html<String>",
                "-> impl ::axum::response::IntoResponse",
            );
        std::fs::write(
            root.join(format!("{name}.rs")),
            format!("{imports}\n{code}"),
        )
        .unwrap();
    }
    std::fs::write(
        root.join("mock.rs"),
        r#"pub mod response { pub fn Html(value: String) -> String { value } }
pub struct PlainResponse<T>(pub T);
pub trait Render { fn Html(value: String) -> String; }"#,
    )
    .unwrap();
    for (name, expression) in [
        (
            "named",
            r#"format!("<meta http-equiv=refresh content='0;url={target}'>", target = value)"#,
        ),
        (
            "direct_return",
            r#"format!("<meta http-equiv=refresh content='1 {0}'>", value)"#,
        ),
        (
            "different_operand",
            r#"format!("<meta http-equiv=refresh content='0;url={target}'>", target = "fixed")"#,
        ),
        (
            "ignored_content",
            r#"format!("<meta http-equiv=refresh content='0;url=/here' content='0;url={value}'>")"#,
        ),
        (
            "quoted_fixed",
            r#"format!("<meta http-equiv=refresh content=\"0;url='/here' {value}\">")"#,
        ),
        (
            "not_returned",
            r#"format!("<meta http-equiv=refresh content='0;url={value}'>")"#,
        ),
    ] {
        let tail = if name == "not_returned" {
            "axum::response::Html(String::new())".to_owned()
        } else {
            "return axum::response::Html(body);".to_owned()
        };
        std::fs::write(root.join(format!("{name}.rs")), format!(
            "fn page(req: &super::web::InboxRequest) -> axum::response::Html<String> {{\nlet value = req.param(\"next\");\nlet body = {expression};\n{tail}\n}}"
        )).unwrap();
    }
    std::fs::write(root.join("inherited.rs"), &source).unwrap();
    std::fs::write(root.join("lib.rs"), "mod web; mod mock; macro_rules! format { ($($t:tt)*) => { String::new() } } mod inherited;").unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let diagnostics = nyx_scanner::scan_no_index(root, &config).unwrap();
    let mut hits: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.id == "rs.redirect.meta_refresh")
        .map(|d| {
            (
                std::path::Path::new(&d.path)
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap(),
                d.evidence.as_ref().unwrap().source.as_ref().unwrap().line,
                d.line,
            )
        })
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            ("alias.rs", 3, 4),
            ("axum.rs", 2, 3),
            ("direct_return.rs", 2, 3),
            ("named.rs", 2, 3),
            ("quoted.rs", 2, 3),
            ("rocket.rs", 2, 3)
        ]
    );
}

#[test]
fn filesystem_path_calls_use_the_visible_import_and_its_path() {
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, imports, body, report) in [
        (
            "qualified",
            "",
            "match std::fs::metadata(&path) { _ => () }",
            true,
        ),
        (
            "module",
            "use std::fs;",
            "fs::symlink_metadata(path);",
            true,
        ),
        (
            "module_alias",
            "use std::fs as disk;",
            "disk::read_dir(path);",
            true,
        ),
        (
            "direct_alias",
            "use std::fs::{read_link as target};",
            "target(path);",
            true,
        ),
        (
            "block",
            "",
            "{ use std::fs::create_dir; create_dir(path); }",
            true,
        ),
        (
            "absolute",
            "",
            "::std::fs::create_dir_all(&path).unwrap();",
            true,
        ),
        (
            "constant",
            "use std::fs;",
            "fs::metadata(\"/srv/catalog\"); record(path);",
            false,
        ),
        ("lookalike", "", "project::std::fs::read_dir(path);", false),
        ("unimported", "", "fs::metadata(path);", false),
        (
            "sibling_import",
            "mod a { use std::fs; }",
            "fs::metadata(path);",
            false,
        ),
        (
            "module_shadow",
            "use std::fs;",
            "{ use project::fs; fs::read_link(path); }",
            false,
        ),
        (
            "std_shadow",
            "mod std { pub mod fs {} }",
            "std::fs::metadata(path);",
            false,
        ),
        (
            "value_shadow",
            "use std::fs::metadata;",
            "let metadata = record; metadata(path);",
            false,
        ),
        (
            "sibling_argument",
            "",
            "record_pair(path, std::fs::metadata(\"catalog\"));",
            false,
        ),
        (
            "outer_argument",
            "",
            "record_pair(std::fs::metadata(\"catalog\"), path);",
            false,
        ),
        (
            "nested",
            "",
            "record_pair(1, std::fs::metadata(path));",
            true,
        ),
        (
            "chain",
            "",
            "let ok = std::fs::metadata(&path).is_ok();",
            true,
        ),
        (
            "raw_shadow",
            "use local as r#std;",
            "std::fs::metadata(path);",
            false,
        ),
        (
            "qualified_tokens",
            "",
            "std :: fs :: r#metadata(&path);",
            true,
        ),
        (
            "raw_import",
            "use std::fs::{self as r#disk};",
            "disk::read_dir(path);",
            true,
        ),
        (
            "conditional",
            "#[cfg(feature = \"disk\")] use std::fs;",
            "fs::metadata(path);",
            false,
        ),
        (
            "parameter",
            "use std::fs::metadata;",
            "fn local(metadata: fn(String), path: String) { metadata(path); } local(record, path);",
            false,
        ),
        (
            "sibling_block",
            "",
            "{ use std::fs; } { fs::metadata(path); }",
            false,
        ),
        ("glob", "use local::*;", "std::fs::read_link(path);", false),
        (
            "grouped_glob",
            "use std::fs::read_dir as inspect; mod local { pub fn inspect(_: String) {} }",
            "{ use local::{*}; inspect(path); }",
            false,
        ),
        (
            "nested_grouped_glob",
            "use local::{catalog::{*}};",
            "std::fs::metadata(path);",
            false,
        ),
        (
            "unrelated_module_glob",
            "mod other { use local::{*}; }",
            "std::fs::metadata(path);",
            true,
        ),
        (
            "chained_use",
            "use std::fs as storage; use storage::read_dir as inspect;",
            "inspect(path);",
            true,
        ),
        (
            "local_qualifier",
            "",
            "let std = 8; std::fs::metadata(path); record(std);",
            true,
        ),
        (
            "else_scope",
            "use std::fs::metadata as inspect;",
            "if let Some(inspect) = lookup() { record(inspect); } else { inspect(path); }",
            true,
        ),
        (
            "loop_input",
            "use std::fs::read_dir as inspect;",
            "for inspect in inspect(path).unwrap() { record(inspect); }",
            true,
        ),
        (
            "fixed_path_value",
            "",
            "std::fs::read_link({ record(path); \"catalog\" });",
            false,
        ),
        (
            "fixed_path_choice",
            "",
            "std::fs::read_dir(if path.is_empty() { \"red\" } else { \"blue\" });",
            false,
        ),
        (
            "path_value",
            "",
            "std::fs::read_link({ record(\"catalog\"); path });",
            true,
        ),
        (
            "local_path_result",
            "",
            "std::fs::read_dir({ let selected = path; selected });",
            true,
        ),
        (
            "borrowed_fixed_result",
            "",
            "std::fs::read_dir(&{ record(path); let selected = \"catalog\"; selected });",
            false,
        ),
        (
            "inline_read",
            "",
            "record(std::fs::metadata(r.param(\"catalog\")));",
            true,
        ),
        (
            "inline_lookalike",
            "",
            "record(std::fs::metadata(other.param(\"catalog\")));",
            false,
        ),
        (
            "unexecuted",
            "",
            "let thunk = || std::fs::read_dir(\"catalog\"); record(path);",
            false,
        ),
    ] {
        let file = format!("{name}.rs");
        let code = format!(
            "{imports}\nfn handle(r: &local::WebRequest) -> local::Reply {{ let path = r.param(\"entry\"); {body} unimplemented!() }}"
        );
        std::fs::write(dir.path().join(&file), code).unwrap();
        if report {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn inline_filesystem_path_keeps_the_accessor_and_filesystem_locations() {
    let dir = tempfile::tempdir().unwrap();
    let code = r#"fn browse(r: &local::WebRequest) -> local::Reply {
    record(std::fs::metadata(
        r.param("entry")
    ));
    unimplemented!()
}"#;
    std::fs::write(dir.path().join("browse.rs"), code).unwrap();
    let findings: Vec<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .collect();
    assert_eq!(findings.len(), 1);
    let evidence = findings[0].evidence.as_ref().unwrap();
    let source = evidence.source.as_ref().unwrap();
    let sink = evidence.sink.as_ref().unwrap();
    let step = evidence.flow_steps.last().unwrap();
    assert_eq!((source.line, source.col), (3, 9));
    assert_eq!((sink.line, sink.col), (2, 12));
    assert_eq!((step.line, step.col), (sink.line, sink.col));
    assert_eq!(step.callee.as_deref(), Some("std::fs::metadata"));
}

#[test]
fn filesystem_resolution_keeps_unrelated_request_flows_in_scope() {
    let dir = tempfile::tempdir().unwrap();
    let code = r#"use actix_web::web::{Data, *};
async fn browse(Query(params): Query<Catalog>, context: Data<Settings>) -> Reply {
    let next = fixed_location();
    let options = context.settings().catalog()?;
    let result = if params.kind {
        "index".to_owned()
    } else {
        let mut next = format!("{}{}", options.url, params.item);
        if params.kind { next = format!("{next}x"); }
        next
    };
    display(result);
    Redirect::to(next.to_string())
}"#;
    std::fs::write(dir.path().join("browse.rs"), code).unwrap();
    assert!(
        !scan_fixture_dir(dir.path(), AnalysisMode::Full)
            .iter()
            .any(|d| d.id.starts_with("taint-open-redirect"))
    );
}

#[test]
fn ordinary_credential_equality_requires_a_keyed_request_read_and_an_authentication_rejection() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("review.rs"), r#"
use std::collections::HashMap;
pub struct DeskRequest { pub headers: HashMap<String, String>, pub title: String }
impl DeskRequest {
    pub fn header(&self, name: &str) -> String { self.headers.get(name).cloned().unwrap_or_default() }
    pub fn display(&self, _: &str) -> String { self.title.clone() }
    pub fn pinned(&self, _: &str) -> String { self.headers.get("Display").cloned().unwrap_or_default() }
}
pub struct DeskResponse { pub status: u16, pub body: String }
impl DeskResponse {
    pub fn close(msg: &str) -> Self { Self { status: 401, body: msg.to_owned() } }
    pub fn done(msg: &str) -> Self { Self { status: 200, body: msg.to_owned() } }
    pub fn empty(msg: &str) -> Self { Self { status: 204, body: msg.to_owned() } }
}
"#).unwrap();
    for (name, getter, key, comparison, rejected) in [
        (
            "membership",
            "header",
            "Authorization",
            "value == stored",
            "close",
        ),
        (
            "other_order",
            "header",
            "X-API-Key",
            "stored == value",
            "close",
        ),
        (
            "language",
            "header",
            "Accept-Language",
            "value == stored",
            "close",
        ),
        (
            "display",
            "display",
            "Authorization",
            "value == stored",
            "close",
        ),
        (
            "fixed_field",
            "pinned",
            "Authorization",
            "value == stored",
            "close",
        ),
        (
            "public_pages",
            "header",
            "Authorization",
            "value == stored",
            "done",
        ),
        (
            "same_input",
            "header",
            "Authorization",
            "value == value",
            "close",
        ),
    ] {
        let source = format!(
            r#"
fn configured() -> String {{ "sample-key-for-unit-test".to_string() }}
pub fn answer(request: &super::review::DeskRequest) -> super::review::DeskResponse {{
    let value = request.{getter}("{key}");
    let stored = configured();
    if {comparison} {{ super::review::DeskResponse::done("ready") }}
    else {{ super::review::DeskResponse::{rejected}("closed") }}
}}
"#
        );
        if name == "membership" {
            let success = r#"super::review::DeskResponse::done("ready")"#;
            let wrapped = format!(
                "fn finish() -> super::review::DeskResponse {{ {success} }}\n{}",
                source.replace(success, "finish()")
            );
            for (case, text) in [
                ("wrapped_success", wrapped),
                ("no_content_success", source.replace(success, r#"super::review::DeskResponse::empty("")"#)),
                (
                    "wrapped_refusal",
                    format!("fn decline() -> super::review::DeskResponse {{ super::review::DeskResponse::close(\"deny\") }}\n{}",
                        source.replace(r#"super::review::DeskResponse::close("closed")"#, "decline()")),
                ),
                (
                    "return_in_success_argument",
                    source.replace(success, r#"super::review::DeskResponse::done({ return super::review::DeskResponse::close("denied"); })"#),
                ),
                (
                    "scheme_only",
                    source.replace("sample-key-for-unit-test", "Bearer"),
                ),
                (
                    "unreachable_comparison",
                    format!("fn stop() -> ! {{ loop {{}} }}\n{}", source.replace("let stored =", "let unused = stop(); let stored =")),
                ),
                (
                    "raw_receiver_shadow",
                    source.replace("let value =", "let r#request = &super::review::DeskRequest { headers: Default::default(), title: String::new() }; let value ="),
                ),
                (
                    "both_reject",
                    source.replace(success, r#"super::review::DeskResponse::close("other")"#),
                ),
                (
                    "terminated",
                    source.replace(
                        "let stored = configured();",
                        r#"let stored = { return super::review::DeskResponse::done("done"); };"#,
                    ),
                ),
                (
                    "missing_secret",
                    source.replace("sample-key-for-unit-test", ""),
                ),
                (
                    "other_read",
                    source.replace(
                        "let stored = configured();",
                        r#"let stored = request.header("Display");"#,
                    ),
                ),
                (
                    "different_type",
                    source.replace("value == stored", "value.len() == stored.len()"),
                ),
            ] {
                std::fs::write(dir.path().join(format!("{case}.rs")), text).unwrap();
            }
        }
        std::fs::write(dir.path().join(format!("{name}.rs")), source).unwrap();
    }
    let actual: BTreeSet<String> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id == "rs.authn.timing_unsafe_compare")
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_stem()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    if cfg!(feature = "dynamic") {
        assert!(actual.is_empty());
    } else {
        assert_eq!(
            actual,
            BTreeSet::from([
                "membership".into(),
                "other_order".into(),
                "no_content_success".into(),
                "wrapped_success".into(),
                "wrapped_refusal".into()
            ])
        );
    }
}

#[test]
fn constant_operand_cannot_select_a_denial_response() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("response.rs"),
        r#"
pub struct RequestInfo { pub viewer: String, pub owner: String }
pub struct DeskResponse { pub status: u16, pub body: String }
impl DeskResponse {
    pub fn show(body: &str) -> Self { Self { status: 200, body: body.to_string() } }
    pub fn close(body: &str) -> Self { Self { status: 403, body: body.to_string() } }
}
"#,
    )
    .unwrap();
    let accepted = r#"super::response::DeskResponse::show(&input.viewer)"#;
    let rejected = r#"super::response::DeskResponse::close("private")"#;
    let cases = [
        (
            "early",
            format!("if input.viewer == input.owner || true {{ return {accepted}; }} {rejected}"),
        ),
        (
            "deny_first",
            format!(
                "if false && (input.owner != input.viewer) {{ {rejected} }} else {{ {accepted} }}"
            ),
        ),
        (
            "explicit_tail",
            format!(
                "if true || input.owner == input.viewer {{ return {accepted}; }} return {rejected};"
            ),
        ),
        (
            "nested_values",
            format!(
                "{{ {{ if (input.owner == input.viewer) || true {{ {{ {accepted} }} }} else {{ {{ {rejected} }} }} }} }}"
            ),
        ),
        (
            "operand_return",
            format!(
                "if ({{ return {rejected}; input }}).owner == input.viewer || true {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
        (
            "skipped_operand",
            format!(
                "if true || ({{ return {rejected}; input }}).owner == input.viewer {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
        (
            "normal",
            format!("if input.owner == input.viewer {{ {accepted} }} else {{ {rejected} }}"),
        ),
        (
            "restrictive",
            format!(
                "if input.viewer == input.owner && false {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
        (
            "both_accepted",
            format!(
                "if true || input.owner == input.viewer {{ {accepted} }} else {{ {accepted} }}"
            ),
        ),
        (
            "discarded",
            format!("if input.owner == input.viewer || true {{ {accepted}; }} {rejected}"),
        ),
        (
            "prior_exit",
            format!(
                "return {rejected}; if true || input.owner == input.viewer {{ {accepted} }} else {{ {rejected} }}"
            ),
        ),
    ];
    for (name, body) in cases {
        let source = format!(
            "pub fn read(input: &super::response::RequestInfo) -> super::response::DeskResponse {{ {body} }}"
        );
        std::fs::write(dir.path().join(format!("{name}.rs")), source).unwrap();
    }
    let actual: BTreeSet<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|finding| finding.id == "rs.auth.unreachable_denial")
        .map(|finding| {
            std::path::Path::new(&finding.path)
                .file_stem()
                .unwrap()
                .to_owned()
        })
        .collect();
    let expected = if cfg!(feature = "dynamic") {
        BTreeSet::new()
    } else {
        BTreeSet::from([
            "early".into(),
            "deny_first".into(),
            "explicit_tail".into(),
            "nested_values".into(),
            "skipped_operand".into(),
        ])
    };
    assert_eq!(actual, expected);
}

#[test]
fn unreachable_denial_uses_the_declared_response_module_and_type() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname='records'\nversion='0.1.0'\nedition='2021'\n[[bin]]\nname='moved'\npath='dashboard.rs'\n",
    )
    .unwrap();
    let response = r#"pub struct RouteReply { status: u16, body: String }
impl RouteReply {
    pub fn yes(s: &str) -> Self { Self { status: 200, body: s.to_owned() } }
    pub fn no(s: &str) -> Self { Self { status: 401, body: s.to_owned() } }
}"#;
    let handler = r#"pub fn choose(a: u32, b: u32) -> RouteReply {
    if a == b || true { RouteReply::yes("here") } else { RouteReply::no("closed") }
}"#;
    let contract = "pub trait Make { fn yes(s: &str) -> Self; fn no(s: &str) -> Self; }";
    std::fs::create_dir(src.join("bin")).unwrap();
    let executable = format!("{response}\n{handler}\nfn main() {{}}");
    for file in ["src/bin/delivery.rs", "src/bin/moved.rs", "dashboard.rs"] {
        std::fs::write(dir.path().join(file), &executable).unwrap();
    }
    std::fs::write(
        src.join("lib.rs"),
        format!("{contract}\nmod active; mod ordinary; mod generic; #[cfg(any())] mod omitted; mod desk {{ mod model; mod nested; #[cfg(any())] mod inactive; }}"),
    )
    .unwrap();
    for (name, decision) in [
        ("active", handler.to_string()),
        ("ordinary", handler.replace("fn choose(", "fn choose<T>(")),
        (
            "generic",
            handler.replace("fn choose(", "fn choose<r#RouteReply: super::Make>("),
        ),
        ("omitted", handler.to_string()),
        ("unreferenced", handler.to_string()),
    ] {
        std::fs::write(
            src.join(format!("{name}.rs")),
            format!("{response}\n{decision}"),
        )
        .unwrap();
    }
    let desk = src.join("desk");
    std::fs::create_dir(&desk).unwrap();
    std::fs::write(desk.join("model.rs"), response).unwrap();
    for file in ["nested.rs", "inactive.rs"] {
        std::fs::write(
            desk.join(file),
            handler.replace("RouteReply", "super::model::RouteReply"),
        )
        .unwrap();
    }
    let paths: BTreeSet<_> = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id == "rs.auth.unreachable_denial")
        .map(|d| {
            std::path::PathBuf::from(d.path)
                .file_name()
                .unwrap()
                .to_owned()
        })
        .collect();
    let expected = if cfg!(feature = "dynamic") {
        BTreeSet::new()
    } else {
        BTreeSet::from([
            "active.rs".into(),
            "ordinary.rs".into(),
            "nested.rs".into(),
            "delivery.rs".into(),
            "dashboard.rs".into(),
        ])
    };
    assert_eq!(paths, expected);
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn direct_format_argument_requires_its_crate_and_string_getter() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    let manifest = "[package]\nname='catalog'\nversion='0.0.0'\nedition='2021'\n";
    let lib = "pub mod model; pub mod route;\n";
    let getter = r#"pub struct PageRequest { pub label: String }
pub struct PageResponse;
impl PageRequest { pub fn param(&self, _: &str) -> String { self.label.clone() } }"#;
    let route = r#"pub fn catalog(view: &super::model::PageRequest) -> super::model::PageResponse {
    let label = format!(
        "items/{}",
        view.param("key")
    );
    let _entry = std::fs::read_to_string(&label);
    super::model::PageResponse
}
"#;
    let scan = |root: &std::path::Path| {
        let mut found = Vec::new();
        for diag in scan_fixture_dir(root, AnalysisMode::Full) {
            if diag.path.ends_with("route.rs") && diag.id.starts_with("taint-unsanitised-flow") {
                let evidence = diag.evidence.unwrap();
                let source = evidence.source.unwrap();
                let sink = evidence.sink.unwrap();
                assert_eq!(source.path, diag.path);
                assert_eq!(sink.path, diag.path);
                found.push((source.line, source.col, sink.line, sink.col));
            }
        }
        found
    };
    std::fs::write(dir.path().join("Cargo.toml"), manifest).unwrap();
    std::fs::write(src.join("route.rs"), route).unwrap();
    std::fs::write(src.join("model.rs"), getter).unwrap();
    std::fs::write(src.join("lib.rs"), lib).unwrap();
    assert_eq!(scan(dir.path()), [(4, 9, 6, 18)]);
    assert!(scan(&src).is_empty());
    let replacement = r#"macro_rules! format { ($($ignored:tt)*) => { String::from("index") }; }"#;
    std::fs::write(src.join("lib.rs"), format!("{replacement}\n{lib}")).unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("lib.rs"), format!("mod macros;\n{lib}")).unwrap();
    std::fs::write(
        src.join("macros.rs"),
        format!("#![macro_use]\n{replacement}"),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("macros.rs"), "").unwrap();
    std::fs::write(src.join("lib.rs"), lib).unwrap();
    std::fs::write(
        src.join("model.rs"),
        getter.replace("self.label.clone()", r#""index".to_owned()"#),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("model.rs"), getter).unwrap();
    std::fs::write(
        src.join("route.rs"),
        route.replace(
            r#"view.param("key")"#,
            r#"{ let _observed = view.param("key"); "index" }"#,
        ),
    )
    .unwrap();
    assert!(scan(dir.path()).is_empty());
    std::fs::write(src.join("route.rs"), route).unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        format!("{manifest}[lib]\npath='src/other.rs'\n"),
    )
    .unwrap();
    std::fs::write(src.join("other.rs"), "").unwrap();
    assert!(scan(dir.path()).is_empty());
}
