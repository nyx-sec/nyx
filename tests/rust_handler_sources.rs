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
