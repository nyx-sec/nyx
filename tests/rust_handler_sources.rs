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
