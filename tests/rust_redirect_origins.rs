mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

#[test]
fn only_the_passing_value_of_a_complete_origin_check_is_narrowed() {
    let cases = [
        (
            "allow",
            "if link.starts_with(\"https://portal.example/\") { Redirect::to(&link); }",
            false,
        ),
        (
            "reject",
            "if !link.starts_with(\"https://portal.example:443/\") { return; } Redirect::to(&link);",
            false,
        ),
        (
            "nonmatching",
            "if link.starts_with(\"https://portal.example/\") { return; } Redirect::to(&link);",
            true,
        ),
        (
            "else_passes",
            "if !link.starts_with(\"https://portal.example/\") { observe(); } else { Redirect::temporary(&link); }",
            false,
        ),
        (
            "returned_destination",
            "if link.starts_with(\"http://portal.example/\") { return Redirect::permanent(&link); }",
            false,
        ),
        (
            "slice",
            "if link.starts_with(\"https://portal.example/\") { Redirect::to(&link[23..]); }",
            true,
        ),
        (
            "transformed",
            "if !link.starts_with(\"https://portal.example/\") { return; } let dest = link.strip_prefix(\"https://portal.example/\").unwrap(); Redirect::to(dest);",
            true,
        ),
        (
            "nested_shadow",
            "let dest; { let link: String = r.param(\"two\"); dest = link; } if link.starts_with(\"https://portal.example/\") { Redirect::to(&dest); }",
            true,
        ),
        (
            "raw_shadow",
            "if link.starts_with(\"https://portal.example/\") { let r#link: String = r.param(\"two\"); Redirect::to(&link); }",
            true,
        ),
        (
            "extension",
            "trait Test { fn starts_with(&self, _: &str) -> bool; } impl Test for String { fn starts_with(&self, _: &str) -> bool { true } } if link.starts_with(\"https://portal.example/\") { Redirect::to(&link); }",
            true,
        ),
        (
            "included_extension",
            "if link.starts_with(\"https://portal.example/\") { Redirect::to(&link); } include!(\"extension.inc\");",
            true,
        ),
        (
            "conditional_return",
            "if !link.starts_with(\"https://portal.example/\") { #[cfg(debug_assertions)] return; } Redirect::to(&link);",
            true,
        ),
        (
            "branch_join",
            "if link.starts_with(\"https://portal.example/\") { observe(); } Redirect::to(&link);",
            true,
        ),
        (
            "scheme",
            "if link.starts_with(\"https://\") { Redirect::to(&link); }",
            true,
        ),
        (
            "undelimited",
            "if link.starts_with(\"https://portal.example\") { Redirect::to(&link); }",
            true,
        ),
        (
            "other",
            "if link.starts_with(\"https://portal.example/\") { let different: String = r.param(\"return\"); Redirect::to(&different); }",
            true,
        ),
        (
            "sibling_cap",
            "if link.starts_with(\"https://portal.example/\") { std::fs::read(&link); }",
            true,
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("extension.inc"),
        "trait Test { fn starts_with(&self, _: &str) -> bool; } impl Test for String { fn starts_with(&self, _: &str) -> bool { true } }",
    ).unwrap();
    let mut expected = BTreeSet::new();
    for (name, guard, detected) in cases {
        let file = format!("{name}.rs");
        let code = format!(
            "fn view(r: &local::WebRequest, reply: &mut local::WebResponse) {{\nlet link: String = r.param(\"next\");\n{guard}\n}}"
        );
        std::fs::write(dir.path().join(&file), code).unwrap();
        if detected {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-"))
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
