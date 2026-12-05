mod common;

use common::test_config;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

const ENCODE: &str = r#"const encoded = data.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');"#;
const HTML_ENCODED: &str = "res.send('<div>' + encoded + '</div>');";
const HTML_RAW: &str = "res.send('<div>' + data + '</div>');";
const DIRECT_TRIM: &str =
    "const normalize = value => String(value).trim(); const data = normalize(input);";
const CAPTURED_TRIM: &str = "const capture = value => () => String(value).trim(); const read = capture(input); const data = read();";

fn assert_findings(
    case: &str,
    extension: &str,
    globals: &str,
    statements: &str,
    sink: &str,
    expect_html: bool,
    expect_redirect: bool,
) {
    let source = format!(
        r#"const express = require('express');
{globals}
const app = express();
app.get('/value', (req, res) => {{
    const input = req.query.value;
    {statements}
    {sink} // sink
}});
"#
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(format!("app.{extension}")), &source).unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"express":"5.1.0"}}"#,
    )
    .unwrap();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    config.framework_ctx = Some(nyx_scanner::utils::detect_frameworks(dir.path()));
    let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
    let sink_line = source
        .lines()
        .position(|line| line.ends_with("// sink"))
        .unwrap()
        + 1;
    let html = findings.iter().any(|diag| {
        diag.line == sink_line
            && diag
                .evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
    });
    let redirect = findings
        .iter()
        .any(|diag| diag.line == sink_line && diag.id.starts_with("taint-open-redirect"));
    assert_eq!(
        (html, redirect),
        (expect_html, expect_redirect),
        "{case} ({extension}): {findings:#?}"
    );
}

#[test]
fn trim_helpers_prove_string_type_and_preserve_taint() {
    for (case, helper) in [("direct", DIRECT_TRIM), ("captured", CAPTURED_TRIM)] {
        let encoded = format!("{helper}\n    {ENCODE}");
        assert_findings(case, "js", "", &encoded, HTML_ENCODED, false, false);
        assert_findings(case, "js", "", helper, HTML_RAW, true, false);
        assert_findings(
            case,
            "js",
            "",
            &encoded,
            "res.redirect(encoded);",
            false,
            true,
        );
    }

    for (case, check, expect_html) in [
        ("matched token", "!/^(asc|desc)$/.test(String(data))", false),
        ("rejected token", "/^(asc|desc)$/.test(String(data))", true),
    ] {
        let statements = format!("{DIRECT_TRIM}\n    if ({check}) return;");
        assert_findings(case, "js", "", &statements, HTML_RAW, expect_html, false);
    }
}

#[test]
fn trim_helpers_require_the_intrinsic_and_exact_formal() {
    for (case, globals, helper) in [
        (
            "shadowed conversion",
            "const String = unknownTransform;",
            DIRECT_TRIM,
        ),
        (
            "shadowed captured conversion",
            "const String = unknownTransform;",
            CAPTURED_TRIM,
        ),
        (
            "unrelated transform",
            "",
            "const normalize = value => unknownTransform(value).trim(); const data = normalize(input);",
        ),
        (
            "extra conversion argument",
            "",
            "const normalize = value => String(value, 'extra').trim(); const data = normalize(input);",
        ),
    ] {
        let encoded = format!("{helper}\n    {ENCODE}");
        assert_findings(case, "js", globals, &encoded, HTML_ENCODED, true, false);
    }
}

#[test]
fn exact_split_copy_proves_join_type_and_preserves_taint() {
    for (extension, annotation) in [("js", ""), ("ts", ": string[]")] {
        let joined = format!(
            "const parts{annotation} = [];\n    \
             for (const item of String(input).split(',')) {{ parts.push(item); }}\n    \
             const data = parts.join(',');"
        );
        let encoded = format!("{joined}\n    {ENCODE}");
        assert_findings(
            "encoded join",
            extension,
            "",
            &encoded,
            HTML_ENCODED,
            false,
            false,
        );
        assert_findings("raw join", extension, "", &joined, HTML_RAW, true, false);
    }
}

#[test]
fn split_copy_requires_exclusive_array_uses_and_an_exact_loop() {
    for (case, globals, split, push, after_loop) in [
        (
            "escaped array",
            "",
            "String(input).split(',')",
            "parts.push(item)",
            "inspect(parts);",
        ),
        (
            "overwritten join",
            "",
            "String(input).split(',')",
            "parts.push(item)",
            "parts.join = makeJoin(input);",
        ),
        (
            "prototype write",
            "Array.prototype.join = unknownTransform;",
            "String(input).split(',')",
            "parts.push(item)",
            "",
        ),
        (
            "unrelated binding",
            "",
            "String(input).split(',')",
            "parts.push(input)",
            "",
        ),
        (
            "unknown separator",
            "",
            "String(input).split(req.query.separator)",
            "parts.push(item)",
            "",
        ),
    ] {
        let encoded = format!(
            "const parts = [];\n    \
             for (const item of {split}) {{ {push}; }}\n    \
             {after_loop}\n    \
             const data = parts.join(',');\n    {ENCODE}"
        );
        assert_findings(case, "js", globals, &encoded, HTML_ENCODED, true, false);
    }
}
