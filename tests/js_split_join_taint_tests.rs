mod common;

use common::test_config;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn split_join_reads_the_nested_receiver_in_javascript_and_typescript() {
    for (extension, request_type, response_type) in [
        ("js", "", ""),
        (
            "ts",
            ": import('express').Request",
            ": import('express').Response",
        ),
    ] {
        let source = format!(
            r#"const express = require('express');
const escapeHtml = require('escape-html');
const app = express();

app.get('/heading', (req{request_type}, res{response_type}) => {{
    const input = req.headers['x-heading'] || '';
    const heading = String(input).split(/[ \t]+/).join(' ');
    res.set('Content-Type', 'text/html');
    res.end('<h1>' + heading + '</h1>'); // html sink
}});

app.get('/safe-heading', (req{request_type}, res{response_type}) => {{
    const input = req.headers['x-heading'] || '';
    const heading = String(input).split(/[ \t]+/).join(' ');
    if (!/^(About|Help)$/.test(String(heading))) {{
        res.status(400).json({{ error: 'Unexpected heading' }});
        return;
    }}
    const allowedHeading = heading;
    res.set('Content-Type', 'text/html');
    res.end('<h1>' + allowedHeading + '</h1>');
}});

app.get('/escaped-heading', (req{request_type}, res{response_type}) => {{
    const input = req.headers['x-heading'] || '';
    const escaped = escapeHtml(input);
    const heading = String(escaped).split(/[ \t]+/).join(' ');
    res.set('Content-Type', 'text/html');
    res.end('<h1>' + heading + '</h1>');
}});
"#
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(format!("app.{extension}")), &source).unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies":{"express":"5.1.0","escape-html":"1.0.3"}}"#,
        )
        .unwrap();
        let mut config = test_config(AnalysisMode::Full);
        config.framework_ctx = Some(nyx_scanner::utils::detect_frameworks(dir.path()));
        let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
        let actual: std::collections::BTreeSet<_> = findings
            .iter()
            .filter(|diag| {
                diag.evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
            })
            .map(|diag| diag.line)
            .collect();
        let expected = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.ends_with("// html sink").then_some(line + 1))
            .collect();
        assert_eq!(actual, expected, "{extension} {findings:#?}");
    }
}
