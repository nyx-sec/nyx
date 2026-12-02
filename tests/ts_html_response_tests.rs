mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn nest_marks_html_decorator_returns_and_keeps_safe_responses_clean() {
    let source = r#"import { Controller, Get, Head, Header as ResponseHeader, Query, Res } from '@nestjs/common';
import escapeHtml from 'escape-html';

@Controller()
export class PageController {
    @Get('/page')
    @ResponseHeader('Content-Type', 'text/html; charset=utf-8')
    page(@Query('message') message: string) {
        return '<p>' + message + '</p>'; // html sink
    }

    @Get('/escaped')
    @ResponseHeader('content-type', 'text/html')
    escaped(@Query('message') message: string) {
        const safe = escapeHtml(message);
        return '<p>' + safe + '</p>';
    }

    @Get('/text')
    @ResponseHeader('content-type', 'text/plain')
    text(@Query('message') message: string) {
        return message;
    }

    @Head('/head')
    @ResponseHeader('content-type', 'text/html')
    head(@Query('message') message: string) {
        return message;
    }

    @Get('/passthrough')
    @ResponseHeader('content-type', 'text/html')
    passthrough(@Query('message') message: string, @Res({ passthrough: true }) response: unknown) {
        return { message }; // html sink
    }

    @Get('/manual')
    @ResponseHeader('content-type', 'text/html')
    manual(@Query('message') message: string, @Res() response: unknown) {
        return message;
    }

    @Get('/helper')
    @ResponseHeader('content-type', 'text/html')
    usesHelper(@Query('message') message: string) {
        function helper() { return message; }
        return 'fixed';
    }
}

class Unrelated {
    @Get('/other')
    @ResponseHeader('content-type', 'text/html')
    other(@Query('message') message: string) {
        return message;
    }
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("pages.ts"), source).unwrap();
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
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
    assert_eq!(actual, expected, "{findings:#?}");
}

#[test]
fn html_escape_chain_needs_complete_global_encoding_on_a_known_string() {
    let source = r#"import express from 'express';
const app = express();
app.get('/ok', (req, res) => {
    const data = `${req.query.label}`;
    const encoded = data.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    res.send('<p>' + encoded + '</p>');
});
app.get('/partial', (req, res) => {
    const data = `${req.query.label}`;
    const encoded = data.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    res.send('<p>' + encoded + '</p>'); // html sink
});
app.get('/first-only', (req, res) => {
    const data = `${req.query.label}`;
    const encoded = data.replace(/&/g, '&amp;').replace(/</, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    res.send('<p>' + encoded + '</p>'); // html sink
});
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("encode.ts"), source).unwrap();
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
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
    assert_eq!(actual, expected, "{findings:#?}");
}

#[test]
fn express_end_requires_an_html_response_and_only_checks_the_body() {
    let source = r#"import express from 'express';
const app = express();
app.get('/html', (req, res) => {
    const content = req.query.message;
    res.set('Content-Type', 'text/html; charset=utf-8');
    res.end('<p>' + content + '</p>'); // html sink
});
app.get('/plain', (req, res) => {
    const content = req.query.message;
    res.set('Content-Type', 'text/plain');
    res.end('<p>' + content + '</p>');
});
app.get('/override', (req, res) => {
    const content = req.query.message;
    res.set('Content-Type', 'text/html');
    res.setHeader('Content-Type', 'text/plain');
    res.end('<p>' + content + '</p>');
});
app.get('/encoding', (req, res) => {
    const encoding = req.query.encoding;
    res.type('html');
    res.end('<p>Fixed</p>', encoding);
});
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.ts"), source).unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"express":"5.1.0"}}"#,
    )
    .unwrap();
    let mut config = common::test_config(AnalysisMode::Full);
    config.framework_ctx = Some(nyx_scanner::utils::detect_frameworks(dir.path()));
    let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
    let actual: Vec<_> = findings
        .iter()
        .filter(|diag| {
            diag.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .map(|diag| diag.line)
        .collect();
    let expected = source
        .lines()
        .position(|line| line.ends_with("// html sink"))
        .unwrap()
        + 1;
    assert_eq!(actual, [expected], "{findings:#?}");
}
