mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn html_token_check_refines_only_a_proven_string_on_the_match_branch() {
    let source = r#"import { Controller, Get, Header, Headers } from '@nestjs/common';
import * as nunjucks from 'nunjucks';

@Controller()
class Page {
    @Get('/page')
    @Header('Content-Type', 'text/html')
    page(@Headers('x-sort') header: string) {
        const input = header || '';
        const trimValue = (value: string) => value.trim();
        const data = trimValue(input);
        SHADOW
        if (CHECK) { throw new Error('rejected'); }
        const processed = data;
        const page = nunjucks.renderString('<div>{{ sort | safe }}</div>', { sort: processed });
        return page; // html response
    }
}
"#;
    let cases = [
        (
            "finite token set",
            "!/^(asc|desc|name)$/.test(String(data))",
            false,
        ),
        (
            "wrong branch",
            "/^(asc|desc|name)$/.test(String(data))",
            true,
        ),
        (
            "multiline flag",
            "!/^(asc|desc|name)$/m.test(String(data))",
            true,
        ),
        (
            "nonliteral alternative",
            "!/^(asc|desc|.*)$/.test(String(data))",
            true,
        ),
        (
            "shadowed converter",
            "!/^(asc|desc|name)$/.test(String(data))",
            true,
        ),
        (
            "unknown transform",
            "!/^(asc|desc|name)$/.test(String(data))",
            true,
        ),
    ];
    for (case, check, should_report) in cases {
        let dir = tempfile::tempdir().unwrap();
        let binding = if case == "shadowed converter" {
            "const String = (_: string) => 'asc';"
        } else {
            ""
        };
        let mut fixture = source.replace("SHADOW", binding).replace("CHECK", check);
        if case == "unknown transform" {
            fixture = fixture.replace("trimValue(input)", "unknownTransform(input)");
        }
        std::fs::write(dir.path().join("pages.ts"), &fixture).unwrap();
        let line = fixture
            .lines()
            .position(|line| line.ends_with("// html response"))
            .unwrap()
            + 1;
        let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
        let reported = findings.iter().any(|diag| {
            diag.line == line
                && diag
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        });
        assert_eq!(reported, should_report, "{case}: {findings:#?}");
    }
}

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
fn nest_stream_checks_only_the_body_of_a_managed_html_response() {
    let source = r#"import { Controller, Get, Head, Header, Query, Res, StreamableFile as Reply } from '@nestjs/common';
import { Buffer } from 'node:buffer';
import { StreamableFile as OtherReply } from './unrelated';
import escapeHtml from 'escape-html';

@Controller()
class Page {
    @Get('/html')
    page(@Query('message') message: string) {
        return new Reply(Buffer.from('<p>' + message + '</p>', 'utf8'), { type: 'text/html; charset=utf-8' }); // html sink
    }

    @Get('/type-override')
    @Header('Content-Type', 'text/plain')
    typeOverride(@Query('message') message: string) {
        return new Reply(Buffer.from(message), { type: 'text/html' });
    }

    @Get('/dynamic-header')
    @Header('Content-Type', configuredType())
    dynamicType(@Query('message') message: string) {
        return new Reply(Buffer.from(message), { type: 'text/html' });
    }

    @Get('/html-override')
    @Header('content-type', 'text/html')
    htmlOverride(@Query('message') message: string, @Res({ passthrough: true }) response: unknown) {
        return new Reply(Buffer.from(message), { type: 'text/plain' }); // html sink
    }

    @Get('/header-only')
    @Header('content-type', 'text/html')
    headerOnly(@Query('message') message: string) {
        return new Reply(Buffer.from(message)); // html sink
    }

    @Get('/runtime-override')
    runtimeOverride(@Query('message') message: string, @Res({ passthrough: true }) response: any) {
        response.setHeader('Content-Type', 'text/plain');
        return new Reply(Buffer.from(message), { type: 'text/html' });
    }

    @Get('/attachment')
    attachment(@Query('message') message: string) {
        return new Reply(Buffer.from(message), { type: 'text/html', disposition: 'attachment' });
    }

    @Get('/default')
    defaultType(@Query('message') message: string) {
        return new Reply(Buffer.from(message));
    }

    @Get('/encoded')
    encoded(@Query('message') message: string) {
        const safe = escapeHtml(message);
        return new Reply(Buffer.from('<p>' + safe + '</p>'), { type: 'text/html' });
    }

    @Get('/metadata')
    metadata(@Query('type') type: string) {
        return new Reply(Buffer.from('fixed'), { type: 'text/html', length: type.length });
    }

    @Get('/manual')
    manual(@Query('message') message: string, @Res() response: unknown) {
        return new Reply(Buffer.from(message), { type: 'text/html' });
    }

    @Head('/head')
    head(@Query('message') message: string) {
        return new Reply(Buffer.from(message), { type: 'text/html' });
    }

    @Get('/unrelated')
    unrelated(@Query('message') message: string) {
        return new OtherReply(Buffer.from(message), { type: 'text/html' });
    }
}
"#;
    assert_nest_sink_lines(source, Cap::HTML_ESCAPE, "// html sink");
}

#[test]
fn nest_stream_requires_the_imported_constructor_and_node_buffer() {
    let source = r#"import { Controller, Get, Query, StreamableFile } from '@nestjs/common';

@Controller()
class Page {
    @Get()
    page(@Query('message') message: string) {
        SHADOW
        return new StreamableFile(Buffer.from(message), { type: 'text/html' }); MARKER
    }
}
"#;
    for (shadow, marker) in [
        ("", "// html sink"),
        (
            "class StreamableFile { constructor(...args: any[]) {} }",
            "",
        ),
        (
            "const Buffer = { from(_value: string) { return 'fixed'; } };",
            "",
        ),
    ] {
        let fixture = source.replace("SHADOW", shadow).replace("MARKER", marker);
        assert_nest_sink_lines(&fixture, Cap::HTML_ESCAPE, "// html sink");
    }
}

#[test]
fn nest_file_paths_track_request_decorators_and_keep_containment_guards() {
    let source = r#"import { Body, Controller, Get, Headers, Param, Query as FromQuery } from '@nestjs/common';
import { Query as OtherQuery } from './unrelated';
import * as fs from 'node:fs';
import * as path from 'node:path';

@Controller()
class Files {
    @Get('/query')
    fromQuery(@FromQuery('name') value: string) {
        return fs.readFileSync(path.resolve('/data', value), 'utf8'); // file sink
    }

    @Get('/body')
    fromBody(@Body() data: { name: string }) {
        const file = path.resolve('/data', data.name);
        return fs.readFileSync(file, 'utf8'); // file sink
    }

    @Get('/header')
    fromHeader(@Headers('x-name') value: string) {
        const file = path.resolve('/data', value);
        return fs.readFileSync(file, 'utf8'); // file sink
    }

    @Get('/param/:name')
    fromParam(@Param('name') value: string) {
        const file = path.resolve('/data', value);
        return fs.readFileSync(file, 'utf8'); // file sink
    }

    @Get('/checked/:name')
    checked(@Param('name') value: string) {
        const file = path.resolve('/data', value);
        if (!file.startsWith('/data/')) throw new Error('invalid path');
        return fs.readFileSync(file, 'utf8');
    }

    @Get('/custom')
    custom(@OtherQuery('name') value: string) {
        const file = path.resolve('/data', value);
        return fs.readFileSync(file, 'utf8');
    }

    @Get('/pipe')
    piped(@FromQuery('name', FixedPathPipe) value: string) {
        return fs.readFileSync(value, 'utf8');
    }
}
"#;
    assert_nest_sink_lines(source, Cap::FILE_IO, "// file sink");
}

fn assert_nest_sink_lines(source: &str, caps: Cap, marker: &str) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("pages.ts"), source).unwrap();
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    let actual: std::collections::BTreeSet<_> = findings
        .iter()
        .filter(|diag| {
            diag.evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & caps.bits() != 0)
        })
        .map(|diag| diag.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(line, text)| text.ends_with(marker).then_some(line + 1))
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

#[test]
fn express_end_applies_inline_escaping_to_the_wrapped_operand_only() {
    let source = r#"const app = require('express')();
const escapeHtml = require('escape-html');

app.get('/escaped', (req, res) => {
    const content = req.query.message;
    res.set('Content-Type', 'text/html');
    res.end('<p>' + escapeHtml(content) + '</p>');
});

app.get('/mixed', (req, res) => {
    const content = req.query.message;
    res.set('Content-Type', 'text/html');
    res.end('<p>' + escapeHtml(content) + content + '</p>'); // html sink
});
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.js"), source).unwrap();
    std::fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies":{"express":"4.21.2","escape-html":"1.0.3"}}"#,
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

#[test]
fn html_encoder_proves_strings_from_split_helpers_and_nest_request_data() {
    let express = r#"import express from 'express';
const app = express();
app.get('/split', (req, res) => {
    const [word] = String(req.query.label).split(',');
    const clean = ENCODE(word);
    res.send(clean);
});
app.get('/unknown', (req, res) => {
    const word: string = req.body.label;
    const value = ENCODE(word);
    res.send(value); // html sink
});
"#;
    let nest = r#"import { Body, Controller, Get, Header, Headers, Query, UsePipes, ValidationPipe } from '@nestjs/common';
import { IsString } from 'class-validator';
class Caption {
    @IsString()
    text!: string;
}
@Controller()
class Page {
    @Get('/header')
    @Header('Content-Type', 'text/html')
    heading(@Headers('x-page-title') header: string) {
        const input = header || '';
        const trimValue = (value: string) => value.trim();
        const title = trimValue(input);
        const clean = ENCODE(title);
        return '<h1>' + clean + '</h1>';
    }
    @Get('/query')
    @Header('Content-Type', 'text/html')
    query(@Query('label') label: string) {
        const input = label || '';
        const deferTrim = (value: string) => () => value.trim();
        const getText = deferTrim(input);
        const title = getText();
        const clean = ENCODE(title);
        return '<h1>' + clean + '</h1>';
    }
    @Get('/caption')
    @UsePipes(new ValidationPipe())
    @Header('Content-Type', 'text/html')
    caption(@Body() input: Caption) {
        const value = input.text;
        const title = value && value.length ? value : 'Untitled';
        const clean = ENCODE(title);
        return '<h1>' + clean + '</h1>'; // requires metadata
    }
    @Get('/without-validation')
    @Header('Content-Type', 'text/html')
    withoutValidation(@Body() input: Caption) {
        const title = input.text;
        const result = ENCODE(title);
        return '<h1>' + result + '</h1>'; // html sink
    }
}
"#;
    let dir = tempfile::tempdir().unwrap();
    let tsconfig = dir.path().join("tsconfig.json");
    std::fs::write(
        &tsconfig,
        r#"{"compilerOptions":{"experimentalDecorators":true,"emitDecoratorMetadata":true}}"#,
    )
    .unwrap();
    for (filename, template) in [("split.ts", express), ("controller.ts", nest)] {
        let mut source = template.to_string();
        for name in ["word", "title"] {
            let encode = format!(
                "{name}.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;')"
            );
            source = source.replace(&format!("ENCODE({name})"), &encode);
        }
        std::fs::write(dir.path().join(filename), &source).unwrap();
        let expected: std::collections::BTreeSet<_> = source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.ends_with("// html sink").then_some(line + 1))
            .collect();
        let scan = || {
            let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
            let actual: std::collections::BTreeSet<_> = findings
                .iter()
                .filter(|diag| {
                    diag.path.ends_with(filename)
                        && diag
                            .evidence
                            .as_ref()
                            .is_some_and(|e| e.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
                })
                .map(|diag| diag.line)
                .collect();
            actual
        };
        assert_eq!(expected, scan(), "{filename}");
        if filename == "controller.ts" {
            std::fs::write(&tsconfig, r#"{"compilerOptions":{"experimentalDecorators":true,"emitDecoratorMetadata":false}}"#).unwrap();
            let metadata_only = source
                .lines()
                .position(|line| line.ends_with("// requires metadata"))
                .unwrap()
                + 1;
            let mut expected = expected;
            expected.insert(metadata_only);
            assert_eq!(
                expected,
                scan(),
                "explicitly disabled metadata must preserve the finding"
            );
        }
    }
}
