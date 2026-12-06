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
fn nest_fallback_uses_only_values_emitted_in_the_html_body() {
    let source = r#"import { Controller, Get, Header, HttpCode, Query, Req, Res, StreamableFile, UseInterceptors } from '@nestjs/common';
import { Buffer } from 'node:buffer';
class Fixed { intercept() { return 'constant'; } }
@Controller() class Page {
    @Get() @Header('Content-Type','text/html') explicit(@Query('q') text: string) { return text || 'none'; } // html sink
    @Get() @Header('Content-Type','text/html') @HttpCode(204) noBody(@Query('q') text: string) { return `Page ${text || 'none'}`; }
    @Get() @Header('Content-Type','text/html') @Header('Content-Disposition','attachment') download(@Query('q') text: string) { return `Page ${text || 'none'}`; }
    @Get() @Header('Content-Type','text/html') @UseInterceptors(Fixed) wrapped(@Query('q') text: string) { return `Page ${text || 'none'}`; }
    @Get() @HttpCode(304) noStream(@Query('q') text: string) { return new StreamableFile(Buffer.from(text ?? 'none'), {type:'text/html'}); }
    @Get() @Header('Content-Type','text/html') managed(@Query('q') text: string, @Res({passthrough:true}) response: any) { return `${response.type('text/plain') && ''}${text || 'none'}`; }
    @Get() @Header('Content-Type','text/html') changed(@Query('q') text: string, @Req() request: any) { return `${request.res.type('text/plain') && ''}${text || 'none'}`; }
    @Get() @Header('Content-Type','text/html') overwritten(@Query('q') text: string) { return { value: text ?? 'none', ['value']: 'ok' }; }
    @Get() @Header('Content-Type','text/html') retained(@Query('q') text: string) { return { ['value']: 'ok', value: text ?? 'none' }; } // html sink
    @Get() @Header('Content-Type','text/html') coerced(@Query('q') text: string) { return `Page ${{value: text ?? 'none'}}`; }
    @Get() @Header('Content-Type','text/html') serialized(@Query('q') text: string) { return { value: text || 'none', toJSON() { return 'fixed'; } }; }
    @Get() @Header('Content-Type','text/html') escapedLiteral(@Query('q') text: string) { return `Page ${text ?? '\u2026'}`; } // html sink
    @Get() @Header('Content-Type','text/html') escapedWrite(@Query('q') text: string) { return `${((te\u0078t = 'fixed'), '')}${text || 'none'}`; }
    @Get() @Header('Content-Type','text/html') initialized(@Query('q') text: string, _ = (text = 'fixed')) { return `${text || 'none'}`; }
    @Get() @Header('Content-Type','text/html') recordString(@Query() query: object) { return `Page ${query || 'none'}`; }
    @Get() @Header('Content-Type','text/html') recordFields(@Query() query: object) { return { data: query || 'none' }; } // html sink
    @Get() @Header('Content-Type','text/html') status(@Query('q') text: string, @Res({passthrough:true}) response: any) { return `Status ${response.statusCode}: ${text || 'none'}`; } // html sink
    @Get() @Header('Content-Type','text/html') path(@Query('q') text: string, @Req() request: any) { return `${request.path ? 'Path' : 'Page'}: ${text ?? 'none'}`; } // html sink
    @Get() @Header('Content-Type','text/html') empty(@Query('q') text: string, @Res({passthrough:true}) response: any) { return `${(response.statusCode = 204)}${text ?? 'none'}`; }
    @Get() @Header('Content-Type','text/html') defaultHeader(@Query('q') text: string, @Req() request: any, _ = request.res.type('text/plain')) { return `Page ${text ?? 'none'}`; }
}
"#;
    assert_nest_sink_lines(source, Cap::HTML_ESCAPE, "// html sink");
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

#[test]
fn nest_redirect_uses_only_the_effective_location() {
    let source = r#"import { Controller, Get, Redirect, Render, Query as Input, Redirect as Move } from '@nestjs/common';
import { Redirect as Other } from './other';

@Controller() class Pages {
    @Get() @Redirect() fallback(@Input('place') place: string) {
        return { url: place || '/home', statusCode: 302 }; // redirect sink
    }
    @Get() @Move('/home') async override(@Input('url') url: string) {
        return await ({ url }); // redirect sink
    }
    @Get() @Move('/local', 200) @Redirect() outerDisabled(@Input('url') url: string) {
        return {url};
    }
    @Get() @Move() @Redirect('/local', 200) outerEnabled(@Input('url') url: string) {
        return {url}; // redirect sink
    }
    @Get() @Move('/local', 200) overrideStatus(@Input('url') url: string) {
        return {url, statusCode: 307}; // redirect sink
    }
    @Get() @Move() pathChoice(@Input('url') url: string, @Input('mode') mode: string) {
        return {url: (mode === 'one' ? '/recent/' : '/archive/') + url};
    }
    @Get() @Move() openChoice(@Input('url') url: string, @Input('mode') mode: string) {
        return {url: (mode === 'one' ? '/recent/' : url) + '/details'}; // redirect sink
    }
    @Get() @Move() finalFields(@Input('url') url: string, @Input('rest') rest: any) {
        return {...rest, url, statusCode: 302}; // redirect sink
    }
    @Get() @Move() fallbackCode(@Input('url') url: string) {
        return {url, statusCode: 0}; // redirect sink
    }
    @Get() @Move() static absent(@Input('url') url: string) { return {url}; }
    @Get() @Move() *iterator(@Input('url') url: string) { return {url}; }
    @Get() @Move() fixed(@Input('label') label: string) {
        return { url: '/home/' + label };
    }
    @Get() @Move() selected(@Input('label') label: string) {
        return { url: label === 'one' ? '/one' : '/two' };
    }
    @Get() @Move('/home') status(@Input('status') status: string) {
        return { statusCode: status };
    }
    @Get() @Move('/home') unrelated(@Input('label') label: string) {
        return { url: '/home', label };
    }
    @Get() @Move() overwritten(@Input('url') url: string) {
        return { url, url: '/home' };
    }
    @Get() @Move() uncertain(@Input('url') url: string) {
        return { url, ...options };
    }
    @Get() @Move() noRedirect(@Input('url') url: string) {
        return { url, statusCode: 200 };
    }
    @Get() @Render('page') @Move() render(@Input('url') url: string) {
        return { url };
    }
    @Get() @Other() ordinary(@Input('url') url: string) {
        return { url };
    }
    @Get() @Move() helper(@Input('url') url: string) {
        function projected() { return { url }; }
        return { url: '/home' };
    }
}
class Separate {
    @Get() @Move() entry(@Input('url') url: string) { return { url }; }
}
"#;
    assert_nest_sink_lines(source, Cap::OPEN_REDIRECT, "// redirect sink");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("pages.ts"), source).unwrap();
    std::fs::write(
        dir.path().join("tsconfig.json"),
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@nestjs/common":["./local"]}}}"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("local.ts"), "export const Get = () => () => {}; export {Get as Redirect, Get as Render, Get as Query, Get as Controller};").unwrap();
    assert_nest_project(dir.path(), source, Cap::OPEN_REDIRECT, "// none");
}

#[test]
fn nest_implicit_html_requires_a_managed_string_and_express_bootstrap() {
    let source = r#"import { Controller as Routes, Get as Read, Header, Head, Query as Input, Redirect, Render, Res, Req, Next, HttpCode, UseInterceptors } from '@nestjs/common';
@Routes() export class Pages {
    @Read() greeting(@Input('label') label: string) {
        return `Page ${label}`; // html sink
    }
    @Read() typed(@Input('label') label: string): string {
        return label; // html sink
    }
    @Read() join(@Input('label') label: string) {
        return 'Page ' + label; // html sink
    }
    @Read() blank(@Input('label') label: string) {
        return `Page ${label || 'unknown'}`; // html sink
    }
    @Read() missing(@Input('label') label: string) {
        return `Page ${label ?? ('unknown')}`; // html sink
    }
    @Read() guarded(@Input('label') label: string) {
        if (!label) return `Page ${label || 'unknown'}`;
        return 'published';
    }
    @Read() early(@Input('label') label: string) {
        if (label != null) return 'published';
        return `Page ${label ?? 'unknown'}`;
    }
    @Read() fixedFirst(@Input('label') label: string) {
        return `Page ${'published' || label}`;
    }
    @Read() predicate(@Input('label') label: string) {
        return `Page ${(label === 'one') || 'unknown'}`;
    }
    @Read() conditional(@Input('label') label: string) {
        return label === 'other' ? 'Hello ' + label : 'Hi'; // html sink
    }
    @Read() @Head() outerRead(@Input('label') label: string) {
        return 'Hi ' + label; // html sink
    }
    @Read() @HttpCode(200) @HttpCode(204) outerResponse(@Input('label') label: string) {
        return 'Hi ' + label; // html sink
    }
    @Read() static absent(@Input('label') label: string) { return 'Hi ' + label; }
    @Read() *iterator(@Input('label') label: string) { return 'Hi ' + label; }
    @Read() objectText(@Input('label') label: string) { return `${{ label }}`; }
    @Read() requestType(@Input('label') label: string, @Req() req: any) { req.res.type('text/plain'); return `${label}`; }
    @Read() @UseInterceptors(custom) wrapped(@Input('label') label: string) { return `${label}`; }
    @Read() literal(@Input('label') label: string) { return 'Page'; }
    @Read() json(@Input('label') label: string) { return { label }; }
    @Read() array(@Input('label') label: string) { return [label]; }
    @Read() @Header('Content-Type', 'text/plain') plain(@Input('label') label: string) { return `${label}`; }
    @Read() @Header('Content-Type', 'application/json') jsonText(@Input('label') label: string) { return `${label}`; }
    @Read() @Header('Content-Disposition', 'attachment') download(@Input('label') label: string) { return `${label}`; }
    @Read() @HttpCode(204) empty(@Input('label') label: string) { return `${label}`; }
    @Head() head(@Input('label') label: string) { return `${label}`; }
    @Read() @Redirect() redirect(@Input('label') label: string) { return `${label}`; }
    @Read() @Render('page') view(@Input('label') label: string) { return `${label}`; }
    @Read() manual(@Input('label') label: string, @Res() res: unknown) { return `${label}`; }
    @Read() next(@Input('label') label: string, @Next() next: unknown) { return `${label}`; }
    @Read() pass(@Input('label') label: string, @Res({passthrough: true}) res: any) { res.type('text/plain'); return `${label}`; }
    @Read() nested(@Input('label') label: string) { function helper() { return `${label}`; } return 'done'; }
}
@Routes() export class Unregistered {
    @Read() oldPage(@Input('label') label: string) { return 'Draft ' + label; }
}
@UseInterceptors(custom) @Routes() export class Wrapped {
    @Read() page(@Input('label') label: string) { return `${label}`; }
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("pages.ts"), source).unwrap();
    for (deps, bootstrap, marker) in [
        (
            r#""@nestjs/platform-express":"^11""#,
            "F.create(App)",
            "// html sink",
        ),
        (
            r#""@nestjs/platform-express":"^11""#,
            "F.create(App, adapter)",
            "// none",
        ),
        (
            r#""@nestjs/platform-express":"^11""#,
            "F.create(App); F.create(Other, adapter)",
            "// html sink",
        ),
        (
            r#""@nestjs/platform-express":"^11","@nestjs/platform-fastify":"^11""#,
            "F.create(App)",
            "// html sink",
        ),
        (
            r#""@nestjs/platform-fastify":"^11""#,
            "F.create(App)",
            "// none",
        ),
        (
            r#""@nestjs/platform-express":"^11""#,
            "F.create(App, { logger: false })",
            "// html sink",
        ),
        (
            r#""@nestjs/platform-express":"^11""#,
            "F.create(App, new E())",
            "// html sink",
        ),
        (
            r#""@nestjs/platform-express":"^11""#,
            "function unused() { F.create(App); } F.create(App, adapter)",
            "// none",
        ),
        (
            r#""@nestjs/platform-express":"^11""#,
            "function start(E:any) { F.create(App,new E()); } start(OtherAdapter)",
            "// none",
        ),
        ("", "F.create(App)", "// none"),
    ] {
        std::fs::write(
            dir.path().join("package.json"),
            format!(r#"{{"name":"pages","dependencies":{{{deps}}}}}"#),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("main.ts"),
            format!("import {{ NestFactory as F }} from '@nestjs/core';\nimport {{ ExpressAdapter as E }} from '@nestjs/platform-express';\nimport {{ Module }} from '@nestjs/common';\nimport {{ Pages, Wrapped, Unregistered }} from './pages';\n@Module({{controllers:[Pages,Wrapped]}}) class Feature {{}}\n@Module({{imports:[Feature]}}) class App {{}}\n@Module({{controllers:[Unregistered]}}) class Other {{}}\n{bootstrap};"),
        )
        .unwrap();
        assert_nest_project(dir.path(), source, Cap::HTML_ESCAPE, marker);
    }
}

fn assert_nest_sink_lines(source: &str, caps: Cap, marker: &str) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("pages.ts"), source).unwrap();
    assert_nest_project(dir.path(), source, caps, marker);
}

fn assert_nest_project(root: &std::path::Path, source: &str, caps: Cap, marker: &str) {
    let findings = scan_fixture_dir(root, AnalysisMode::Full);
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
