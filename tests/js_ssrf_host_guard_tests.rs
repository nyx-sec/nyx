mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

fn assert_requests(source: &str) {
    assert_requests_in_file("handler.js", source);
}

fn assert_requests_in_file(filename: &str, source: &str) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(filename), source).unwrap();
    let results = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    for (line, marker) in source.lines().enumerate().filter_map(|(line, text)| {
        text.rsplit_once("// ")
            .map(|(_, marker)| (line + 1, marker))
    }) {
        let ssrf = results.iter().any(|diag| {
            diag.line == line
                && (diag.id.starts_with("taint-") || diag.id == "cfg-unguarded-sink")
                && diag
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::SSRF.bits() != 0)
        });
        assert_eq!(ssrf, marker == "report", "line {line}\n{results:#?}");
    }
}

#[test]
fn hostname_guard_applies_to_the_forwarded_destination() {
    assert_requests(
        r#"
const http = require('http');
const axios = require('axios');
const socket = require('node:net');
const app = require('express')();

app.get('/forward', (req, res) => {
    const raw = String(req.query.url).split(',').join('');
    let hostname = '';
    try { hostname = new URL(String(raw)).hostname; }
    catch { return; }
    if (!/^(api\.example\.invalid|docs\.example\.invalid)$/.test(hostname)) return;
    const destination = raw;
    http.get(destination); // clean
    const settings = {url: String(destination), maxRedirects: 0, timeout: 5000};
    axios.request(settings); // clean
    socket.connect(443, new URL(String(destination)).hostname); // clean

    http.get(String(req.query.other)); // report
    http.get(destination + String(req.query.suffix)); // report
    axios.request({url: String(destination)}); // report
    axios.request({url: String(destination), maxRedirects: 0, baseURL: req.query.base}); // report
});

app.get('/equal', (req, res) => {
    const raw = String(req.query.url);
    const parsed = new URL(raw);
    const hostname = parsed.hostname;
    if (hostname !== 'api.example.invalid') return;
    http.get(raw); // clean
});

app.get('/positive', (req, res) => {
    const raw = String(req.query.url);
    const parsed = new URL(raw);
    if (/^docs\.example\.invalid$/.test(parsed.hostname)) {
        http.get(raw); // clean
    }
    http.get(raw); // report
});
"#,
    );
}

#[test]
fn hostname_guard_requires_an_exact_match_and_a_rejecting_path() {
    assert_requests(
        r#"
const http = require('http');
const axios = require('axios');
const app = require('express')();

app.get('/prefix', (req, res) => {
    const raw = String(req.query.url);
    if (!/^docs\.example\.invalid/.test(new URL(raw).hostname)) return;
    http.get(raw); // report
});
app.get('/wildcard', (req, res) => {
    const raw = String(req.query.url);
    if (!/^docs.example.invalid$/.test(new URL(raw).hostname)) return;
    http.get(raw); // report
});
app.get('/multiline', (req, res) => {
    const raw = String(req.query.url);
    if (!/^docs\.example\.invalid$/m.test(new URL(raw).hostname)) return;
    http.get(raw); // report
});
app.get('/catch', (req, res) => {
    const raw = String(req.query.url);
    let hostname = 'docs.example.invalid';
    try { hostname = new URL(raw).hostname; } catch {}
    if (!/^docs\.example\.invalid$/.test(hostname)) return;
    http.get(raw); // report
});
app.get('/fallthrough', (req, res) => {
    const raw = String(req.query.url);
    if (!/^docs\.example\.invalid$/.test(new URL(raw).hostname)) res.status(403);
    http.get(raw); // report
});
app.get('/different-binding', (req, res) => {
    const raw = String(req.query.url);
    if (!/^docs\.example\.invalid$/.test(new URL(raw).hostname)) return;
    {
        const raw = String(req.query.other);
        http.get(raw); // report
    }
});
app.get('/mutated-config', (req, res) => {
    const raw = String(req.query.url);
    if (!/^docs\.example\.invalid$/.test(new URL(raw).hostname)) return;
    const settings = {url: raw, maxRedirects: 0};
    settings.url = String(req.query.other);
    axios.request(settings); // report
});
"#,
    );
}

#[test]
fn hostname_guard_rejects_shadowed_string_and_url_builtins() {
    for (binding, conversion) in [
        ("const String = (value) => value;", "String(raw)"),
        (
            "const URL = (value) => ({hostname: 'docs.example.invalid'});",
            "raw",
        ),
    ] {
        assert_requests(&format!(
            r#"
const http = require('http');
const app = require('express')();
app.get('/', (req, res) => {{
    const raw = req.query.url;
    {binding}
    if (!/^docs\.example\.invalid$/.test(new URL({conversion}).hostname)) return;
    http.get(raw); // report
}});
"#,
        ));
    }
}

#[test]
fn hostname_guard_can_follow_a_proven_primitive_from_preprocessing() {
    assert_requests(
        r#"
const http = require('http');
const axios = require('axios');
const socket = require('net');
const util = require('node:util');
const app = require('express')();

app.get('/normalize', (req, res) => {
    const raw = String(req.query.url).normalize('NFC');
    if (!/^docs\.example\.invalid$/.test(new URL(raw).hostname)) return;
    http.get(raw); // clean
});

app.get('/replace', (req, res) => {
    const raw = String(req.query.url).replace(/\u0000/g, '');
    if (!/^docs\.example\.invalid$/.test(new URL(raw).hostname)) return;
    socket.connect(443, new URL(raw).hostname); // clean
});

app.get('/format', (req, res) => {
    const raw = util.format('%s', req.query.url);
    if (!/^docs\.example\.invalid$/.test(new URL(raw).hostname)) return;
    http.get(raw); // clean
});

app.get('/split', (req, res) => {
    const [raw] = String(req.query.url).split(',');
    const host = new URL(String(raw)).hostname;
    if (!/^docs\.example\.invalid$/.test(host)) return;
    socket.connect({host, port: 443}); // clean
    socket.connect({host, port: req.query.port}); // report
});

app.get('/unstable-coercion', (req, res) => {
    const raw = makeObject(req.query.url);
    if (!/^docs\.example\.invalid$/.test(new URL(String(raw)).hostname)) return;
    axios.request({url: String(raw), maxRedirects: 0}); // report
});
"#,
    );
}

#[test]
fn hostname_guard_follows_an_immutable_header_through_a_local_getter() {
    assert_requests_in_file(
        "handler.ts",
        r#"
import { Request, Response } from 'express';
import * as socket from 'node:net';

export const readHeader = (req: Request, res: Response) => {
    const input = (req.headers.origin as string) || '';
    const wrapper = {get value() { return input; }};
    const data = wrapper.value;
    let host = '';
    try { host = new URL(String(data)).hostname; }
    catch { return; }
    if (!/^docs\.example\.invalid$/.test(host)) return;
    const target = data;
    socket.connect(443, new URL(String(target)).hostname); // clean
};

export const readOpaqueValue = (req: Request, res: Response) => {
    const input = loadDestination(req.headers.origin);
    const wrapper = {get value() { return input; }};
    const data = wrapper.value;
    if (new URL(String(data)).hostname !== 'docs.example.invalid') return;
    socket.connect(443, new URL(String(data)).hostname); // report
};

export const observeGetter = (req: Request, res: Response) => {
    const input = req.headers.origin || '';
    const wrapper = {get value() { return input; }};
    inspect(wrapper);
    const data = wrapper.value;
    if (new URL(String(data)).hostname !== 'docs.example.invalid') return;
    socket.connect(443, new URL(String(data)).hostname); // report
};
"#,
    );
}

#[test]
fn hostname_guard_follows_a_local_string_conversion_and_private_arrays() {
    assert_requests(
        r#"
const http = require('node:http');
const app = require('express')();

app.get('/normalized', (req, res) => {
    function normalize(input) { return String(input).normalize('NFC'); }
    const raw = normalize(req.query.url);
    if (new URL(raw).hostname !== 'docs.example.invalid') return;
    http.get(raw); // clean
});

app.get('/filtered', (req, res) => {
    const parts = String(req.query.url).split(',').filter((part) => part.length > 0);
    const raw = parts.join(',');
    if (new URL(raw).hostname !== 'docs.example.invalid') return;
    http.get(raw); // clean
});

app.get('/copied', (req, res) => {
    const parts = String(req.query.url).split(',');
    const copy = [];
    while (parts.length) { copy.push(parts.shift() ?? ''); }
    const raw = copy.join(',');
    if (new URL(raw).hostname !== 'docs.example.invalid') return;
    http.get(raw); // clean
});

app.get('/opaque-array', (req, res) => {
    const parts = String(req.query.url).split(',').filter((part) => part.length > 0);
    inspect(parts);
    const raw = parts.join(',');
    if (new URL(raw).hostname !== 'docs.example.invalid') return;
    http.get(raw); // report
});
"#,
    );
}

#[test]
fn a_typescript_assertion_does_not_prove_the_runtime_body_value() {
    assert_requests_in_file(
        "handler.ts",
        r#"
import { Request, Response } from 'express';
import * as socket from 'node:net';

export const handler = (req: Request, res: Response) => {
    const input = (req.body?.url as string) || '';
    const trim = (value: string): string => value.trim();
    const data = trim(input);
    if (new URL(String(data)).hostname !== 'docs.example.invalid') return;
    socket.connect(443, new URL(String(data)).hostname); // report
};
"#,
    );
}

#[test]
fn copied_request_arguments_keep_their_object_field() {
    assert_requests(
        r#"
const axios = require('axios');
const app = require('express')();
app.get('/view', (req, res) => {
    const source = String(req.query.page);
    const destination = source;
    axios.request({url: String(destination)}); // report
    axios.request({url: '/news', data: destination}); // clean
    const fixed = '/news';
    axios.request({url: fixed, data: source}); // clean
    axios.request({url: fixed, baseURL: destination}); // report
});
"#,
    );
}

#[test]
fn h3_query_requires_the_exported_handler_event() {
    let cases = [
        (
            "import {defineEventHandler as handler,getQuery as read} from 'h3';",
            "handler",
            "read",
            "event",
            "",
            true,
        ),
        (
            "import * as web from 'h3';",
            "web.defineEventHandler",
            "web.getQuery",
            "event",
            "",
            true,
        ),
        (
            "import {defineEventHandler as handler,getQuery as read} from './local';",
            "handler",
            "read",
            "event",
            "",
            false,
        ),
        (
            "import {defineEventHandler as handler,getQuery as read} from 'h3';",
            "handler",
            "read",
            "fixed",
            "",
            false,
        ),
        (
            "import {defineEventHandler as handler,getQuery as read} from 'h3';",
            "handler",
            "read",
            "event",
            "event = fixed;",
            false,
        ),
        (
            "import {defineEventHandler as handler,getQuery as read} from 'h3';",
            "handler",
            "read",
            "event",
            "const read = () => ({ page: 'fixed' });",
            false,
        ),
    ];
    for (binding, handler, read, argument, before, expected) in cases {
        let source = format!(
            "{binding}\nexport default {handler}(async (event) => {{\n {before}\n const query = {read}({argument});\n const url=String(query.page || '');\n await fetch(url);\n}});"
        );
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("handler.js"), source).unwrap();
        let ds = scan_fixture_dir(temp.path(), AnalysisMode::Full);
        assert_eq!(
            ds.iter().any(|d| d.line == 6
                && d.id.starts_with("taint-")
                && d.evidence
                    .as_ref()
                    .is_some_and(|e| e.sink_caps & Cap::SSRF.bits() != 0)),
            expected,
            "{binding} {before} {argument}: {ds:?}"
        );
    }
}

#[test]
fn h3_query_preserves_lexical_bindings_and_event_order() {
    assert_requests_in_file(
        "route.ts",
        r#"
import type { H3Event } from 'h3';
import { defineEventHandler as handler } from 'h3';
import { getQuery } from 'h3';
const read = getQuery;
const marker = Symbol('h3');
function separate(read: () => string) { return read(); }
export default handler((event: H3Event) => {
    const method = event.method;
    const current = event;
    const {page} = read(current);
    fetch(page); // report
    {
        const event = fixed;
        fetch(read(event).page); // clean
    }
    event = fixed;
    fetch(read(event).page); // clean
});
"#,
    );
}

#[test]
fn h3_query_projects_the_selected_value() {
    assert_requests(
        r#"
import * as api from 'h3';
export default api['defineEventHandler'](event => {
    const row = {input: api['getQuery'](event).page, fixed: 'fixed'};
    fetch(row.input); // report
    fetch(row.fixed); // clean
    const result = api['getQuery'](event) ? 'first' : 'second';
    fetch(result); // clean
});
"#,
    );
}

#[test]
fn h3_query_reports_the_accessor_as_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let source = "import {defineEventHandler, getQuery as read} from 'h3';\nexport default defineEventHandler(event => {\nconst page = read(event).page;\nreturn fetch(page);\n});";
    std::fs::write(dir.path().join("route.js"), source).unwrap();
    let ds = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    let evidence = ds
        .iter()
        .find(|d| d.line == 4 && d.id.starts_with("taint-"))
        .and_then(|d| d.evidence.as_ref())
        .unwrap();
    assert_eq!(
        evidence.source_kind,
        Some(nyx_scanner::labels::SourceKind::UserInput)
    );
    assert_eq!(evidence.source.as_ref().unwrap().line, 3);
}
