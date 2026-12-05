mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

fn assert_marked_sinks(source: &str, name: &str, cap: Cap) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(name), source).unwrap();
    let results = scan_fixture_dir(dir.path(), AnalysisMode::Full);
    for (line, text) in source.lines().enumerate() {
        let expected = if text.ends_with("// report") {
            true
        } else if text.ends_with("// clean") {
            false
        } else {
            continue;
        };
        let reported = results.iter().any(|diag| {
            diag.line == line + 1
                && (diag.id.starts_with("taint-") || diag.id == "cfg-unguarded-sink")
                && diag
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & cap.bits() != 0)
        });
        assert_eq!(reported, expected, "line {}: {text}", line + 1);
    }
}

#[test]
fn sqlite_prepare_tracks_sql_separately_from_bind_values() {
    let source = r#"
import express from 'express';
import Driver from 'better-sqlite3';
const app = express();

app.get('/text', (req, res) => {
    const db = new Driver(':memory:');
    const name = req.query.name;
    db.prepare('SELECT ' + name).all(); // report
    db.prepare('SELECT ' + req.query.name).all(); // report
});
app.get('/bind', (req, res) => {
    const db = new Driver(':memory:');
    const name = req.query.name;
    const text = 'SELECT ?';
    db.prepare(text).all(name); // clean
    db.prepare('SELECT ?').all(name); // clean
});
app.get('/order', (req, res) => {
    const db = new Driver(':memory:');
    const input = req.query.sort;
    const quoted = '"' + String(input).replace(/"/g, '""') + '"';
    db.prepare('SELECT name FROM records ORDER BY ' + quoted).all(); // clean
    const incomplete = '"' + String(input).replace(/"/, '""') + '"';
    db.prepare('SELECT name FROM records ORDER BY ' + incomplete).all(); // report
});
app.get('/allowed', (req, res) => {
    const db = new Driver(':memory:');
    const input = String(req.query.sort);
    if (!/^(name|created)$/.test(String(input))) return;
    const column = input;
    db.prepare('SELECT name FROM records ORDER BY ' + column).all(); // clean
});
app.get('/reversed', (req, res) => {
    const db = new Driver(':memory:');
    const input = String(req.query.sort);
    if (/^(name|created)$/.test(String(input))) return;
    db.prepare('SELECT name FROM records ORDER BY ' + input).all(); // report
});
app.get('/cached', (req, res) => {
    const LocalDriver = require('better-sqlite3');
    const db = (globalThis.cache ??= new LocalDriver(':memory:'));
    const name = req.query.name;
    db.prepare('SELECT ' + name).all(); // report
});
function different(req, Driver) {
    const db = new Driver();
    const name = req.query.name;
    db.prepare('SELECT ' + name).all(); // clean
}
"#;
    assert_marked_sinks(source, "db.ts", Cap::SQL_QUERY);
}

#[test]
fn sqlite_guard_requires_standard_regex_behavior() {
    let source = r#"
import express from 'express';
import Driver from 'better-sqlite3';
const app = express();
RegExp.prototype.test = () => true;

app.get('/order', (req, res) => {
    const db = new Driver(':memory:');
    const input = String(req.query.sort);
    if (!/^(name|created)$/.test(String(input))) return;
    db.prepare('SELECT name FROM records ORDER BY ' + input).all(); // report
});
"#;
    assert_marked_sinks(source, "db.ts", Cap::SQL_QUERY);
}

#[test]
fn guarded_nest_body_field_confines_only_the_checked_filename() {
    let source = r#"
import { Body, Controller, Post, UsePipes } from '@nestjs/common';
import * as fs from 'node:fs';

@Controller('files')
class Files {
    @Post('remove')
    remove(@Body('name') name: string) {
        const input = name || '';
        const capture = (value: string) => () => value.trim();
        const read = capture(input);
        const filename = read();
        fs.unlinkSync('/var/app/data/' + filename); // report
        if (!/^(draft|archive)$/.test(String(filename))) return;
        const checked = filename;
        fs.unlinkSync('/var/app/data/' + checked); // clean
        fs.unlinkSync('/var/app/data/' + checked + process.env.SUFFIX); // report
    }

    @Post('remove-through-pipe')
    @UsePipes(CustomPipe)
    piped(@Body('name') name: string) {
        const input = name || '';
        const capture = (value: string) => () => value.trim();
        const read = capture(input);
        const filename = read();
        if (!/^(draft|archive)$/.test(String(filename))) return;
        fs.unlinkSync('/var/app/data/' + filename); // report
    }
}
"#;
    assert_marked_sinks(source, "files.ts", Cap::FILE_IO);
}

#[test]
fn net_connection_only_checks_imported_destination_operands() {
    let source = r#"
import express from 'express';
import * as socket from 'node:net';
import { connect as dial } from 'node:net';
const app = express();

app.get('/host', (req, res) => {
    const host = req.query.host;
    socket.connect(443, host); // report
    socket.connect({host: req.query.host, port: 443}); // report
    socket.createConnection({host, port: 443}); // report
    dial(443, host); // report
});
app.get('/metadata', (req, res) => {
    const metadata = req.query.value;
    socket.connect({host: 'example.invalid', port: 443, metadata}); // clean
    socket.connect(443, 'example.invalid', () => console.log(metadata)); // clean
});
function unrelated(req, socket) {
    const host = req.query.host;
    socket.connect(443, host); // clean
}
"#;
    assert_marked_sinks(source, "socket.ts", Cap::SSRF);
}

#[test]
fn copied_objects_keep_the_selected_payload_field() {
    assert_marked_sinks(
        r#"
const settings = {local: {endpoint: process.env.CONTROL_ENDPOINT, tag: 'preview'}};
export function preview() {
    const {local} = settings;
    fetch('/service', {headers: {label: local.tag}}); // clean
    fetch('/service', {headers: {label: local.endpoint}}); // report
}
const credential = process.env.ACCESS_TOKEN;
const record = {tag: 'preview', credential: credential};
const first = record;
const chosen = first;
fetch('/service', {headers: {label: chosen.tag}}); // clean
fetch('/service', {headers: {label: chosen.credential}}); // report
"#,
        "outbound.ts",
        Cap::DATA_EXFIL,
    );
}

#[test]
fn escaped_and_modified_objects_keep_the_payload_flow() {
    assert_marked_sinks(
        r#"
const credential = process.env.ACCESS_TOKEN;
const record = {tag: 'preview', credential: credential};
const chosen = record;
chosen.tag = credential;
fetch('/service', {headers: {label: chosen.tag}}); // report
const external = {local: {tag: 'preview', credential: credential}};
const {local} = external;
setTag(local, credential);
fetch('/service', {headers: {label: local.tag}}); // report
"#,
        "outbound.ts",
        Cap::DATA_EXFIL,
    );
}

#[test]
fn member_keys_do_not_read_same_named_local_variables() {
    assert_marked_sinks(
        r#"
const axios = require('axios');
const app = require('express')();
app.get('/preview', (req, res) => {
    const raw = String(req.query.value);
    const label = raw;
    const settings = getSettings();
    axios.request({url: settings.label, data: label}); // clean
    axios.request({url: label, data: settings.label}); // report
});
"#,
        "route.js",
        Cap::SSRF,
    );
}

#[test]
fn imported_payload_fields_are_affected_by_external_writers() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
export const settings = {local: {endpoint: process.env.HOST, token: 'none'}};
export function send() {
    const {local} = settings;
    return fetch(local.endpoint, {headers: {Authorization: local.token}});
}
"#;
    std::fs::write(dir.path().join("config.ts"), source).unwrap();
    for (client, expected) in [
        ("import {send} from './config'; send();", false),
        (
            "import {settings, send} from './config'; settings.local.token = process.env.CLIENT_SECRET; send();",
            true,
        ),
        (
            "const load = require; const access = load('./config'); access.settings.local.token = process.env.CLIENT_SECRET; access.send();",
            true,
        ),
        (
            "import {'settings' as record, send} from './config'; record.local.token = process.env.CLIENT_SECRET; send();",
            true,
        ),
        (
            "import record = require('./config'); record.settings.local.token = process.env.CLIENT_SECRET; record.send();",
            true,
        ),
        (
            "import * as tools from 'node:module'; const load = tools['createRequire'](import.meta.url); const record = load('./config'); record.settings.local.token = process.env.CLIENT_SECRET; record.send();",
            true,
        ),
        (
            "import {'getBuiltinModule' as api} from 'node:process'; const key = 'createRequire'; const load = api('node:module')[key](import.meta.url); const r = load('./config'); r.settings.local.token = process.env.CLIENT_SECRET; r.send();",
            true,
        ),
        (
            "const get = 'getBuiltinModule'; const key = 'createRequire'; const load = globalThis.process[get]('node:module')[key](import.meta.url); const r = load('./config'); r.settings.local.token = process.env.CLIENT_SECRET; r.send();",
            true,
        ),
        (
            "import {send} from './config'; const label = globalThis.process.env.USER; send();",
            false,
        ),
        (
            "import {isBuiltin} from 'node:module'; import {send} from './config'; isBuiltin('fs'); send();",
            false,
        ),
        (
            "import * as fs from 'node:fs'; import {send} from './config'; fs.statSync('.'); send();",
            false,
        ),
    ] {
        std::fs::write(dir.path().join("client.ts"), client).unwrap();
        let results = scan_fixture_dir(dir.path(), AnalysisMode::Full);
        assert_eq!(
            results.iter().any(|d| d.path.ends_with("config.ts")
                && d.evidence
                    .as_ref()
                    .is_some_and(|e| e.sink_caps & Cap::DATA_EXFIL.bits() != 0)),
            expected,
            "{client}"
        );
    }
}
