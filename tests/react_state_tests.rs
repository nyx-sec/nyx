#![cfg(not(feature = "dynamic"))]

mod common;

use common::test_config;
use nyx_scanner::{labels::Cap, utils::config::AnalysisMode};
use std::collections::BTreeSet;

#[test]
fn react_effect_setters_update_only_their_own_state() {
    const IMPORT: &str = "import {useState, useEffect} from 'react';";
    const WRITE: &str = "const text = window.location.hash; write(text);";
    let cases = [
        ("direct", IMPORT, WRITE, "value", true),
        (
            "namespace",
            "import * as UI from 'react';",
            "write(window.location.hash);",
            "value",
            true,
        ),
        ("default", "import UI from 'react';", WRITE, "value", true),
        (
            "alias",
            "import {useState as cell, useEffect as effect} from 'react';",
            WRITE,
            "value",
            true,
        ),
        (
            "mixed",
            IMPORT,
            "if (window.name) { const text = window.location.hash; write(text); } else { write('fixed'); }",
            "value",
            true,
        ),
        (
            "last_input",
            IMPORT,
            "write('fixed'); const text = window.location.hash; write(text);",
            "value",
            true,
        ),
        (
            "last_fixed",
            IMPORT,
            "const text = window.location.hash; write(text); write('fixed');",
            "value",
            false,
        ),
        ("fixed", IMPORT, "write('fixed');", "value", false),
        (
            "sanitized",
            IMPORT,
            "const cleaned = DOMPurify.sanitize(window.location.hash); write(cleaned);",
            "value",
            false,
        ),
        ("other_cell", IMPORT, WRITE, "other", false),
        (
            "other_module",
            "import {useState, useEffect} from 'other-hooks';",
            WRITE,
            "value",
            false,
        ),
        (
            "other_effect",
            "import {useState} from 'react'; import {useEffect} from 'other-hooks';",
            WRITE,
            "value",
            false,
        ),
        (
            "shadow_setter",
            IMPORT,
            "{ const write = console.log; const text = window.location.hash; write(text); }",
            "value",
            false,
        ),
        ("shadow_hook", IMPORT, WRITE, "value", false),
        (
            "shadow_global",
            IMPORT,
            "const window = { location: { hash: 'fixed' } }; write(window.location.hash);",
            "value",
            false,
        ),
        (
            "record",
            IMPORT,
            "const record = { changed: window.location.hash, title: 'fixed' }; write(record);",
            "value.title",
            false,
        ),
        (
            "callback",
            IMPORT,
            "write(() => { console.log(window.location.hash); return 'fixed'; });",
            "value",
            false,
        ),
        (
            "uninvoked",
            IMPORT,
            "function unused() { const text = window.location.hash; write(text); }",
            "value",
            false,
        ),
        ("sibling", IMPORT, "write('fixed');", "value", false),
        ("initial", IMPORT, "write('fixed');", "input", true),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, imports, update, output, found) in cases {
        let (state, effect) = match name {
            "namespace" | "default" => ("UI.useState", "UI.useEffect"),
            "alias" => ("cell", "effect"),
            _ => ("useState", "useEffect"),
        };
        let shadow = if name == "shadow_hook" {
            "const useState = localHook;"
        } else {
            ""
        };
        let sibling = if name == "sibling" {
            "function Other() { const [value, write] = useState(''); useEffect(() => { const text = window.location.hash; write(text); }, []); return value; }"
        } else {
            ""
        };
        let source = format!(
            r#"{imports}
export function Preview() {{
    {shadow}
    const [value, write] = {state}('');
    const [other, writeOther] = {state}('');
    {effect}(() => {{ {update} }}, []);
    const input = window.location.hash;
    return <section dangerouslySetInnerHTML={{{{__html: {output}}}}} />;
}}
{sibling}"#
        );
        let file = format!("{name}.tsx");
        if found {
            expected.insert((file.clone(), if name == "initial" { 7 } else { 6 }, 8));
        }
        std::fs::write(dir.path().join(file), source).unwrap();
    }
    let findings =
        nyx_scanner::scan_no_index(dir.path(), &test_config(AnalysisMode::Full)).unwrap();
    let actual = findings
        .iter()
        .filter_map(|finding| {
            let evidence = finding.evidence.as_ref()?;
            if evidence.sink_caps & Cap::HTML_ESCAPE.bits() == 0 {
                return None;
            }
            let file = std::path::Path::new(&finding.path).file_name()?.to_str()?;
            Some((
                file.to_owned(),
                evidence.source.as_ref()?.line,
                finding.line,
            ))
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}
