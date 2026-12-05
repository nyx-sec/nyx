mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn staged_express_session_value_uses_the_writer_location() {
    let cases = [
        (
            "request.orig",
            "request.originalUrl",
            "app.use(remember);",
            "saved",
            true,
        ),
        (
            "request.query",
            "request.query.link",
            "app.use(remember);",
            "saved",
            true,
        ),
        ("fixed", "'/fixed'", "app.use(remember);", "saved", false),
        ("unregistered", "request.originalUrl", "", "saved", false),
        (
            "sibling",
            "request.originalUrl",
            "app.use(remember);",
            "sibling",
            false,
        ),
        (
            "other",
            "request.originalUrl",
            "second.use(remember);",
            "saved",
            false,
        ),
        (
            "overwrite",
            "request.query.link",
            "app.use(remember); app.use((req,res,next) => { req.session.saved = '/fixed'; next(); });",
            "saved",
            false,
        ),
    ];
    for (name, value, registration, slot, expect) in cases {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("routes.js");
        let code = format!(
            "const express = require('express');\nconst store = require('express-session');\nconst app = express(); const second = express();\napp.use(store({{secret: 'test'}}));\nfunction remember(request, response, advance) {{ request.session.saved = {value}; advance(); }}\n{registration}\nfunction display(req, res) {{ res.redirect(req.session.{slot}); }}\napp.get('/view', display);\n"
        );
        let source_col = code.lines().nth(4).unwrap().find(value).unwrap() + 1;
        std::fs::write(file, code).unwrap();
        let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
        let locations: Vec<_> = findings
            .iter()
            .filter(|d| d.line == 7)
            .filter_map(|d| d.evidence.as_ref()?.source.as_ref())
            .map(|s| (s.line, s.col))
            .collect();
        assert_eq!(
            locations.contains(&(5, source_col as u32)),
            expect,
            "{name}: {locations:?}"
        );
        if !expect {
            assert!(locations.is_empty(), "{name}: {locations:?}");
        }
    }
}
