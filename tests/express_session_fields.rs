mod common;

use common::test_config;
use nyx_scanner::scan_no_index;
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
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    for (name, value, registration, slot, expect) in cases {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("routes.js");
        let code = format!(
            "const express = require('express');\nconst store = require('express-session');\nconst app = express(); const second = express();\napp.use(store({{secret: 'test'}}));\nfunction remember(request, response, advance) {{ request.session.saved = {value}; advance(); }}\n{registration}\nfunction display(req, res) {{ res.redirect(req.session.{slot}); }}\napp.get('/view', display);\n"
        );
        let source_col = code.lines().nth(4).unwrap().find(value).unwrap() + 1;
        std::fs::write(file, code).unwrap();
        let findings = scan_no_index(dir.path(), &cfg).unwrap();
        let locations: Vec<_> = findings
            .iter()
            .filter(|d| d.line == 7 && d.id.starts_with("taint-open-redirect"))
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

#[test]
fn registration_aliases_and_prior_routes_preserve_only_the_matching_writer() {
    let setup = "import makeApp from 'express';\nimport session from 'express-session';\nconst site = makeApp();\nsite.use(session({secret:'unit'}));\n";
    let writer = "function save(incoming: Req, unused: Res, next: Callback) {\n  const value = incoming.query.choice;\n  const bag = incoming.session;\n  bag['note'] = value;\n  return next();\n}\nconst cb = save;\nconst same = site;\nsame.use(cb);\n";
    let reader = "function show(req: Req, res: Res) {\n  const stored = req.session['note'];\n  return res.redirect(stored);\n}\nsite.get('/display', show);\nexport default site;\n";
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let template =
        format!("{setup}const other = (_req, res) => res.end();\n{writer}REGISTRATION\n{reader}");
    for (name, from, to, expected) in [
        (
            "matching method arm",
            "bag['note'] = value;",
            "if (incoming.method === 'GET') {bag.note = value;} else {bag.note = '/local';}",
            true,
        ),
        (
            "wrapped comparison and commented alternative",
            "bag['note'] = value;",
            "if ((/* read */ incoming.method) !== (/* verb */ 'GET')) { bag.note = '/local'; } else /* saved */ { ((bag.note) = value); }",
            true,
        ),
        (
            "other method arm",
            "bag['note'] = value;",
            "if ('POST' !== incoming.method) bag.note = '/local'; else bag.note = value;",
            false,
        ),
        (
            "head handled by get",
            "bag['note'] = value;",
            "if (incoming.method === 'HEAD') {bag.note = value;} else {bag.note = '/local';}",
            true,
        ),
        (
            "distinct sources for get and head",
            "bag['note'] = value;",
            "if (incoming.method === 'HEAD') bag.note = incoming.query.fallback; else bag.note = value;",
            true,
        ),
        (
            "other slot on alternative",
            "bag['note'] = value;",
            "if (incoming.method === 'GET') bag.other = value; else bag.note = '/local';",
            false,
        ),
        (
            "condition on other object",
            "bag['note'] = value;",
            "if (unused.method === 'GET') bag.note = value; else bag.note = '/local';",
            false,
        ),
        (
            "disjoint",
            "REGISTRATION",
            "site.get('/else', other);",
            true,
        ),
        (
            "get handles head",
            "REGISTRATION",
            "site.head('/display', other);",
            false,
        ),
        (
            "different method",
            "REGISTRATION",
            "site.post('/display', other);",
            true,
        ),
        (
            "overwritten",
            "REGISTRATION",
            "site.use((a,b,c) => { a.session.note = 'plain'; c(); });",
            false,
        ),
        ("escaped app", "REGISTRATION", "unknown(same);", false),
        ("duplicate writer", "unused: Res", "incoming: Res", false),
        (
            "duplicate reader",
            "req: Req, res: Res",
            "req: Req, req: Res",
            false,
        ),
        (
            "mutated framework",
            "REGISTRATION",
            "require('express').application.use = replacement;",
            false,
        ),
        (
            "mutated module alias",
            "REGISTRATION",
            "const second = require('express'); second.application.use = replacement;",
            false,
        ),
        (
            "changed config",
            "export default site;",
            "site.set('query parser', fixed);",
            false,
        ),
        (
            "matching cookie path",
            "secret:'unit'",
            "secret:'unit', cookie:{path:'/display'}",
            true,
        ),
        (
            "view setting",
            "REGISTRATION",
            "site.set('view engine', 'pug');",
            true,
        ),
        (
            "logical fallback",
            "redirect(stored)",
            "redirect(stored || '/home')",
            true,
        ),
        (
            "nullish fallback",
            "redirect(stored)",
            "redirect((stored ?? '/home'))",
            true,
        ),
        (
            "bound fallback",
            "req.session['note'];",
            "(req.session['note'] || '/home');",
            true,
        ),
        (
            "string selected by truthiness",
            "redirect(stored)",
            "redirect(stored && '/home')",
            false,
        ),
        (
            "unreachable operand",
            "redirect(stored)",
            "redirect('/home' || stored)",
            false,
        ),
        (
            "fallback on sibling",
            "req.session['note'];",
            "req.session['other'] ?? '/home';",
            false,
        ),
        (
            "named literal default",
            "return res.redirect(stored);",
            "const base = '/profile'; const fallback = base; return res.redirect(stored ?? fallback);",
            true,
        ),
        (
            "composed literal defaults",
            "redirect(stored)",
            "redirect((stored ?? '') || '/profile')",
            true,
        ),
        (
            "wrapped session receiver",
            "req.session['note'];",
            "((req as Req).session as Session)['note'] ?? '/profile';",
            true,
        ),
        (
            "comment before saved value",
            "redirect(stored)",
            "redirect((/* saved */ stored) || '/profile')",
            true,
        ),
        (
            "template literal default",
            "redirect(stored)",
            "redirect(stored ?? `/profile`)",
            true,
        ),
        (
            "interpolated field default",
            "redirect(stored)",
            "redirect(stored ?? `${req.session.other}`)",
            false,
        ),
        (
            "ambiguous field default",
            "return res.redirect(stored);",
            "const fallback = req.session.other; return res.redirect(stored ?? fallback);",
            false,
        ),
        (
            "fixed result of a nested condition",
            "redirect(stored)",
            "redirect((stored && '/internal') || '/profile')",
            false,
        ),
        ("read-only session id", "['note']", "['id']", false),
        (
            "bound session middleware",
            "site.use(session({secret:'unit'}));",
            "const configured = session({secret:'unit'}); site.use(configured);",
            true,
        ),
        (
            "invalid cookie age",
            "secret:'unit'",
            "secret:'unit', cookie:{maxAge:'later'}",
            false,
        ),
        (
            "invalid unset mode",
            "secret:'unit'",
            "secret:'unit', unset:'unknown'",
            false,
        ),
        ("missing secret", "{secret:'unit'}", "{}", false),
        (
            "different cookie path",
            "secret:'unit'",
            "secret:'unit', cookie:{path:'/else'}",
            false,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("routes.ts");
        let code = template.replace(from, to).replace("REGISTRATION", "");
        let (sink, _) = code
            .lines()
            .enumerate()
            .find(|(_, s)| s.contains("res.redirect"))
            .unwrap();
        let (line, expression) = code
            .lines()
            .enumerate()
            .find(|(_, s)| s.contains("incoming.query.choice"))
            .unwrap();
        let col = expression.find("incoming.query.choice").unwrap() + 1;
        std::fs::write(path, code).unwrap();
        let findings = scan_no_index(dir.path(), &cfg).unwrap();
        let sources: Vec<_> = findings
            .iter()
            .filter(|d| d.line == sink + 1 && d.id.starts_with("taint-open-redirect"))
            .filter_map(|d| d.evidence.as_ref()?.source.as_ref())
            .map(|s| (s.line, s.col, s.snippet.as_deref()))
            .collect();
        if expected {
            let evidence = findings
                .iter()
                .find(|d| d.line == sink + 1 && d.id.starts_with("taint-open-redirect"))
                .and_then(|d| d.evidence.as_ref())
                .expect("staged source evidence");
            let step = evidence.flow_steps.first().unwrap();
            assert_eq!(step.function.as_deref(), Some("save"), "{name}");
            assert!(
                matches!(step.kind, nyx_scanner::evidence::FlowStepKind::Source),
                "{name}"
            );
        }
        let want = expected.then_some((line as u32 + 1, col as u32, Some("incoming.query.choice")));
        assert_eq!(sources.as_slice(), want.as_slice(), "{name}");
    }
}

#[test]
fn early_next_only_replaces_session_values_for_matching_methods() {
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let cases = [
        ("get", "!==", "value", "get", false, Some(5)),
        ("post", "!==", "value", "post", false, None),
        ("previous", "!==", "value", "post", true, Some(4)),
        ("clear_get", "!==", "'/home'", "get", true, Some(4)),
        ("clear_post", "===", "'/home'", "post", true, None),
        ("all", "!==", "value", "all", false, Some(5)),
        ("head", "===", "value", "head", false, Some(5)),
    ];
    for (name, operator, stored, method, prior, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let prior = if prior { "r.query.first" } else { "'/home'" };
        let code = format!(
            "const express = require('express');\nconst session = require('express-session');\nconst app = express(); app.use(session({{secret:'test'}}));\napp.use((r,s,n) => {{ r.session.choice = {prior}; n(); }});\napp.use((r,s,n) => {{ if (r.method {operator} 'GET') {{ return n(); }} const value = r.originalUrl; r.session.choice = {stored}; n(); }});\napp.{method}('/read', (r,s) => {{ s.redirect(r.session.choice); }});\n"
        );
        let file = format!("{name}.js");
        std::fs::write(dir.path().join(&file), code).unwrap();
        let found = scan_no_index(dir.path(), &config)
            .unwrap()
            .into_iter()
            .filter(|d| d.line == 6 && d.id.starts_with("taint-open-redirect"))
            .map(|d| d.evidence.unwrap().source.unwrap().line)
            .collect::<Vec<_>>();
        assert_eq!(found, expected.into_iter().collect::<Vec<_>>(), "{name}");
    }
}

#[test]
fn method_guard_requires_the_registered_callback_and_response() {
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for (guarded_exit, sink, expected) in [
        ("return go()", "reply.redirect(req.session.note)", true),
        ("return go()", "elsewhere.redirect(req.session.note)", false),
        ("return go()", "reply.redirect(req.session.other)", false),
        ("return go()", "reply.send(req.session.note)", false),
        ("return again()", "reply.redirect(req.session.note)", false),
        (
            "return go('route')",
            "reply.redirect(req.session.note)",
            false,
        ),
        ("go()", "reply.redirect(req.session.note)", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let source = format!(
            "const express = require('express');\nconst store = require('express-session');\nconst app = express(); app.use(store({{secret:'demo'}}));\napp.use((req, reply, go) => {{ if ('POST' !== req.method) {{ {guarded_exit}; }} req.session.note = req.query.next; go(); }});\napp.post('/show', (req, reply) => {{ {sink}; }});"
        );
        std::fs::write(dir.path().join("routes.js"), source).unwrap();
        let findings = scan_no_index(dir.path(), &config).unwrap();
        let sources: Vec<_> = findings
            .iter()
            .filter(|d| d.line == 5 && d.id.starts_with("taint-open-redirect"))
            .filter_map(|d| d.evidence.as_ref()?.source.as_ref())
            .map(|s| s.line)
            .collect();
        assert_eq!(
            sources,
            if expected { vec![4] } else { vec![] },
            "{guarded_exit}: {sink}"
        );
    }
}

#[test]
fn tagged_next_calls_do_not_advance_to_session_readers() {
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for (early, last, method, expected) in [
        ("go()", "go()", "post", Some(4)),
        ("go()", "go()", "head", Some(5)),
        ("go``", "go()", "post", None),
        ("go()", "go``", "head", None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let code = format!(
            "const express = require('express');\nconst session = require('express-session');\nconst app = express(); app.use(session({{secret:'unit'}}));\napp.use((r,s,n) => {{ r.session.tab = r.query.first; n(); }});\napp.use((r,s,go) => {{ if (r.method !== 'HEAD') return {early}; r.session.tab = r.query.second; {last}; }});\napp.{method}('/read', (r,s) => s.redirect(r.session.tab));\n"
        );
        std::fs::write(dir.path().join("routes.js"), code).unwrap();
        let sources = scan_no_index(dir.path(), &config)
            .unwrap()
            .into_iter()
            .filter(|d| d.line == 6 && d.id.starts_with("taint-open-redirect"))
            .map(|d| d.evidence.unwrap().source.unwrap().line)
            .collect::<Vec<_>>();
        assert_eq!(
            sources,
            expected.into_iter().collect::<Vec<_>>(),
            "{early} {last} {method}"
        );
    }
}
