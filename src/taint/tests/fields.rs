//! Field and container taint, including writes through helpers.

use super::*;

// ── Field access taint tracking tests ────────────────────────────────────

#[test]
fn ssa_field_write_to_sink() {
    // obj.data = source; sink(obj.data) → finding
    let src = b"var express = require('express');\nvar app = express();\napp.get('/f', function(req, res) {\n    var obj = {};\n    obj.data = req.query.input;\n    res.send(obj.data);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "SSA: field write from source should propagate taint to field read at sink"
    );
}

#[test]
fn ssa_field_overwrite_kills_taint() {
    // obj.data = source; obj.data = "safe"; sink(obj.data) → no finding
    let src = b"var express = require('express');\nvar app = express();\napp.get('/f', function(req, res) {\n    var obj = {};\n    obj.data = req.query.input;\n    obj.data = \"safe\";\n    res.send(obj.data);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "SSA: constant overwrite of field should kill taint"
    );
}

#[test]
fn ssa_field_different_bases_no_alias() {
    // a.tainted = source; sink(b.safe) → no finding (different base objects, different fields)
    let src = b"var express = require('express');\nvar app = express();\napp.get('/f', function(req, res) {\n    var a = {};\n    var b = {};\n    a.tainted = req.query.input;\n    res.send(b.safe);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "SSA: different base objects should not alias — a.tainted taint must not reach b.safe"
    );
}

#[test]
fn ssa_python_attribute_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
// config.cmd = os.getenv("CMD"); os.system(config.cmd) → finding
    let src = b"import os\n\nclass Config:\n    pass\n\nconfig = Config()\nconfig.cmd = os.getenv(\"CMD\")\nos.system(config.cmd)\n";

    #[cfg(not(feature = "dynamic"))]
// config.cmd = input(); os.system(config.cmd) → finding
    let src = b"import os\n\nclass Config:\n    pass\n\nconfig = Config()\nconfig.cmd = input()\nos.system(config.cmd)\n";

    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_lang(src, "python", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::Python,
        "test.py",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "SSA: Python attribute write from source should propagate taint to attribute read at sink"
    );
}

// ── Field-aware taint suppression tests ──────────────────────────────────

#[test]
fn ssa_field_safe_overwrite_no_fp() {
    // obj = tainted source; obj.safe = "constant"; sink(obj.safe) → NO finding
    let src = b"var express = require('express');\nvar app = express();\napp.get('/f', function(req, res) {\n    var obj = req.query;\n    obj.safe = \"constant\";\n    res.send(obj.safe);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "field-aware suppression: reading safe field of tainted base should not produce a finding, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_field_tainted_field_still_fires() {
    // obj.data = source; sink(obj.data) → finding (dotted path IS tainted, no suppression)
    let src = b"var express = require('express');\nvar app = express();\napp.get('/f', function(req, res) {\n    var obj = {};\n    obj.data = req.query.input;\n    res.send(obj.data);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "field-aware suppression: tainted dotted-path field read should still produce a finding"
    );
}

#[test]
fn ssa_field_base_sink_no_suppression() {
    // obj.data = source; sink(obj) → finding (no dotted path at sink, no suppression)
    let src = b"var express = require('express');\nvar app = express();\napp.get('/f', function(req, res) {\n    var obj = {};\n    obj.data = req.query.input;\n    res.send(obj);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "field-aware suppression: tainted base passed directly to sink should still fire"
    );
}

// ── Rust struct expression taint propagation ────────────────────────────

#[test]
fn rust_struct_literal_with_source_produces_source_caps() {
    let src = br#"
        use std::env;
        struct Cfg { val: String }
        fn make_cfg() -> Cfg {
            Cfg { val: env::var("X").unwrap() }
        }
    "#;
    let summaries = extract_summaries_from_bytes(src, "test.rs");
    let make = summaries
        .iter()
        .find(|s| s.name == "make_cfg")
        .expect("make_cfg should have a summary");
    assert!(
        make.source_caps != 0,
        "make_cfg should have source_caps from env::var inside struct literal, got 0"
    );
}

#[test]
fn rust_struct_constructor_source_flows_through_format_to_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = br#"
        use std::env;
        use std::process::Command;
        use std::fs;

        struct AppConfig {
            db_url: String,
            upload_dir: String,
        }

        fn load_config() -> AppConfig {
            AppConfig {
                db_url: env::var("DATABASE_URL").unwrap(),
                upload_dir: env::var("UPLOAD_DIR").unwrap(),
            }
        }

        fn handle_export() {
            let config = load_config();
            let dump_cmd = format!("pg_dump {}", config.db_url);
            Command::new("sh").arg("-c").arg(&dump_cmd).output().unwrap();
            let dump_path = format!("{}/export.sql", config.upload_dir);
            fs::write(&dump_path, "data").unwrap();
        }
    "#;

    #[cfg(not(feature = "dynamic"))]
let src = br#"
        use std::env;
        use std::process::Command;
        use std::fs;

        struct AppConfig {
            db_url: String,
            upload_dir: String,
        }

        fn load_config() -> AppConfig {
            AppConfig {
                db_url: headers.get("database-url").unwrap().to_str().map(str::to_string).unwrap(),
                upload_dir: headers.get("upload-dir").unwrap().to_str().map(str::to_string).unwrap(),
            }
        }

        fn handle_export() {
            let config = load_config();
            let dump_cmd = format!("pg_dump {}", config.db_url);
            Command::new("sh").arg("-c").arg(&dump_cmd).output().unwrap();
            let dump_path = format!("{}/export.sql", config.upload_dir);
            fs::write(&dump_path, "data").unwrap();
        }
    "#;

    let file_cfg = parse_rust(src);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Rust,
        "test.rs",
        &[],
        None,
    );
    assert!(
        findings.len() >= 2,
        "Expected >= 2 taint findings (Command::new + fs::write), got {}",
        findings.len()
    );
}

#[test]
fn ssa_format_macro_propagates_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            let cmd = format!("echo {}", x);
            Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
        }
    "#;

    #[cfg(not(feature = "dynamic"))]
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            let cmd = format!("echo {}", x);
            Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
        }
    "#;

    let findings = ssa_analyse_rust(src);
    assert_eq!(
        findings.len(),
        1,
        "format! should propagate taint from env::var to Command::new sink"
    );
}

// ── Field reads of a locally bound object ───────────────────────────────
//
// `body.dir` after `const body = req.body` is never written in the body, so
// lowering gives it an unbacked phantom value.  That phantom must not count
// as proof that the field is clean: only a closed object literal whose
// property is a literal (or absent) can show that.

#[test]
fn field_read_of_source_copy_fires() {
    let src = b"var exec = require('child_process').exec;\nrequire('express')().post('/a', function(req, res) {\n    var body = req.body;\n    exec('ls ' + body.dir);\n});\n";
    assert!(
        !analyse_src(src, Lang::JavaScript).is_empty(),
        "a field read off a whole-object source copy carries the source taint"
    );
}

#[test]
fn field_read_of_json_parse_result_fires() {
    let src = b"var exec = require('child_process').exec;\nrequire('express')().post('/a', function(req, res) {\n    var data = JSON.parse(req.body.payload);\n    exec(data.cmd);\n});\n";
    assert!(
        !analyse_src(src, Lang::JavaScript).is_empty(),
        "a field read off a parsed request payload carries the payload taint"
    );
}

#[test]
fn field_read_of_query_copy_xss_fires_ts() {
    let src = b"import express from 'express';\nconst app = express();\napp.get('/h', (req, res) => {\n    const q = req.query;\n    res.send('<h1>' + q.name + '</h1>');\n});\n";
    assert!(
        !analyse_src(src, Lang::TypeScript).is_empty(),
        "TS: a field read off a copied req.query reaches res.send"
    );
}

#[test]
fn object_literal_tainted_field_read_fires() {
    let src = b"function q(req, db) {\n    const obj = { safeField: 'SELECT 1', unsafeField: req.query.cmd };\n    return db.query(obj.unsafeField);\n}\nmodule.exports = { q };\n";
    assert!(
        !analyse_src(src, Lang::JavaScript).is_empty(),
        "the literal's tainted property must keep its taint"
    );
}

#[test]
fn object_literal_const_field_read_no_finding() {
    let src = b"function q(req, db) {\n    const obj = { safeField: 'SELECT 1', unsafeField: req.query.cmd };\n    return db.query(obj.safeField);\n}\nmodule.exports = { q };\n";
    let findings = analyse_src(src, Lang::JavaScript);
    assert!(
        findings.is_empty(),
        "the literal's constant property is clean, got {findings:?}"
    );
}

#[test]
fn object_literal_nested_const_field_read_no_finding() {
    let src = b"var exec = require('child_process').exec;\nfunction t(req) {\n    const cfg = { auth: { userName: req.query.name, template: '/usr/bin/whoami' } };\n    exec(cfg.auth.template);\n}\nmodule.exports = { t };\n";
    let findings = analyse_src(src, Lang::JavaScript);
    assert!(
        findings.is_empty(),
        "a constant nested property is clean, got {findings:?}"
    );
}

#[test]
fn object_literal_nested_tainted_field_read_fires() {
    let src = b"var exec = require('child_process').exec;\nfunction t(req) {\n    const cfg = { auth: { userName: req.query.name, template: '/usr/bin/whoami' } };\n    exec(cfg.auth.userName);\n}\nmodule.exports = { t };\n";
    assert!(
        !analyse_src(src, Lang::JavaScript).is_empty(),
        "a tainted nested property keeps its taint"
    );
}

#[test]
fn object_literal_spread_field_read_fires() {
    let src = b"var exec = require('child_process').exec;\nrequire('express')().post('/a', function(req, res) {\n    const o = { ...req.body, safe: 'x' };\n    exec(o.cmd);\n});\n";
    assert!(
        !analyse_src(src, Lang::JavaScript).is_empty(),
        "a spread can supply any property, so the read is not provably clean"
    );
}

#[test]
fn object_literal_ident_bound_to_constant_no_finding() {
    let src = b"var exec = require('child_process').exec;\nvar BIN = '/usr/bin/uptime';\nfunction t(req) {\n    const job = { bin: BIN, arg: req.query.a };\n    exec(job.bin);\n}\nmodule.exports = { t };\n";
    let findings = analyse_src(src, Lang::JavaScript);
    assert!(
        findings.is_empty(),
        "a property bound to an untainted identifier is clean, got {findings:?}"
    );
}

#[test]
fn field_read_validated_on_all_paths_matches_let_bound_twin() {
    // A property validated on every path before the sink is judged like its
    // let-bound twin: the object reaches the sink only through that
    // property, so the base object's taint must not bypass the validation.
    let inline = b"var exec = require('child_process').exec;\nrequire('express')().post('/a', function(req, res) {\n    var body = req.body;\n    if (!isValidDir(body.dir)) { return; }\n    exec('ls ' + body.dir);\n});\n";
    let let_bound = b"var exec = require('child_process').exec;\nrequire('express')().post('/a', function(req, res) {\n    var body = req.body;\n    var d = body.dir;\n    if (!isValidDir(d)) { return; }\n    exec('ls ' + d);\n});\n";
    let unvalidated = |fs: Vec<Finding>| fs.into_iter().filter(|f| !f.path_validated).count();
    assert_eq!(
        unvalidated(analyse_src(let_bound, Lang::JavaScript)),
        0,
        "let-bound twin: the validated flow is not reported as unvalidated"
    );
    assert_eq!(
        unvalidated(analyse_src(inline, Lang::JavaScript)),
        0,
        "inline field read validated on every path is not reported as unvalidated"
    );
}

#[test]
fn java_map_literal_keys_isolate_values_after_casted_reads() {
    let src = r#"
class Example {
  void query(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
    String input = request.getParameter("value");
    java.util.HashMap<String,Object> map = new java.util.HashMap<String,Object>();
    map.put("clean-key", "constant");
    map.put("input-key", input);
    String value = (String) map.get("input-key");
    statement.executeQuery("SELECT " + value);
    value = (String) map.get("clean-key");
    statement.executeQuery("SELECT " + value);
  }
}
"#;
    assert_eq!(lang_taint_sink_lines(src, "java"), vec![9]);
}

#[test]
fn java_map_unknown_keys_keep_taint_across_aliases() {
    let src = r#"
class Example {
  void query(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement, String key) throws Exception {
    String input = request.getParameter("value");
    java.util.Map<String,Object> knownWrite = new java.util.HashMap<>();
    java.util.Map<String,Object> knownAlias = knownWrite;
    knownAlias.put("input-key", input);
    String unknownResult = (String) knownWrite.get(key);
    statement.executeQuery("SELECT " + unknownResult);

    java.util.Map<String,Object> unknownWrite = new java.util.HashMap<>();
    java.util.Map<String,Object> unknownAlias = unknownWrite;
    String prefix = "input";
    unknownAlias.put(prefix + "-key", input);
    String knownResult = (String) unknownWrite.get("input-key");
    statement.executeQuery("SELECT " + knownResult);
  }
}
"#;
    assert_eq!(lang_taint_sink_lines(src, "java"), vec![9, 16]);
}

#[test]
fn java_map_copy_constructor_keeps_taint() {
    let src = br#"
class Example {
  void query(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
    String input = request.getParameter("value");
    java.util.HashMap<String,Object> map = new java.util.HashMap<>();
    map.put("input-key", input);
    java.util.HashMap<String,Object> copy = new java.util.HashMap<>(map);
    String value = (String) copy.get("input-key");
    statement.executeQuery("SELECT " + value);
  }
}
"#;
    let findings = analyse_src(src, Lang::Java);
    assert!(
        findings
            .iter()
            .any(|f| f.effective_sink_caps.contains(Cap::SQL_QUERY)),
        "{findings:?}"
    );
}

#[test]
fn java_map_literal_keys_isolate_values_in_helper_returns() {
    let src = r#"
class Example {
  void query(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
    String input = request.getParameter("value");
    String clean = readClean(input);
    statement.executeQuery("SELECT " + clean);
    String tainted = readTainted(input);
    statement.executeQuery("SELECT " + tainted);
    String escaped = readEscaped(input);
    statement.executeQuery("SELECT " + escaped);
  }

  private static String readClean(String input) {
    java.util.HashMap<String,Object> map = new java.util.HashMap<>();
    map.put("clean-key", "constant");
    map.put("input-key", input);
    String value = (String) map.get("input-key");
    value = (String) map.get("clean-key");
    return value;
  }

  private static String readTainted(String input) {
    java.util.HashMap<String,Object> map = new java.util.HashMap<>();
    map.put("input-key", input);
    String value = (String) map.get("input-key");
    return value;
  }

  private static String readEscaped(String input) {
    java.util.HashMap<String,Object> map = new java.util.HashMap<>();
    map.put("input-key", input);
    java.util.HashMap<String,Object> copy = new java.util.HashMap<>(map);
    String value = (String) copy.get("input-key");
    return value;
  }
}
"#;
    assert_eq!(lang_taint_sink_lines(src, "java"), vec![8, 10]);
}

#[test]
fn container_write_around_inline_source_keeps_container_taint_java() {
    // `parts.add(req.getParameter("x"))` is modelled as one op whose callee
    // is the inline source and whose outer call is the container write; the
    // receiver must stay with that op so the element taint lands in `parts`.
    let src = b"class A {\n  void h(javax.servlet.http.HttpServletRequest req) throws Exception {\n    java.util.List<String> parts = new java.util.ArrayList<>();\n    parts.add(req.getParameter(\"x\"));\n    Runtime.getRuntime().exec(parts.get(0));\n  }\n}\n";
    assert!(
        unvalidated_count(&analyse_src(src, Lang::Java)) > 0,
        "the request parameter stored in `parts` reaches exec"
    );
}

#[test]
fn field_stored_by_a_helper_that_returns_the_object_stays_tainted() {
    // `withName` writes its argument into a field and returns the object.
    let src = b"var cp = require('child_process');\nfunction withName(obj, name) { obj.name = name; return obj; }\nrequire('http').createServer(function(req, res) {\n  var job = withName({}, req.query.job);\n  cp.exec(job.name);\n});\n";
    assert!(
        !analyse_src(src, Lang::JavaScript).is_empty(),
        "the stored value is still reachable through the returned object"
    );
}

// Rust local maps keyed by literals and vectors with known contents keep one
// heap slot per element.  `headers.get(..)` is the source and
// `std::fs::read_to_string` the sink in each fixture.

const RUST_USER: &str =
    "    let user = headers.get(\"f\").unwrap().to_str().unwrap().to_string();\n";

fn rust_fixture(params: &str, body: &str) -> String {
    format!(
        "use std::collections::HashMap;\npub fn h(headers: &http::HeaderMap{params}) {{\n{RUST_USER}{body}}}\n"
    )
}

#[test]
fn rust_map_read_of_other_literal_key_is_clean() {
    let src = rust_fixture(
        "",
        "    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"name\", user);\n    m.insert(\"cfg\", \"/srv/app.toml\".to_string());\n    let p = m.get(\"cfg\").unwrap();\n    let _ = std::fs::read_to_string(p);\n",
    );
    assert_taint_clean("rust", &src);
}

const RUST_MAP_CONDITION: &str = r#"    let mut catalog = HashMap::new();
    catalog.insert("form", user.clone());
    catalog.insert("guide", "guide.txt".to_string());
    if let Some(entry) = catalog.get("guide") {
        let _ = std::fs::read_to_string(entry);
    }
"#;

#[test]
fn rust_map_if_let_reads_only_the_selected_literal() {
    let body = format!(
        "{RUST_MAP_CONDITION}    let other = catalog.get(\"form\").unwrap();\n    let _ = std::fs::read_to_string(other);\n"
    );
    for (body, lines) in [
        (body.clone(), vec![11]),
        (
            body.replace(r#"get("guide")"#, r#"get("form")"#),
            vec![8, 11],
        ),
    ] {
        assert_eq!(
            lang_taint_sink_lines(&rust_fixture("", &body), "rust"),
            lines
        );
    }
}

#[test]
fn rust_map_if_let_preserves_unproven_bindings() {
    for (from, to) in [
        ("if let", "while let"),
        (
            "if let",
            "let alias = &mut catalog; alias.insert(\"guide\", user.clone());\n    if let",
        ),
        ("if let", "records::refresh!();\n    if let"),
        ("Some(entry)", "Some(mut entry)"),
        ("let _ =", "let entry = &user;\n        let _ ="),
        (r#"get("guide")"#, "get(user.as_str())"),
    ] {
        let src = rust_fixture("", &RUST_MAP_CONDITION.replace(from, to));
        assert_taint_fires("rust", &src);
    }
    let body = RUST_MAP_CONDITION.replace("if let", "let entry = &user;\n    if let");
    for tail in [
        "    let _ = std::fs::read_to_string(entry);\n",
        "    else { let _ = std::fs::read_to_string(entry); }\n",
    ] {
        let src = rust_fixture("", &format!("{body}{tail}"));
        assert!(lang_taint_sink_lines(&src, "rust").contains(&11), "{src}");
    }
}

#[test]
fn rust_map_if_let_preserves_writes_through_a_copied_reference() {
    let body = RUST_MAP_CONDITION.replace(
        "let _ = std::fs::read_to_string(entry);",
        r#"let mut held = entry;
        let alias = &mut held;
        *alias = &user;
        let _ = std::fs::read_to_string(held);"#,
    );
    assert_eq!(
        lang_taint_sink_lines(&rust_fixture("", &body), "rust"),
        [11]
    );
}

#[test]
fn rust_map_shorthand_bindings_follow_their_scope() {
    let fixture = |between: &str| {
        let body = format!(
            r#"    let mut catalog = HashMap::new();
    catalog.insert("form", user.clone());
    catalog.insert("guide", "guide.txt".to_string());
    {between}
    let entry = catalog.get("guide").unwrap();
    let _ = std::fs::read_to_string(entry);
"#
        );
        format!(
            "{}struct Tag {{ catalog: u32 }}\nstruct Record {{ catalog: HashMap<&'static str, String> }}\n",
            rust_fixture("", &body)
        )
    };
    for unrelated in [
        "{ let Tag { catalog } = Tag { catalog: 1 }; }",
        "let _ = match (Tag { catalog: 1 }) { Tag { catalog } => 1 };",
    ] {
        assert_taint_clean("rust", &fixture(unrelated));
    }
    let rebound = r#"let mut incoming = HashMap::new();
    incoming.insert("guide", user);
    let record = Record { catalog: incoming };
    let Record { catalog } = record;"#;
    assert_taint_fires("rust", &fixture(rebound));
}

#[test]
fn rust_map_inline_source_under_other_key_is_clean() {
    let src = "use std::collections::BTreeMap;\npub fn h(headers: &http::HeaderMap) {\n    let mut m: BTreeMap<&str, String> = BTreeMap::new();\n    m.insert(\"name\", headers.get(\"f\").unwrap().to_str().unwrap().to_string());\n    m.insert(\"cfg\", \"/srv/app.toml\".to_string());\n    let p = m.get(\"cfg\").unwrap();\n    let _ = std::fs::read_to_string(p);\n}\n";
    assert_taint_clean("rust", src);
}

#[test]
fn rust_map_read_of_same_literal_key_is_tainted() {
    let src = rust_fixture(
        "",
        "    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"name\", user);\n    m.insert(\"cfg\", \"/srv/app.toml\".to_string());\n    let p = m.get(\"name\").unwrap();\n    let _ = std::fs::read_to_string(p);\n",
    );
    assert_taint_fires("rust", &src);
}

#[test]
fn rust_map_inline_source_read_back_is_tainted() {
    let src = "use std::collections::HashMap;\npub fn h(headers: &http::HeaderMap) {\n    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"name\", headers.get(\"f\").unwrap().to_str().unwrap().to_string());\n    let p = m.get(\"name\").unwrap();\n    let _ = std::fs::read_to_string(p);\n}\n";
    assert_taint_fires("rust", src);
}

#[test]
fn rust_map_read_through_non_literal_key_is_tainted() {
    for key in ["k", "&key"] {
        let src = rust_fixture(
            ", k: &str",
            &format!(
                "    let key = \"cfg\";\n    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"name\", user);\n    m.insert(\"cfg\", \"/srv/app.toml\".to_string());\n    let p = m.get({key}).unwrap();\n    let _ = std::fs::read_to_string(p);\n"
            ),
        );
        assert_taint_fires("rust", &src);
    }
}

#[test]
fn rust_map_iteration_is_tainted() {
    let src = rust_fixture(
        "",
        "    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"name\", user);\n    for v in m.values() {\n        let _ = std::fs::read_to_string(v);\n    }\n",
    );
    assert_taint_fires("rust", &src);
}

#[test]
fn rust_map_that_escapes_keeps_whole_container_taint() {
    let tails = [
        // Passed by `&mut` to a helper that may move values between keys.
        "    shuffle(&mut m);\n",
        // Captured by a closure.
        "    let mut f = || { let u = m.remove(\"name\").unwrap(); m.insert(\"cfg\", u); };\n    f();\n",
        // Captured by a closure passed straight to a call.
        "    (0..1).for_each(|_| { let u = m.remove(\"name\").unwrap(); m.insert(\"cfg\", u); });\n",
        // Borrowed into another binding.
        "    let alias = &mut m;\n    let u = alias.remove(\"name\").unwrap();\n    alias.insert(\"cfg\", u);\n",
    ];
    for tail in tails {
        let src = rust_fixture(
            "",
            &format!(
                "    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"name\", user);\n    m.insert(\"cfg\", \"/srv/app.toml\".to_string());\n{tail}    let p = m.get(\"cfg\").unwrap();\n    let _ = std::fs::read_to_string(p);\n"
            ),
        );
        let src = format!(
            "{src}fn shuffle(m: &mut HashMap<&'static str, String>) {{\n    let u = m.remove(\"name\").unwrap();\n    m.insert(\"cfg\", u);\n}}\n"
        );
        assert_taint_fires("rust", &src);
    }
}

#[test]
fn rust_vec_read_after_tainted_element_removed_is_clean() {
    let src = rust_fixture(
        "",
        "    let mut paths = vec![\"/srv/a.txt\".to_string()];\n    paths.push(user);\n    paths.push(\"/srv/b.txt\".to_string());\n    paths.remove(1);\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
    );
    assert_taint_clean("rust", &src);
}

#[test]
fn rust_vec_read_of_element_shifted_by_remove_is_tainted() {
    let src = rust_fixture(
        "",
        "    let mut paths = vec![\"/srv/a.txt\".to_string()];\n    paths.push(user);\n    paths.remove(0);\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
    );
    assert_taint_fires("rust", &src);
}

#[test]
fn rust_vec_with_unmodelled_writes_keeps_whole_container_taint() {
    let bodies = [
        // Iteration reads every element.
        "    let mut paths = vec![\"/srv/a.txt\".to_string()];\n    paths.push(user);\n    for p in paths.iter() {\n        let _ = std::fs::read_to_string(p);\n    }\n",
        // A closure reorders the elements.
        "    let mut paths = vec![\"/srv/a.txt\".to_string()];\n    paths.push(user);\n    let mut rot = || paths.rotate_left(1);\n    rot();\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
        // An insert inside a loop runs an unknown number of times.
        "    let mut paths = vec![\"/srv/a.txt\".to_string()];\n    for _ in 0..2 {\n        paths.insert(0, user.clone());\n    }\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
        // A method outside the model.
        "    let mut paths = Vec::new();\n    paths.push(\"/srv\".to_string());\n    paths.push(user);\n    let _ = std::fs::read_to_string(paths.join(\"/\"));\n",
        // A removal at a position that is not a literal.
        "    let mut paths = vec![\"/srv/a.txt\".to_string()];\n    paths.push(user);\n    let i = paths.len() - 2;\n    paths.remove(i);\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
        // A second call on the vector in the same statement.
        "    let mut paths = Vec::new();\n    paths.push(\"/srv/a.txt\".to_string());\n    paths.push(user);\n    let n = paths.len() + paths.remove(0).len();\n    let path = &paths[0];\n    let _ = (n, std::fs::read_to_string(path));\n",
    ];
    for body in bodies {
        assert_taint_fires("rust", &rust_fixture("", body));
    }
}

#[test]
fn rust_vec_literal_element_taint_is_kept() {
    let bodies = [
        "    let paths = vec![user];\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
        "    let paths = vec![\"/srv\".to_string(), user.clone()];\n    let path = &paths[1];\n    let _ = std::fs::read_to_string(path);\n",
        "    let paths = vec![user.clone()];\n    let path = paths.first().unwrap();\n    let _ = std::fs::read_to_string(path);\n",
        "    let mut paths = vec![user, \"/srv\".to_string()];\n    paths.pop();\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
    ];
    for body in bodies {
        assert_taint_fires("rust", &rust_fixture("", body));
    }
}

#[test]
fn rust_reads_without_arguments_keep_element_slots() {
    let bodies = [
        // `pop` drops the tainted element and `last` reads the other one.
        "    let mut paths = Vec::new();\n    paths.push(\"/srv/a.txt\".to_string());\n    paths.push(user);\n    paths.pop();\n    let path = paths.last().unwrap();\n    let _ = std::fs::read_to_string(path);\n",
        // Size checks do not touch the elements.
        "    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"name\", user);\n    m.insert(\"cfg\", \"/srv/app.toml\".to_string());\n    let n = m.len();\n    if m.contains_key(\"name\") && !m.is_empty() {\n        let p = m.get(\"cfg\").unwrap();\n        let _ = (n, std::fs::read_to_string(p));\n    }\n",
        "    let mut paths = Vec::new();\n    paths.push(\"/srv/a.txt\".to_string());\n    paths.push(user);\n    match 1 {\n        _ if paths.is_empty() => return,\n        _ => {}\n    }\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
    ];
    for body in bodies {
        assert_taint_clean("rust", &rust_fixture("", body));
    }
    let src = rust_fixture(
        "",
        "    let mut paths = Vec::new();\n    paths.push(\"/srv/a.txt\".to_string());\n    paths.push(user);\n    let path = paths.pop().unwrap();\n    let _ = std::fs::read_to_string(path);\n",
    );
    assert_taint_fires("rust", &src);
}

#[test]
fn rust_collection_changed_in_a_header_keeps_whole_container_taint() {
    let pushes = "    let mut paths = Vec::new();\n    paths.push(\"/srv/a.txt\".to_string());\n    paths.push(user);\n";
    let read = "    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n";
    let headers = [
        "    if paths.remove(0).is_empty() {\n        return;\n    }\n",
        "    while paths.remove(0).is_empty() {}\n",
        "    let r = &mut paths;\n    if r.remove(0).is_empty() {\n        return;\n    }\n",
        "    if rotate(&mut paths) {\n        return;\n    }\n",
        // Condition operands, match guards and `break` values have no
        // instruction of their own either.
        "    if paths.len() > 1 && paths.remove(0).is_empty() {\n        return;\n    }\n",
        "    match 1 {\n        _ if paths.remove(0).is_empty() => return,\n        _ => {}\n    }\n",
        "    let n = loop {\n        break paths.remove(0).len();\n    };\n    let _ = n;\n",
    ];
    for header in headers {
        let src = format!(
            "{}fn rotate(v: &mut Vec<String>) -> bool {{\n    v.rotate_left(1);\n    false\n}}\n",
            rust_fixture("", &format!("{pushes}{header}{read}"))
        );
        assert_taint_fires("rust", &src);
    }
}

#[test]
fn rust_collection_written_outside_the_heap_stays_tainted() {
    let bodies = [
        // Values replaced through `iter_mut`.
        "    let mut m: HashMap<&str, String> = HashMap::new();\n    m.insert(\"cfg\", \"/srv/app.toml\".to_string());\n    for (_, v) in m.iter_mut() {\n        *v = user.clone();\n    }\n    let p = m.get(\"cfg\").unwrap();\n    let _ = std::fs::read_to_string(p);\n",
        "    let mut paths = vec![\"/srv/a.txt\".to_string()];\n    for p in paths.iter_mut() {\n        *p = user.clone();\n    }\n    let path = &paths[0];\n    let _ = std::fs::read_to_string(path);\n",
        // An element borrowed mutably.
        "    let mut groups = vec![Vec::new()];\n    let g = &mut groups[0];\n    g.push(user);\n    let first = &groups[0];\n    let _ = std::fs::read_to_string(&first[0]);\n",
    ];
    for body in bodies {
        assert_taint_fires("rust", &rust_fixture("", body));
    }
}
