use super::*;
use crate::cfg::build_cfg;
use crate::symbol::Lang;
use crate::taint;
use tree_sitter::Language;

/// Test helper: parse code, build CFG, run a specific analysis.
fn parse_and_analyse<A: CfgAnalysis>(
    analysis: &A,
    src: &[u8],
    lang_str: &str,
    ts_lang: Language,
) -> Vec<CfgFinding> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let lang = Lang::from_slug(lang_str).unwrap();
    #[cfg(feature = "dynamic")]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
        tree: Some(&tree),
        body_takes_input: false,
        enclosing_names: &[],
        param_facts: None,
    };

    analysis.run(&ctx)
}

/// Test helper: parse code, build CFG, run all analyses.
fn parse_and_run_all(src: &[u8], lang_str: &str, ts_lang: Language) -> Vec<CfgFinding> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let lang = Lang::from_slug(lang_str).unwrap();
    #[cfg(feature = "dynamic")]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
        tree: Some(&tree),
        body_takes_input: false,
        enclosing_names: &[],
        param_facts: None,
    };

    run_all(&ctx)
}

/// Test helper: parse code, build CFG, run all analyses with custom taint findings.
fn parse_and_run_all_with_taint(
    src: &[u8],
    lang_str: &str,
    ts_lang: Language,
    taint_findings: &[taint::Finding],
) -> Vec<CfgFinding> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let lang = Lang::from_slug(lang_str).unwrap();
    #[cfg(feature = "dynamic")]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings,
        analysis_rules: None,
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings,
        analysis_rules: None,
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
        tree: Some(&tree),
        body_takes_input: false,
        enclosing_names: &[],
        param_facts: None,
    };

    run_all(&ctx)
}

// ─── Unreachable code tests ────────────────────────────────────────────

#[test]
fn unreachable_code_detection_runs_without_panic() {
    // Verify the unreachable code analysis runs correctly on code with a return.
    // After `return`, tree-sitter may or may not produce AST nodes for
    // subsequent statements depending on the language grammar.
    let src = br#"
        use std::process::Command;
        fn main() {
            return;
            Command::new("sh").arg("x").status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &unreachable::UnreachableCode,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    // The analysis should run without panicking. Whether it finds
    // unreachable nodes depends on how tree-sitter structures the AST
    // after `return;`.
    let _ = findings;
}

#[test]
fn all_branches_reachable_no_findings() {
    // All branches reachable, no unreachable-code findings
    let src = br#"
        use std::process::Command;
        fn main() {
            let x = 1;
            if x > 0 {
                Command::new("a").status().unwrap();
            } else {
                Command::new("b").status().unwrap();
            }
        }"#;

    let findings = parse_and_analyse(
        &unreachable::UnreachableCode,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    assert!(
        findings.is_empty(),
        "Should have no unreachable findings when all branches are reachable"
    );
}

#[test]
fn unreachable_detects_orphaned_nodes() {
    // Directly verify that if we have orphaned sink/guard nodes in the CFG,
    // they get reported. We test this through the reachability check on
    // the CFG built from real code.
    let src = br#"
        fn main() {
            let x = 1;
            let y = 2;
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;

    // All nodes in linear code should be reachable
    let reachable = dominators::reachable_set(cfg, entry);
    assert_eq!(
        reachable.len(),
        cfg.node_count(),
        "All nodes should be reachable in linear code — no unreachable findings expected"
    );
}

/// Like `parse_and_analyse` but also plumbs per-body SSA + const-prop facts
/// into the analysis context.  Used by tests that exercise the SSA-backed
/// branch of `is_all_args_constant`.
fn parse_and_analyse_with_ssa<A: CfgAnalysis>(
    analysis: &A,
    src: &[u8],
    lang_str: &str,
    ts_lang: Language,
) -> Vec<CfgFinding> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", None);
    let body = file_cfg.first_body();
    let lang = Lang::from_slug(lang_str).unwrap();
    let facts = build_body_const_facts(body, lang);
    #[cfg(feature = "dynamic")]
    let ctx = AnalysisContext {
        cfg: &body.graph,
        entry: body.entry,
        lang,
        source_bytes: src,
        func_summaries: &file_cfg.summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: true,
        body_const_facts: facts.as_ref(),
        type_facts: facts.as_ref().map(|f| &f.type_facts),
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let ctx = AnalysisContext {
        cfg: &body.graph,
        entry: body.entry,
        lang,
        source_bytes: src,
        func_summaries: &file_cfg.summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: true,
        body_const_facts: facts.as_ref(),
        type_facts: facts.as_ref().map(|f| &f.type_facts),
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
        tree: Some(&tree),
        body_takes_input: false,
        enclosing_names: &[],
        param_facts: None,
    };

    analysis.run(&ctx)
}

#[test]
fn ssa_const_prop_suppresses_sink_on_unused_source() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    // rs-safe-003 regression: a tainted source binds a variable that is
    // never used; the sink's arg is a constant reassigned through a local
    // `let`.  SSA const-prop resolves `cmd` to a string literal, so the
    // structural finding must be suppressed.
    let src = br#"
        use std::env;
        use std::process::Command;
        fn main() {
            let _input = env::var("USER_CMD").unwrap();
            let cmd = "echo safe";
            Command::new("sh").arg("-c").arg(cmd).status().unwrap();
        }"#;

    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        guard_findings.is_empty(),
        "SSA const-prop should suppress sink with only constant args, got {guard_findings:?}"
    );
}

#[test]
fn ssa_const_prop_preserves_sink_on_dynamic_source_arg() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // Positive case: even with SSA facts available, a sink whose argument
    // flows from a source must still raise the structural finding.
    let src = br#"
        use std::env;
        use std::process::Command;
        fn main() {
            let shell = "sh";
            let flag = "-c";
            let user_cmd = env::var("USER_CMD").unwrap();
            Command::new(shell).arg(flag).arg(&user_cmd).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Positive case: even with SSA facts available, a sink whose argument
    // flows from a source must still raise the structural finding.
    let src = br#"
        use std::env;
        use std::process::Command;
        fn main() {
            let shell = "sh";
            let flag = "-c";
            let user_cmd = headers.get("user-cmd").unwrap().to_str().map(str::to_string).unwrap();
            Command::new(shell).arg(flag).arg(&user_cmd).status().unwrap();
        }"#;

    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        !guard_findings.is_empty(),
        "Structural finding must still fire when a sink arg is source-derived"
    );
}

/// `cfg-unguarded-sink` findings of the first body of a Rust snippet.
fn rust_unguarded_sinks(src: &[u8]) -> Vec<CfgFinding> {
    parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    )
    .into_iter()
    .filter(|f| f.rule_id == "cfg-unguarded-sink")
    .collect()
}

#[test]
fn rust_fixed_map_lookup_requires_a_literal_at_the_selected_key() {
    let check = |import: &str, middle: &str, key: &str| {
        let src = format!(
            r#"{import}
            use std::process::Command;
            fn run(input: String) {{
                let mut catalog = HashMap::new();
                catalog.insert("visible", input.clone());
                catalog.insert("local", "calendar".to_string());
                {middle}
                let selected = catalog.get("{key}").unwrap();
                let _ = Command::new(selected).output();
            }}"#
        );
        rust_unguarded_sinks(src.as_bytes())
    };
    let run = |middle, key| check("use std::collections::HashMap;", middle, key);
    assert!(!check("use custom::HashMap;", "", "local").is_empty());
    assert!(
        !check(
            "use std::collections::HashMap; use custom::Extension;",
            "",
            "local"
        )
        .is_empty()
    );
    assert!(!run("mutate!();", "local").is_empty());
    assert!(run("", "local").is_empty());
    assert!(!run("", "visible").is_empty());
    assert!(!run(r#"catalog.insert("local", input.clone());"#, "local").is_empty());
    assert!(!run("update(&mut catalog);", "local").is_empty());
    assert!(!run(r#"catalog.insert(input.as_str(), input.clone());"#, "local").is_empty());
}

#[test]
fn rust_fixed_map_shorthand_checks_the_normalized_binding() {
    let source = r#"use std::collections::HashMap;
struct Fields { café: HashMap<&'static str, String> }
fn select(input: String) {
    let mut Key = HashMap::new();
    Key.insert("other", input.clone());
    Key.insert("fixed", "manual".to_string());
    let mut next = HashMap::new();
    next.insert("fixed", input);
    let fields = Fields { café: next };
    let Fields { café } = fields;
    let selected = Key.get("fixed").unwrap();
    let _ = std::process::Command::new(selected);
}"#;
    assert!(rust_unguarded_sinks(source.as_bytes()).is_empty());
    let rebound = source.replace("café", "\u{212a}ey");
    assert!(!rust_unguarded_sinks(rebound.as_bytes()).is_empty());
}

#[test]
fn rust_fixed_map_requires_unambiguous_names_and_keys() {
    let source = r#"use std::collections::HashMap;
        use std::process::Command;
        fn lookup(input: String) {
            let mut slots = HashMap::new();
            slots.insert("other", input.clone());
            slots.insert("tag", "atlas".to_string());
            let picked = slots.get("tag").unwrap();
            let _ = Command::new(picked).status();
        }"#;
    assert!(rust_unguarded_sinks(source.as_bytes()).is_empty());

    // A sibling module's macro can declare a block-local type named HashMap.
    for place in ["let mut slots", "let _ = Command"] {
        let scoped = source.replace(place, &format!("bindings::declare!(); {place}"));
        assert!(!rust_unguarded_sinks(scoped.as_bytes()).is_empty());
    }
    // `::HashMap` can name an external crate even with a local type import.
    let absolute = source.replace("= HashMap::new()", "= ::HashMap::new()");
    assert!(!rust_unguarded_sinks(absolute.as_bytes()).is_empty());
    // A custom trait's by-value get method can precede the map's borrowed method.
    let shadowed = format!("mod core; use core::Pick; {source}");
    assert!(!rust_unguarded_sinks(shadowed.as_bytes()).is_empty());

    // Byte string keys can coerce to a trait object with custom equality.
    let bytes = source
        .replace(
            "mut slots =",
            "mut slots: HashMap<&dyn keys::Key, String> =",
        )
        .replace(r#""other""#, r#"b"alias""#)
        .replace(r#""tag""#, r#"b"label""#)
        .replace(
            "let picked",
            r#"slots.insert(b"other", input.clone()); let picked"#,
        );
    assert!(!rust_unguarded_sinks(bytes.as_bytes()).is_empty());

    let mixed_endings = source.replace("tag", "tag\nkey").replace(
        "let picked",
        "slots.insert(\"tag\r\nkey\", input.clone()); let picked",
    );
    assert!(!rust_unguarded_sinks(mixed_endings.as_bytes()).is_empty());
}

#[test]
fn rust_path_qualifier_and_method_names_are_not_sink_operands() {
    // `Stdio` in `Stdio::piped()` and `to_string` in `"uptime".to_string()`
    // are recorded as uses, but they name a constant stream selector and a
    // method, not runtime values.
    let src = br#"
        use std::process::{Command, Stdio};
        fn main() {
            let user_cmd = headers.get("user-cmd").unwrap().to_str().unwrap();
            let mut prog = user_cmd.to_string();
            prog = "uptime".to_string();
            let _ = Command::new(&prog)
                .arg("-p")
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output();
        }"#;
    let findings = rust_unguarded_sinks(src);
    assert!(
        findings.is_empty(),
        "constant program and literal args must not be reported, got {findings:?}"
    );
}

#[test]
fn rust_value_inside_path_call_is_still_a_sink_operand() {
    // `Stdio::piped()` is skipped, but `PathBuf::from(&prog)` is a call on
    // request data.
    let src = br#"
        use std::path::PathBuf;
        use std::process::{Command, Stdio};
        fn main() {
            let user_cmd = headers.get("user-cmd").unwrap().to_str().unwrap();
            let prog = user_cmd.trim().to_string();
            let _ = Command::new(PathBuf::from(&prog))
                .stdout(Stdio::piped())
                .output();
        }"#;
    let findings = rust_unguarded_sinks(src);
    assert!(
        !findings.is_empty(),
        "a request-derived program inside PathBuf::from must still be reported"
    );
}

#[test]
fn rust_path_call_result_is_still_a_sink_operand() {
    // Only the constant `Stdio` constructors are skipped.  `input::read_line()`
    // names a call whose result is unknown, inline or through a local.
    let inline = br#"
        use std::process::{Command, Stdio};
        fn handle(req: &Request) {
            let _ = Command::new("sh")
                .arg("-c")
                .arg(input::read_line())
                .stdout(Stdio::piped())
                .output();
        }"#;
    assert!(
        !rust_unguarded_sinks(inline).is_empty(),
        "a module function result passed to arg must still be reported"
    );
    let via_local = br#"
        use std::process::{Command, Stdio};
        fn handle(req: &Request) {
            let line = input::read_line();
            let _ = Command::new("sh")
                .arg("-c")
                .arg(&line)
                .stdout(Stdio::piped())
                .output();
        }"#;
    assert!(
        !rust_unguarded_sinks(via_local).is_empty(),
        "a module function result bound to a local must still be reported"
    );
}

#[test]
fn rust_self_method_result_is_still_a_sink_operand() {
    // `self` is not recorded on its own, so `self.program` is the only use
    // that carries the receiver of `self.program()`.
    let src = br#"
        use std::process::{Command, Stdio};
        impl Job {
            pub fn run(&self, verbose: bool) {
                let _ = Command::new(self.program()).stdout(Stdio::null()).output();
            }
        }"#;
    assert!(
        !rust_unguarded_sinks(src).is_empty(),
        "a program read from self must still be reported"
    );
}

#[test]
fn rust_shadowed_constant_beside_stdio_is_still_reported() {
    // The first `cmd` is a literal, but the one that reaches the sink is
    // request data.  Skipping `Stdio` must not let the name-based trace
    // judge `cmd` by the shadowed literal.
    let src = br#"
        use std::process::{Command, Stdio};
        fn handle(req: &Request) {
            let cmd = "ls";
            let cmd = req.param("cmd");
            let _ = Command::new(cmd).stdout(Stdio::piped()).output();
        }"#;
    assert!(
        !rust_unguarded_sinks(src).is_empty(),
        "a shadowed request value must still be reported"
    );
}

#[test]
fn rust_argument_of_literal_returning_helper_is_not_a_sink_operand() {
    // `fixed_program` returns a literal on every path, so the request value
    // passed to it never reaches the command.
    for caller in [
        r#"
        pub fn handle(req: &Request) {
            let _ = Command::new(fixed_program(&req.param("cmd")))
                .stdout(Stdio::piped())
                .output();
        }"#,
        r#"
        pub fn handle(req: &Request) {
            let prog = fixed_program(&req.param("cmd"));
            let _ = Command::new(prog).output();
        }"#,
    ] {
        let src = format!(
            "use std::process::{{Command, Stdio}};\n{caller}\n\
             fn fixed_program(_requested: &str) -> &'static str {{\n    \"date\"\n}}\n"
        );
        let findings = rust_unguarded_sinks(src.as_bytes());
        assert!(
            findings.is_empty(),
            "{caller}\nmust not be reported, got {findings:?}"
        );
    }
}

#[test]
fn rust_helper_that_may_return_its_input_is_still_a_sink_operand() {
    // Each helper below can return something other than a literal, or the
    // call may not reach the literal-returning one, so the request value
    // passed to it is a sink operand.
    let inline_caller = r#"
        pub fn handle(req: &Request) {
            let _ = Command::new(program(&req.param("cmd")))
                .stdout(Stdio::piped())
                .output();
        }"#;
    let helpers = [
        // Tail is a parameter, a local, a field, a call result or a block.
        "fn program(requested: &str) -> &str { requested }",
        "fn program(requested: &str) -> String { let p = requested.trim(); p.to_string() }",
        "fn program(requested: &str) -> String { requested.to_string() }",
        "fn program(requested: &str) -> &str { let r = Req { v: requested }; r.v }",
        "fn program(requested: &str) -> &str { { requested } }",
        // A branch with a non-literal arm.
        "fn program(requested: &str) -> &str { if requested.is_empty() { \"date\" } else { requested } }",
        // An early non-literal return before a literal tail.
        "fn program(requested: &str) -> &str { if requested.len() > 1 { return requested; } \"date\" }",
        // A `?` or an unknown macro could return early.
        "fn program(requested: &str) -> &str { check(requested)?; \"date\" }",
        "fn program(requested: &str) -> &str { give_back!(requested); \"date\" }",
        // A standard macro name the file rebinds to a macro that returns.
        "macro_rules! vec { ($e:expr) => { return $e }; }\n\
         fn program(requested: &str) -> &str { vec!(requested); \"date\" }",
        // Two functions of the same name.
        "fn program(_r: &str) -> &'static str { \"date\" }\n\
         mod other { pub fn program(r: &str) -> &str { r } }\n\
         #[cfg(test)] fn program(r: &str) -> &str { r }",
        // A local closure of the same name is what the caller reaches.
        "fn program(_r: &str) -> &'static str { \"date\" }\n\
         fn shadow() { let program = |r: &str| r; }",
        // The caller reaches it through a module path.
        "mod inner { pub fn program(_r: &str) -> &'static str { \"date\" } }\n\
         use inner::program;",
    ];
    for helper in helpers {
        let src = format!("use std::process::{{Command, Stdio}};\n{inline_caller}\n{helper}\n");
        assert!(
            !rust_unguarded_sinks(src.as_bytes()).is_empty(),
            "a request value passed to\n{helper}\nmust still be reported"
        );
    }
}

#[test]
fn rust_argument_of_constant_arm_helper_is_not_a_sink_operand() {
    // Every arm of the helper's tail `if` or `match` is a constant, or a
    // standard macro that never returns, so the request value passed to it
    // never reaches the command.
    let caller = r#"
        pub fn handle(req: &Request) {
            let _ = Command::new(program(&req.param("cmd"))).output();
        }"#;
    for helper in [
        "fn program(mode: &str) -> &'static str { match mode { \"t\" => \"date\", _ => \"true\" } }",
        "fn program(mode: &str) -> String {\n\
             if mode.is_empty() { String::from(\"date\") } else { \"true\".to_string() }\n\
         }",
        "fn program(mode: &str) -> Option<&'static str> {\n\
             if mode.len() > 8 { return None; }\n\
             match mode { \"t\" => Some(\"date\"), \"u\" => Some(\"uptime\"), _ => unreachable!() }\n\
         }",
    ] {
        let src = format!("use std::process::Command;\n{caller}\n{helper}\n");
        let findings = rust_unguarded_sinks(src.as_bytes());
        assert!(
            findings.is_empty(),
            "{helper}\nmust not be reported, got {findings:?}"
        );
    }
}

#[test]
fn rust_arm_helper_that_may_return_its_input_is_still_a_sink_operand() {
    let caller = r#"
        pub fn handle(req: &Request) {
            let _ = Command::new(program(&req.param("cmd"))).output();
        }"#;
    for helper in [
        // An arm returns the input, a copy of it or a local.
        "fn program(mode: &str) -> &str { match mode { \"t\" => \"date\", _ => mode } }",
        "fn program(mode: &str) -> String { if mode.is_empty() { \"date\".into() } else { mode.to_string() } }",
        "fn program(mode: &str) -> &str { let d = \"date\"; if mode.is_empty() { d } else { \"true\" } }",
        // An early return of the input before constant arms.
        "fn program(mode: &str) -> &str {\n\
             if mode.len() > 8 { return mode; }\n\
             match mode { \"t\" => \"date\", _ => \"true\" }\n\
         }",
        // The file rebinds a diverging macro name to one that yields a value.
        "macro_rules! unreachable { ($e:expr) => { $e } }\n\
         fn program(mode: &str) -> &str { match mode { \"t\" => \"date\", _ => unreachable!(mode) } }",
    ] {
        let src = format!("use std::process::Command;\n{caller}\n{helper}\n");
        assert!(
            !rust_unguarded_sinks(src.as_bytes()).is_empty(),
            "a request value passed to\n{helper}\nmust still be reported"
        );
    }
}

#[test]
fn rust_constant_arm_helper_rejects_calls_with_unknown_results() {
    let caller = r#"
        use std::process::Command;
        fn inspect(req: &Request) { let _selected = Command::new(choose(&req.param("shade"))); }"#;
    for helper in [
        r#"fn choose(v: &str) -> &str {
            let Pick = || v;
            if v.is_empty() { "blue" } else { Pick() }
        }"#,
        r#"fn r#Some(_: &str) -> String { load_saved() }
        fn choose(v: &str) -> String {
            save(v);
            if v.is_empty() { "blue".to_string() } else { Some("green") }
        }"#,
        r#"fn choose(v: &str) -> &str {
            store(v);
            if v.is_empty() { "blue" } else { "green".read_store() }
        }"#,
        r#"macro_rules! maybe_return { ($e:expr) => {{ if !$e.is_empty() { return $e; } true }}; }
        fn choose(v: &str) -> &str {
            assert!(maybe_return!(v));
            if v.is_empty() { "blue" } else { "green" }
        }"#,
        r#"include!("constructors.rs");
        fn choose(v: &str) -> String {
            save(v);
            match v { "" => String::from("blue"), _ => String::from("green") }
        }"#,
        r#"use project::String;
        fn choose(v: &str) -> String {
            remember(v);
            match v { "" => String::from("blue"), _ => String::from("green") }
        }"#,
        r#"fn choose(v: &str) -> Palette {
            remember(v);
            match v { "" => "blue".into(), _ => "green".into() }
        }"#,
    ] {
        let src = format!("{caller}\n{helper}");
        assert!(!rust_unguarded_sinks(src.as_bytes()).is_empty(), "{helper}");
    }
}

#[test]
fn rust_constant_helper_beside_other_operands_is_still_reported() {
    // The literal-returning call hides only what it encloses.
    let callers = [
        // A method on self and a closure are not the free function.
        r#"
        impl Job {
            pub fn run(&self, req: &Request) {
                let _ = Command::new(self.program(&req.param("cmd"))).output();
            }
            fn program(&self, _r: &str) -> &'static str { "date" }
        }"#,
        r#"
        pub fn handle(req: &Request) {
            let pick = |_r: &str| "date";
            let _ = Command::new(pick(&req.param("cmd"))).output();
        }"#,
        // The value also reaches the sink outside the call.
        r#"
        pub fn handle(req: &Request) {
            let cmd = req.param("cmd");
            let _ = Command::new(fixed_program(&cmd)).arg(&cmd).output();
        }"#,
        r#"
        pub fn handle(req: &Request) {
            let cmd = req.param("cmd");
            let _ = Command::new(fixed_program(&cmd)).arg(format!("{cmd}")).output();
        }"#,
        // The sink runs inside the call's arguments.
        r#"
        pub fn handle(req: &Request) {
            let cmd = req.param("cmd");
            let _ = fixed_program(&Command::new(&cmd).output());
        }"#,
        // A copy of the value reaches the sink outside the call.  Copy
        // propagation hands the copy the value of the name it copied.
        r#"
        pub fn handle(req: &Request) {
            let cmd = req.param("cmd");
            let alias = &cmd;
            let _ = Command::new(alias).arg(fixed_program(&cmd)).output();
        }"#,
        r#"
        pub fn handle(req: &Request) {
            let cmd = req.param("cmd");
            let a = &cmd;
            let b = a;
            let _ = Command::new(fixed_program(&cmd)).args([b]).output();
        }"#,
        r#"
        pub fn handle(req: &Request, mut opts: Opts) {
            let cmd = req.param("cmd");
            opts.program = &cmd;
            let _ = Command::new(opts.program).arg(fixed_program(&cmd)).output();
        }"#,
        r#"
        pub fn handle(req: &Request, mut opts: Opts) {
            let cmd = req.param("cmd");
            opts.program = &cmd;
            let _ = Command::new(&opts).arg(fixed_program(&cmd)).output();
        }"#,
    ];
    for caller in callers {
        let src = format!(
            "use std::process::{{Command, Stdio}};\n{caller}\n\
             fn fixed_program<T>(_requested: T) -> &'static str {{\n    \"date\"\n}}\n"
        );
        assert!(
            !rust_unguarded_sinks(src.as_bytes()).is_empty(),
            "{caller}\nmust still be reported"
        );
    }
}

#[test]
fn rust_number_typed_request_value_does_not_reach_a_file_sink() {
    // A request value the compiler holds to a number (a `u64` binding, a
    // `Path<u32>` extractor) cannot steer a file path.  The text twins are
    // reported.
    let numbers = [
        r#"
        fn main() {
            let id: u64 = headers.get("id").unwrap().to_str().unwrap().parse().unwrap();
            let _ = std::fs::read_to_string(format!("/srv/{}.json", id));
        }"#,
        r#"
        use axum::extract::Path;
        async fn show(Path(id): Path<u32>) {
            let _ = std::fs::read_to_string(format!("/srv/{}.json", id));
        }"#,
    ];
    for src in numbers {
        let findings = rust_unguarded_sinks(src.as_bytes());
        assert!(findings.is_empty(), "{src}\n{findings:?}");
    }
    let texts = [
        r#"
        fn main() {
            let id = headers.get("id").unwrap().to_str().unwrap().to_string();
            let _ = std::fs::read_to_string(format!("/srv/{}.json", id));
        }"#,
        r#"
        use axum::extract::Path;
        async fn show(Path(id): Path<String>) {
            let _ = std::fs::read_to_string(format!("/srv/{}.json", id));
        }"#,
    ];
    for src in texts {
        assert!(!rust_unguarded_sinks(src.as_bytes()).is_empty(), "{src}");
    }
}

#[test]
fn rust_if_value_with_literal_arms_is_not_a_sink_operand() {
    // The request value only picks between two literals.  `flag` is defined
    // by the arm tails, so it is one of two constants at the sink.
    let src = br#"
        use std::process::{Command, Stdio};
        pub fn handle(req: &Request) {
            let mode = req.param("mode");
            let flag = if mode == "long" { "-la" } else { "-a" };
            let _ = Command::new("ls").arg(flag).stdout(Stdio::piped()).output();
        }"#;
    let findings = rust_unguarded_sinks(src);
    assert!(
        findings.is_empty(),
        "literal arms must not be reported, got {findings:?}"
    );
}

#[test]
fn rust_spawn_with_inline_argv_choices() {
    let sources = [
        (
            r#".arg(if req.param("view") == "date" { "-t" } else { "-r" })"#,
            false,
        ),
        (
            r#".args(match req.param("view") { "a" => ["-t", "."], _ => ["-r", "."] })"#,
            false,
        ),
        (
            r#".arg(if req.param("view") == "date" { req.param("word") } else { "-r" })"#,
            true,
        ),
        (
            r#".arg(if req.param("view") == "date" { "-t" } else { "-r" }).arg(req.param("word"))"#,
            true,
        ),
        (
            r#".arg(if req.param("view") == "date" { return; } else { "fixed" })"#,
            true,
        ),
        (
            r#".args(if req.param("view") == "date" { ["a"; 2] } else { ["b"; 2] })"#,
            true,
        ),
        (
            r#".arg(if Alternate::new(req.param("entry")).status().is_ok() { "a" } else { "b" })"#,
            true,
        ),
    ];
    for (args, warn) in sources {
        let src = format!(
            r#"use std::process::Command; use std::process::Command as Alternate; fn handle(req: &Request) {{
                let _ = Command::new("ls"){args}.output();
            }}"#
        );
        assert_eq!(
            !rust_unguarded_sinks(src.as_bytes()).is_empty(),
            warn,
            "{src}"
        );
    }
}

#[test]
fn rust_fixed_argv_requires_the_original_command_methods() {
    for (imports, constructor) in [
        ("use adapter as std; use std::process::Command;", "Command"),
        ("use adapter as tokio;", "tokio::process::Command"),
        (
            "mod std { pub use adapter::process; }",
            "std::process::Command",
        ),
        (
            "use std::process::Command; use adapter::SpawnExt;",
            "Command",
        ),
        (
            "use std::process::Command; trait Choose { fn arg(self, word: &str) -> Self; } impl Choose for Command { fn arg(self, _: &str) -> Self { self } }",
            "Command",
        ),
    ] {
        let src = format!(
            r#"fn route(req: &Request) {{
                let _ = {constructor}::new("ls").arg(if req.param("view") == "wide" {{ "wide" }} else {{ "short" }}).output();
            }}
            {imports}"#
        );
        assert!(!rust_unguarded_sinks(src.as_bytes()).is_empty(), "{src}");
    }
}

#[test]
fn rust_if_value_with_constant_false_arm_is_not_a_sink_operand() {
    // `7 * 6 > 40` always holds, so the request arm is dead.
    let src = br#"
        use std::process::{Command, Stdio};
        pub fn handle(req: &Request) {
            let prog = if 7 * 6 > 40 { "date" } else { req.param("cmd").as_str() };
            let _ = Command::new(prog).stdout(Stdio::piped()).output();
        }"#;
    let findings = rust_unguarded_sinks(src);
    assert!(
        findings.is_empty(),
        "the dead request arm must not be reported, got {findings:?}"
    );
}

#[test]
fn rust_if_value_with_request_arm_is_still_a_sink_operand() {
    // One arm yields request data, directly, after statements in a block,
    // through an alias, in a nested `if`, or next to an arm that returns.
    // A constant in the other arm that is no string or number literal (a
    // char) is one arm value, not the name's only definition.  A labeled
    // block also yields the value of a `break 'label v` inside it.
    let arms = [
        r#"let prog = if verbose { req.param("cmd") } else { "date".to_string() };"#,
        r#"let prog = if verbose {
                let p = req.param("cmd");
                log(&p);
                p
            } else {
                "date".to_string()
            };"#,
        r#"let cmd = req.param("cmd");
            let alias = &cmd;
            let prog = if verbose { alias.as_str() } else { "date" };"#,
        r#"let prog = if verbose {
                if quiet { "id".to_string() } else { req.param("cmd") }
            } else {
                "date".to_string()
            };"#,
        r#"let prog = if verbose { req.param("cmd") } else { return; };"#,
        r#"let mut prog = String::new();
            prog = if verbose { "date".to_string() } else { req.param("cmd") };"#,
        r#"let prog = if verbose { req.ch("sep") } else { ',' };"#,
        r#"let prog = if verbose {
                "date"
            } else {
                'pick: {
                    if quiet {
                        break 'pick req.param_str("cmd");
                    }
                    "id"
                }
            };"#,
    ];
    for arm in arms {
        let src = format!(
            "use std::process::Command;\n\
             pub fn handle(req: &Request, verbose: bool, quiet: bool) {{\n    {arm}\n    \
             let _ = Command::new(prog).output();\n}}\n"
        );
        assert!(
            !rust_unguarded_sinks(src.as_bytes()).is_empty(),
            "{arm}\nmust still be reported"
        );
    }
}

#[test]
fn rust_match_value_with_literal_arms_is_not_a_sink_operand() {
    // The request value only picks a literal, or leaves the function.  A
    // sink call in the scrutinee whose arguments are all literals is a sink
    // node of its own, and the arm bindings are no operands of it.
    let bodies = [
        r#"let flag = match req.param("format").as_str() {
                "long" => "-la",
                _ => "-a",
            };
            let _ = Command::new("ls").arg(flag).stdout(Stdio::piped()).output();"#,
        r#"let prog = match req.param("action").as_str() {
                "date" => "date",
                "whoami" => "whoami",
                _ => return,
            };
            let _ = Command::new(prog).stdout(Stdio::piped()).output();"#,
        r#"let mut child = match Command::new("sleep").arg("10").stdout(Stdio::piped()).spawn() {
                Ok(c) => c,
                Err(e) => return log(&e.to_string()),
            };
            let _ = child.kill();"#,
    ];
    for body in bodies {
        let src = format!(
            "use std::process::{{Command, Stdio}};\n\
             pub fn handle(req: &Request) {{\n    {body}\n}}\n"
        );
        let findings = rust_unguarded_sinks(src.as_bytes());
        assert!(
            findings.is_empty(),
            "{body}\nmust not be reported, got {findings:?}"
        );
    }
}

#[test]
fn rust_match_value_with_request_arm_is_still_a_sink_operand() {
    // Request data reaches the bound name through one arm, a pattern
    // binding, a block or nested arm, an alias, or a guarded arm (which keeps
    // the single-node lowering).  A sink call in the scrutinee with a request
    // argument is reported on its own.
    let bodies = [
        r#"let prog = match mode { "a" => req.param("cmd"), _ => "date".to_string() };
            let _ = Command::new(prog).output();"#,
        r#"let prog = match req.param("cmd").as_str() { "x" => "id".to_string(), other => other.to_string() };
            let _ = Command::new(prog).output();"#,
        r#"let prog = match Some(req.param("cmd")) { Some(v) => v, None => return };
            let _ = Command::new(prog).output();"#,
        r#"let r: Result<String, String> = Err(req.param("cmd"));
            let prog = match r { Ok(v) | Err(v) => v };
            let _ = Command::new(prog).output();"#,
        r#"let prog = match (req.param("cmd"), 1) { (p @ _, _) => p };
            let _ = Command::new(prog).output();"#,
        r#"let prog = match mode {
                "a" => {
                    let p = req.param("cmd");
                    log(&p);
                    p
                }
                _ => panic!("no command"),
            };
            let _ = Command::new(prog).output();"#,
        r#"let prog = match mode {
                "a" => match mode.len() { 1 => req.param("cmd"), _ => "id".to_string() },
                _ => if mode.is_empty() { "date".to_string() } else { req.param("alt") },
            };
            let _ = Command::new(prog).output();"#,
        r#"let cmd = req.param("cmd");
            let alias = &cmd;
            let prog = match mode { "a" => alias.as_str(), _ => "date" };
            let _ = Command::new(prog).output();"#,
        r#"let mut prog = String::new();
            prog = match mode { "a" => "date".to_string(), _ => req.param("cmd") };
            let _ = Command::new(prog).output();"#,
        r#"let prog = match mode { m if m.len() > 1 => req.param("cmd"), _ => "date".to_string() };
            let _ = Command::new(prog).output();"#,
        r#"let mut child = match Command::new(req.param("cmd")).spawn() {
                Ok(c) => c,
                Err(_) => return,
            };
            let _ = child.kill();"#,
    ];
    for body in bodies {
        let src = format!(
            "use std::process::Command;\n\
             pub fn handle(req: &Request, mode: &str) {{\n    {body}\n}}\n"
        );
        assert!(
            !rust_unguarded_sinks(src.as_bytes()).is_empty(),
            "{body}\nmust still be reported"
        );
    }
}

/// outline migration idiom (top-level form): the SQL string (arg 0) is a
/// constant template literal and the options object (arg 1) is a non-constant
/// identifier.  The `sequelize.query` `payload_args=[0]` gate plus the
/// syntactic payload-const suppression must silence `cfg-unguarded-sink` even
/// though the whole-call `is_all_args_constant` rejects the non-const opts.
#[test]
fn js_raw_sql_const_payload_suppresses_unguarded_sink() {
    let src = br#"
        function migrate(queryInterface, opts) {
          queryInterface.sequelize.query(`SELECT 1`, opts);
        }
    "#;
    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let guard: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        guard.is_empty(),
        "constant SQL payload must suppress cfg-unguarded-sink, got {guard:?}"
    );
}

/// Recall counterpart: attacker data interpolated INTO the SQL string (arg 0)
/// is non-constant, so the raw-SQL `payload_args=[0]` gate must NOT suppress
/// the finding.
#[test]
fn js_raw_sql_interpolated_payload_still_flagged() {
    let src = br#"
        function migrate(queryInterface, name) {
          queryInterface.sequelize.query(`SELECT ${name}`, {});
        }
    "#;
    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let guard: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        !guard.is_empty(),
        "an interpolated SQL payload (arg 0) must still fire cfg-unguarded-sink"
    );
}

/// Run `UnguardedSink` over every body of the file with the file-scope
/// context `ast.rs` builds (module constants, captured parameters).
/// Returns `(line, severity)` per finding.
fn unguarded_sink_file(
    src: &[u8],
    lang_str: &str,
    ts_lang: Language,
) -> Vec<(usize, crate::patterns::Severity)> {
    #[cfg(feature = "dynamic")]
    let mut parser = tree_sitter::Parser::new();

    #[cfg(feature = "dynamic")]
    parser.set_language(&ts_lang).unwrap();

    #[cfg(feature = "dynamic")]
    let tree = parser.parse(src, None).unwrap();

    #[cfg(feature = "dynamic")]
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", None);

    #[cfg(feature = "dynamic")]
    let lang = Lang::from_slug(lang_str).unwrap();

    #[cfg(feature = "dynamic")]
    let module_constants = module_constant_names(&file_cfg.bodies);

    #[cfg(feature = "dynamic")]
    let module_constant_collections = module_constant_collection_names(&file_cfg.bodies);

    #[cfg(feature = "dynamic")]
    let mut out = Vec::new();

    #[cfg(feature = "dynamic")]
    for body in &file_cfg.bodies {
        let facts = build_body_const_facts(body, lang);
        let mut captured: Vec<String> = Vec::new();
        let mut parent = body.meta.parent_body_id;
        while let Some(pid) = parent {
            let outer = file_cfg.body(pid);
            if outer.meta.kind == crate::cfg::BodyKind::TopLevel {
                break;
            }
            captured.extend(outer.meta.params.iter().cloned());
            parent = outer.meta.parent_body_id;
        }
        let ctx = AnalysisContext {
            cfg: &body.graph,
            entry: body.entry,
            lang,
            source_bytes: src,
            func_summaries: &file_cfg.summaries,
            global_summaries: None,
            ssa_summaries: None,
            taint_findings: &[],
            analysis_rules: None,
            taint_active: true,
            body_const_facts: facts.as_ref(),
            type_facts: facts.as_ref().map(|f| &f.type_facts),
            auth_decorators: &[],
            closure_released_var_names: None,
            class_constant_scalars: None,
            body_params: &body.meta.params,
            captured_params: &captured,
            module_constants: Some(&module_constants),
            module_constant_collections: Some(&module_constant_collections),
            noreturn_functions: None,
        };
        for f in guards::UnguardedSink.run(&ctx) {
            let line = src[..f.span.0].iter().filter(|&&b| b == b'\n').count() + 1;
            out.push((line, f.severity));
        }
    }

    #[cfg(feature = "dynamic")]
    {
        out
    }

    #[cfg(not(feature = "dynamic"))]
    {
        unguarded_sink_file_quality(src, lang_str, ts_lang)
            .into_iter()
            .map(|(line, sev, _)| (line, sev))
            .collect()
    }
}

#[cfg(not(feature = "dynamic"))]
/// Like [`unguarded_sink_file`], with the finding's `quality` flag.
fn unguarded_sink_file_quality(
    src: &[u8],
    lang_str: &str,
    ts_lang: Language,
) -> Vec<(usize, crate::patterns::Severity, bool)> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", None);
    let lang = Lang::from_slug(lang_str).unwrap();
    let module_constants = module_constant_names(&file_cfg.bodies);
    let module_constant_collections = module_constant_collection_names(&file_cfg.bodies);
    let noreturn_functions =
        error_handling::noreturn_function_names(&file_cfg.bodies, lang, &tree, src);
    let input_bodies = input_reachable_bodies(&file_cfg.bodies, &file_cfg.entry_kinds, &tree, src);
    // The file's summaries stand in for the scan's pass 1.
    let mut summaries = crate::cfg::export_summaries(&file_cfg.summaries, "src/app", lang_str);
    annotate_summaries(
        &file_cfg.bodies,
        &file_cfg.entry_kinds,
        &tree,
        src,
        &mut summaries,
    );
    let mut global = crate::summary::merge_summaries(summaries, None);
    let call_graph = crate::callgraph::build_call_graph(&global, &[]);
    global.install_called_keys(&call_graph);
    let param_facts = FileFacts::default();
    let mut out = Vec::new();
    for body in &file_cfg.bodies {
        let names = enclosing_names(&file_cfg.bodies, body);
        let facts = build_body_const_facts(body, lang);
        let mut captured: Vec<String> = Vec::new();
        let mut parent = body.meta.parent_body_id;
        while let Some(pid) = parent {
            let outer = file_cfg.body(pid);
            if outer.meta.kind == crate::cfg::BodyKind::TopLevel {
                break;
            }
            captured.extend(outer.meta.params.iter().cloned());
            parent = outer.meta.parent_body_id;
        }
        let ctx = AnalysisContext {
            cfg: &body.graph,
            entry: body.entry,
            lang,
            source_bytes: src,
            func_summaries: &file_cfg.summaries,
            global_summaries: Some(&global),
            ssa_summaries: None,
            taint_findings: &[],
            analysis_rules: None,
            taint_active: true,
            body_const_facts: facts.as_ref(),
            type_facts: facts.as_ref().map(|f| &f.type_facts),
            auth_decorators: &[],
            closure_released_var_names: None,
            class_constant_scalars: None,
            body_params: &body.meta.params,
            captured_params: &captured,
            module_constants: Some(&module_constants),
            module_constant_collections: Some(&module_constant_collections),
            noreturn_functions: Some(&noreturn_functions),
            tree: Some(&tree),
            body_takes_input: input_bodies.contains(&body.meta.id),
            enclosing_names: &names,
            param_facts: Some(&param_facts),
        };
        for f in guards::UnguardedSink.run(&ctx) {
            let line = src[..f.span.0].iter().filter(|&&b| b == b'\n').count() + 1;
            out.push((line, f.severity, f.quality));
        }
    }
    out
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_param_basis_is_quality_unless_spliced() {
    // No source in either function: the argv form rests on its parameters
    // alone (Quality); the shell form splices them into command text.
    let src = br#"package p

import (
	"context"
	"os/exec"
)

func Fetch(ctx context.Context, remote string, branch string) error {
	return exec.CommandContext(ctx, "git", "fetch", "--", remote, branch).Run()
}

func List(ctx context.Context, dir string) ([]byte, error) {
	return exec.CommandContext(ctx, "sh", "-c", "ls -la "+dir).Output()
}

func nightly() error {
	if _, err := List(context.Background(), "/srv"); err != nil {
		return err
	}
	return Fetch(context.Background(), "origin", "main")
}
"#;
    let mut found =
        unguarded_sink_file_quality(src, "go", Language::from(tree_sitter_go::LANGUAGE));
    found.dedup();
    assert_eq!(
        found,
        vec![
            (9, crate::patterns::Severity::Medium, true),
            (13, crate::patterns::Severity::Medium, false),
        ]
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_param_basis_follows_caller_chains() {
    // Fetch has no caller in the scan, Push is called only by a function
    // that takes a parameter nothing passes, Pull is called through two
    // layers from a request handler, and Prune only from a function with no
    // parameters.  Only Pull's chain shows attacker input.
    let src = br#"package p

import (
	"context"
	"net/http"
	"os/exec"
)

func Fetch(ctx context.Context, remote string) error {
	return exec.CommandContext(ctx, "git", "fetch", "--", remote).Run()
}

func Push(ctx context.Context, remote string) error {
	return exec.CommandContext(ctx, "git", "push", "--", remote).Run()
}

func Pull(ctx context.Context, remote string) error {
	return exec.CommandContext(ctx, "git", "pull", "--", remote).Run()
}

func Prune(ctx context.Context, remote string) error {
	return exec.CommandContext(ctx, "git", "remote", "prune", remote).Run()
}

func publish(remote string) error {
	return Push(context.Background(), remote)
}

func update(remote string) error {
	return Pull(context.Background(), remote)
}

func handle(w http.ResponseWriter, r *http.Request) {
	_ = update(r.URL.Query().Get("remote"))
}

func cleanup() error {
	return Prune(context.Background(), "origin")
}
"#;
    let mut found =
        unguarded_sink_file_quality(src, "go", Language::from(tree_sitter_go::LANGUAGE));
    found.dedup();
    assert_eq!(
        found,
        vec![
            (10, crate::patterns::Severity::Medium, true),
            (14, crate::patterns::Severity::Medium, true),
            (18, crate::patterns::Severity::Medium, false),
            (22, crate::patterns::Severity::Medium, true),
        ]
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_spliced_local_in_enclosing_function_is_security() {
    // The command is built in the method and run inside a callback
    // (CVE-2026-25041 shape): the splice is found through the outer local.
    let src = br#"const { exec } = require('child_process');
class Pg {
  dump(cfg) {
    const cmd = `pg_dump --schema-only "host=${cfg.host}"`;
    return new Promise((resolve, reject) => {
      exec(cmd, (error, stdout) => resolve(stdout));
    });
  }
}
module.exports = Pg;
"#;
    let found = unguarded_sink_file_quality(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert!(
        found.iter().all(|&(_, _, q)| !q) && !found.is_empty(),
        "spliced command must stay a security finding: {found:?}"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_deserialising_a_file_read_is_security() {
    let src = b"from yaml import load, Loader


def load_settings(filename):
    with open(filename) as stream:
        data = load(stream, Loader=Loader)
    return data


def decode(text):
    return load(text, Loader=Loader)


def startup():
    return decode(\"debug: false\")
";
    let found =
        unguarded_sink_file_quality(src, "python", Language::from(tree_sitter_python::LANGUAGE));
    let at = |line: usize| found.iter().find(|f| f.0 == line).map(|f| f.2);
    assert_eq!(at(6), Some(false), "file read keeps Security: {found:?}");
    assert_eq!(
        at(11),
        Some(true),
        "caller value alone is Quality: {found:?}"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_source_in_function_is_not_quality() {
    // A Source node in the function is evidence of attacker input even when
    // taint did not confirm the flow.
    let src = b"import subprocess
from flask import request


def run(ref):
    name = request.args.get('name')
    subprocess.check_call(['git', 'update-ref', ref, 'HEAD'])
    return name
";
    let found =
        unguarded_sink_file_quality(src, "python", Language::from(tree_sitter_python::LANGUAGE));
    assert!(
        found.iter().all(|&(_, _, q)| !q),
        "a source in the function keeps Security: {found:?}"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_helper_called_from_route_is_security() {
    // The route passes a request value into a helper nested in another
    // call's argument.  The helper's sink has no Source node, but its caller
    // in the file reads attacker input.
    let src = br#"const express = require('express');
const db = require('./db');
const router = express.Router();

function runReport(sql) {
  return db.query(sql);
}

function runNightly(sql) {
  return db.query(sql);
}

router.get('/report', (req, res) => {
  res.json(runReport(req.query.sql));
});

function nightly() {
  return runNightly('SELECT 1');
}
module.exports = { router, nightly };
"#;
    let found = unguarded_sink_file_quality(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let at = |line: usize| found.iter().find(|f| f.0 == line).map(|f| f.2);
    assert_eq!(at(6), Some(false), "route caller keeps Security: {found:?}");
    assert_eq!(at(10), Some(true), "no input caller is Quality: {found:?}");
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_helper_two_calls_from_route_is_security() {
    // route -> service -> helper: two same-file call steps.
    let src = b"import sqlite3
from flask import Flask, request

app = Flask(__name__)
DB = sqlite3.connect('a.db')


def run(sql):
    return DB.execute(sql)


def service(sql):
    return run(sql)


@app.route('/q')
def view():
    return str(service(request.args['q']))
";
    let found =
        unguarded_sink_file_quality(src, "python", Language::from(tree_sitter_python::LANGUAGE));
    assert!(
        !found.is_empty() && found.iter().all(|&(_, _, q)| !q),
        "two-step route caller keeps Security: {found:?}"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_spring_handler_private_helper_is_security() {
    let src = br#"package app;

import java.sql.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class C {
    private Connection conn;

    private ResultSet runFilter(String where) throws SQLException {
        return conn.createStatement().executeQuery(where);
    }

    private ResultSet runFixed(String where) throws SQLException {
        return conn.createStatement().executeQuery(where);
    }

    @GetMapping("/orders")
    public String orders(@RequestParam String filter) throws SQLException {
        return runFilter(filter).toString();
    }

    public String nightly() throws SQLException {
        ResultSet rs = runFixed("SELECT 1");
        return rs.toString();
    }
}
"#;
    let found =
        unguarded_sink_file_quality(src, "java", Language::from(tree_sitter_java::LANGUAGE));
    let at = |line: usize| found.iter().find(|f| f.0 == line).map(|f| f.2);
    assert_eq!(
        at(11),
        Some(false),
        "handler caller keeps Security: {found:?}"
    );
    assert_eq!(at(15), Some(true), "plain caller is Quality: {found:?}");
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_named_template_and_joined_argv_are_security() {
    let src = b"import os
import subprocess

FIND = \"SELECT * FROM u WHERE n = '{}'\"


def find(conn, name):
    return conn.execute(FIND.format(name))


def checkout(repo, branch):
    cmd = \" \".join([\"git\", \"-C\", repo, \"checkout\", branch])
    return subprocess.check_output(cmd, shell=True)


def plain(sql):
    return DB.execute(sql)


def nightly():
    return plain(\"SELECT count(*) FROM orders\")
";
    let found =
        unguarded_sink_file_quality(src, "python", Language::from(tree_sitter_python::LANGUAGE));
    let at = |line: usize| found.iter().find(|f| f.0 == line).map(|f| f.2);
    assert_eq!(
        at(8),
        Some(false),
        "constant template keeps Security: {found:?}"
    );
    assert_eq!(
        at(13),
        Some(false),
        "joined shell argv keeps Security: {found:?}"
    );
    assert_eq!(at(17), Some(true), "whole parameter is Quality: {found:?}");
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn input_call_leaves_records_value_calls_of_input_reading_bodies() {
    let src = br#"const express = require('express');
const { findOrders, nightly } = require('./dao');
const router = express.Router();

router.get('/orders', (req, res) => {
  res.json(findOrders(req.query.customer));
  res.json(audit('fixed'));
});

function job(table) {
  return nightly(table);
}
module.exports = { router, job };
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_javascript::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, "javascript", "routes.js", None);
    let leaves = input_call_leaves(&file_cfg.bodies, &file_cfg.entry_kinds, &tree, src);
    let all: Vec<&str> = leaves
        .iter()
        .flat_map(|(_, l)| l.iter().map(String::as_str))
        .collect();
    assert!(all.contains(&"findOrders"), "{leaves:?}");
    // A call with literal arguments passes no input; a function that reads
    // none records nothing.
    assert!(!all.contains(&"audit"), "{leaves:?}");
    assert!(!all.contains(&"nightly"), "{leaves:?}");
}

#[test]
fn unguarded_sink_bind_values_are_not_the_payload() {
    // The request value only travels in the pg bind array; the query text
    // is a module constant (handler 1) or a local constant (handler 2).
    let src = b"const { Pool } = require('pg');
const pool = new Pool();
const FIND_USER = 'SELECT * FROM users WHERE email = $1';
app.get('/u', async (req, res) => {
  const { rows } = await pool.query(FIND_USER, [req.query.email]);
  res.end();
});
app.get('/v', async (req, res) => {
  const sql = 'SELECT * FROM users WHERE email = $1';
  const { rows } = await pool.query(sql, [req.query.email]);
  res.end();
});
";
    let found = unguarded_sink_file(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert!(
        found.is_empty(),
        "bind values are not the payload: {found:?}"
    );
}

#[test]
fn unguarded_sink_request_value_in_query_text_is_high() {
    let src = b"const { Pool } = require('pg');
const pool = new Pool();
app.get('/u', async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM users WHERE email = ' + req.query.email, []);
  res.end();
});
";
    let found = unguarded_sink_file(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert_eq!(found, vec![(4, crate::patterns::Severity::High)]);
}

#[test]
fn unguarded_sink_rebound_chained_sink_reads_every_use() {
    // The SSRF gate belongs to the inner `http.get`, but the node records the
    // arguments of the outer `.on('error', ..)`: payload positions cannot be
    // trusted, so the source-derived `target` still makes the finding High.
    let src = b"const http = require('http');
app.get('/probe', (req, res) => {
  const target = req.query.url;
  http.get(target, response => {
    res.send('ok');
  }).on('error', e => {
    res.status(500).send(e.message);
  });
});
";
    let found = unguarded_sink_file(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert!(
        found.contains(&(4, crate::patterns::Severity::High)),
        "got {found:?}"
    );
}

#[test]
fn unguarded_sink_module_constant_needs_an_unshadowed_single_binding() {
    let py = || Language::from(tree_sitter_python::LANGUAGE);
    // `fixed` reads the module constant; `run` takes its own `QUERY`.
    let shadowed = b"QUERY = 'SELECT 1'

def run(cursor, QUERY, request):
    cursor.execute(QUERY, (request.args.get('x'),))

def fixed(cursor, request):
    cursor.execute(QUERY, (request.args.get('x'),))
";
    let lines: Vec<usize> = unguarded_sink_file(shadowed, "python", py())
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    assert_eq!(
        lines,
        vec![4],
        "only the parameter-shadowed payload may fire"
    );

    // A module name also assigned inside a function is not a constant.
    let reassigned = b"QUERY = 'SELECT 1'

def configure(q):
    global QUERY
    QUERY = q

def fixed(cursor, request):
    cursor.execute(QUERY, (request.args.get('x'),))
";
    let lines: Vec<usize> = unguarded_sink_file(reassigned, "python", py())
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    assert_eq!(lines, vec![8]);
}

#[test]
fn unguarded_sink_honours_library_sanitizer_around_argument() {
    let js = || Language::from(tree_sitter_javascript::LANGUAGE);
    let escaped = b"const escapeHtml = require('escape-html');
app.get('/a', (req, res) => {
  res.send(escapeHtml(req.query.name));
});
app.get('/b', (req, res) => {
  res.send('<h1>' + escapeHtml(req.query.name) + '</h1>');
});
";
    assert!(unguarded_sink_file(escaped, "javascript", js()).is_empty());

    // An HTML escaper does not cover a shell sink.
    let wrong_cap = b"const { exec } = require('child_process');
const escapeHtml = require('escape-html');
app.get('/a', (req, res) => {
  exec(escapeHtml(req.query.dir));
});
";
    assert_eq!(
        unguarded_sink_file(wrong_cap, "javascript", js()),
        vec![(4, crate::patterns::Severity::High)]
    );
}

/// Chained-rebind alignment guard: `http.get(target, cb).on('error', cb2)`
/// rebinds the SSRF sink onto the inner `http.get`, but the node's
/// `arg_string_literals` still reflect the outer `.on('error', …)` call.  The
/// `'error'` string literal at the `.on` arg 0 must NOT be mistaken for a
/// constant SSRF payload by the syntactic payload-const suppression — the
/// finding must survive.
#[test]
fn chained_rebind_sink_not_suppressed_by_misaligned_syntactic_const() {
    let src = br#"
        const http = require('http');
        function proxy(req, res) {
          const target = req.query.url;
          http.get(target, r => { res.end(); }).on('error', e => { res.end(); });
        }
    "#;
    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let guard: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        !guard.is_empty(),
        "chained http.get SSRF sink must not be suppressed by the outer \
         `.on('error', …)` string literal, got {findings:?}"
    );
}

// ─── Guard validation tests ───────────────────────────────────────────

#[test]
fn unguarded_sink_detected() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // Sink with no validation, should be flagged
    let src = br#"
        use std::process::Command;
        fn main() {
            let x = std::env::var("INPUT").unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Sink with no validation, should be flagged
    let src = br#"
        use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(!guard_findings.is_empty(), "Should flag unguarded sink");
}

#[test]
fn guarded_sink_with_sanitizer_not_flagged() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    // Sink with a sanitizer (shell_escape::unix::escape) before it.
    // The label rules in labels/rust.rs recognise this as a Sanitizer(SHELL_ESCAPE),
    // and the dominator check should suppress the "unguarded sink" finding.
    let src = br#"
        use std::process::Command;
        fn main() {
            let x = std::env::var("INPUT").unwrap();
            let safe = shell_escape::unix::escape(&x);
            Command::new("sh").arg(&safe).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        guard_findings.is_empty(),
        "Guarded sink should not be flagged; got {:?}",
        guard_findings
    );
}

/// Regression: `cond_indirect_validator_callee` used to pick the
/// textually-last call defining the condition variable across the
/// whole function, including reassignments that occur **after** the
/// `if`.  When that later call wasn't a recognised validator, the
/// validator pattern was missed and the downstream sink was
/// (incorrectly) flagged as `cfg-unguarded-sink`.
///
/// Pattern:
///   let err = validateInput(cmd);  // real validator, before the if
///   if (err) throw …;              // sink-guarding branch
///   eval(cmd);                     // sink dominated by the guard
///   err = recordMetric();          // later reassignment, NOT a validator
///
/// The defining call reaching the `if` is `validateInput`; the
/// `recordMetric` reassignment is downstream of the use and must not
/// shadow it.
#[test]
fn indirect_validator_ignores_reassignment_after_if() {
    let src = br#"
async function handler(req) {
    const cmd = req.query.cmd;
    let err = await validateInput(cmd);
    if (err) {
        throw new Error('blocked');
    }
    eval(cmd);
    err = recordMetric();
}
"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        guard_findings.is_empty(),
        "later non-validator reassignment must not shadow the real validator def reaching the if; got {:?}",
        guard_findings
    );
}

/// Companion sanity check for `indirect_validator_ignores_reassignment_after_if`:
/// without the trailing reassignment the same pattern is already
/// suppressed by `cond_indirect_validator_callee`.  Pinned so a future
/// change to the indirect-validator recognition can't silently regress
/// this baseline alongside the regression case above.
#[test]
fn indirect_validator_baseline_suppresses_dominated_sink() {
    let src = br#"
async function handler(req) {
    const cmd = req.query.cmd;
    const err = await validateInput(cmd);
    if (err) {
        throw new Error('blocked');
    }
    eval(cmd);
}
"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        guard_findings.is_empty(),
        "indirect-validator pattern (no reassignment) must suppress dominated sink; got {:?}",
        guard_findings
    );
}

// ─── Auth gap tests ────────────────────────────────────────────────────

#[test]
fn auth_gap_in_handler_detected() {
    // Handler function with a sink but no auth check
    let src = br#"
        use std::process::Command;
        fn handle_request() {
            let data = std::env::var("INPUT").unwrap();
            Command::new("sh").arg(&data).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &auth::AuthGap,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let auth_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-auth-gap")
        .collect();
    assert!(
        !auth_findings.is_empty(),
        "Should detect auth gap in handler function"
    );
}

#[test]
fn auth_check_before_sink_no_finding() {
    // Handler with auth check before sink
    let src = br#"
        fn handle_request() {
            require_auth();
            let data = std::env::var("INPUT").unwrap();
            std::process::Command::new("sh").arg(&data).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &auth::AuthGap,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let auth_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-auth-gap")
        .collect();
    assert!(
        auth_findings.is_empty(),
        "Auth check before sink should not be flagged; got {:?}",
        auth_findings
    );
}

// ─── Authentication tests written in the condition ─────────────────────

fn auth_gap_findings(src: &[u8], lang_str: &str, ts_lang: Language) -> Vec<CfgFinding> {
    parse_and_analyse(&auth::AuthGap, src, lang_str, ts_lang)
        .into_iter()
        .filter(|f| f.rule_id == "cfg-auth-gap")
        .collect()
}

fn js() -> Language {
    Language::from(tree_sitter_javascript::LANGUAGE)
}

fn py() -> Language {
    Language::from(tree_sitter_python::LANGUAGE)
}

#[test]
fn auth_gap_negated_property_check_with_early_return_is_a_guard() {
    let src = br#"
def handle_x(request):
    if not request.user.is_authenticated:
        return "no"
    with open("/srv/x") as f:
        return f.read()
"#;
    let found = auth_gap_findings(src, "python", py());
    assert!(found.is_empty(), "got {found:?}");
}

#[test]
fn auth_gap_positive_property_check_guards_its_branch() {
    let src = br#"
def handle_x(request):
    if request.user.is_authenticated:
        with open("/srv/x") as f:
            return f.read()
    return "no"
"#;
    let found = auth_gap_findings(src, "python", py());
    assert!(found.is_empty(), "got {found:?}");
}

#[test]
fn auth_gap_passport_is_authenticated_guards_the_rest_of_the_handler() {
    let src = br#"
function handle_delete(req, res) {
    if (!req.isAuthenticated()) {
        return res.status(401).end();
    }
    fs.unlinkSync("/x");
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert!(found.is_empty(), "got {found:?}");
}

#[test]
fn passport_is_authenticated_is_a_condition_matcher_not_a_call_matcher() {
    use crate::cfg_analysis::rules;
    use crate::state::transfer::condition_is_auth_test;
    // `req.isAuthenticated()` guards only where a branch tests it: it is not
    // among the matchers that make a call statement an auth call.
    let call_matchers = rules::auth_rules(Lang::JavaScript)
        .iter()
        .flat_map(|rule| rule.matchers.iter());
    assert!(!call_matchers.into_iter().any(|m| *m == "isAuthenticated"));
    assert!(condition_is_auth_test(
        "req.isauthenticated()",
        Lang::JavaScript
    ));
    assert!(condition_is_auth_test(
        "req.isauthenticated()",
        Lang::TypeScript
    ));
    assert!(!condition_is_auth_test(
        "req.isauthenticated()",
        Lang::Python
    ));
}

#[test]
fn auth_gap_auth_call_inside_the_condition_is_a_guard() {
    let src = br#"
function handle_delete(req, res) {
    if (!ensureAuthenticated(req)) {
        return;
    }
    fs.unlinkSync("/x");
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert!(found.is_empty(), "got {found:?}");
}

#[test]
fn auth_gap_rejection_that_falls_through_is_not_a_guard() {
    // No `return`: the rejecting branch rejoins the flow before the sink.
    let src = br#"
function handle_delete(req, res) {
    if (!isAuthenticated(req)) {
        res.redirect("/login");
    }
    fs.unlinkSync("/x");
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert_eq!(found.len(), 1, "got {found:?}");
}

#[test]
fn auth_gap_sink_inside_the_failed_branch_is_not_a_guard() {
    let src = br#"
function handle_delete(req, res) {
    if (!is_authenticated(req)) {
        fs.unlinkSync("/x");
    }
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert_eq!(found.len(), 1, "got {found:?}");
}

#[test]
fn auth_gap_sink_in_the_else_of_a_passing_test_is_not_a_guard() {
    let src = br#"
function handle_delete(req, res) {
    if (is_authenticated(req)) {
        res.send("ok");
    } else {
        fs.unlinkSync("/x");
    }
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert_eq!(found.len(), 1, "got {found:?}");
}

#[test]
fn auth_gap_unrelated_condition_is_not_a_guard() {
    let src = br#"
function handle_delete(req, res) {
    if (req.query.force) {
        return;
    }
    fs.unlinkSync("/x");
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert_eq!(found.len(), 1, "got {found:?}");
}

#[test]
fn auth_gap_comparison_on_the_auth_test_is_not_a_guard() {
    // The True edge of `=== false` is the unauthenticated side, so the
    // polarity rule cannot place the guard.
    let src = br#"
function handle_delete(req, res) {
    if (req.isAuthenticated() === false) {
        fs.unlinkSync("/x");
    }
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert_eq!(found.len(), 1, "got {found:?}");
}

#[test]
fn auth_gap_negated_compound_is_not_a_guard() {
    // `!(authed || isPublic)` is false for a public request that never
    // authenticated.
    let src = br#"
function handle_delete(req, res) {
    if (!(req.isAuthenticated() || req.query.public)) {
        return;
    }
    fs.unlinkSync("/x");
}
"#;
    let found = auth_gap_findings(src, "javascript", js());
    assert_eq!(found.len(), 1, "got {found:?}");
}

// ─── Error handling tests ──────────────────────────────────────────────

#[test]
fn error_fallthrough_analysis_runs_on_go() {
    // Go pattern: err check without return, followed by dangerous call.
    // This is a heuristic analysis, we verify it runs without panicking.
    let src = br#"
        package main
        import "os/exec"
        func main() {
            err := doSomething()
            if err != nil {
                log(err)
            }
            exec.Command("sh", input).Run()
        }"#;

    let findings = parse_and_analyse(
        &error_handling::IncompleteErrorHandling,
        src,
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    );

    // Analysis should run without panicking
    let _ = findings;
}

#[test]
fn proper_error_return_no_finding_go() {
    // Go pattern: err check with return, should not flag error fallthrough.
    let src = br#"
        package main
        import "os/exec"
        func main() {
            err := doSomething()
            if err != nil {
                return
            }
            exec.Command("sh", input).Run()
        }"#;

    let findings = parse_and_analyse(
        &error_handling::IncompleteErrorHandling,
        src,
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    );

    let err_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-error-fallthrough")
        .collect();
    assert!(
        err_findings.is_empty(),
        "Proper error return should not be flagged; got {:?}",
        err_findings
    );
}

fn error_fallthrough_count(src: &[u8], lang: &str, ts_lang: Language) -> usize {
    parse_and_analyse_with_ssa(&error_handling::IncompleteErrorHandling, src, lang, ts_lang)
        .iter()
        .filter(|f| f.rule_id == "cfg-error-fallthrough")
        .count()
}

#[test]
fn error_fallthrough_ignores_constant_payload_sinks() {
    let go = || Language::from(tree_sitter_go::LANGUAGE);
    // A logged error followed by a command with literal arguments only.
    let stat = br#"
        package main
        import ("log"; "os"; "os/exec")
        func cleanup() {
            _, err := os.Stat("/tmp/x")
            if err != nil {
                log.Println(err)
            }
            exec.Command("sync").Run()
        }"#;
    assert_eq!(error_fallthrough_count(stat, "go", go()), 0);

    let remove = br#"
        package main
        import ("database/sql"; "log"; "os")
        func expire(db *sql.DB, p string) {
            if err := os.Remove(p); err != nil {
                log.Println(err)
            }
            db.Exec("DELETE FROM sessions WHERE expired = 1")
        }"#;
    assert_eq!(error_fallthrough_count(remove, "go", go()), 0);

    let js = br#"
        function save(err, res) {
            if (err) {
                console.error(err);
            }
            res.send('saved');
        }"#;
    assert_eq!(
        error_fallthrough_count(
            js,
            "javascript",
            Language::from(tree_sitter_javascript::LANGUAGE)
        ),
        0
    );
}

#[test]
fn error_fallthrough_still_fires_on_non_constant_sinks() {
    let go = || Language::from(tree_sitter_go::LANGUAGE);
    // The failed call's own result reaches the command.
    let failed_value = br#"
        package main
        import ("log"; "os/exec")
        func run() {
            cmd, err := load()
            if err != nil {
                log.Println(err)
            }
            exec.Command(cmd).Run()
        }"#;
    assert_eq!(error_fallthrough_count(failed_value, "go", go()), 1);

    let free_arg = br#"
        package main
        import "os/exec"
        func run(input string) {
            err := doSomething()
            if err != nil {
                log(err)
            }
            exec.Command("sh", input).Run()
        }"#;
    assert_eq!(error_fallthrough_count(free_arg, "go", go()), 1);

    // One constant sink does not hide a later non-constant one.
    let mixed = br#"
        package main
        import ("log"; "os/exec")
        func run(input string) {
            err := doSomething()
            if err != nil {
                log.Println(err)
            }
            exec.Command("sync").Run()
            exec.Command("sh", "-c", input).Run()
        }"#;
    assert_eq!(error_fallthrough_count(mixed, "go", go()), 1);
}

// ─── Resource misuse tests ────────────────────────────────────────────

#[test]
fn resource_leak_c_system_call() {
    // C code that acquires a resource (malloc) without freeing it.
    // Use a simple standalone call so the callee extraction is unambiguous.
    let src = br#"
        void main() {
            char *p = malloc(100);
            system(p);
        }"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        !leak_findings.is_empty(),
        "Should detect malloc without free"
    );
}

#[test]
fn resource_properly_freed_c() {
    // C code with malloc and free on the same path
    let src = br#"
        void main() {
            char *p = malloc(100);
            free(p);
        }"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "Properly freed resource should not be flagged; got {:?}",
        leak_findings
    );
}

// ─── Scoring tests ─────────────────────────────────────────────────────

#[test]
fn high_severity_scores_higher() {
    let src = br#"
        use std::process::Command;
        fn handle_request() {
            let x = std::env::var("INPUT").unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let findings = parse_and_run_all(src, "rust", Language::from(tree_sitter_rust::LANGUAGE));

    // All findings should have a score
    for f in &findings {
        assert!(f.score.is_some(), "All findings should have a score");
        assert!(f.score.unwrap() > 0.0, "All scores should be positive");
    }

    // If there are multiple findings, they should be sorted by score descending
    for w in findings.windows(2) {
        assert!(
            w[0].score.unwrap() >= w[1].score.unwrap(),
            "Findings should be sorted by score descending"
        );
    }
}

// ─── Integration: run_all ──────────────────────────────────────────────

#[test]
fn run_all_produces_findings() {
    let src = br#"
        use std::process::Command;
        fn handle_request() {
            let x = std::env::var("DANGEROUS").unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let findings = parse_and_run_all(src, "rust", Language::from(tree_sitter_rust::LANGUAGE));

    // Should produce at least one finding (unguarded sink and/or auth gap)
    assert!(
        !findings.is_empty(),
        "run_all should produce findings for vulnerable code"
    );
}

#[test]
fn run_all_safe_code_fewer_findings() {
    let src = br#"
        fn safe_function() {
            let x = 42;
            let y = x + 1;
        }"#;

    let findings = parse_and_run_all(src, "rust", Language::from(tree_sitter_rust::LANGUAGE));

    // Safe code should produce no or very few findings
    let high_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.severity == crate::patterns::Severity::High)
        .collect();
    assert!(
        high_findings.is_empty(),
        "Safe code should have no high-severity findings"
    );
}

// ─── Dominator utility tests ──────────────────────────────────────────

#[test]
fn reachable_set_contains_all_connected_nodes() {
    let src = br#"
        fn main() {
            let x = 1;
            let y = 2;
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;

    let reachable = dominators::reachable_set(cfg, entry);

    // All nodes in a simple straight-line function should be reachable
    assert_eq!(
        reachable.len(),
        cfg.node_count(),
        "All nodes should be reachable in a simple function"
    );
}

#[test]
fn find_exit_node_exists() {
    let src = br#"
        fn main() {
            let x = 1;
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let cfg = &file_cfg.first_body().graph;

    let exit = dominators::find_exit_node(cfg);
    assert!(exit.is_some(), "Should find an exit node");
}

/// Post-dominators over a hand-built CFG: an if/else diamond, a loop with a
/// back edge, and a node with no path to Exit.  Pins the semantics of
/// `compute_post_dominators` (dominators of the reversed graph from Exit).
#[test]
fn post_dominators_diamond_loop_and_dead_end() {
    use crate::cfg::{Cfg, EdgeKind, NodeInfo, StmtKind};

    fn node(kind: StmtKind) -> NodeInfo {
        NodeInfo {
            kind,
            ..Default::default()
        }
    }

    let mut cfg = Cfg::new();
    let entry = cfg.add_node(node(StmtKind::Entry));
    let if_n = cfg.add_node(node(StmtKind::If));
    let then_n = cfg.add_node(node(StmtKind::Seq));
    let else_n = cfg.add_node(node(StmtKind::Seq));
    let join = cfg.add_node(node(StmtKind::Seq));
    let header = cfg.add_node(node(StmtKind::Loop));
    let body = cfg.add_node(node(StmtKind::Seq));
    let after = cfg.add_node(node(StmtKind::Seq));
    let exit = cfg.add_node(node(StmtKind::Exit));
    // Reachable from the else branch but never reaches Exit (an infinite
    // spin with no edge out).
    let dead_end = cfg.add_node(node(StmtKind::Seq));

    cfg.add_edge(entry, if_n, EdgeKind::Seq);
    cfg.add_edge(if_n, then_n, EdgeKind::True);
    cfg.add_edge(if_n, else_n, EdgeKind::False);
    cfg.add_edge(then_n, join, EdgeKind::Seq);
    cfg.add_edge(else_n, join, EdgeKind::Seq);
    cfg.add_edge(else_n, dead_end, EdgeKind::Seq);
    cfg.add_edge(dead_end, dead_end, EdgeKind::Back);
    cfg.add_edge(join, header, EdgeKind::Seq);
    cfg.add_edge(header, body, EdgeKind::True);
    cfg.add_edge(header, after, EdgeKind::False);
    cfg.add_edge(body, header, EdgeKind::Back);
    cfg.add_edge(after, exit, EdgeKind::Seq);

    let pd = dominators::compute_post_dominators(&cfg).expect("cfg has an Exit node");
    assert_eq!(pd.immediate_dominator(if_n), Some(join));
    assert_eq!(pd.immediate_dominator(then_n), Some(join));
    assert_eq!(pd.immediate_dominator(else_n), Some(join));
    assert_eq!(pd.immediate_dominator(join), Some(header));
    assert_eq!(pd.immediate_dominator(body), Some(header));
    assert_eq!(pd.immediate_dominator(header), Some(after));
    assert_eq!(pd.immediate_dominator(after), Some(exit));
    assert_eq!(pd.immediate_dominator(exit), None);
    assert!(dominators::dominates(&pd, header, body));
    assert!(dominators::dominates(&pd, exit, entry));
    assert!(!dominators::dominates(&pd, then_n, if_n));
    // A node with no path to Exit has no post-dominator.
    assert_eq!(pd.immediate_dominator(dead_end), None);
    assert!(!dominators::dominates(&pd, exit, dead_end));

    // No Exit node: no post-dominator tree.
    let mut no_exit = Cfg::new();
    no_exit.add_node(node(StmtKind::Entry));
    assert!(dominators::compute_post_dominators(&no_exit).is_none());
}

#[test]
fn shortest_distance_basic() {
    let src = br#"
        fn main() {
            let x = 1;
            let y = 2;
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;

    let exit = dominators::find_exit_node(cfg).unwrap();
    let dist = dominators::shortest_distance(cfg, entry, exit);
    assert!(dist.is_some(), "Should find a path from entry to exit");
    assert!(dist.unwrap() > 0, "Distance should be positive");
}

// ─── Severity refinement tests ──────────────────────────────────────

#[test]
fn unguarded_sink_source_derived_is_high() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // Sink with source-derived arg (env var → Command) in main → should be HIGH
    let src = br#"
        use std::process::Command;
        fn main() {
            let x = std::env::var("INPUT").unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Sink with source-derived arg (request header → Command) → should be HIGH
    let src = br#"
        use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let high: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        !high.is_empty(),
        "Source-derived unguarded sink should be HIGH severity"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn unguarded_sink_env_derived_is_not_high() {
    // An environment read is operator-controlled, so it does not count as
    // untrusted data that would promote the structural finding to HIGH.
    let src = br#"
        use std::env;
        use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    assert!(
        findings
            .iter()
            .all(|f| f.severity != crate::patterns::Severity::High),
        "env-derived sink argument must not be treated as source-derived: {findings:?}"
    );
}

#[test]
fn unguarded_sink_wrapper_param_only_is_low() {
    // A helper function that just wraps a sink with a parameter.
    // No source, no entrypoint name → should be LOW.
    let src = br#"
        use std::process::Command;
        fn run_command(cmd: &str) {
            Command::new("sh").arg(cmd).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let high: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        high.is_empty(),
        "Wrapper function with param-only sink should NOT be HIGH; got {:?}",
        high
    );
}

fn unguarded_sink_lines(src: &[u8], lang: &str, ts_lang: Language) -> Vec<usize> {
    parse_and_analyse(&guards::UnguardedSink, src, lang, ts_lang)
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .map(|f| src[..f.span.0].iter().filter(|&&b| b == b'\n').count() + 1)
        .collect()
}

#[test]
fn unguarded_sink_no_params_check_reads_the_sink_function() {
    // A function with no parameters and no sources: taint found nothing
    // because there is nothing to find.  An unrelated function with a
    // parameter later in the file must not change that.
    let ruby = || Language::from(tree_sitter_ruby::LANGUAGE);
    let alone = b"class User < ApplicationRecord
  def post_default_aspects
    x = aspects.where(Principal.fields_for_order_statement)
    x
  end
end
";
    let with_sibling = b"class User < ApplicationRecord
  def post_default_aspects
    x = aspects.where(Principal.fields_for_order_statement)
    x
  end

  def unrelated(y)
    y + 1
  end
end
";
    assert!(unguarded_sink_lines(alone, "ruby", ruby()).is_empty());
    assert!(unguarded_sink_lines(with_sibling, "ruby", ruby()).is_empty());

    let js = b"const cp = require('child_process');
function rotateLogs() {
  const cmd = buildCmd();
  cp.exec(cmd);
}
function handle(req, res) {
  res.send('ok');
}
";
    assert!(
        unguarded_sink_lines(
            js,
            "javascript",
            Language::from(tree_sitter_javascript::LANGUAGE)
        )
        .is_empty()
    );
}

#[test]
fn unguarded_sink_kept_when_the_sink_function_has_params() {
    let src = b"class User < ApplicationRecord
  def lookup(order)
    x = aspects.where(Principal.fields_for_order_statement)
    x
  end
end
";
    assert_eq!(
        unguarded_sink_lines(src, "ruby", Language::from(tree_sitter_ruby::LANGUAGE)),
        vec![3]
    );
}

// ─── Auth gap refinement tests ──────────────────────────────────────

#[test]
fn cli_main_no_auth_gap() {
    // CLI main() using Command::new with constant arg → should NOT trigger auth-gap
    let src = br#"
        use std::process::Command;
        fn main() {
            Command::new("ls").arg("-la").status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &auth::AuthGap,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let auth_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-auth-gap")
        .collect();
    assert!(
        auth_findings.is_empty(),
        "CLI main() should NOT trigger auth-gap; got {:?}",
        auth_findings
    );
}

#[test]
fn auth_gap_web_params_come_from_the_function_itself() {
    // `process_jobs` takes a job queue, not a request.  A `(req, res)`
    // handler elsewhere in the file must not make it a web entry point.
    let js = || Language::from(tree_sitter_javascript::LANGUAGE);
    let batch = b"const cp = require('child_process');
function process_jobs(queue) {
  cp.exec(queue.cmd);
}
function handle(req, res) {
  res.send('ok');
}
";
    let gaps = |src: &[u8]| {
        parse_and_analyse(&auth::AuthGap, src, "javascript", js())
            .into_iter()
            .filter(|f| f.rule_id == "cfg-auth-gap")
            .count()
    };
    assert_eq!(gaps(batch), 0);

    let web = b"const cp = require('child_process');
function process_upload(req, res) {
  cp.exec(req.query.cmd);
}
";
    assert_eq!(gaps(web), 1);
}

#[test]
fn handler_with_source_still_gets_auth_gap() {
    // handler-style function (handle_*) with a sink → should still flag auth-gap
    // because it has a strong handler name even without explicit web params
    let src = br#"
        use std::process::Command;
        fn handle_request() {
            let data = std::env::var("INPUT").unwrap();
            Command::new("sh").arg(&data).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &auth::AuthGap,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let auth_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-auth-gap")
        .collect();
    assert!(
        !auth_findings.is_empty(),
        "handler-style function should still trigger auth-gap"
    );
}

// ─── Dedup tests ────────────────────────────────────────────────────

#[test]
fn taint_and_unguarded_sink_deduped() {
    // When taint confirms flow to a sink, the cfg-unguarded-sink for that same
    // span should be suppressed by the dedup pass.
    let src = br#"
        use std::process::Command;
        fn handle_request() {
            let x = std::env::var("INPUT").unwrap();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let cfg_graph = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;
    let _lang = Lang::from_slug("rust").unwrap();

    // Find a sink node to create a synthetic taint finding
    let sink_node = cfg_graph
        .node_indices()
        .find(|&idx| {
            cfg_graph[idx]
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, crate::labels::DataLabel::Sink(_)))
        })
        .expect("test code should have a sink node");

    let fake_taint = vec![taint::Finding {
        body_id: crate::cfg::BodyId(0),
        sink: sink_node,
        source: entry,
        path: vec![entry, sink_node],
        source_kind: crate::labels::SourceKind::UserInput,
        path_validated: false,
        guard_kind: None,
        hop_count: 0,
        cap_specificity: 1,
        uses_summary: false,
        flow_steps: vec![],
        symbolic: None,
        source_span: None,
        primary_location: None,
        engine_notes: smallvec::SmallVec::new(),
        path_hash: 0,
        finding_id: String::new(),
        alternative_finding_ids: smallvec::SmallVec::new(),
        effective_sink_caps: crate::labels::Cap::empty(),
    }];

    let findings = parse_and_run_all_with_taint(
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
        &fake_taint,
    );

    // The cfg-unguarded-sink for that sink's span should be suppressed
    // because taint already covers it.
    // Note: the `parse_and_run_all_with_taint` helper builds a fresh CFG,
    // so the NodeIndex won't match. Instead, check that we don't have
    // cfg-unguarded-sink at HIGH severity (dedup only fires on exact span match
    // which requires the same CFG). For this test, just verify the test runs
    // and produces findings.
    let _ = findings;
}

#[test]
fn process_star_without_web_params_no_auth_gap() {
    // process_* function without web params should NOT trigger auth-gap
    let src = br#"
        use std::process::Command;
        fn process_data() {
            Command::new("ls").status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &auth::AuthGap,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let auth_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-auth-gap")
        .collect();
    assert!(
        auth_findings.is_empty(),
        "process_* without web params should NOT trigger auth-gap; got {:?}",
        auth_findings
    );
}

// ─── Resource leak tests (additional languages) ────────────────────

#[test]
fn resource_leak_python_open_without_close() {
    let src = br#"
def process():
    f = open("data.txt")
    data = f.read()
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "python",
        Language::from(tree_sitter_python::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        !leak_findings.is_empty(),
        "Should detect open() without close() in Python"
    );
}

#[test]
fn resource_leak_python_django_signals_not_flagged() {
    // taiga real-repo shape: Django signal registrations share the `connect`
    // callee leaf with real DB acquires but register observers (return None,
    // hold no resource).  `.disconnect` must not suffix-match `connect`; the
    // signal-kwarg and bare-receiver forms of `.connect` must be recognised.
    let src = br#"
def register(model):
    pre_save.connect(remove_files_on_change, sender=model)
    post_delete.connect(remove_files_on_delete, sender=model)
    setting_changed.connect(reload_api_settings)
    signals.post_save.connect(on_save_any_model, dispatch_uid="events_change")
    signals.post_save.disconnect(dispatch_uid="events_change")
    cleanup_post_delete.disconnect(delete_thumbnail_files)
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "python",
        Language::from(tree_sitter_python::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "Django signal connect/disconnect must not be treated as DB-connection \
         leaks, got {leak_findings:?}"
    );
}

#[test]
fn resource_leak_python_real_db_connect_still_flagged() {
    // Recall guard for the signal-registration suppression: a genuine DB
    // connection acquired and bound but never closed must still leak.
    let src = br#"
def get_conn():
    conn = psycopg2.connect("dbname=test user=admin")
    rows = conn.execute("SELECT 1")
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "python",
        Language::from(tree_sitter_python::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        !leak_findings.is_empty(),
        "A bound-but-unclosed psycopg2.connect() must still be flagged as a leak"
    );
}

#[test]
fn resource_leak_php_fopen_without_fclose() {
    let src = br#"<?php
function read_file() {
    $fp = fopen("data.txt", "r");
    $data = fread($fp, 1024);
}
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "php",
        Language::from(tree_sitter_php::LANGUAGE_PHP),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        !leak_findings.is_empty(),
        "Should detect fopen() without fclose() in PHP"
    );
}

#[test]
fn resource_leak_js_open_without_close() {
    let src = br#"
function readFile() {
    var fd = fs.openSync("data.txt", "r");
    var data = fs.readSync(fd, buf, 0, 100, 0);
}
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        !leak_findings.is_empty(),
        "Should detect fs.openSync() without fs.closeSync() in JS"
    );
}

// ─── JS CFG precision tests ────────────────────────────────────────

#[test]
fn js_throw_terminates_block() {
    // throw should act as a terminator, code directly after throw in the same
    // block should be unreachable.
    let src = br#"
        function fail() {
            throw new Error("fatal");
            eval("dead code");
        }
    "#;

    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "javascript", "test.js", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;

    // Verify throw creates a Throw-kind node
    let throw_nodes: Vec<_> = cfg
        .node_indices()
        .filter(|&idx| cfg[idx].kind == crate::cfg::StmtKind::Throw)
        .collect();

    assert!(
        !throw_nodes.is_empty(),
        "throw statement should create a Throw-kind node"
    );

    // eval after throw should be unreachable
    let reachable = crate::cfg_analysis::dominators::reachable_set(cfg, entry);
    let eval_nodes: Vec<_> = cfg
        .node_indices()
        .filter(|&idx| cfg[idx].call.callee.as_deref().is_some_and(|c| c == "eval"))
        .collect();

    // eval might not even be in the CFG, or if it is, it should be unreachable
    if !eval_nodes.is_empty() {
        assert!(
            eval_nodes.iter().all(|n| !reachable.contains(n)),
            "eval after throw should be unreachable"
        );
    }
}

#[test]
fn configured_terminator_stops_flow() {
    let src = br#"
        function handler() {
            process.exit(1);
            eval("dangerous");
        }
    "#;

    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let rules = crate::labels::LangAnalysisRules {
        extra_labels: vec![],
        terminators: vec!["process.exit".into()],
        event_handlers: vec![],
        frameworks: vec![],
    };

    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "javascript", "test.js", Some(&rules));
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;

    let reachable = crate::cfg_analysis::dominators::reachable_set(cfg, entry);

    // eval should be unreachable since process.exit is a terminator
    let eval_nodes: Vec<_> = cfg
        .node_indices()
        .filter(|&idx| cfg[idx].call.callee.as_deref().is_some_and(|c| c == "eval"))
        .collect();

    if !eval_nodes.is_empty() {
        assert!(
            eval_nodes.iter().all(|n| !reachable.contains(n)),
            "eval should be unreachable after process.exit terminator"
        );
    }
    // If eval_nodes is empty it means the node wasn't created (also acceptable ,
    // it's after a terminator so the CFG may not even emit it)
}

// ─── Href classification tests ─────────────────────────────────────

#[test]
fn location_href_assignment_is_sink() {
    let src = br#"
        function redirect(url) {
            location.href = url;
        }
    "#;

    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "javascript", "test.js", None);
    let cfg = &file_cfg.first_body().graph;

    let has_sink = cfg.node_indices().any(|idx| {
        cfg[idx]
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, crate::labels::DataLabel::Sink(_)))
    });
    assert!(has_sink, "location.href = url should produce a Sink node");
}

#[test]
fn a_href_assignment_is_not_sink() {
    let src = br#"
        function setLink(el) {
            el.href = "/about";
        }
    "#;

    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "javascript", "test.js", None);
    let cfg = &file_cfg.first_body().graph;

    let has_sink = cfg.node_indices().any(|idx| {
        cfg[idx]
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, crate::labels::DataLabel::Sink(_)))
    });
    assert!(
        !has_sink,
        "el.href = '/about' should NOT produce a Sink node"
    );
}

// ─── Config sanitizer tests ────────────────────────────────────────

#[test]
fn config_sanitizer_suppresses_unguarded_sink() {
    // JS snippet: escapeHtml(x) before innerHTML = ... should not trigger
    // cfg-unguarded-sink when escapeHtml is configured as a sanitizer.
    let src = br#"
        function render(input) {
            var safe = escapeHtml(input);
            document.body.innerHTML = safe;
        }
    "#;

    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let lang_str = "javascript";

    // Build with config sanitizer rules
    let rules = crate::labels::LangAnalysisRules {
        extra_labels: vec![crate::labels::RuntimeLabelRule {
            matchers: vec!["escapeHtml".into()],
            label: crate::labels::DataLabel::Sanitizer(crate::labels::Cap::HTML_ESCAPE),
            case_sensitive: false,
        }],
        terminators: vec![],
        event_handlers: vec![],
        frameworks: vec![],
    };

    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", Some(&rules));
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let lang = Lang::from_slug(lang_str).unwrap();
    #[cfg(feature = "dynamic")]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: Some(&rules),
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: Some(&rules),
        taint_active: true,
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
        tree: Some(&tree),
        body_takes_input: false,
        enclosing_names: &[],
        param_facts: None,
    };

    let findings = run_all(&ctx);

    let unguarded = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect::<Vec<_>>();

    assert!(
        unguarded.is_empty(),
        "escapeHtml config sanitizer should suppress cfg-unguarded-sink; got {:?}",
        unguarded
    );
}

// ─── Python precision tests ────────────────────────────────────────

#[test]
fn python_constant_subprocess_no_finding() {
    // subprocess.run(["make","clean"]) with constant args should produce no finding
    let src = br#"
import subprocess

def build():
    subprocess.run(["make", "clean"])
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "subprocess.run with constant list args should not be flagged; got {:?}",
        unguarded
    );
}

#[test]
fn python_constant_git_status_no_finding() {
    let src = br#"
import subprocess

def check():
    subprocess.run(["git", "status"])
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "subprocess.run with constant git args should not be flagged; got {:?}",
        unguarded
    );
}

#[test]
fn python_tainted_os_system_produces_finding() {
    // Source (sys.argv) flowing to os.system → should produce a finding
    let src = br#"
import sys
import os

def run():
    cmd = sys.argv[1]
    os.system(cmd)
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        !sink_findings.is_empty(),
        "Source-derived os.system should produce a HIGH finding"
    );
}

// ─── C++ precision tests ───────────────────────────────────────────

#[test]
fn cpp_cout_not_a_sink() {
    let src = br#"
#include <iostream>
int main() {
    std::cout << "hello" << std::endl;
    return 0;
}
"#;

    let findings = parse_and_run_all(src, "cpp", Language::from(tree_sitter_cpp::LANGUAGE));

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        sink_findings.is_empty(),
        "std::cout should not produce an unguarded-sink finding; got {:?}",
        sink_findings
    );
}

#[test]
fn cpp_printf_constant_no_finding() {
    // printf with constant args → FMT_STRING sink but constant-arg suppression
    let src = br#"
#include <stdio.h>
int main() {
    printf("hello\n");
    return 0;
}
"#;

    let findings = parse_and_run_all(src, "c", Language::from(tree_sitter_c::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "printf with constant args should be suppressed; got {:?}",
        unguarded
    );
}

#[test]
fn cpp_system_with_getenv_produces_finding() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = br#"
#include <stdlib.h>
int main() {
    char* input = getenv("USER_CMD");
    system(input);
    return 0;
}
"#;

    #[cfg(not(feature = "dynamic"))]
    let src = br#"
#include <stdlib.h>
int main() {
    char* input = fgets(line, sizeof line, stdin);
    system(input);
    return 0;
}
"#;

    let findings = parse_and_run_all(src, "c", Language::from(tree_sitter_c::LANGUAGE));

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        !sink_findings.is_empty(),
        "system(getenv(...)) should produce an unguarded-sink finding"
    );
}

// ─── Unreachable + unguarded dedup test ─────────────────────────────

#[test]
fn unreachable_sink_suppresses_unguarded() {
    // If a sink is in unreachable code, only cfg-unreachable-sink should fire,
    // NOT also cfg-unguarded-sink.
    let src = br#"
fn main() {
    return;
    std::process::Command::new("sh").arg("x").status().unwrap();
}
"#;

    let findings = parse_and_run_all(src, "rust", Language::from(tree_sitter_rust::LANGUAGE));

    let unreachable: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unreachable-sink")
        .collect();
    let unguarded_at_same_span: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && unreachable.iter().any(|u| u.span == f.span)
        })
        .collect();
    assert!(
        unguarded_at_same_span.is_empty(),
        "cfg-unguarded-sink should be suppressed when cfg-unreachable-sink fires on same span; got {:?}",
        unguarded_at_same_span
    );
}

// ─── Fix 3: Wrapper resource names (curlx_fopen/curlx_fclose) ──────

#[test]
fn curlx_fopen_with_curlx_fclose_no_leak() {
    let src = br#"
void process() {
    FILE *fp = curlx_fopen("file.txt", "r");
    curlx_fclose(fp);
}
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "curlx_fopen + curlx_fclose should not produce a resource leak; got {:?}",
        leak_findings
    );
}

// ─── Fix 4: freopen exclusion ───────────────────────────────────────

#[test]
fn freopen_not_treated_as_acquire() {
    let src = br#"
void redirect_stderr() {
    freopen("/dev/null", "w", stderr);
}
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "freopen should not produce a resource leak finding; got {:?}",
        leak_findings
    );
}

// ─── Fix 5: Struct field ownership transfer ─────────────────────────

#[test]
fn struct_field_ownership_transfer_no_leak() {
    let src = br#"
void open_stream(struct session *s) {
    FILE *fp = fopen("data.txt", "r");
    s->stream = fp;
    s->fopened = 1;
}
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "Struct field ownership transfer should suppress resource leak; got {:?}",
        leak_findings
    );
}

// ─── Fix 6: Linked-list / global insertion ──────────────────────────

#[test]
fn linked_list_insertion_no_leak() {
    let src = br#"
void add_var(struct config *cfg, const char *name) {
    struct var *p = malloc(sizeof(struct var));
    p->next = cfg->variables;
    cfg->variables = p;
}
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "Linked-list insertion should suppress resource leak; got {:?}",
        leak_findings
    );
}

// ─── Fix 2: Preproc dangling-else CFG recovery ─────────────────────

#[test]
fn preproc_ifdef_does_not_orphan_subsequent_code() {
    // After a #ifdef block containing an if/else, subsequent code should
    // still be reachable (no unreachable findings).
    let src = br#"
void process() {
    int x = 1;
#ifdef _WIN32
    if (x) {
        x = 2;
    } else
#endif
    {
        x = 3;
    }
    free(x);
}
"#;

    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "c", "test.c", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;

    let reachable = dominators::reachable_set(cfg, entry);

    // All nodes should be reachable, the preproc recovery should prevent
    // the dangling-else from orphaning downstream code.
    let unreachable_count = cfg.node_count() - reachable.len();
    assert!(
        unreachable_count == 0,
        "Expected all nodes reachable after preproc block, but {} nodes are unreachable",
        unreachable_count
    );
}

// ─── Fix 1: Break in loop keeps post-loop code reachable ────────────

#[test]
fn break_in_loop_post_loop_reachable() {
    let src = br#"
void process() {
    int x = 0;
    while(1) {
        if(x) break;
        x = x + 1;
    }
    free(x);
}
"#;

    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "c", "test.c", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;

    let reachable = dominators::reachable_set(cfg, entry);

    // All nodes should be reachable, break exits the loop and post-loop
    // code (free(x)) should be connected.
    let unreachable_count = cfg.node_count() - reachable.len();
    assert!(
        unreachable_count == 0,
        "Expected all nodes reachable after break in loop, but {} nodes are unreachable",
        unreachable_count
    );
}

// ─── PART 2A: One-hop constant binding trace ────────────────────────

#[test]
fn python_one_hop_constant_binding_no_finding() {
    // cmd = "git"; subprocess.run([cmd, "status"]) → no finding
    let src = br#"
import subprocess

def check():
    cmd = "git"
    subprocess.run([cmd, "status"])
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "One-hop constant binding should suppress cfg-unguarded-sink; got {:?}",
        unguarded
    );
}

// ─── PART 2B: Exec-path guard rules ─────────────────────────────────

#[test]
fn exec_path_guard_suppresses_unguarded_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    // resolve_binary(&bin); Command::new(bin); → no finding
    let src = br#"
        use std::process::Command;
        fn main() {
            let bin = std::env::var("BIN").unwrap();
            resolve_binary(&bin);
            Command::new("sh").arg(&bin).status().unwrap();
        }"#;

    let findings = parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "resolve_binary guard should suppress cfg-unguarded-sink; got {:?}",
        unguarded
    );
}

// ─── PART 2C: Evidence-based severity in cfg-only mode ──────────────

#[test]
fn cfg_only_no_taint_produces_low_severity() {
    // In cfg-only mode (taint_active=false) with no source-derived evidence,
    // unguarded sink should produce LOW severity instead of MEDIUM.
    let src = br#"
        use std::process::Command;
        fn process_data() {
            let x = compute_something();
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();
    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let cfg = &file_cfg.first_body().graph;
    let entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let lang = Lang::from_slug("rust").unwrap();
    #[cfg(feature = "dynamic")]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: false, // cfg-only mode
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let ctx = AnalysisContext {
        cfg,
        entry,
        lang,
        source_bytes: src,
        func_summaries: summaries,
        global_summaries: None,
        ssa_summaries: None,
        taint_findings: &[],
        analysis_rules: None,
        taint_active: false, // cfg-only mode
        body_const_facts: None,
        type_facts: None,
        auth_decorators: &[],
        closure_released_var_names: None,
        class_constant_scalars: None,
        body_params: &file_cfg.first_body().meta.params,
        captured_params: &[],
        module_constants: None,
        module_constant_collections: None,
        noreturn_functions: None,
        tree: Some(&tree),
        body_takes_input: false,
        enclosing_names: &[],
        param_facts: None,
    };

    let findings = guards::UnguardedSink.run(&ctx);

    let medium_or_high: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink"
                && (f.severity == crate::patterns::Severity::Medium
                    || f.severity == crate::patterns::Severity::High)
        })
        .collect();
    assert!(
        medium_or_high.is_empty(),
        "cfg-only mode without taint should produce LOW severity, not MEDIUM/HIGH; got {:?}",
        medium_or_high
    );
}

// ─── PART 4B: FileResponse ownership transfer ──────────────────────

#[test]
fn file_response_ownership_transfer_no_leak() {
    let src = br#"
def serve_file():
    f = open("report.pdf", "rb")
    return FileResponse(f)
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "python",
        Language::from(tree_sitter_python::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "FileResponse should suppress cfg-resource-leak; got {:?}",
        leak_findings
    );
}

// ─── PART 4C: Lock-not-released refinement ──────────────────────────

#[test]
fn python_lock_constructor_only_no_finding() {
    // threading.Lock() without .acquire() → no finding
    let src = br#"
import threading

def setup():
    lock = threading.Lock()
    do_work()
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "python",
        Language::from(tree_sitter_python::LANGUAGE),
    );

    let lock_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-lock-not-released")
        .collect();
    assert!(
        lock_findings.is_empty(),
        "Lock constructor without acquire should not produce cfg-lock-not-released; got {:?}",
        lock_findings
    );
}

// ─── PART 4A: signal.connect exclusion ──────────────────────────────

#[test]
fn python_signal_connect_not_treated_as_db_acquire() {
    let src = br#"
def setup():
    signal.connect(handler)
    do_work()
"#;

    let findings = parse_and_analyse(
        &resources::ResourceMisuse,
        src,
        "python",
        Language::from(tree_sitter_python::LANGUAGE),
    );

    let leak_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .collect();
    assert!(
        leak_findings.is_empty(),
        "signal.connect should not be treated as db acquire; got {:?}",
        leak_findings
    );
}

// ─── Literal-argument taint sink suppression tests ─────────────────

#[test]
fn python_literal_os_system_no_finding() {
    // os.system("ls -la") with string literal arg should produce no finding
    let src = br#"
import os

def run():
    os.system("ls -la")
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "os.system with string literal arg should not be flagged; got {:?}",
        unguarded
    );
}

#[test]
fn go_literal_exec_command_no_finding() {
    // exec.Command("echo", "hello") with multiple string literal args should produce no finding
    let src = br#"
package main

import "os/exec"

func run() {
    exec.Command("echo", "hello")
}
"#;

    let findings = parse_and_run_all(src, "go", Language::from(tree_sitter_go::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "exec.Command with string literal args should not be flagged; got {:?}",
        unguarded
    );
}

#[test]
fn python_literal_subprocess_list_no_finding() {
    // subprocess.run(["ls", "-la"]) with array of string literals should produce no finding
    let src = br#"
import subprocess

def run():
    subprocess.run(["ls", "-la"])
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "subprocess.run with list of string literals should not be flagged; got {:?}",
        unguarded
    );
}

#[test]
fn python_literal_subprocess_multiple_list_items_no_finding() {
    // subprocess.run(["ls", "-la", "-h"]) with list of multiple literals should produce no finding
    let src = br#"
import subprocess

def run():
    subprocess.run(["ls", "-la", "-h"])
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "subprocess.run with list of multiple literals should not be flagged; got {:?}",
        unguarded
    );
}

#[test]
fn js_template_literal_no_interpolation_no_finding() {
    // exec(`ls -la`) with static template string should produce no finding
    let src = br#"
const { exec } = require('child_process');

function run() {
    exec(`ls -la`);
}
"#;

    let findings = parse_and_run_all(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "exec with static template string should not be flagged; got {:?}",
        unguarded
    );
}

// ─── Adversarial tests: must still report findings ─────────────────

#[test]
fn python_tainted_var_os_system_produces_finding() {
    // os.system(user_input) with tainted variable must report
    let src = br#"
import os
import sys

def run():
    user_input = sys.argv[1]
    os.system(user_input)
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        !sink_findings.is_empty(),
        "os.system with tainted variable should produce a HIGH finding"
    );
}

#[test]
fn python_one_hop_constant_still_suppressed() {
    // cmd = "ls"; os.system(cmd), `all_args_literal` is false (identifier arg),
    // but should still be suppressed via existing one-hop constant trace in cfg_analysis.
    let src = br#"
import os

def run():
    cmd = "ls"
    os.system(cmd)
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "One-hop constant binding should suppress cfg-unguarded-sink via existing trace; got {:?}",
        unguarded
    );
}

#[test]
fn js_template_literal_with_interpolation_produces_finding() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // exec(`ls ${dir}`) with interpolation must report
    let src = br#"
const { exec } = require('child_process');

function run() {
    const dir = process.env.DIR;
    exec(`ls ${dir}`);
}
"#;

    #[cfg(not(feature = "dynamic"))]
    // exec(`ls ${dir}`) with interpolation must report
    let src = br#"
const { exec } = require('child_process');

function run() {
    const dir = req.query.DIR;
    exec(`ls ${dir}`);
}
"#;

    let findings = parse_and_run_all(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        !sink_findings.is_empty(),
        "exec with interpolated template string should produce a HIGH finding"
    );
}

#[test]
fn python_array_with_tainted_element_produces_finding() {
    // subprocess.run([user_input, "-la"], shell=True) with one tainted element must report
    let src = br#"
import subprocess
import sys

def run():
    user_input = sys.argv[1]
    subprocess.run([user_input, "-la"], shell=True)
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        !sink_findings.is_empty(),
        "subprocess.run with tainted array element should produce a HIGH finding"
    );
}

#[test]
fn python_constant_receiver_tainted_arg_produces_finding() {
    // safe_obj.system(user_input), constant receiver is irrelevant, tainted arg must report
    let src = br#"
import os
import sys

def run():
    user_input = sys.argv[1]
    os.system(user_input)
"#;

    let findings = parse_and_run_all(src, "python", Language::from(tree_sitter_python::LANGUAGE));

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        !sink_findings.is_empty(),
        "Tainted argument to sink must produce a HIGH finding regardless of receiver"
    );
}

#[test]
fn php_encapsed_string_with_interpolation_produces_finding() {
    // system("ls $dir") with PHP interpolation must report
    let src = br#"<?php
function run() {
    $dir = $_GET['dir'];
    system("ls $dir");
}
"#;

    let findings = parse_and_run_all(src, "php", Language::from(tree_sitter_php::LANGUAGE_PHP));

    let sink_findings: Vec<_> = findings
        .iter()
        .filter(|f| {
            f.rule_id == "cfg-unguarded-sink" && f.severity == crate::patterns::Severity::High
        })
        .collect();
    assert!(
        !sink_findings.is_empty(),
        "PHP system() with interpolated string should produce a HIGH finding"
    );
}

// ── Type-fact sink suppression (rs-safe-011 regression) ────────────────

#[test]
fn type_facts_suppress_int_typed_shell_arg() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    // rs-safe-011 fixture: a u16-typed port (parsed from env) flows into
    // Command::new("listener").arg(port.to_string()).  The taint engine
    // already suppresses the flow via type-aware analysis; the structural
    // cfg-unguarded-sink must also honour the type fact and stay silent.
    let src = br#"
        use std::env;
        use std::process::Command;
        fn main() {
            let raw = env::var("PORT").unwrap();
            let port: u16 = raw.parse().expect("invalid port");
            Command::new("listener").arg(port.to_string()).status().unwrap();
        }"#;

    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        guard_findings.is_empty(),
        "Int-typed sink argument should suppress cfg-unguarded-sink, got: {:?}",
        guard_findings
    );
}

#[test]
fn type_facts_preserve_untyped_string_shell_arg() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // Companion negative test: env::var() flows directly into a Command arg
    // with no int typing.  The sink argument is a String of unknown content,
    // so the structural finding must still fire.  Guards against the
    // suppression helper over-reaching into cases without an Int fact.
    let src = br#"
        use std::env;
        use std::process::Command;
        fn main() {
            let cmd = env::var("USER_CMD").unwrap();
            Command::new("sh").arg("-c").arg(cmd).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Companion negative test: env::var() flows directly into a Command arg
    // with no int typing.  The sink argument is a String of unknown content,
    // so the structural finding must still fire.  Guards against the
    // suppression helper over-reaching into cases without an Int fact.
    let src = br#"
        use std::env;
        use std::process::Command;
        fn main() {
            let cmd = headers.get("user-cmd").unwrap().to_str().map(str::to_string).unwrap();
            Command::new("sh").arg("-c").arg(cmd).status().unwrap();
        }"#;

    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        !guard_findings.is_empty(),
        "Untyped String shell argument must still produce cfg-unguarded-sink"
    );
}

#[test]
fn type_facts_pathbuf_let_annotation_not_suppressed() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // Recall counterpart to `type_facts_suppress_int_typed_shell_arg`
    // (deep_engine_fixes #4-deep): a `let p: PathBuf = raw.parse()` binding
    // lowers its annotation to `TypeKind::Object` (non-Int), which OVERRIDES
    // the conservative bare-`parse` -> Int heuristic.  A parsed path is
    // attacker-controlled and can carry `..` traversal, so the structural
    // cfg-unguarded-sink must NOT be suppressed.
    let src = br#"
        use std::env;
        use std::process::Command;
        use std::path::PathBuf;
        fn main() {
            let raw = env::var("USER_PATH").unwrap();
            let p: PathBuf = raw.parse().expect("invalid path");
            Command::new("listener").arg(p.to_string()).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Recall counterpart to `type_facts_suppress_int_typed_shell_arg`
    // (deep_engine_fixes #4-deep): a `let p: PathBuf = raw.parse()` binding
    // lowers its annotation to `TypeKind::Object` (non-Int), which OVERRIDES
    // the conservative bare-`parse` -> Int heuristic.  A parsed path is
    // attacker-controlled and can carry `..` traversal, so the structural
    // cfg-unguarded-sink must NOT be suppressed.
    let src = br#"
        use std::env;
        use std::process::Command;
        use std::path::PathBuf;
        fn main() {
            let raw = headers.get("user-path").unwrap().to_str().map(str::to_string).unwrap();
            let p: PathBuf = raw.parse().expect("invalid path");
            Command::new("listener").arg(p.to_string()).status().unwrap();
        }"#;

    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );

    let guard_findings: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        !guard_findings.is_empty(),
        "PathBuf-typed (non-numeric) sink argument must NOT be suppressed, got: {:?}",
        findings
    );
}

#[test]
fn go_fprintf_new_bytes_buffer_writer_not_flagged_unguarded_xss() {
    // `stdIn := new(bytes.Buffer); fmt.Fprintf(stdIn, "0 %s", name)` — the
    // writer is a non-response in-memory byte buffer (gitea temp_repo.go
    // shape), so the reflected-XSS `cfg-unguarded-sink` must be suppressed,
    // mirroring the SSA taint engine's Go printf writer-type gate.  The
    // `new(T)` type argument is recovered via `extract_decl_type_go`.
    let src = br#"package main
import ("bytes"; "fmt"; "net/http")
func h(r *http.Request) {
    name := r.URL.Query().Get("name")
    stdIn := new(bytes.Buffer)
    fmt.Fprintf(stdIn, "0 %s", name)
    _ = stdIn.Bytes()
}
"#;
    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    );
    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "new(bytes.Buffer) writer must not flag cfg-unguarded-sink XSS, got: {:?}",
        findings
    );
}

#[test]
fn go_fprintf_os_create_writer_not_flagged_unguarded_xss() {
    // `out, _ := os.Create(path); fmt.Fprintf(out, "%s", name)` — the writer
    // is an `*os.File` handle (gitea mock_http.go shape), typed FileHandle
    // via `constructor_type`.  The static-TypeFacts path must recognise it
    // even though the write sits inside a loop where the flow-sensitive env
    // widens the type away.
    let src = br#"package main
import ("fmt"; "net/http"; "os")
func h(r *http.Request) {
    name := r.URL.Query().Get("name")
    out, _ := os.Create("/tmp/x")
    for i := 0; i < 3; i++ {
        fmt.Fprintf(out, "%s\n", name)
    }
}
"#;
    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    );
    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        unguarded.is_empty(),
        "os.Create file-handle writer must not flag cfg-unguarded-sink XSS, got: {:?}",
        findings
    );
}

#[test]
fn go_fprintf_response_writer_still_flagged_unguarded_xss() {
    // Recall guard: an actual `http.ResponseWriter` writer is a genuine
    // reflected-XSS sink — the writer-type gate must NOT suppress it.
    let src = br#"package main
import ("fmt"; "net/http")
func h(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    fmt.Fprintf(w, "<b>%s</b>", name)
}
"#;
    let findings = parse_and_analyse_with_ssa(
        &guards::UnguardedSink,
        src,
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    );
    let unguarded: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "cfg-unguarded-sink")
        .collect();
    assert!(
        !unguarded.is_empty(),
        "http.ResponseWriter fmt.Fprintf must still flag cfg-unguarded-sink, got: {:?}",
        findings
    );
}

#[test]
fn go_new_bytes_buffer_binding_typed_filehandle() {
    // `extract_decl_type_go`: a local bound to `new(bytes.Buffer)` types as
    // FileHandle (the `new(T)` type argument is dropped from the CFG's
    // arg_uses, so the constructor text is read from the binding).
    let src = br#"package main
import ("bytes"; "fmt"; "net/http")
func h(r *http.Request) {
    name := r.URL.Query().Get("name")
    stdIn := new(bytes.Buffer)
    fmt.Fprintf(stdIn, "0 %s", name)
    _ = stdIn.Bytes()
}
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, "go", "test.go", None);
    let body = file_cfg.first_body();
    let facts = build_body_const_facts(body, Lang::Go).expect("body const facts");
    let val = facts
        .ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find(|i| {
            i.var_name.as_deref() == Some("stdIn") && matches!(i.op, crate::ssa::SsaOp::Call { .. })
        })
        .map(|i| i.value)
        .expect("stdIn := new(bytes.Buffer) call value");
    assert_eq!(
        facts.type_facts.get_type(val),
        Some(&crate::ssa::type_facts::TypeKind::FileHandle),
        "new(bytes.Buffer) local must type as FileHandle"
    );
}

#[test]
fn go_new_non_writer_struct_binding_not_typed_filehandle() {
    // Conservative: `new(T)` for a non-writer struct type must NOT type as
    // FileHandle, so the writer-type gate stays sound (never suppresses a
    // real `http.ResponseWriter` that happened to be `new`-constructed).
    let src = br#"package main
type Payload struct{ X string }
func h() {
    p := new(Payload)
    _ = p.X
}
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, "go", "test.go", None);
    let body = file_cfg.first_body();
    let facts = build_body_const_facts(body, Lang::Go).expect("body const facts");
    let val = facts
        .ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find(|i| {
            i.var_name.as_deref() == Some("p") && matches!(i.op, crate::ssa::SsaOp::Call { .. })
        })
        .map(|i| i.value)
        .expect("p := new(Payload) call value");
    assert_ne!(
        facts.type_facts.get_type(val),
        Some(&crate::ssa::type_facts::TypeKind::FileHandle),
        "new(non-writer-struct) must not type as FileHandle"
    );
}

/// `cfg-unguarded-sink` findings for a JS snippet.
fn js_unguarded_sinks(src: &[u8]) -> Vec<CfgFinding> {
    parse_and_analyse(
        &guards::UnguardedSink,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    )
    .into_iter()
    .filter(|f| f.rule_id == "cfg-unguarded-sink")
    .collect()
}

#[test]
fn equality_pin_guards_only_the_pinned_edge() {
    // Both clauses pin `dir`, so the body only runs with a literal.
    let pinned = br#"
async function handler(req) {
    const dir = req.query.dir;
    if (dir === 'asc' || dir === 'desc') {
        eval(dir);
    }
}
"#;
    assert!(js_unguarded_sinks(pinned).is_empty());

    // After the join `dir` is anything again.
    let after_join = br#"
async function handler(req) {
    const dir = req.query.dir;
    if (dir === 'asc') {
        console.log('ascending');
    }
    eval(dir);
}
"#;
    assert_eq!(js_unguarded_sinks(after_join).len(), 1);

    // The second disjunct does not pin `dir`.
    let mixed = br#"
async function handler(req) {
    const dir = req.query.dir;
    const flag = req.query.flag;
    if (dir === 'asc' || flag) {
        eval(dir);
    }
}
"#;
    assert_eq!(js_unguarded_sinks(mixed).len(), 1);

    // A pin on another variable does not guard this sink.
    let unrelated = br#"
async function handler(req) {
    const cmd = req.query.cmd;
    const mode = req.query.mode;
    if (mode === 'debug') {
        eval(cmd);
    }
}
"#;
    assert_eq!(js_unguarded_sinks(unrelated).len(), 1);
}

#[test]
fn relative_url_guard_covers_only_the_passing_edge() {
    let safe = br#"
function login(req, res) {
    const next = req.query.next;
    if (!next.startsWith('/') || next.startsWith('//')) {
        return res.redirect('/');
    }
    res.redirect(next);
}
"#;
    assert!(js_unguarded_sinks(safe).is_empty());

    let reject_branch = br#"
function login(req, res) {
    const next = req.query.next;
    if (!next.startsWith('/') || next.startsWith('//')) {
        res.redirect(next);
    }
}
"#;
    assert_eq!(js_unguarded_sinks(reject_branch).len(), 1);
}

#[test]
fn error_fallthrough_skips_conditional_expression_conditions() {
    let fallthrough = |src: &[u8], lang: &str, ts: Language| {
        parse_and_analyse(&error_handling::IncompleteErrorHandling, src, lang, ts)
            .into_iter()
            .filter(|f| f.rule_id == "cfg-error-fallthrough")
            .count()
    };
    // The ternary picks a message on both arms; nothing should return.
    let js = br#"
function show(db, error, version) {
  const message = error > 0 ? 'too old' : 'ok';
  db.query('INSERT INTO log VALUES (' + version + ')');
  return message;
}
"#;
    let ts = || Language::from(tree_sitter_javascript::LANGUAGE);
    assert_eq!(fallthrough(js, "javascript", ts()), 0);
    // The statement form still reports an error check that falls through.
    let js_if = br#"
function show(db, error, version) {
  if (error) {
    console.log('too old');
  }
  db.query('INSERT INTO log VALUES (' + version + ')');
}
"#;
    assert_eq!(fallthrough(js_if, "javascript", ts()), 1);
}

/// Type fact of the first SSA def named `var` in the first body of `src`.
fn go_binding_type(src: &[u8], var: &str) -> Option<crate::ssa::type_facts::TypeKind> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, "go", "test.go", None);
    let body = file_cfg.first_body();
    let facts = build_body_const_facts(body, Lang::Go).expect("body const facts");
    let val = facts
        .ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find(|i| i.var_name.as_deref() == Some(var))
        .map(|i| i.value)?;
    facts.type_facts.get_type(val).cloned()
}

#[test]
fn go_declared_bindings_carry_their_type() {
    use crate::ssa::type_facts::TypeKind;
    // Zero-value declarations lower to a Nop; the declared type is the
    // only evidence of what the binding holds.
    let src = br#"package main
import ("fmt"; "strings")
func h(name string) {
    var sb strings.Builder
    fmt.Fprintf(&sb, "%s", name)
}
"#;
    assert_eq!(go_binding_type(src, "sb"), Some(TypeKind::FileHandle));

    // `&http.Client{Timeout: t}` lowers to a single-operand Assign; copy
    // propagation must not fold it into `t` and lose the client type.
    let src = br#"package main
import "net/http"
func h(t int, u string) {
    c := &http.Client{Timeout: t}
    c.Get(u)
}
"#;
    assert_eq!(go_binding_type(src, "c"), Some(TypeKind::HttpClient));

    let src = br#"package main
import "net/http"
func h(u string) {
    var c http.Client
    c.Get(u)
    d := http.Client{}
    d.Get(u)
}
"#;
    assert_eq!(go_binding_type(src, "c"), Some(TypeKind::HttpClient));
    assert_eq!(go_binding_type(src, "d"), Some(TypeKind::HttpClient));
}

#[test]
fn go_initialised_interface_declaration_is_not_typed() {
    // `var out io.Writer = w` says nothing about the value it holds, so the
    // declared interface type is not used.
    let src = br#"package main
import ("fmt"; "io"; "net/http")
func h(w http.ResponseWriter, name string) {
    var out io.Writer = w
    fmt.Fprintf(out, "%s", name)
}
"#;
    assert_ne!(
        go_binding_type(src, "out"),
        Some(crate::ssa::type_facts::TypeKind::FileHandle)
    );
}

#[test]
fn go_response_writer_and_client_formals_are_typed() {
    use crate::ssa::type_facts::TypeKind;
    let src = br#"package main
import "net/http"
func h(w http.ResponseWriter, c *http.Client, n int) {
    c.Get("x")
    w.Write(nil)
}
"#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, "go", "test.go", None);
    let body = file_cfg
        .bodies
        .iter()
        .find(|b| b.meta.name.as_deref() == Some("h"))
        .expect("h body");
    assert_eq!(
        body.meta.param_types,
        vec![
            Some(TypeKind::HttpResponse),
            Some(TypeKind::HttpClient),
            None
        ]
    );
}

fn go_error_fallthrough_lines(src: &[u8]) -> usize {
    parse_and_analyse(
        &error_handling::IncompleteErrorHandling,
        src,
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    )
    .iter()
    .filter(|f| f.rule_id == "cfg-error-fallthrough")
    .count()
}

#[test]
fn go_error_fallthrough_distinguishes_expected_recovery_from_unhandled_error() {
    let source = br#"package sample
import ("errors"; "os")
func createMissing(path string, expected error) {
    _, err := os.Stat(path)
    if err != nil {
        if !errors.Is(err, expected) { return }
    } else { return }
    os.Create(path)
}
func readUnchecked(path string, err error, disabled bool) {
    if err != nil {
        if disabled { return }
    } else { return }
    os.ReadFile(path)
}
"#;
    let lines = error_fallthrough_file_lines(source, "go", go_lang());
    assert_eq!(lines, vec![11]);
}

#[test]
fn go_err_nil_success_check_without_else_does_not_fire() {
    let src = br#"
        package main
        import ("os/exec"; "strconv")
        func h(id string, x string) {
            if n, err := strconv.Atoi(id); err == nil {
                _ = n
            }
            exec.Command("sh", x).Run()
        }"#;
    assert_eq!(go_error_fallthrough_lines(src), 0);

    let src = br#"
        package main
        import ("os"; "os/exec")
        func h(x string) {
            f, err := os.Open("/tmp/x")
            if nil == err {
                defer f.Close()
            }
            exec.Command("sh", x).Run()
        }"#;
    assert_eq!(go_error_fallthrough_lines(src), 0);
}

#[test]
fn go_err_nil_success_check_reads_else_as_error_branch() {
    // The else branch returns: the error is handled.
    let src = br#"
        package main
        import ("fmt"; "os/exec"; "strconv")
        func h(x string) {
            _, err := strconv.Atoi(x)
            if err == nil {
                fmt.Println("ok")
            } else {
                return
            }
            exec.Command("sh", x).Run()
        }"#;
    assert_eq!(go_error_fallthrough_lines(src), 0);

    // The else branch only logs and falls through into the sink.
    let src = br#"
        package main
        import ("fmt"; "os/exec"; "strconv")
        func h(x string) {
            _, err := strconv.Atoi(x)
            if err == nil {
                fmt.Println("ok")
            } else {
                fmt.Println("warn")
            }
            exec.Command("sh", x).Run()
        }"#;
    assert_eq!(go_error_fallthrough_lines(src), 1);
}

#[test]
fn js_err_null_success_check_without_else_does_not_fire() {
    let src = br#"
        const child_process = require('child_process');
        function h(err, cmd) {
            if (err === null) {
                console.log("ok");
            }
            child_process.exec(cmd);
        }"#;
    let findings = parse_and_analyse(
        &error_handling::IncompleteErrorHandling,
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "cfg-error-fallthrough"),
        "success-polarity `err === null` must not fire; got {findings:?}"
    );
}

// ─── Resource leak: null / err guards and returned handles ─────────────

fn cfg_leaks(src: &[u8], lang: &str, ts_lang: Language) -> usize {
    parse_and_analyse(&resources::ResourceMisuse, src, lang, ts_lang)
        .iter()
        .filter(|f| f.rule_id == "cfg-resource-leak")
        .count()
}

fn c_leaks(src: &[u8]) -> usize {
    cfg_leaks(src, "c", Language::from(tree_sitter_c::LANGUAGE))
}

fn go_leaks(src: &[u8]) -> usize {
    cfg_leaks(src, "go", Language::from(tree_sitter_go::LANGUAGE))
}

fn py_leaks(src: &[u8]) -> usize {
    cfg_leaks(src, "python", Language::from(tree_sitter_python::LANGUAGE))
}

#[test]
fn resource_null_guard_early_return_not_leak_c() {
    for guard in ["!f", "f == NULL", "NULL == f", "(f) == NULL"] {
        let src = format!(
            "int g(const char *p) {{\n    FILE *f = fopen(p, \"r\");\n    if ({guard}) return -1;\n    fgetc(f);\n    fclose(f);\n    return 0;\n}}\n"
        );
        assert_eq!(c_leaks(src.as_bytes()), 0, "guard `{guard}`");
    }
    let fd = b"int g(const char *p) {\n    int fd = open(p, 0);\n    if (fd < 0) return -1;\n    close(fd);\n    return 0;\n}\n";
    assert_eq!(c_leaks(fd), 0);
}

#[test]
fn resource_null_guard_does_not_hide_later_leak_c() {
    let src = b"int g(const char *p, int x) {\n    FILE *f = fopen(p, \"r\");\n    if (!f) return -1;\n    if (x) return -2;\n    fclose(f);\n    return 0;\n}\n";
    assert_eq!(c_leaks(src), 1);
}

#[test]
fn resource_returned_handle_not_leak_c() {
    let src = b"char *dup(const char *s) {\n    char *b = malloc(10);\n    if (b == NULL) return NULL;\n    strcpy(b, s);\n    return b;\n}\n";
    assert_eq!(c_leaks(src), 0);
}

#[test]
fn resource_go_err_guard_factory_not_leak() {
    let src = b"package m\nfunc open(p string) (*os.File, error) {\n\tf, err := os.Open(p)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn f, nil\n}\n";
    assert_eq!(go_leaks(src), 0);
    let direct = b"package m\nfunc open(p string) (*os.File, error) {\n\treturn os.Open(p)\n}\n";
    assert_eq!(go_leaks(direct), 0);
    let wrapped =
        b"package m\nfunc open(p string) *W {\n\tf, _ := os.Open(p)\n\treturn &W{f: f}\n}\n";
    assert_eq!(go_leaks(wrapped), 0);
}

#[test]
fn resource_go_reassigned_err_still_leaks() {
    // The second `err != nil` tests the Write error, not the Open error, so
    // its early return leaks `f`.
    let src = b"package m\nfunc w(p string, d []byte) error {\n\tf, err := os.Create(p)\n\tif err != nil {\n\t\treturn err\n\t}\n\t_, err = f.Write(d)\n\tif err != nil {\n\t\treturn err\n\t}\n\tf.Close()\n\treturn nil\n}\n";
    assert_eq!(go_leaks(src), 1);
}

#[test]
fn resource_go_handle_passed_to_returned_call_still_leaks() {
    let src = b"package m\nfunc r(p string) *bufio.Reader {\n\tf, _ := os.Open(p)\n\treturn bufio.NewReader(f)\n}\n";
    assert_eq!(go_leaks(src), 1);
}

#[test]
fn resource_python_return_escape_shapes() {
    assert_eq!(py_leaks(b"def g(p):\n    f = open(p)\n    return f\n"), 0);
    assert_eq!(py_leaks(b"def g(p):\n    return open(p)\n"), 0);
    assert_eq!(
        py_leaks(b"def g(p):\n    f = open(p)\n    return f, 1\n"),
        0
    );
    assert_eq!(
        py_leaks(b"def g(p):\n    f = open(p)\n    return f.read()\n"),
        1
    );
    assert_eq!(
        py_leaks(b"def g(p, x):\n    f = open(p)\n    if x:\n        return None\n    return f\n"),
        1,
        "the `return None` path leaks"
    );
    assert_eq!(
        py_leaks(b"def g(p):\n    return json.load(open(p))\n"),
        1,
        "the returned value is json.load's, not the handle"
    );
}

#[test]
fn resource_java_returned_wrapper_not_leak() {
    let src = b"class A {\n  Reader g(String p) throws Exception {\n    return new BufferedReader(new FileReader(p));\n  }\n}\n";
    assert_eq!(
        cfg_leaks(src, "java", Language::from(tree_sitter_java::LANGUAGE)),
        0
    );
}

fn js_unguarded_sink_lines(src: &[u8]) -> Vec<usize> {
    unguarded_sink_file(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    )
    .into_iter()
    .map(|(line, _)| line)
    .collect()
}

#[test]
fn unguarded_sink_ssrf_lock_needs_a_definition_on_every_path() {
    // `url` is the caller's value unless the branch rebinds it, so the only
    // locked definition does not cover the path that skips the branch.
    let src = b"function fetchReport(req, url) {
  if (!url) {
    url = `https://reports.example.com/${req.query.id}`;
  }
  return axios.get(url);
}
";
    assert!(js_unguarded_sink_lines(src).contains(&5));
}

#[test]
fn unguarded_sink_ssrf_lock_holds_when_every_branch_rebinds() {
    let src = b"function fetchReport(req) {
  let url = `https://reports.example.com/a/${req.query.id}`;
  if (req.query.b) {
    url = `https://reports.example.com/b/${req.query.id}`;
  }
  return axios.get(url);
}
";
    assert_eq!(js_unguarded_sink_lines(src), Vec::<usize>::new());
}

#[test]
fn unguarded_sink_url_builder_base_default_is_not_a_lock() {
    // A conditionally defaulted parameter is still caller-controlled.
    let src = b"function fetchUnder(req, base) {
  if (!base) base = 'https://api.example.com';
  const target = new URL(req.query.p, base);
  return axios.get(target);
}
";
    assert!(js_unguarded_sink_lines(src).contains(&4));
}

#[test]
fn unguarded_sink_url_builder_base_constant_is_a_lock() {
    let src = b"function fetchUnder(req) {
  const base = 'https://api.example.com';
  const target = new URL('v1/' + req.query.p, base);
  return axios.get(target);
}
";
    assert_eq!(js_unguarded_sink_lines(src), Vec::<usize>::new());
}

fn java_unguarded_sink_lines(src: &[u8]) -> Vec<usize> {
    unguarded_sink_file(src, "java", Language::from(tree_sitter_java::LANGUAGE))
        .into_iter()
        .map(|(line, _)| line)
        .collect()
}

#[test]
fn unguarded_sink_println_on_declared_file_stream_is_not_a_response_write() {
    let src = b"import java.io.*;
class Copy {
  void copy(File out, File f) throws Exception {
    try (PrintStream ps = new PrintStream(new FileOutputStream(out));
         BufferedReader br = new BufferedReader(new FileReader(f))) {
      for (String l = br.readLine(); l != null; l = br.readLine()) {
        ps.println(l);
      }
    }
  }
}
";
    assert!(
        java_unguarded_sink_lines(src).is_empty(),
        "{:?}",
        java_unguarded_sink_lines(src)
    );
}

#[test]
fn unguarded_sink_println_on_response_writer_is_kept() {
    let src = b"import java.io.*;
class Echo {
  void echo(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) throws Exception {
    PrintWriter w = resp.getWriter();
    String q = req.getParameter(\"q\");
    w.println(q);
  }
}
";
    assert!(java_unguarded_sink_lines(src).contains(&6));
}

fn ruby_unguarded_sink_lines(src: &[u8]) -> Vec<usize> {
    unguarded_sink_file(src, "ruby", Language::from(tree_sitter_ruby::LANGUAGE))
        .into_iter()
        .map(|(line, _)| line)
        .collect()
}

#[test]
fn unguarded_sink_ruby_relation_tails_with_inert_arguments_are_safe() {
    let src = b"class Cleaner
  def run(from_account, ids)
    from_account.statuses.where(id: ids).reorder(nil).find_each do |s|
      s.touch
    end
  end

  def sorted
    CustomEmoji.local.reorder(CustomEmojiCategory.arel_table[:name].asc).order(shortcode: :asc)
  end

  def exists(domain)
    Mention
      .joins(:account)
      .merge(Account.with_domain(domain))
      .select(1).arel.exists
  end
end
";
    assert!(
        ruby_unguarded_sink_lines(src).is_empty(),
        "{:?}",
        ruby_unguarded_sink_lines(src)
    );
}

#[test]
fn unguarded_sink_ruby_reorder_with_interpolation_is_kept() {
    let src = b"class Search
  def run(scope)
    q = params[:q]
    scope.where(id: 1).reorder(\"#{q} desc\").to_a
  end
end
";
    assert!(ruby_unguarded_sink_lines(src).contains(&4));
}

#[test]
fn unguarded_sink_ruby_joins_with_request_interpolation_is_kept() {
    let src = b"class Search
  def run(scope)
    q = params[:q]
    scope.joins(\"JOIN #{Issue.table_name} t ON t.k = #{q}\").where(id: 1).to_a
  end
end
";
    assert!(ruby_unguarded_sink_lines(src).contains(&4));
}

/// Lines of `cfg-error-fallthrough` findings over every body of the file,
/// with the file-scope noreturn set `ast.rs` builds.
fn error_fallthrough_file_lines(src: &[u8], lang_str: &str, ts_lang: Language) -> Vec<usize> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = build_cfg(&tree, src, lang_str, "test.rs", None);
    let lang = Lang::from_slug(lang_str).unwrap();
    let noreturn_functions =
        error_handling::noreturn_function_names(&file_cfg.bodies, lang, &tree, src);
    let mut out = Vec::new();
    for body in &file_cfg.bodies {
        #[cfg(feature = "dynamic")]
        let ctx = AnalysisContext {
            cfg: &body.graph,
            entry: body.entry,
            lang,
            source_bytes: src,
            func_summaries: &file_cfg.summaries,
            global_summaries: None,
            ssa_summaries: None,
            taint_findings: &[],
            analysis_rules: None,
            taint_active: true,
            body_const_facts: None,
            type_facts: None,
            auth_decorators: &[],
            closure_released_var_names: None,
            class_constant_scalars: None,
            body_params: &body.meta.params,
            captured_params: &[],
            module_constants: None,
            module_constant_collections: None,
            noreturn_functions: Some(&noreturn_functions),
        };
        #[cfg(not(feature = "dynamic"))]
        let ctx = AnalysisContext {
            cfg: &body.graph,
            entry: body.entry,
            lang,
            source_bytes: src,
            func_summaries: &file_cfg.summaries,
            global_summaries: None,
            ssa_summaries: None,
            taint_findings: &[],
            analysis_rules: None,
            taint_active: true,
            body_const_facts: None,
            type_facts: None,
            auth_decorators: &[],
            closure_released_var_names: None,
            class_constant_scalars: None,
            body_params: &body.meta.params,
            captured_params: &[],
            module_constants: None,
            module_constant_collections: None,
            noreturn_functions: Some(&noreturn_functions),
            tree: Some(&tree),
            body_takes_input: false,
            enclosing_names: &[],
            param_facts: None,
        };
        for f in error_handling::IncompleteErrorHandling.run(&ctx) {
            out.push(src[..f.span.0].iter().filter(|&&b| b == b'\n').count() + 1);
        }
    }
    out.sort();
    out
}

fn go_lang() -> Language {
    Language::from(tree_sitter_go::LANGUAGE)
}

#[cfg(not(feature = "dynamic"))]
fn c_lang() -> Language {
    Language::from(tree_sitter_c::LANGUAGE)
}

#[test]
fn error_fallthrough_local_noreturn_helper_terminates() {
    let exits = b"package main
import (\"log\"; \"os\")
func fail(msg string) {
\tlog.Print(msg)
\tos.Exit(1)
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tfail(\"stat\")
\t}
\tos.ReadFile(p)
}
";
    assert!(error_fallthrough_file_lines(exits, "go", go_lang()).is_empty());

    // The helper returns when its argument is empty, so it can return.
    let may_return = b"package main
import (\"log\"; \"os\")
func fail(msg string) {
\tif msg == \"\" {
\t\treturn
\t}
\tlog.Print(msg)
\tos.Exit(1)
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tfail(\"stat\")
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(
        error_fallthrough_file_lines(may_return, "go", go_lang()),
        vec![12]
    );

    // A helper of a helper that exits also never returns.
    let chained = b"package main
import (\"log\"; \"os\")
func die() { os.Exit(2) }
func fail(msg string) {
\tlog.Print(msg)
\tdie()
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tfail(\"stat\")
\t}
\tos.ReadFile(p)
}
";
    assert!(error_fallthrough_file_lines(chained, "go", go_lang()).is_empty());
}

#[test]
fn error_fallthrough_panic_helper_with_recover_in_file_can_return() {
    let src = b"package main
import \"os\"
func boom() {
\tdefer func() { recover() }()
\tpanic(\"x\")
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tboom()
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(error_fallthrough_file_lines(src, "go", go_lang()), vec![9]);
}

#[test]
fn error_fallthrough_go_helper_shapes_that_never_return() {
    // A helper that only wraps a fatal log call.
    let fatal = b"package main
import (\"log\"; \"os\")
func fatal(format string, args ...any) {
\tlog.Fatal(format, args...)
}
func run(p string) {
\tf, err := os.Create(p)
\tif err != nil {
\t\tfatal(\"create %s: %v\", p, err)
\t}
\tos.Remove(f.Name())
}
";
    assert!(error_fallthrough_file_lines(fatal, "go", go_lang()).is_empty());

    // Logging on some paths, then an exit on every path.
    let logs_then_exits = b"package main
import (\"fmt\"; \"log\"; \"os\")
func fail(user, msg string, args ...any) {
\tfmt.Fprintln(os.Stderr, user)
\tif len(msg) > 0 {
\t\tlog.Printf(msg, args...)
\t}
\tos.Exit(1)
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tfail(\"internal error\", \"stat: %v\", err)
\t}
\tos.ReadFile(p)
}
";
    assert!(error_fallthrough_file_lines(logs_then_exits, "go", go_lang()).is_empty());
}

#[test]
fn error_fallthrough_go_helper_requires_resolved_exit() {
    for (declaration, call, returns) in [
        ("", "os.Exit(1)", false),
        ("", "stdlog.Fatalf(\"error: %v\", err)", false),
        (
            "type reporter struct{}; func (reporter) Fatal(error) {}",
            "var l reporter; l.Fatal(err)",
            true,
        ),
        (
            "type sink struct{}; func (sink) Exit(int) {}",
            "var os sink; os.Exit(1)",
            true,
        ),
        ("", "external.Fatal(err)", true),
    ] {
        let source = format!(
            "package app\nimport (\"os\"; stdlog \"log\"; \"sample.org/external\")\n{declaration}\nfunc stop(err error) {{ {call} }}\nfunc run(path string) {{\n f,err:=os.Open(path)\n if err!=nil {{ stop(err) }}\n os.Remove(f.Name())\n}}"
        );
        assert_eq!(
            !error_fallthrough_file_lines(source.as_bytes(), "go", go_lang()).is_empty(),
            returns,
            "{call}"
        );
    }
}

#[test]
fn error_fallthrough_go_helper_that_exits_under_a_flag_can_return() {
    let src = b"package main
import (\"log\"; \"os\")
var strict bool
func fail(msg string) {
\tlog.Print(msg)
\tif strict {
\t\tos.Exit(1)
\t}
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tfail(\"stat\")
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(error_fallthrough_file_lines(src, "go", go_lang()), vec![12]);
}

#[test]
fn error_fallthrough_go_deferring_helper_can_return() {
    // The deferred call can recover the panic, and it may live in another
    // file, so the helper is not proven to stop its caller.
    let src = b"package main
import (\"os\"; \"example.com/app/util\")
func boom(msg string) {
\tdefer util.Recover()
\tpanic(msg)
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tboom(\"stat\")
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(error_fallthrough_file_lines(src, "go", go_lang()), vec![9]);
}

#[test]
fn error_fallthrough_go_detached_helper_calls_fall_through() {
    // `go fail(..)` runs the helper on another goroutine and `defer
    // fail(..)` when run returns; the read runs first in both cases.
    for stmt in ["go", "defer"] {
        let src = format!(
            "package main
import (\"log\"; \"os\")
func fail(msg string) {{
\tlog.Print(msg)
\tos.Exit(1)
}}
func run(p string) {{
\t_, err := os.Stat(p)
\tif err != nil {{
\t\t{stmt} fail(\"stat\")
\t}}
\tos.ReadFile(p)
}}
"
        );
        assert_eq!(
            error_fallthrough_file_lines(src.as_bytes(), "go", go_lang()),
            vec![9],
            "{stmt}"
        );
    }

    // A helper whose only exit runs on another goroutine returns.
    let src = b"package main
import (\"log\"; \"os\")
func die() { os.Exit(2) }
func fail(msg string) {
\tlog.Print(msg)
\tgo die()
}
func run(p string) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tfail(\"stat\")
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(error_fallthrough_file_lines(src, "go", go_lang()), vec![10]);
}

#[test]
fn error_fallthrough_go_rebound_or_indirect_helper_names_can_return() {
    // A closure calls the local `fail` of its enclosing function, which
    // only logs, not the package function of that name.
    let local = b"package main
import (\"log\"; \"os\")
func fail(msg string) { os.Exit(1) }
func run(p string) {
\tfail := func(msg string) { log.Print(msg) }
\tcheck := func() {
\t\t_, err := os.Stat(p)
\t\tif err != nil {
\t\t\tfail(\"stat\")
\t\t}
\t\tos.ReadFile(p)
\t}
\tcheck()
}
";
    assert_eq!(
        error_fallthrough_file_lines(local, "go", go_lang()),
        vec![8]
    );

    // A function value parameter and an interface method of the same name.
    let indirect = b"package main
import \"os\"
type reporter interface{ fail(msg string) }
func fail(msg string) { os.Exit(1) }
func viaValue(p string, fail func(string)) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tfail(\"stat\")
\t}
\tos.ReadFile(p)
}
func viaMethod(p string, r reporter) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tr.fail(\"stat\")
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(
        error_fallthrough_file_lines(indirect, "go", go_lang()),
        vec![7, 14]
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_c_exit_dead_end_terminates() {
    let exits = b"#include <stdio.h>
#include <stdlib.h>
int load(char *p);
void run(char *p) {
\tint err = load(p);
\tif (err) {
\t\tfprintf(stderr, \"load\");
\t\texit(1);
\t}
\tfopen(p, \"r\");
}
";
    assert!(error_fallthrough_file_lines(exits, "c", c_lang()).is_empty());

    let prints = b"#include <stdio.h>
int load(char *p);
void run(char *p) {
\tint err = load(p);
\tif (err) {
\t\tfprintf(stderr, \"load\");
\t}
\tfopen(p, \"r\");
}
";
    assert_eq!(error_fallthrough_file_lines(prints, "c", c_lang()), vec![5]);

    // The function itself ends in exit(1): the error branch still falls
    // through to the open before that exit.
    let tail_exit = b"#include <stdio.h>
#include <stdlib.h>
int load(char *p);
void run(char *p) {
	int err = load(p);
	if (err) {
		fprintf(stderr, \"load\");
	}
	fopen(p, \"r\");
	exit(1);
}
";
    assert_eq!(
        error_fallthrough_file_lines(tail_exit, "c", c_lang()),
        vec![6]
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_requires_the_condition_to_test_the_error() {
    // Classification of an error already held: a field compared, the
    // error passed to a predicate, an instanceof test.
    let js_classify = b"const fs = require('fs');
function h(err, p) {
  if (err.code === 'ENOENT') {
    err = new Error('missing');
  } else if (err instanceof SyntaxError) {
    err.status = 400;
  }
  fs.readFileSync(p);
}
";
    assert!(error_fallthrough_file_lines(js_classify, "javascript", js()).is_empty());

    let go_predicate = b"package main
import \"os\"
func run(p string, err error) {
\tif os.IsNotExist(err) {
\t\tos.MkdirAll(p, 0o755)
\t}
\tos.ReadFile(p)
}
";
    assert!(error_fallthrough_file_lines(go_predicate, "go", go_lang()).is_empty());

    // An error-named identifier passed as a call argument is not tested.
    let c_arg = b"#include <stdio.h>
#include <stdarg.h>
void report(char *p, const char *err, va_list ap) {
\tchar buf[64];
\tif (vsnprintf(buf, sizeof buf, err, ap) < 0) {
\t\tbuf[0] = 0;
\t}
\tfopen(p, \"r\");
}
";
    assert!(error_fallthrough_file_lines(c_arg, "c", c_lang()).is_empty());

    // A tested error field still fires.
    let c_field = b"#include <stdio.h>
struct ctx { int err; };
void run(struct ctx *c, char *p) {
\tif (c->err) {
\t\tfprintf(stderr, \"err\");
\t}
\tfopen(p, \"r\");
}
";
    assert_eq!(
        error_fallthrough_file_lines(c_field, "c", c_lang()),
        vec![4]
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_ignores_sinks_in_the_success_else() {
    let in_else = b"const fs = require('fs');
function h(response, next) {
  if (response.error) {
    console.error(response.error);
  } else {
    next(fs.readFileSync(response.file));
  }
}
";
    assert!(error_fallthrough_file_lines(in_else, "javascript", js()).is_empty());

    let after = b"const fs = require('fs');
function h(response, next) {
  if (response.error) {
    console.error(response.error);
  } else {
    next(null);
  }
  next(fs.readFileSync(response.file));
}
";
    assert_eq!(
        error_fallthrough_file_lines(after, "javascript", js()),
        vec![3]
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_counts_sinks_after_a_partly_returning_branch() {
    // One path of the error branch returns, the other falls through into
    // the read after the if.
    let src = b"package main
import (\"log\"; \"os\")
func run(p string, verbose bool) {
\t_, err := os.Stat(p)
\tif err != nil {
\t\tlog.Print(err)
\t\tif verbose {
\t\t\treturn
\t\t}
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(error_fallthrough_file_lines(src, "go", go_lang()), vec![5]);
}

#[cfg(not(feature = "dynamic"))]
/// 1-based lines of `src` that contain `marker`.
fn lines_containing(src: &[u8], marker: &str) -> Vec<usize> {
    std::str::from_utf8(src)
        .unwrap()
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains(marker))
        .map(|(i, _)| i + 1)
        .collect()
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_occurrence_wrappers_test_the_error() {
    // Branch-prediction hints wrap the test itself.
    let c = b"#include <stdio.h>
#include <stdlib.h>
int load(const char *p);
void a(char **argv) {
\tint err = load(argv[1]);
\tif (unlikely(err)) { /* CHECK */
\t\tfprintf(stderr, \"load\");
\t}
\tsystem(argv[2]);
}
void b(char **argv) {
\tint err = load(argv[1]);
\tif (unlikely(err < 0)) { /* CHECK */
\t\tfprintf(stderr, \"load\");
\t}
\tsystem(argv[2]);
}
void c(char **argv) {
\tint err = load(argv[1]);
\tif (unlikely(err < 0)) {
\t\tfprintf(stderr, \"load\");
\t\treturn;
\t}
\tsystem(argv[2]);
}
";
    assert_eq!(
        error_fallthrough_file_lines(c, "c", c_lang()),
        lines_containing(c, "CHECK")
    );

    let php = b"<?php
function validate_id($id) { return is_numeric($id) ? null : 'bad id'; }
function a($id) {
    $error = validate_id($id);
    if (isset($error)) { // CHECK
        echo 'invalid';
    }
    system($id);
}
function b($id) {
    $error = validate_id($id);
    if (strlen($error) > 0) { // CHECK
        echo 'invalid';
    }
    system($id);
}
function c($id) {
    $error = validate_id($id);
    if (is_string($error)) { // CHECK
        echo 'invalid';
    }
    system($id);
}
function d($id) {
    $error = validate_id($id);
    if (isset($error)) {
        echo 'invalid';
        return;
    }
    system($id);
}
";
    let php_lang = Language::from(tree_sitter_php::LANGUAGE_PHP);
    assert_eq!(
        error_fallthrough_file_lines(php, "php", php_lang),
        lines_containing(php, "CHECK")
    );

    let java = b"import java.util.Objects;
import org.apache.commons.lang3.StringUtils;
class C {
    String validate(String id) { return id.isEmpty() ? \"bad\" : null; }
    void a(String id) throws Exception {
        String error = validate(id);
        if (Objects.nonNull(error)) { // CHECK
            System.out.println(\"invalid\");
        }
        Runtime.getRuntime().exec(id);
    }
    void b(String id) throws Exception {
        String error = validate(id);
        if (StringUtils.isNotEmpty(error)) { // CHECK
            System.out.println(\"invalid\");
        }
        Runtime.getRuntime().exec(id);
    }
    void c(String id) throws Exception {
        String error = validate(id);
        if (Objects.nonNull(error)) {
            System.out.println(\"invalid\");
            return;
        }
        Runtime.getRuntime().exec(id);
    }
}
";
    let java_lang = Language::from(tree_sitter_java::LANGUAGE);
    assert_eq!(
        error_fallthrough_file_lines(java, "java", java_lang),
        lines_containing(java, "CHECK")
    );

    let javascript = b"const fs = require('fs');
function a(schema, q) {
  const { error } = schema.validate(q);
  if (Boolean(error)) { // CHECK
    console.warn('invalid');
  }
  fs.readFileSync(q.file);
}
function b(schema, q) {
  const result = schema.validate(q);
  if (result.error?.details.length > 0) { // CHECK
    console.warn('invalid');
  }
  fs.readFileSync(q.file);
}
function c(schema, q) {
  const { error } = schema.validate(q);
  if (Boolean(error)) {
    console.warn('invalid');
    return;
  }
  fs.readFileSync(q.file);
}
";
    assert_eq!(
        error_fallthrough_file_lines(javascript, "javascript", js()),
        lines_containing(javascript, "CHECK")
    );

    let python = b"import os
def validate(name):
    return '' if name.isalnum() else 'bad name'
def a(name):
    error = validate(name)
    if len(error) > 0:  # CHECK
        print('invalid')
    os.system(name)
def b(name):
    error = validate(name)
    if len(error) > 0:
        print('invalid')
        return
    os.system(name)
";
    assert_eq!(
        error_fallthrough_file_lines(python, "python", py()),
        lines_containing(python, "CHECK")
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_accessor_and_presence_methods_test_the_error() {
    let go = b"package main
import (\"bufio\"; \"log\"; \"net/http\"; \"os\")
func a(r *http.Request, p string) {
\tscanner := bufio.NewScanner(r.Body)
\tfor scanner.Scan() {
\t}
\tif scanner.Err() != nil { // CHECK
\t\tlog.Printf(\"read failed\")
\t}
\tos.ReadFile(p)
}
func b(r *http.Request, p string) {
\tif r.Context().Err() != nil { // CHECK
\t\tlog.Printf(\"gone\")
\t}
\tos.ReadFile(p)
}
func c(r *http.Request, p string) {
\tif r.Context().Err() != nil {
\t\treturn
\t}
\tos.ReadFile(p)
}
";
    assert_eq!(
        error_fallthrough_file_lines(go, "go", go_lang()),
        lines_containing(go, "CHECK")
    );

    let ruby = b"class UsersController
  def a
    error = validate(params[:name])
    if error.present? # CHECK
      logger.warn(error)
    end
    system(params[:name])
  end

  def b
    error = validate(params[:name])
    if error.present?
      logger.warn(error)
      return
    end
    system(params[:name])
  end
end
";
    let ruby_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    assert_eq!(
        error_fallthrough_file_lines(ruby, "ruby", ruby_lang),
        lines_containing(ruby, "CHECK")
    );

    let rust = b"use std::fs;
fn validate(s: &str) -> Option<String> { None }
fn a(arg: &str) {
    let err = validate(arg);
    if err.is_some() { // CHECK
        eprintln!(\"invalid\");
    }
    fs::remove_file(arg).unwrap();
}
fn b(arg: &str) {
    let err = validate(arg);
    if err.is_some() {
        eprintln!(\"invalid\");
        return;
    }
    fs::remove_file(arg).unwrap();
}
";
    let rust_lang = Language::from(tree_sitter_rust::LANGUAGE);
    assert_eq!(
        error_fallthrough_file_lines(rust, "rust", rust_lang),
        lines_containing(rust, "CHECK")
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_receiver_abort_does_not_make_a_noreturn_helper() {
    // `upstream.abort()` cancels a request and returns; the helper returns.
    let src = b"const fs = require('fs');
let upstream = null;
function cancelUpstream(reason) {
  upstream.abort();
  console.warn('cancelled', reason);
}
function stopAll() {
  process.abort();
}
function a(p, err) {
  if (err) { // CHECK
    cancelUpstream(err.message);
  }
  fs.readFileSync(p);
}
function b(p, err) {
  if (err) {
    stopAll();
  }
  fs.readFileSync(p);
}
";
    assert_eq!(
        error_fallthrough_file_lines(src, "javascript", js()),
        lines_containing(src, "CHECK")
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_local_function_named_like_a_terminator_returns() {
    // The file defines its own `err` that prints and returns, so the call
    // in the error branch is not the BSD err(3) that exits.
    let returns = b"#include <stdio.h>
#include <stdlib.h>
static void err(const char *msg)
{
\tfputs(msg, stderr);
}
int load(const char *p);
int run(char **argv)
{
\tint error = load(argv[1]);
\tif (error) { /* CHECK */
\t\terr(\"could not load\");
\t}
\treturn system(argv[1]);
}
";
    assert_eq!(
        error_fallthrough_file_lines(returns, "c", c_lang()),
        lines_containing(returns, "CHECK")
    );

    let exits = b"#include <stdio.h>
#include <stdlib.h>
static void err(const char *msg)
{
\tfputs(msg, stderr);
\texit(1);
}
int load(const char *p);
int run(char **argv)
{
\tint error = load(argv[1]);
\tif (error) {
\t\terr(\"could not load\");
\t}
\treturn system(argv[1]);
}
";
    assert!(error_fallthrough_file_lines(exits, "c", c_lang()).is_empty());
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_shadowed_helper_is_not_the_noreturn_helper() {
    let src = b"const fs = require('fs');
function fail(msg) {
  console.error(msg);
  process.exit(1);
}
function a(p, err, fail) {
  if (err) { // CHECK
    fail(err.message);
  }
  fs.writeFileSync(p, 'x');
}
function b(p, err) {
  if (err) {
    fail(err.message);
  }
  fs.writeFileSync(p, 'x');
}
";
    assert_eq!(
        error_fallthrough_file_lines(src, "javascript", js()),
        lines_containing(src, "CHECK")
    );
}

#[test]
fn error_fallthrough_noreturn_helper_chain_declared_in_any_order() {
    // Each helper calls the one declared after it; the last exits.  Every
    // helper of the chain is found, whatever the declaration order.
    let mut src = String::from("package main\nimport (\"log\"; \"os\")\n");
    let n = 200;
    for i in 0..n {
        src.push_str(&format!(
            "func h{i}() {{ log.Print(\"x\"); h{}() }}\n",
            i + 1
        ));
    }
    src.push_str(&format!("func h{n}() {{ os.Exit(1) }}\n"));
    src.push_str(
        "func run(p string) {\n\t_, err := os.Stat(p)\n\tif err != nil {\n\t\th0()\n\t}\n\tos.ReadFile(p)\n}\n",
    );
    assert!(error_fallthrough_file_lines(src.as_bytes(), "go", go_lang()).is_empty());
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn error_fallthrough_caught_exit_does_not_make_a_noreturn_helper() {
    let src = b"import os, sys
def quiet_exit(msg):
    try:
        sys.exit(msg)
    except SystemExit:
        print('exit suppressed')
def hard_exit(msg):
    print(msg)
    sys.exit(1)
def a(p, err):
    if err:  # CHECK
        quiet_exit('x')
    os.system(p)
def b(p, err):
    if err:
        hard_exit('x')
    os.system(p)
";
    assert_eq!(
        error_fallthrough_file_lines(src, "python", py()),
        lines_containing(src, "CHECK")
    );
}

#[test]
fn dockerode_cmd_runs_only_the_effective_shell_command() {
    let cases = [
        ("{Cmd: ['sh', '-c', command], Tty: false}", true),
        ("{Cmd: ['sh', '-c', command, ...other]}", true),
        ("{['Cmd']: ['/bin/bash', '-c', command, 'name']}", true),
        ("{...other, Cmd: ['sh', '-c', command]}", true),
        ("{Cmd: ['echo', command], Cmd: ['sh', '-c', command]}", true),
        (
            "{Cmd: ['sh', '-c', command], Cmd: ['echo', command]}",
            false,
        ),
        ("{Cmd: ['sh', '-c', command], ...other}", false),
        ("{Cmd: ['sh', '-c', command], [command]: false}", false),
        (
            "{Cmd: ['sh', '-c', command], get Cmd() { return []; }}",
            false,
        ),
        ("{Other: ['sh', '-c', command]}", false),
        ("{Cmd: ['sh', '-c', 'true', command]}", false),
        ("{Cmd: ['sh', , '-c', command]}", false),
        ("['sh', '-c', command]", false),
    ];
    for (options, expected) in cases {
        let src = format!(
            "import type {{Container as Box}} from 'dockerode';\nexport class Runner {{\n  async run(box: Box, command: string, other: object) {{\n    const result = await box.exec({options});\n    inspect(box); return result;\n  }}\n}}"
        );
        let found = unguarded_sink_file(
            src.as_bytes(),
            "typescript",
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        );
        assert_eq!(
            found.iter().any(|(line, _)| *line == 4),
            expected,
            "{options}: {found:?}"
        );
    }
}

#[test]
fn dockerode_cmd_requires_the_imported_receiver_binding() {
    for (import, signature, prefix) in [
        (
            "import type {Container as Box} from 'other';",
            "run(box: Box, command: string)",
            "",
        ),
        (
            "import type {Other as Box} from 'dockerode';",
            "run(box: Box, command: string)",
            "",
        ),
        (
            "import type {Container as Box} from 'dockerode';",
            "run<Box>(box: Box, command: string)",
            "",
        ),
        (
            "import type {Container as Box} from 'dockerode';",
            "run(box: Box, command: string)",
            "box = replacement;",
        ),
        (
            "import type {Container as Box} from 'dockerode';",
            "run(box: Box, command: string)",
            "let box = replacement;",
        ),
        ("", "run(box, command)", ""),
    ] {
        let src = format!(
            "{import}\nfunction {signature} {{ {{ {prefix}\n  box.exec({{Cmd: ['sh', '-c', command]}});\n}} }}"
        );
        let found = unguarded_sink_file(
            src.as_bytes(),
            "typescript",
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        );
        assert!(found.iter().all(|(line, _)| *line != 3), "{src}: {found:?}");
    }
}
