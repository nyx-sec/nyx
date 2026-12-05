//! Taint-analysis tests and shared fixture helpers.

use super::*;
use crate::cfg::FileCfg;
use crate::interop::InteropEdge;
use crate::labels::Cap;
use crate::symbol::FuncKey;

mod artifacts;
mod assignments;
mod control_flow;
mod cross_file;
mod equivalence;
mod fields;
mod findings;
mod flows;
mod interop;
mod javascript;
mod languages;
mod operands;
mod rust_request;
mod sinks;
mod summaries;
mod validation;

/// Helper: run SSA taint analysis on Rust source.
/// Uses the first function body if one exists, otherwise top-level.
fn ssa_analyse_rust(src: &[u8]) -> Vec<Finding> {
    use crate::cfg::build_cfg;
    use crate::state::symbol::SymbolInterner;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let body = if file_cfg.bodies.len() > 1 {
        &file_cfg.bodies[1]
    } else {
        file_cfg.first_body()
    };
    let cfg = &body.graph;
    let entry = body.entry;
    let summaries = &file_cfg.summaries;
    let interner = SymbolInterner::from_cfg(cfg);
    let ssa =
        crate::ssa::lower_to_ssa(cfg, entry, None, true).expect("SSA lowering should succeed");

    #[cfg(feature = "dynamic")]
    let transfer = ssa_transfer::SsaTaintTransfer {
        lang: Lang::Rust,
        namespace: "test.rs",
        interner: &interner,
        local_summaries: summaries,
        global_summaries: None,
        interop_edges: &[],
        owner_body_id: crate::cfg::BodyId(0),
        parent_body_id: None,
        global_seed: None,
        param_seed: None,
        receiver_seed: None,
        const_values: None,
        type_facts: None,
        xml_parser_config: None,
        xpath_config: None,
        ssa_summaries: None,
        extra_labels: None,
        base_aliases: None,
        callee_bodies: None,
        inline_cache: None,
        context_depth: 0,
        callback_bindings: None,
        points_to: None,
        dynamic_pts: None,
        import_bindings: None,
        promisify_aliases: None,
        module_aliases: None,
        static_map: None,
        auto_seed_handler_params: false,
        cross_file_bodies: None,
        pointer_facts: None,
        cross_package_imports: None,
        entry_kind: None,
        param_route_capture: None,
        recording_summary: false,
    };

    #[cfg(not(feature = "dynamic"))]
    let transfer = ssa_transfer::SsaTaintTransfer {
        lang: Lang::Rust,
        namespace: "test.rs",
        interner: &interner,
        local_summaries: summaries,
        global_summaries: None,
        interop_edges: &[],
        owner_body_id: crate::cfg::BodyId(0),
        parent_body_id: None,
        global_seed: None,
        param_seed: None,
        receiver_seed: None,
        const_values: None,
        type_facts: None,
        xml_parser_config: None,
        xpath_config: None,
        ssa_summaries: None,
        extra_labels: None,
        base_aliases: None,
        callee_bodies: None,
        inline_cache: None,
        context_depth: 0,
        callback_bindings: None,
        points_to: None,
        dynamic_pts: None,
        import_bindings: None,
        promisify_aliases: None,
        module_aliases: None,
        static_map: None,
        auto_seed_handler_params: false,
        cross_file_bodies: None,
        pointer_facts: None,
        cross_package_imports: None,
        entry_kind: None,
        param_route_capture: None,
        recording_summary: false,
        field_seed: None,
    };

    let events = ssa_transfer::run_ssa_taint(&ssa, cfg, &transfer);
    let mut findings = ssa_transfer::ssa_events_to_findings(&events, &ssa, cfg);
    findings.sort_by_key(|f| (f.sink.index(), f.source.index()));
    findings.dedup_by_key(|f| (f.sink, f.source));
    findings
}

/// Parse Rust source bytes → FileCfg
fn parse_rust(src: &[u8]) -> FileCfg {
    use crate::cfg::build_cfg;
    use tree_sitter::Language;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    build_cfg(&tree, src, "rust", "test.rs", None)
}

/// Parse Rust source bytes, build CFG, and export cross-file summaries.
fn extract_summaries_from_bytes(src: &[u8], path: &str) -> Vec<crate::summary::FuncSummary> {
    use crate::cfg::export_summaries;
    let file_cfg = parse_rust(src);
    export_summaries(&file_cfg.summaries, path, "rust")
}

/// Parse source bytes for any supported language → FileCfg
fn parse_lang(src: &[u8], slug: &str, ts_lang: tree_sitter::Language) -> FileCfg {
    use crate::cfg::build_cfg;
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let ext = match slug {
        "rust" => "test.rs",
        "javascript" => "test.js",
        "typescript" => "test.ts",
        "python" => "test.py",
        "go" => "test.go",
        "java" => "test.java",
        "c" => "test.c",
        "cpp" => "test.cpp",
        "php" => "test.php",
        "ruby" => "test.rb",
        _ => "test.txt",
    };
    build_cfg(&tree, src, slug, ext, None)
}

/// Taint findings for `src`, analysed as `slug`.
fn lang_taint_findings(src: &str, slug: &str) -> Vec<Finding> {
    lang_taint_run(src, slug).1
}

/// 1-based source lines of the sink node of every taint finding in `src`.
fn lang_taint_sink_lines(src: &str, slug: &str) -> Vec<usize> {
    let (file_cfg, findings) = lang_taint_run(src, slug);
    let mut lines: Vec<usize> = findings
        .iter()
        .map(|f| {
            let start = file_cfg.bodies[f.body_id.0 as usize].graph[f.sink]
                .classification_span()
                .0;
            src.as_bytes()[..start]
                .iter()
                .filter(|&&c| c == b'\n')
                .count()
                + 1
        })
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn lang_taint_run(src: &str, slug: &str) -> (FileCfg, Vec<Finding>) {
    let (ts_lang, lang, path) = match slug {
        "javascript" => (
            tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
            Lang::JavaScript,
            "test.js",
        ),
        "typescript" => (
            tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            Lang::TypeScript,
            "test.ts",
        ),
        "python" => (
            tree_sitter::Language::from(tree_sitter_python::LANGUAGE),
            Lang::Python,
            "test.py",
        ),
        "php" => (
            tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP),
            Lang::Php,
            "test.php",
        ),
        "rust" => (
            tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
            Lang::Rust,
            "test.rs",
        ),
        "go" => (
            tree_sitter::Language::from(tree_sitter_go::LANGUAGE),
            Lang::Go,
            "test.go",
        ),
        "java" => (
            tree_sitter::Language::from(tree_sitter_java::LANGUAGE),
            Lang::Java,
            "test.java",
        ),
        "c" => (
            tree_sitter::Language::from(tree_sitter_c::LANGUAGE),
            Lang::C,
            "test.c",
        ),
        "cpp" => (
            tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE),
            Lang::Cpp,
            "test.cpp",
        ),
        "ruby" => (
            tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE),
            Lang::Ruby,
            "test.rb",
        ),
        other => panic!("unsupported test language {other}"),
    };
    let file_cfg = parse_lang(src.as_bytes(), slug, ts_lang);
    let findings = analyse_file(&file_cfg, &file_cfg.summaries, None, lang, path, &[], None);
    (file_cfg, findings)
}

fn assert_taint_fires(slug: &str, src: &str) {
    let findings = lang_taint_findings(src, slug);
    assert!(
        !findings.is_empty(),
        "{slug}: expected a taint finding:\n{src}"
    );
}

fn assert_taint_clean(slug: &str, src: &str) {
    let findings = lang_taint_findings(src, slug);
    assert!(
        findings.is_empty(),
        "{slug}: expected no taint finding, got {findings:#?}\n{src}"
    );
}

/// Grammar, slug and file name for the languages the source-level helpers
/// below can parse.
fn grammar_for(lang: Lang) -> (&'static str, &'static str, tree_sitter::Language) {
    match lang {
        Lang::JavaScript => (
            "javascript",
            "test.js",
            tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        ),
        Lang::TypeScript => (
            "typescript",
            "test.ts",
            tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        ),
        Lang::Python => (
            "python",
            "test.py",
            tree_sitter::Language::from(tree_sitter_python::LANGUAGE),
        ),
        Lang::Go => (
            "go",
            "test.go",
            tree_sitter::Language::from(tree_sitter_go::LANGUAGE),
        ),
        Lang::Java => (
            "java",
            "test.java",
            tree_sitter::Language::from(tree_sitter_java::LANGUAGE),
        ),
        Lang::Php => (
            "php",
            "test.php",
            tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP),
        ),
        Lang::Ruby => (
            "ruby",
            "test.rb",
            tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE),
        ),
        Lang::Rust => (
            "rust",
            "test.rs",
            tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
        ),
        other => panic!("no grammar wired for {other:?}"),
    }
}

/// Parse `src` in `lang` and run the per-file taint analysis.
fn analyse_src(src: &[u8], lang: Lang) -> Vec<Finding> {
    let (slug, path, ts_lang) = grammar_for(lang);
    let file_cfg = parse_lang(src, slug, ts_lang);
    analyse_file(&file_cfg, &file_cfg.summaries, None, lang, path, &[], None)
}

/// SSA summary of the function called `func` in `src`, built the way the
/// scan builds it.  `None` when the function has no observable effect (the
/// scan stores no summary for it).
fn summary_of(
    src: &[u8],
    lang: Lang,
    func: &str,
) -> Option<crate::summary::ssa_summary::SsaFuncSummary> {
    let (slug, path, ts_lang) = grammar_for(lang);
    let file_cfg = parse_lang(src, slug, ts_lang);
    let (ssa_summaries, _) = crate::taint::lower_all_functions_from_bodies(
        &file_cfg,
        lang,
        path,
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );
    ssa_summaries
        .into_iter()
        .find(|(k, _)| k.name == func)
        .map(|(_, v)| v)
}

/// Parameter indices the SSA summary of `func` carries to its return value.
fn return_edge_params(src: &[u8], lang: Lang, func: &str) -> Vec<usize> {
    let mut idx: Vec<usize> = summary_of(src, lang, func)
        .map(|s| s.param_to_return.iter().map(|(i, _)| *i).collect())
        .unwrap_or_default();
    idx.sort_unstable();
    idx
}

fn unvalidated_count(fs: &[Finding]) -> usize {
    fs.iter().filter(|f| !f.path_validated).count()
}

fn php_findings(src: &[u8]) -> usize {
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src, "php", lang);
    let summaries = &file_cfg.summaries;
    analyse_file(&file_cfg, summaries, None, Lang::Php, "test.php", &[], None).len()
}
