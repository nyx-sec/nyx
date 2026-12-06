//! Pattern sanity tests and positive/negative fixture validation.
//!
//! These tests verify that:
//! 1. All pattern IDs are globally unique.
//! 2. All tree-sitter queries compile without error.
//! 3. All patterns have non-empty descriptions and valid severity/tier/category.
//! 4. Positive fixtures trigger expected patterns.
//! 5. Negative fixtures do NOT trigger security patterns.

mod common;

use nyx_scanner::patterns::{self, PatternTier, Severity};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tree_sitter::{Language, Query, QueryCursor, StreamingIterator};

// ── Helpers ──────────────────────────────────────────────────────────────────

fn fixture_path(lang: &str, kind: &str) -> PathBuf {
    PathBuf::from(env!("NYX_TEST_DATA_ROOT"))
        .join("tests/fixtures/patterns")
        .join(lang)
        .join(kind)
}

fn ts_lang_for(slug: &str) -> Language {
    match slug {
        "rust" => Language::from(tree_sitter_rust::LANGUAGE),
        "java" => Language::from(tree_sitter_java::LANGUAGE),
        "python" => Language::from(tree_sitter_python::LANGUAGE),
        "javascript" => Language::from(tree_sitter_javascript::LANGUAGE),
        "typescript" => Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        "c" => Language::from(tree_sitter_c::LANGUAGE),
        "cpp" => Language::from(tree_sitter_cpp::LANGUAGE),
        "go" => Language::from(tree_sitter_go::LANGUAGE),
        "php" => Language::from(tree_sitter_php::LANGUAGE_PHP),
        "ruby" => Language::from(tree_sitter_ruby::LANGUAGE),
        _ => panic!("unknown language: {slug}"),
    }
}

/// Run all patterns for a language against source bytes.
/// Returns the set of pattern IDs that matched at least once.
fn run_patterns(slug: &str, source: &[u8]) -> HashSet<String> {
    let ts_lang = ts_lang_for(slug);
    let pats = patterns::load(slug);
    let mut matched = HashSet::new();

    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).expect("set language");
    let tree = parser.parse(source, None).expect("parse");
    let root = tree.root_node();

    for pat in &pats {
        let query = match Query::new(&ts_lang, pat.query) {
            Ok(q) => q,
            Err(_) => continue,
        };
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(&query, root, source);
        if matches.next().is_some() {
            matched.insert(pat.id.to_string());
        }
    }

    matched
}

// ── All languages for iteration ──────────────────────────────────────────────

const ALL_LANGS: &[&str] = &[
    "rust",
    "java",
    "python",
    "javascript",
    "typescript",
    "c",
    "cpp",
    "go",
    "php",
    "ruby",
];

// ── Sanity tests ─────────────────────────────────────────────────────────────

#[test]
fn all_pattern_ids_are_globally_unique() {
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut dupes = Vec::new();

    for &lang in ALL_LANGS {
        for pat in patterns::load(lang) {
            if let Some(prev_lang) = seen.insert(pat.id.to_string(), lang.to_string()) {
                // Same lang alias is ok (e.g. "js" and "javascript" share patterns)
                if prev_lang != lang {
                    dupes.push(format!("{} (in {} and {})", pat.id, prev_lang, lang));
                }
            }
        }
    }

    assert!(
        dupes.is_empty(),
        "Duplicate pattern IDs across languages:\n  {}",
        dupes.join("\n  ")
    );
}

#[test]
fn all_queries_compile() {
    let mut errors = Vec::new();

    for &lang in ALL_LANGS {
        let ts_lang = ts_lang_for(lang);
        for pat in patterns::load(lang) {
            if let Err(e) = Query::new(&ts_lang, pat.query) {
                errors.push(format!("[{}] {}: {}", lang, pat.id, e));
            }
        }
    }

    assert!(
        errors.is_empty(),
        "Pattern query compilation errors:\n  {}",
        errors.join("\n  ")
    );
}

#[test]
fn all_descriptions_non_empty() {
    for &lang in ALL_LANGS {
        for pat in patterns::load(lang) {
            assert!(
                !pat.description.trim().is_empty(),
                "Pattern {} has empty description",
                pat.id
            );
        }
    }
}

#[test]
fn all_ids_follow_naming_convention() {
    // IDs should be <lang>.<category>.<specific> with dots
    for &lang in ALL_LANGS {
        for pat in patterns::load(lang) {
            let parts: Vec<&str> = pat.id.split('.').collect();
            assert!(
                parts.len() == 3,
                "Pattern ID '{}' should have 3 dot-separated parts (lang.category.specific), got {}",
                pat.id,
                parts.len()
            );
            // First part should be a short lang prefix
            assert!(
                parts[0].len() <= 4,
                "Pattern ID '{}' language prefix '{}' too long (max 4 chars)",
                pat.id,
                parts[0]
            );
        }
    }
}

#[test]
fn severity_distribution_reasonable() {
    // Sanity: no language should have ALL patterns at the same severity
    for &lang in ALL_LANGS {
        let pats = patterns::load(lang);
        if pats.len() < 3 {
            continue;
        }
        let severities: HashSet<_> = pats.iter().map(|p| p.severity).collect();
        // At least 2 different severity levels if >= 5 patterns
        if pats.len() >= 5 {
            assert!(
                severities.len() >= 2,
                "{} has {} patterns but only 1 severity level",
                lang,
                pats.len()
            );
        }
    }
}

#[test]
fn tier_a_patterns_have_no_heuristic_in_description() {
    // Tier A patterns should not reference "concatenation" or "format" heuristics
    // (that's Tier B territory). This is a soft check.
    let heuristic_words = ["concatenat", "non-literal", "heuristic"];
    let mut violations = Vec::new();

    for &lang in ALL_LANGS {
        for pat in patterns::load(lang) {
            if pat.tier == PatternTier::A {
                let desc_lower = pat.description.to_lowercase();
                for word in &heuristic_words {
                    if desc_lower.contains(word) {
                        violations.push(format!(
                            "{}: Tier A but description mentions '{}'",
                            pat.id, word
                        ));
                    }
                }
            }
        }
    }

    // Warn but don't fail, descriptions are informational
    if !violations.is_empty() {
        eprintln!(
            "WARNING: Tier A patterns with heuristic-like descriptions:\n  {}",
            violations.join("\n  ")
        );
    }
}

// ── Positive fixture tests ───────────────────────────────────────────────────
// Each test verifies that the positive fixture triggers at least the listed IDs.

fn assert_positive_match(lang: &str, fixture_file: &str, expected_ids: &[&str]) {
    let path = fixture_path(lang, fixture_file);
    if !path.exists() {
        eprintln!("SKIP: fixture not found: {}", path.display());
        return;
    }
    let source = std::fs::read(&path).expect("read fixture");
    let matched = run_patterns(lang, &source);

    let mut missing = Vec::new();
    for &id in expected_ids {
        if !matched.contains(id) {
            missing.push(id);
        }
    }

    assert!(
        missing.is_empty(),
        "[{}] Positive fixture '{}' did not trigger expected patterns:\n  missing: {:?}\n  matched: {:?}",
        lang,
        fixture_file,
        missing,
        matched
    );
}

#[test]
fn positive_rust() {
    assert_positive_match(
        "rust",
        "positive.rs",
        &[
            "rs.memory.transmute",
            "rs.memory.copy_nonoverlapping",
            "rs.memory.get_unchecked",
            "rs.memory.mem_zeroed",
            "rs.memory.ptr_read",
            "rs.quality.unsafe_block",
            "rs.quality.unsafe_fn",
            "rs.quality.unwrap",
            "rs.quality.expect",
            "rs.quality.panic_macro",
            "rs.quality.todo",
            "rs.memory.narrow_cast",
            "rs.memory.mem_forget",
        ],
    );
}

#[test]
fn rust_memory_patterns_match_every_path_spelling() {
    let hits = |body: &str| {
        run_patterns(
            "rust",
            format!("fn f() {{ unsafe {{ {body} }} }}").as_bytes(),
        )
    };
    for (call, id) in [
        ("mem::transmute(x);", "rs.memory.transmute"),
        ("std::mem::transmute(x);", "rs.memory.transmute"),
        ("core::mem::transmute(x);", "rs.memory.transmute"),
        ("::std::mem::transmute(x);", "rs.memory.transmute"),
        ("mem::transmute::<u32, f32>(x);", "rs.memory.transmute"),
        (
            "std::mem::transmute::<[u8; 4], u32>(x);",
            "rs.memory.transmute",
        ),
        (
            "std::ptr::copy_nonoverlapping(a, b, 4);",
            "rs.memory.copy_nonoverlapping",
        ),
        (
            "ptr::copy_nonoverlapping::<u8>(a, b, 4);",
            "rs.memory.copy_nonoverlapping",
        ),
        ("std::mem::zeroed();", "rs.memory.mem_zeroed"),
        ("mem::zeroed::<u64>();", "rs.memory.mem_zeroed"),
        ("mem::transmute_copy(&value);", "rs.memory.transmute"),
        ("::std::mem::transmute_copy(&value);", "rs.memory.transmute"),
        (
            "core::mem::transmute_copy::<[u8; 4], u32>(&value);",
            "rs.memory.transmute",
        ),
        ("std::ptr::read(p);", "rs.memory.ptr_read"),
        ("ptr::read_volatile::<u8>(p);", "rs.memory.ptr_read"),
        ("core::mem::forget(v);", "rs.memory.mem_forget"),
    ] {
        assert!(hits(call).contains(id), "{call} should match {id}");
    }
    // Generic names that are not the unsafe primitive stay quiet.
    for (call, id) in [
        ("x.transmute(y);", "rs.memory.transmute"),
        // Bare names cannot be told from user-defined helpers without import
        // resolution, so they stay quiet.
        ("transmute(x);", "rs.memory.transmute"),
        (
            "copy_nonoverlapping(a, b, 4);",
            "rs.memory.copy_nonoverlapping",
        ),
        ("other::transmute(y);", "rs.memory.transmute"),
        ("decoder.transmute_copy(&value);", "rs.memory.transmute"),
        (
            "mem::transmute_copy_checked(&value);",
            "rs.memory.transmute",
        ),
        ("read(p);", "rs.memory.ptr_read"),
        ("forget(v);", "rs.memory.mem_forget"),
        ("zeroed();", "rs.memory.mem_zeroed"),
        ("io::read(p);", "rs.memory.ptr_read"),
        ("mymem::forget(v);", "rs.memory.mem_forget"),
    ] {
        assert!(!hits(call).contains(id), "{call} must not match {id}");
    }
}

#[test]
fn rust_transmute_copy_reports_standard_module_calls() {
    use nyx_scanner::utils::config::AnalysisMode;
    let cases = [
        ("absolute", "mod std {}", "::std::mem", true),
        ("qualified", "", "core::mem", true),
        ("imported", "use core::mem;", "mem", true),
        ("grouped", "use std::{mem, fmt};", "mem", true),
        ("module_alias", "use core::{mem as memory};", "memory", true),
        ("crate_alias", "use core as library;", "library::mem", true),
        (
            "alias_chain",
            "use core as library; use library::mem as memory;",
            "memory",
            true,
        ),
        ("spaced", "", "core /* crate */ :: mem", true),
        (
            "raw_call",
            "use r#core::r#mem as storage;",
            "r#storage",
            true,
        ),
        ("absolute_import", "mod std {} use ::std::mem;", "mem", true),
        (
            "absolute_group",
            "mod std {} use ::{std::{mem}};",
            "mem",
            true,
        ),
        ("extern_core", "extern crate core;", "core::mem", true),
        (
            "extern_alias",
            "extern crate core as library;",
            "::library::mem",
            true,
        ),
        (
            "custom_alias",
            "use crate::codec as r#core;",
            "core::mem",
            false,
        ),
        ("raw_glob", "use crate::aliases::{*};", "core::mem", false),
        ("other", "mod other {}", "other", false),
        ("trait_name", "trait mem {}", "mem", false),
        (
            "external_shadow",
            "#![no_std] extern crate self as std;",
            "::std::mem",
            false,
        ),
        (
            "cyclic",
            "use second as first; use first as second;",
            "first",
            false,
        ),
        (
            "conditional",
            "#[cfg(feature=\"alt\")] use core::mem as memory;",
            "memory",
            false,
        ),
        (
            "conditional_extern",
            "#[cfg(feature = \"alt\")] extern crate core as library; #[cfg(not(feature = \"alt\"))] extern crate self as library;",
            "::library::mem",
            false,
        ),
        ("custom", "mod mem {}", "mem", false),
        ("renamed", "use crate::custom as mem;", "mem", false),
        ("nested", "mod std { pub mod mem {} }", "std::mem", false),
        ("raw", "mod r#mem {}", "mem", false),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = std::collections::BTreeSet::new();
    for (name, declarations, path, matched) in cases {
        let file = format!("{name}.rs");
        let source = format!(
            "{declarations}\nfn read(word: &u32) -> u32 {{ unsafe {{ {path}::transmute_copy(word) }} }}"
        );
        std::fs::write(dir.path().join(&file), source).unwrap();
        if matched {
            expected.insert(file);
        }
    }
    for (name, source, matched) in [
        (
            "generic_shadow",
            "use core::mem; fn f<mem: Codec>(x: &u32) { mem::transmute_copy(x); }",
            false,
        ),
        (
            "outer_import",
            "use std::mem; fn f<std>(x: &u32) -> u32 { unsafe { mem::transmute_copy::<u32, u32>(x) } }",
            true,
        ),
        (
            "block_qualifier",
            "use core::mem as memory; fn f(x: &u32) { use crate::other as memory; memory::transmute_copy(x); }",
            false,
        ),
        (
            "inline_module",
            "use core::mem as memory; mod local { fn f(x: &u32) { memory::transmute_copy(x); } }",
            false,
        ),
    ] {
        let file = format!("{name}.rs");
        std::fs::write(dir.path().join(&file), source).unwrap();
        if matched {
            expected.insert(file);
        }
    }
    let mut config = common::test_config(AnalysisMode::Ast);
    config.scanner.verify = false;
    let actual = nyx_scanner::scan_no_index(dir.path(), &config)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "rs.memory.transmute")
        .map(|d| {
            Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(expected, actual);
}

#[test]
fn rust_unchecked_index_requires_a_matching_slice_bound() {
    use nyx_scanner::utils::config::AnalysisMode;
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (
            "early",
            "if offset >= catalog.len() { return; } unsafe { catalog.get_unchecked(offset); }",
            false,
        ),
        (
            "inside",
            "if offset < catalog.len() { unsafe { catalog.get_unchecked(offset); } }",
            false,
        ),
        (
            "copy",
            "let table = [2, 4, 6]; if offset >= table.len() {return;} unsafe {table.get_unchecked(offset);}",
            false,
        ),
        (
            "lint_attribute",
            "#[allow(unused)] let table = [2, 4, 6]; if offset >= table.len() {return;} unsafe {table.get_unchecked(offset);}",
            false,
        ),
        (
            "weak",
            "if offset > catalog.len() {return;} unsafe {catalog.get_unchecked(offset);}",
            true,
        ),
        (
            "other",
            "if offset >= second.len() {return;} unsafe {catalog.get_unchecked(offset);}",
            true,
        ),
        (
            "alternate",
            "if offset < catalog.len() {} else {unsafe {catalog.get_unchecked(offset);}}",
            true,
        ),
        (
            "reassigned",
            "if offset >= catalog.len() {return;} let offset = second.len(); unsafe {catalog.get_unchecked(offset);}",
            true,
        ),
        (
            "branch",
            "if offset >= catalog.len() {if flag {return;}} unsafe {catalog.get_unchecked(offset);}",
            true,
        ),
        (
            "conditional_check",
            "#[cfg(any())] if offset >= catalog.len() {return;} unsafe {catalog.get_unchecked(offset);}",
            true,
        ),
        (
            "conditional_shadow",
            "if let Some(catalog) = reader() {if offset >= catalog.len() {return;} unsafe {catalog.get_unchecked(offset);}}",
            true,
        ),
        ("unchecked", "unsafe {catalog.get_unchecked(offset);}", true),
    ];
    let mut expected = std::collections::BTreeSet::new();
    for (name, body, reports) in cases {
        let file = format!("{name}.rs");
        let source = format!(
            "fn read(catalog: &[i32], second: &[i32], offset: usize, flag: bool) {{{body}}}"
        );
        std::fs::write(dir.path().join(&file), source).unwrap();
        if reports {
            expected.insert(file);
        }
    }
    let custom =
        "struct Bag; impl Bag { fn len(&self) -> usize {0} fn get_unchecked(&self, _: usize) {} }";
    let access = "unsafe { data.get_unchecked(i); }";
    let guard = "if i >= data.len() {return;}";
    for (name, source) in [
        (
            "cfg_local",
            format!(
                "{custom} fn f(data: Bag, i: usize) {{ #[cfg(any())] let data = [1,2]; {guard} {access} }}"
            ),
        ),
        (
            "cfg_parameter",
            format!(
                "{custom} fn f(#[cfg(all())] data: Bag, #[cfg(any())] data: &[u8], i: usize) {{ {guard} {access} }}"
            ),
        ),
        (
            "raw_shadow",
            format!(
                "{custom} fn f(data: &[u8], i: usize) {{ let r#data = Bag; {guard} {access} }}"
            ),
        ),
        (
            "raw_type",
            format!(
                "type r#usize = core::primitive::usize; fn f(data: &[u8], i: usize) {{ {guard} {access} }}"
            ),
        ),
        (
            "hoisted_const",
            format!("fn f(data: &[u8], i: usize) {{ {guard} {{ {access} const i: usize = 0; }} }}"),
        ),
        (
            "let_else",
            format!(
                "fn f(data: &[u8], mut i: usize) {{ {guard} let Some(_) = ({{i += 1; None::<u8>}}) else {{ {access} return; }}; }}"
            ),
        ),
        (
            "hoisted_macro",
            format!(
                "macro_rules! items {{ () => {{trait Size {{fn len(&self) -> usize;}} impl Size for [u8;2] {{fn len(&self)->usize{{0}}}} }} }} fn f(data: [u8;2], i: usize) {{ {guard} {access} items!(); }}"
            ),
        ),
    ] {
        let file = format!("{name}.rs");
        std::fs::write(dir.path().join(&file), source).unwrap();
        expected.insert(file);
    }
    let mut cfg = common::test_config(AnalysisMode::Ast);
    cfg.scanner.verify = false;
    let actual: std::collections::BTreeSet<_> = nyx_scanner::scan_no_index(dir.path(), &cfg)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "rs.memory.get_unchecked")
        .map(|d| {
            Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(expected, actual);
}

#[test]
fn rust_unchecked_index_keeps_included_trait_scope() {
    let dir = tempfile::tempdir().unwrap();
    let guarded = "fn read(data: [u8;2], i: usize) { if i < data.len() { unsafe { data.get_unchecked(i); } } }";
    std::fs::write(dir.path().join("ordinary.rs"), guarded).unwrap();
    std::fs::write(dir.path().join("shared.rs"), guarded).unwrap();
    std::fs::write(
        dir.path().join("lib.rs"),
        r#"
        mod ext { pub trait Size { fn len(&self) -> usize; }
            impl Size for [u8;2] { fn len(&self) -> usize {0} } }
        use ext::Size;
        include!("shared.rs");
    "#,
    )
    .unwrap();
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    let hits: Vec<_> = nyx_scanner::scan_no_index(dir.path(), &cfg)
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "rs.memory.get_unchecked")
        .map(|d| Path::new(&d.path).file_name().unwrap().to_owned())
        .collect();
    assert_eq!(hits, [std::ffi::OsStr::new("shared.rs")]);
}

#[test]
fn rust_fixed_map_requires_standard_crates_and_a_known_module_scope() {
    use nyx_scanner::utils::config::AnalysisMode;
    let tmp = tempfile::tempdir().unwrap();
    let code = r#"use std::process::Command;
        fn pick(input: String) {
            let mut slots = std::collections::HashMap::new();
            slots.insert("other", input.clone());
            slots.insert("tag", "atlas".to_string());
            let choice = slots.get("tag").unwrap();
            let _ = Command::new(choice).status();
        }"#;
    for (name, root) in [
        ("standard", "mod piece;"),
        ("included", r#"use extras::Pick; include!("piece.rs");"#),
        ("rebound", "extern crate self as std; mod piece;"),
        ("dependency", "mod piece;"),
        ("root_module", "#![no_std] mod std; mod piece;"),
    ] {
        let dir = tmp.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("lib.rs"), root).unwrap();
        std::fs::write(dir.join("piece.rs"), code).unwrap();
        if name == "dependency" {
            std::fs::write(
                dir.join("Cargo.toml"),
                r#"[dependencies]
                std = { package = "alternate", path = "../alternate" }"#,
            )
            .unwrap();
        }
    }
    for mode in [AnalysisMode::Full, AnalysisMode::Cfg] {
        let mut cfg = common::test_config(mode);
        cfg.scanner.verify = false;
        let found: std::collections::BTreeSet<_> = nyx_scanner::scan_no_index(tmp.path(), &cfg)
            .unwrap()
            .into_iter()
            .filter(|d| d.id == "cfg-unguarded-sink")
            .map(|d| {
                Path::new(&d.path)
                    .parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        let expected = ["dependency", "included", "rebound", "root_module"]
            .map(std::ffi::OsString::from)
            .into();
        assert_eq!(found, expected, "{mode:?}");
    }
}

#[test]
fn positive_java() {
    assert_positive_match(
        "java",
        "positive.java",
        &[
            "java.deser.readobject",
            "java.cmdi.runtime_exec",
            "java.reflection.class_forname",
            "java.reflection.method_invoke",
            "java.sqli.execute_concat",
            "java.crypto.insecure_random",
            // CVE-2022-1471 SnakeYAML / CVE-2022-42889 Text4Shell.
            "java.deser.snakeyaml_unsafe_constructor",
            "java.code_exec.text4shell_interpolator",
        ],
    );
}

#[test]
fn rust_new_vector_requires_initialized_elements_before_length_growth() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        ("positive", "", "Vec<u32>", "", "3", true),
        ("capacity", "", "Vec<u32>", "", "items.capacity()", true),
        ("beyond", "", "Vec<u32>", "", "items.capacity() + 2", true),
        ("constant", "", "Vec<u32>", "", "(7usize - 2 * 3)", true),
        ("constant_zero", "", "Vec<u32>", "", "6usize - 2 * 3", false),
        (
            "raw_capacity",
            "",
            "Vec<u32>",
            "",
            "r#items.capacity()",
            true,
        ),
        (
            "ordinary_import",
            "use std::collections::HashMap;",
            "Vec<u32>",
            "",
            "1",
            true,
        ),
        (
            "ordinary_trait",
            "trait Measure { fn measure(&self); }",
            "Vec<u32>",
            "",
            "1",
            true,
        ),
        (
            "comment",
            "// no_implicit_prelude",
            "Vec<u32>",
            "",
            "1",
            true,
        ),
        (
            "anonymous_extension",
            "mod adjust { pub trait Adjust { fn set_len(self, n:usize); } impl Adjust for Vec<u32> {fn set_len(self,_:usize) {}} } use {adjust::Adjust as _, std::vec::Vec as _};",
            "Vec<u32>",
            "",
            "1",
            false,
        ),
        (
            "anonymous_standard",
            "use {std::string::String as _, std::vec::Vec as _};",
            "Vec<u32>",
            "",
            "1",
            true,
        ),
        (
            "inert_binding",
            "",
            "Vec<u32>",
            "let version = 3;",
            "1",
            true,
        ),
        (
            "truncated_array_bound",
            "#![allow(overflowing_literals)]",
            "Vec<[u8; 0x10000000000000000usize]>",
            "",
            "1",
            false,
        ),
        ("zero", "", "Vec<u32>", "", "0", false),
        ("length", "", "Vec<u32>", "", "items.len()", false),
        (
            "prepared",
            "",
            "Vec<u32>",
            "items.spare_capacity_mut()[0].write(10);",
            "1",
            false,
        ),
        (
            "uninit_elements",
            "",
            "Vec<std::mem::MaybeUninit<u32>>",
            "",
            "3",
            false,
        ),
        ("zero_sized", "", "Vec<[u32; 0]>", "", "3", false),
        (
            "extension",
            "trait Adjust { fn set_len(self, n:usize); } impl Adjust for Vec<u32> {fn set_len(self,_:usize) {}}",
            "Vec<u32>",
            "",
            "1",
            false,
        ),
        ("custom", "struct Vec<T>(T);", "Vec<u32>", "", "1", false),
    ];
    for (name, prefix, ty, before, len, _) in cases {
        std::fs::write(dir.path().join(format!("{name}.rs")), format!("{prefix}\nfn build() {{ let mut items: {ty} = Vec::with_capacity(4); {before} unsafe {{ items.set_len({len}); }} }}")).unwrap();
    }
    let diags =
        common::scan_fixture_dir(dir.path(), nyx_scanner::utils::config::AnalysisMode::Full);
    for (name, _, _, _, _, expected) in cases {
        assert_eq!(
            diags.iter().any(|d| d.id == "rs.memory.uninit"
                && std::path::Path::new(&d.path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    == Some(name)),
            expected,
            "{name}"
        );
    }
}

#[test]
fn rust_new_vector_resolves_crate_aliases_without_other_memory_patterns() {
    let dir = tempfile::tempdir().unwrap();
    let fake = dir.path().join("lookalike");
    let consumer = dir.path().join("consumer");
    let standard = dir.path().join("standard");
    for path in [&fake, &consumer, &standard] {
        std::fs::create_dir(path).unwrap();
    }
    std::fs::write(
        fake.join("Cargo.toml"),
        "[package]\nname='lookalike'\nversion='0.1.0'\n[lib]\npath='lib.rs'\n",
    )
    .unwrap();
    std::fs::write(fake.join("lib.rs"), "pub mod vec { pub struct Vec<T>(T); impl<T: Default> Vec<T> { pub fn with_capacity(_:usize) -> Self { Self(T::default()) } pub fn set_len(&mut self, _:usize) {} } }").unwrap();
    std::fs::write(consumer.join("Cargo.toml"), "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n[dependencies]\nstd={package='lookalike',path='../lookalike'}\n").unwrap();
    std::fs::write(consumer.join("lib.rs"), "mod piece;").unwrap();
    std::fs::write(
        standard.join("lib.rs"),
        "extern crate std as runtime; mod piece;",
    )
    .unwrap();
    for (path, name) in [(&consumer, "std"), (&standard, "runtime")] {
        std::fs::write(path.join("piece.rs"), format!("fn inspect() {{ let mut data = ::{name}::vec::Vec::<u8>::with_capacity(4); unsafe {{ data.set_len(1); }} }}")).unwrap();
    }
    let diags =
        common::scan_fixture_dir(dir.path(), nyx_scanner::utils::config::AnalysisMode::Full);
    for (path, expected) in [(&consumer, false), (&standard, true)] {
        let file = path.join("piece.rs");
        assert_eq!(
            diags
                .iter()
                .any(|d| d.id == "rs.memory.uninit" && std::path::Path::new(&d.path) == file),
            expected,
            "{}",
            file.display()
        );
    }
}

#[test]
fn go_exec_command_needs_the_exec_package_operand() {
    let hit = |src: &str| run_patterns("go", src.as_bytes()).contains("go.cmdi.exec_command");
    assert!(hit(
        "package main\nfunc f(c string) { exec.Command(\"sh\", \"-c\", c) }\n"
    ));
    assert!(hit(
        "package main\nfunc f(c string) { execabs.Command(c) }\n"
    ));
    assert!(!hit(
        "package main\nfunc f(h string) { app.Command(\"check\", h) }\n"
    ));
    assert!(!hit("package main\nfunc f() { rdb.Command(ctx) }\n"));
}

#[test]
fn go_hardcoded_connection_values() {
    for (value, expected) in [
        ("redis://:copper42@cache.internal/2", true),
        ("redis://:north@pine7@cache.internal:6380/3", true),
        ("https://visitor@local@store.internal/", false),
        ("https://worker:silv%40pine@[::1]:8443/app", true),
        (
            "host=db.internal dbname=inventory password='violet quartz'",
            true,
        ),
        ("Server=srv;UID=reader;PWD=pine7;Database=books", true),
        ("https://reader@store.internal:8443/path", false),
        ("redis://:password@cache.internal", false),
        ("https://user:pass%77ord@store.internal", false),
        ("https://example.org/r?next=reader:pines7@data", false),
        ("redis://:%s@cache.internal", false),
        ("postgres://reader:pine7@", false),
        ("host=dsn.internal password=%s", false),
        ("host=notes.internal password=%[1]s", false),
        ("host=notes.internal password=%04s", false),
        ("host=notes.internal password=%.*s", false),
        ("host=notes.internal password=fern%2", true),
        ("https://viewer[broken]:cobalt49@data.invalid", false),
        ("host=dsn.internal password=${DB_PASSWORD}", false),
        ("reset password=pine7 user=admin", false),
        ("password=pine7", false),
        ("host=unit.invalid pwd=REPLACE_ME", false),
        ("https://unit%not:seed74@unit.invalid", false),
        ("https://a%40b:seed74@unit.invalid", true),
        ("host=unit.invalid pwd=%UNIT_PASSWORD%", false),
        ("host=db password=pine7 password=''", false),
    ] {
        let src = format!("package record\nfunc connection() {{ connect(`{value}`) }}");
        let findings = nyx_scanner::ast::bench_run_ast_queries(
            src.as_bytes(),
            Path::new("src/adapter.go"),
            &nyx_scanner::utils::config::Config::default(),
        );
        assert_eq!(
            findings
                .iter()
                .filter(|diag| diag.id == "go.secrets.hardcoded_key")
                .count(),
            usize::from(expected),
            "{value}"
        );
    }
}

#[test]
fn go_hardcoded_connection_decodes_source_before_reading_fields() {
    for (stmt, expected) in [
        (r#"read("host=unit.invalid password=\"\"")"#, false),
        (r#"read("host=unit.invalid password=\"password\"")"#, false),
        (r#"read("host=unit.invalid password=\"seed 74\"")"#, true),
        (r#"read("host=unit.invalid password=\x24RUNTIME")"#, false),
        (r#"read("host=unit.invalid password=\044RUNTIME")"#, false),
        (r#"read("host=unit.invalid password=\u0024RUNTIME")"#, false),
        (
            r#"read("host=unit.invalid password=\U00000024RUNTIME")"#,
            false,
        ),
        (r#"read(`https://u:%20s@unit.invalid`)"#, true),
        (
            r#"fmt.Sprintf(`https://u:%20s@unit.invalid`, value)"#,
            false,
        ),
        (
            r#"fmt.Sprintf(`https://%s:seed74@unit.invalid`, value)"#,
            true,
        ),
    ] {
        let src = format!("package record\nimport \"fmt\"\nfunc f() {{ {stmt} }}");
        let findings = nyx_scanner::ast::bench_run_ast_queries(
            src.as_bytes(),
            Path::new("src/transport.go"),
            &nyx_scanner::utils::config::Config::default(),
        );
        assert_eq!(
            findings.iter().any(|d| d.id == "go.secrets.hardcoded_key"),
            expected,
            "{stmt}"
        );
    }
}

#[test]
fn go_hardcoded_connection_only_treats_std_fmt_format_slots_as_templates() {
    let src = r#"package transport
import render "fmt"
type archive struct{}
func (archive) Sprintf(raw string, n string) string { return raw }
func format(n string) string { return render.Sprintf(`pg://u:%20s@unit.invalid`, n) }
func method(v archive, n string) string { return v.Sprintf(`pg://u:%20s@unit.invalid`, n) }
func shadow(render archive, n string) string { return render.Sprintf(`pg://u:%20s@unit.invalid`, n) }
func data() string { return render.Sprintf("%s", `pg://u:%20s@unit.invalid`) }
type literal string
func (s literal) Sprintf(n string) string { return string(s) }
func methodExpression(n string) string { type render = literal; return render.Sprintf(`pg://u:%20s@unit.invalid`, n) }
func nested(n string) {
    _ = render.Sprintf(`pg://u:%20s@unit.invalid`, n)
    {
        render := archive{}
        _ = render.Sprintf(`pg://u:%20s@unit.invalid`, n)
    }
    _ = render.Sprintf(`pg://u:%20s@unit.invalid`, n)
}
"#;
    let findings = nyx_scanner::ast::bench_run_ast_queries(
        src.as_bytes(),
        Path::new("src/transport.go"),
        &nyx_scanner::utils::config::Config::default(),
    );
    let mut lines: Vec<_> = findings
        .iter()
        .filter(|d| d.id == "go.secrets.hardcoded_key")
        .map(|d| d.line)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, [6, 7, 8, 11, 16]);
}

/// Each binding form of a hardcoded Go credential, next to its safe twin.
#[test]
fn go_rsa_literal_requires_private_material() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    // Tiny, deliberately non-cryptographic integers isolate the DER fields.
    let key = [
        48, 27, 2, 1, 0, 2, 1, 15, 2, 1, 3, 2, 1, 7, 2, 1, 3, 2, 1, 5, 2, 1, 1, 2, 1, 3, 2, 1, 2,
    ];
    let scan = |source: &str, name: &str| {
        nyx_scanner::ast::bench_run_ast_queries(
            source.as_bytes(),
            Path::new(name),
            &nyx_scanner::utils::config::Config::default(),
        )
        .iter()
        .any(|diag| diag.id == "go.secrets.hardcoded_key")
    };
    let with_material = |bytes: &[u8]| {
        let body = STANDARD.encode(bytes);
        let source = format!(
            "package design\nconst example = `-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----`"
        );
        scan(&source, "structure.go")
    };
    let mut padded = key.to_vec();
    padded[1] += 1;
    padded[12] = 2;
    padded.insert(13, 0);
    assert!(!with_material(&padded));
    assert!(!with_material(&padded[..16]));
    let mut too_short = key[..14].to_vec();
    too_short[1] = 13;
    assert!(!with_material(&too_short));

    let mut multiprime = key.to_vec();
    multiprime[4] = 1;
    let mut extra = vec![48, 11, 48, 9, 2, 1, 7, 2, 1, 5, 2, 1, 4];
    multiprime[1] += extra.len() as u8;
    multiprime.extend_from_slice(&extra);
    assert!(with_material(&multiprime));
    for (position, byte) in [(2, 4), (3, 8), (10, 3), (12, 0)] {
        let saved = extra[position];
        extra[position] = byte;
        multiprime[key.len()..].copy_from_slice(&extra);
        assert!(!with_material(&multiprime));
        extra[position] = saved;
    }
    for (case, length, label, escaped, expected) in [
        ("complete", key.len(), "RSA PRIVATE KEY", false, true),
        ("fragment", 14, "RSA PRIVATE KEY", true, true),
        ("public_only", 11, "RSA PRIVATE KEY", false, false),
        ("empty_private", 13, "RSA PRIVATE KEY", true, false),
        ("public_label", key.len(), "PUBLIC KEY", false, false),
    ] {
        let pem = format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----",
            STANDARD.encode(&key[..length])
        );
        let literal = if escaped {
            format!("{pem:?}")
        } else {
            format!("`{pem}`")
        };
        let source = format!("package design\nfunc read() {{ accept({literal}) }}");
        assert_eq!(scan(&source, &format!("{case}.go")), expected, "{case}");
    }
}

#[test]
fn go_hardcoded_secret_binding_forms() {
    let reported = |src: &str| {
        nyx_scanner::ast::bench_run_ast_queries(
            format!("package main\n{src}\n").as_bytes(),
            Path::new("src/creds.go"),
            &nyx_scanner::utils::config::Config::default(),
        )
        .iter()
        .any(|diag| diag.id == "go.secrets.hardcoded_key")
    };
    let pairs = [
        (
            "func f() { password := \"hunter2-prod\"; use(password) }",
            "func f() { password := os.Getenv(\"DB_PASSWORD\"); use(password) }",
        ),
        (
            "const stripeAPIKey = \"sk_live_9fQ2xLm\"",
            "const stripeAPIKeyEnv = \"STRIPE_API_KEY\"",
        ),
        (
            "const (\n\tregion = \"us-east-1\"\n\tawsSecret = \"q8Zr/Lk2Vm\"\n)",
            "const (\n\tregion = \"us-east-1\"\n\tawsSecret = \"\"\n)",
        ),
        (
            "var jwtKey = []byte(\"signing-key-2024\")",
            "var jwtKey = []byte(os.Getenv(\"JWT_KEY\"))",
        ),
        (
            "var webhookSecret string\nfunc init() { webhookSecret = \"whsec_4kd9\" }",
            "var webhookSecret string\nfunc init() { webhookSecret = os.Getenv(\"WEBHOOK_SECRET\") }",
        ),
        (
            "func f() Config { return Config{Host: \"db\", Password: \"s3cr3t-pw\"} }",
            "func f() Config { return Config{Host: \"db\", PasswordFile: \"/run/secrets/db\"} }",
        ),
        (
            "var headers = map[string]string{\"Authorization\": \"Bearer 7f3a9c2e\"}",
            "var headers = map[string]string{\"Authorization\": \"Bearer \"}",
        ),
        (
            "func defaultToken() string { return \"tok_81ab22\" }",
            "func defaultToken() string { return \"\" }",
        ),
        (
            "func ok(password string) bool { return password == \"letmein42\" }",
            "func ok(password string) bool { return password != \"\" }",
        ),
        (
            "func f() { secret := \"a8f2-k9q1\"; use(secret) }",
            "func f() { secretPath := \"/run/secrets/app\"; use(secretPath) }",
        ),
        (
            "const GitHubToken = \"ghp_x81Kq0\"",
            "const GrantTypePassword = \"password\"",
        ),
        (
            "func basic(token string) bool { return token == \"tok_81ab22\" }",
            "func basic(passwd string) bool { return passwd == \"x-oauth-basic\" }",
        ),
        (
            "const adminPassword = \"Adm1n-2024\"",
            "const tplResetPassword = \"user/auth/reset_passwd\"",
        ),
        (
            "func ok(password string) bool { return \"S3cr3t-Adm1n\" == password }",
            "func ok(token string) bool { return token == \"X-Auth-Token\" }",
        ),
        (
            "func f() string { privateKey := \"-----BEGIN RSA PRIVATE KEY-----\\nMIIEow\\n-----END RSA PRIVATE KEY-----\"; return privateKey }",
            "func f() string { privateKey := \"-----BEGIN PUBLIC KEY-----\\nMIIBIj\\n-----END PUBLIC KEY-----\"; return privateKey }",
        ),
        (
            "const sessionToken = \"s3ss-81ab-x9\"",
            "type ctxKey string\nconst sessionToken ctxKey = \"current-user\"",
        ),
        (
            "var items = []Item{{Token: \"tok_81ab22\"}}",
            "var items = []Item{{Token: \"select\"}, {Token: \"where\"}}",
        ),
        (
            "const IDToken = \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln\"",
            "const TokenTypeIDToken = \"urn:ietf:params:oauth:token-type:id_token\"",
        ),
        (
            "const dbPassword = \"user_pass\"",
            "const formPassword = \"user_pass\"",
        ),
        (
            "const dbPassword = \"28P01\"",
            "const ERRCODE_INVALID_PASSWORD = \"28P01\"",
        ),
        (
            "func open() Config { return Config{Password: \"Pr0d-pa55\"} }",
            "import \"testing\"\nfunc open(t *testing.T) Config { return Config{Password: \"Pr0d-pa55\"} }",
        ),
    ];
    for (vulnerable, safe) in pairs {
        assert!(reported(vulnerable), "not reported: {vulnerable}");
        assert!(!reported(safe), "reported: {safe}");
    }
    // Test modules keep fixture credentials.
    assert!(
        nyx_scanner::ast::bench_run_ast_queries(
            b"package main\nconst apiKey = \"sk_live_9fQ2xLm\"\n",
            Path::new("src/creds_test.go"),
            &nyx_scanner::utils::config::Config::default(),
        )
        .is_empty()
    );
}

/// Go `math/rand` output reports only when the value is followed to a
/// secret; each vulnerable shape is next to a safe twin.
#[test]
fn go_insecure_random_security_uses() {
    let run = |src: &str, path: &str| {
        nyx_scanner::ast::bench_run_ast_queries(
            format!("package main\nimport (\n\t\"fmt\"\n\t\"net/http\"\n\t\"time\"\n)\n{src}\n")
                .as_bytes(),
            Path::new(path),
            &nyx_scanner::utils::config::Config::default(),
        )
        .iter()
        .any(|diag| diag.id == "go.crypto.insecure_random")
    };
    let reported = |src: &str| run(src, "src/auth.go");
    let pairs = [
        // The value two statements before the secret binding.
        (
            "import \"math/rand\"\nfunc f() { n := rand.Int63(); sessionToken := fmt.Sprintf(\"%x\", n); use(sessionToken) }",
            "import \"math/rand\"\nfunc f() { n := rand.Int63(); requestID := fmt.Sprintf(\"%x\", n); use(requestID) }",
        ),
        // Package identity comes from the import, not the name `rand`.
        (
            "import mathrand \"math/rand\"\nfunc f() []byte { nonce := make([]byte, 12); mathrand.Read(nonce); return nonce }",
            "import \"crypto/rand\"\nfunc f() []byte { nonce := make([]byte, 12); rand.Read(nonce); return nonce }",
        ),
        (
            "import \"math/rand/v2\"\nfunc f() string { otp := fmt.Sprintf(\"%06d\", rand.IntN(1000000)); return otp }",
            "import \"math/rand/v2\"\nfunc f() { rand := fake{}; otp := rand.IntN(10); use(otp) }",
        ),
        // The last word decides: `tokenCount` and a jitter are not secrets.
        (
            "import \"math/rand\"\nfunc f() { csrfToken := rand.Int(); use(csrfToken) }",
            "import \"math/rand\"\nfunc f() { tokenCount := rand.Intn(5); sessionTimeoutJitter := rand.Intn(9); use(tokenCount, sessionTimeoutJitter) }",
        ),
        // Characters picked from an alphabet carry randomness, an element
        // picked from a list of values is a selection.
        (
            "import \"math/rand\"\nconst letters = \"abcdef0123\"\nfunc f(n int) string { b := make([]byte, n); for i := range b { b[i] = letters[rand.Intn(len(letters))] }; apiKey := string(b); return apiKey }",
            "import \"math/rand\"\nfunc f(sessions []*Session) *Session { session := sessions[rand.Intn(len(sessions))]; return session }",
        ),
        // Cookie value against another cookie attribute.
        (
            "import \"math/rand\"\nfunc f(w http.ResponseWriter) { v := fmt.Sprint(rand.Uint64()); http.SetCookie(w, &http.Cookie{Name: \"sid\", Value: v}) }",
            "import \"math/rand\"\nfunc f(w http.ResponseWriter) { http.SetCookie(w, &http.Cookie{Name: \"theme\", Value: \"dark\", MaxAge: rand.Intn(60)}) }",
        ),
        // The SQL column a bind value is written to.
        (
            "import \"math/rand\"\nfunc f(id string) { v := rand.Int63(); db.Exec(\"UPDATE users SET reset_token = ? WHERE id = ?\", v, id) }",
            "import \"math/rand\"\nfunc f() { off := rand.Intn(5); db.Query(\"SELECT id FROM products LIMIT 10 OFFSET ?\", off) }",
        ),
        // A seeded generator in a local; a custom source may read crypto/rand.
        (
            "import \"math/rand\"\nfunc f() { rng := rand.New(rand.NewSource(time.Now().UnixNano())); iv := make([]byte, 16); rng.Read(iv); use(iv) }",
            "import \"math/rand\"\nfunc f() { rng := rand.New(cryptoSource{}); iv := make([]byte, 16); rng.Read(iv); use(iv) }",
        ),
        // A generator in a struct field, used by a method whose callers
        // name the value.
        (
            "import \"math/rand\"\ntype gen struct{ rng *rand.Rand }\nvar g = gen{rng: rand.New(rand.NewSource(1))}\nfunc (g gen) next() string { return fmt.Sprint(g.rng.Int63()) }\nfunc f() { inviteCode := g.next(); use(inviteCode) }",
            "import \"math/rand\"\ntype gen struct{ rng *rand.Rand }\nvar g = gen{rng: rand.New(rand.NewSource(1))}\nfunc (g gen) next() string { return fmt.Sprint(g.rng.Int63()) }\nfunc f() { backend := g.next(); use(backend) }",
        ),
        // Through a channel.
        (
            "import \"math/rand\"\nfunc f() { ch := make(chan int64, 1); go func() { ch <- rand.Int63() }(); token := <-ch; use(token) }",
            "import \"math/rand\"\nfunc f() { ch := make(chan int64, 1); go func() { ch <- rand.Int63() }(); delay := <-ch; time.Sleep(time.Duration(delay)) }",
        ),
        // A shuffled alphabet against a shuffled display list.
        (
            "import \"math/rand\"\nfunc f() string { b := []byte(\"abcdef\"); rand.Shuffle(len(b), func(i, j int) { b[i], b[j] = b[j], b[i] }); salt := string(b); return salt }",
            "import \"math/rand\"\nfunc f(items []string) []string { rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] }); shown := items; return shown }",
        ),
        // A key for a crypto API against a sampling comparison.
        (
            "import (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\t\"math/rand\"\n)\nfunc f() { k := make([]byte, 32); rand.Read(k); hmac.New(sha256.New, k) }",
            "import \"math/rand\"\nfunc f() bool { session := rand.Float64() < 0.5; return session }",
        ),
    ];
    for (vulnerable, safe) in pairs {
        assert!(reported(vulnerable), "not reported: {vulnerable}");
        assert!(!reported(safe), "reported: {safe}");
    }
    // Test modules use math/rand for fixtures.
    assert!(!run(
        "import \"math/rand\"\nfunc f() { sessionToken := rand.Int63(); use(sessionToken) }",
        "src/auth_test.go",
    ));
}

#[test]
fn java_method_invoke_query_needs_a_receiver_and_an_argument() {
    let hit = |body: &str| {
        run_patterns(
            "java",
            format!("class T {{ void f(Object o) {{ {body} }} }}").as_bytes(),
        )
        .contains("java.reflection.method_invoke")
    };
    assert!(hit("m.invoke(o);"));
    assert!(hit("t.getClass().getMethod(\"run\").invoke(o);"));
    assert!(hit("((Method) x).invoke(o, 1);"));
    assert!(!hit("invoke(o);"));
    assert!(!hit("this.invoke(o);"));
    assert!(!hit("super.invoke(o);"));
    assert!(!hit("h.invoke();"));
    assert!(!hit("new Helper().invoke(o);"));
}

#[test]
fn positive_python() {
    assert_positive_match(
        "python",
        "positive.py",
        &[
            "py.code_exec.eval",
            "py.code_exec.exec",
            "py.cmdi.os_system",
            "py.cmdi.os_popen",
            "py.deser.pickle_loads",
            "py.deser.yaml_load",
            // CVE-2025-69662 / CVE-2025-24793 motivated f-string SQLi.
            // py.sqli.execute_format must fire on the f-string shape and
            // py.sqli.text_format must fire on the SQLAlchemy text() shape.
            "py.sqli.execute_format",
            "py.sqli.text_format",
            // CVE-2023-6568 (mlflow) reflected XSS via make_response f-string;
            // also catches the `+`-concat shape in xss_reflected.py.
            "py.xss.make_response_format",
        ],
    );
}

#[test]
fn positive_javascript() {
    assert_positive_match(
        "javascript",
        "positive.js",
        &[
            "js.code_exec.eval",
            "js.code_exec.new_function",
            "js.code_exec.settimeout_string",
            "js.xss.document_write",
            "js.xss.outer_html",
            "js.xss.insert_adjacent_html",
            "js.prototype.proto_assignment",
            "js.secrets.hardcoded_secret",
            "js.crypto.weak_hash",
            "js.crypto.weak_hash_import",
            "js.xss.cookie_write",
            "js.config.reject_unauthorized",
            "js.secrets.fallback_secret",
            "js.config.verbose_error_response",
            "js.config.cors_dynamic_origin",
        ],
    );
}

#[test]
fn positive_typescript() {
    assert_positive_match(
        "typescript",
        "positive.ts",
        &[
            "ts.code_exec.eval",
            "ts.code_exec.new_function",
            "ts.code_exec.settimeout_string",
            "ts.xss.document_write",
            "ts.xss.outer_html",
            "ts.xss.insert_adjacent_html",
            "ts.quality.any_annotation",
            "ts.quality.as_any",
            "ts.prototype.proto_assignment",
            "ts.secrets.hardcoded_secret",
            "ts.crypto.weak_hash",
            "ts.crypto.weak_hash_import",
            "ts.xss.cookie_write",
            "ts.config.reject_unauthorized",
            "ts.secrets.fallback_secret",
            "ts.config.verbose_error_response",
            "ts.config.cors_dynamic_origin",
        ],
    );
}

#[test]
fn positive_c() {
    assert_positive_match(
        "c",
        "positive.c",
        &[
            "c.memory.gets",
            "c.memory.strcpy",
            "c.memory.strcat",
            "c.memory.sprintf",
            "c.memory.scanf_percent_s",
            "c.cmdi.system",
            "c.cmdi.popen",
            "c.memory.printf_no_fmt",
        ],
    );
}

#[test]
fn positive_cpp() {
    assert_positive_match(
        "cpp",
        "positive.cpp",
        &[
            "cpp.memory.gets",
            "cpp.memory.strcpy",
            "cpp.memory.strcat",
            "cpp.memory.sprintf",
            "cpp.cmdi.system",
            "cpp.memory.reinterpret_cast",
            "cpp.memory.const_cast",
            "cpp.memory.printf_no_fmt",
        ],
    );
}

#[test]
fn positive_go() {
    assert_positive_match(
        "go",
        "positive.go",
        &[
            "go.cmdi.exec_command",
            "go.crypto.md5",
            "go.crypto.sha1",
            "go.secrets.hardcoded_key",
        ],
    );
}

#[test]
fn positive_php() {
    assert_positive_match(
        "php",
        "positive.php",
        &[
            "php.code_exec.eval",
            "php.code_exec.create_function",
            "php.cmdi.system",
            "php.deser.unserialize",
        ],
    );
}

#[test]
fn positive_ruby() {
    assert_positive_match(
        "ruby",
        "positive.rb",
        &[
            "rb.code_exec.eval",
            "rb.code_exec.instance_eval",
            "rb.code_exec.class_eval",
            "rb.cmdi.backtick",
            "rb.cmdi.system_interp",
            "rb.deser.yaml_load",
            "rb.deser.marshal_load",
            "rb.reflection.constantize",
        ],
    );
}

// ── Negative fixture tests ───────────────────────────────────────────────────
// Negative fixtures should produce zero matches for High/Medium security patterns.

fn get_security_pattern_ids(lang: &str) -> HashSet<String> {
    patterns::load(lang)
        .into_iter()
        .filter(|p| {
            p.severity != Severity::Low
                && !matches!(
                    p.category,
                    nyx_scanner::patterns::PatternCategory::CodeQuality
                )
        })
        .map(|p| p.id.to_string())
        .collect()
}

fn assert_negative_no_security_match(lang: &str, fixture_file: &str) {
    let path = fixture_path(lang, fixture_file);
    if !path.exists() {
        eprintln!("SKIP: fixture not found: {}", path.display());
        return;
    }
    let source = std::fs::read(&path).expect("read fixture");
    let matched = if matches!(lang, "python" | "go") {
        // Python and Go rules can use broad query candidates and judge them
        // at the match site. Assert against the emitted findings.
        nyx_scanner::ast::bench_run_ast_queries(
            &source,
            &Path::new("src").join(fixture_file),
            &nyx_scanner::utils::config::Config::default(),
        )
        .into_iter()
        .map(|diag| diag.id)
        .collect()
    } else {
        run_patterns(lang, &source)
    };
    let security_ids = get_security_pattern_ids(lang);

    let false_positives: Vec<_> = matched.intersection(&security_ids).collect();

    assert!(
        false_positives.is_empty(),
        "[{}] Negative fixture '{}' triggered security patterns (false positives):\n  {:?}",
        lang,
        fixture_file,
        false_positives
    );
}

#[test]
fn negative_rust() {
    assert_negative_no_security_match("rust", "negative.rs");
}

#[test]
fn negative_java() {
    assert_negative_no_security_match("java", "negative.java");
}

#[test]
fn negative_python() {
    assert_negative_no_security_match("python", "negative.py");
}

#[test]
fn negative_javascript() {
    assert_negative_no_security_match("javascript", "negative.js");
}

#[test]
fn negative_typescript() {
    assert_negative_no_security_match("typescript", "negative.ts");
}

#[test]
fn negative_c() {
    assert_negative_no_security_match("c", "negative.c");
}

#[test]
fn negative_cpp() {
    assert_negative_no_security_match("cpp", "negative.cpp");
}

#[test]
fn negative_go() {
    assert_negative_no_security_match("go", "negative.go");
}

#[test]
fn negative_php() {
    assert_negative_no_security_match("php", "negative.php");
}

#[test]
fn negative_ruby() {
    assert_negative_no_security_match("ruby", "negative.rb");
}

/// `rb.cmdi.system_interp` keeps every shape that can run caller text as a
/// shell command or as a program, and drops only the shell-free argv form.
#[test]
fn ruby_system_interp_argv_form() {
    let fires = [
        r##"system("ls #{c}")"##,
        "system(c)",
        r##"system("sh", "-c", c)"##,
        r##"exec("bash", "-c", c)"##,
        r##"system("/bin/sh", "-c", "ls #{c}")"##,
        r##"system("cmd.exe", "/c", c)"##,
        r##"system("ruby", "-e", c)"##,
        r##"system("env", "bash", "-c", c)"##,
        r##"system(c, "arg")"##,
        r##"system("#{c}", "arg")"##,
        r##"system({"A" => "1"}, "sh", "-c", c)"##,
        r##"system({"A" => "1"}, c, "arg")"##,
        r##"system("sh", "-c", c, chdir: "/")"##,
    ];
    for src in fires {
        let hit = run_patterns("ruby", src.as_bytes());
        assert!(hit.contains("rb.cmdi.system_interp"), "should fire: {src}");
    }
    let quiet = [
        r##"system("git", "log", c)"##,
        r##"exec("ls", "-l", c)"##,
        r##"system({"A" => "1"}, "git", "log", c, chdir: "/tmp")"##,
        r##"system('git', 'log', c)"##,
    ];
    for src in quiet {
        let hit = run_patterns("ruby", src.as_bytes());
        assert!(
            !hit.contains("rb.cmdi.system_interp"),
            "should not fire: {src}"
        );
    }
}

#[test]
fn uninit_checks_the_constructor_and_inner_representation() {
    let root = tempfile::tempdir().unwrap();
    let cases = [
        (
            "primitive",
            "use core::mem::MaybeUninit as Slot;",
            "Slot::<u32>::uninit().assume_init()",
            true,
        ),
        (
            "nested",
            "",
            "std::mem::MaybeUninit::<[[u16; 3]; 2]>::uninit().assume_init()",
            true,
        ),
        (
            "initialized",
            "use core::mem::MaybeUninit;",
            "MaybeUninit::new(23u16).assume_init()",
            false,
        ),
        (
            "empty",
            "use core::mem::MaybeUninit;",
            "MaybeUninit::<[u64; 0]>::uninit().assume_init()",
            false,
        ),
        (
            "wrapper",
            "use core::mem::MaybeUninit;",
            "MaybeUninit::<MaybeUninit<u32>>::uninit().assume_init()",
            false,
        ),
        (
            "unit",
            "use core::mem::MaybeUninit;",
            "MaybeUninit::<()>::uninit().assume_init()",
            false,
        ),
        (
            "custom",
            "use crate::app::MaybeUninit;",
            "MaybeUninit::<u16>::uninit().assume_init()",
            false,
        ),
        (
            "shadow",
            "use std::mem::MaybeUninit; type u16 = ();",
            "MaybeUninit::<u16>::uninit().assume_init()",
            false,
        ),
        (
            "macro_type",
            "use core::mem::MaybeUninit; macro_rules! alias {() => {type u16 = ();}} alias!();",
            "MaybeUninit::<u16>::uninit().assume_init()",
            false,
        ),
        (
            "raw",
            "use core::mem::MaybeUninit as r#slot;",
            "r#slot::<u8>::uninit().r#assume_init()",
            true,
        ),
        (
            "reexport",
            "mod api { pub use ::core::mem::MaybeUninit as Slot; } use self::api as slots;",
            "slots::Slot::<u8>::uninit().assume_init()",
            true,
        ),
        (
            "other_reexport",
            "mod api { pub struct Slot<T>(T); impl<T: Default> Slot<T> { pub fn uninit() -> Self { Self(T::default()) } pub fn assume_init(self) -> T { self.0 } } }",
            "api::Slot::<u8>::uninit().assume_init()",
            false,
        ),
        (
            "qualified_primitive",
            "type u8 = ();",
            "std::mem::MaybeUninit::<core::primitive::u8>::uninit().assume_init()",
            true,
        ),
        (
            "primitive_alias",
            "use core::primitive::i32 as Word;",
            "std::mem::MaybeUninit::<[Word; 0x10_usize]>::uninit().assume_init()",
            true,
        ),
        (
            "empty_hex",
            "",
            "std::mem::MaybeUninit::<[i32; 0x0_usize]>::uninit().assume_init()",
            false,
        ),
        (
            "parens_comments",
            "",
            "(std::mem::MaybeUninit::< /* type */ i32>::uninit(/* empty */)).assume_init(/* empty */)",
            true,
        ),
        (
            "nonempty",
            "use core::mem::MaybeUninit;",
            "MaybeUninit::<[u8; 2]>::uninit().assume_init()",
            true,
        ),
    ];
    for (name, decl, call, _) in cases {
        std::fs::write(
            root.path().join(format!("{name}.rs")),
            format!("{decl}\nfn inspect() {{ unsafe {{ {call}; }} }}"),
        )
        .unwrap();
    }
    let ds = common::scan_fixture_dir(root.path(), nyx_scanner::utils::config::AnalysisMode::Full);
    for (name, _, _, expected) in cases {
        assert_eq!(
            ds.iter().any(|d| d.id == "rs.memory.uninit"
                && std::path::Path::new(&d.path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    == Some(name)),
            expected,
            "{name}"
        );
    }
}

#[test]
fn uninit_checks_crate_root_bindings_and_textual_includes() {
    let tmp = tempfile::tempdir().unwrap();
    let fake = "pub mod mem { pub struct MaybeUninit<T>(T); impl<T: Default> MaybeUninit<T> { pub fn uninit() -> Self { Self(T::default()) } pub fn assume_init(self) -> T { self.0 } } }";
    let files = [
        (
            "root_alias",
            "extern crate core as runtime; mod piece;".to_owned(),
            "runtime",
            true,
        ),
        (
            "root_shadow",
            format!("extern crate self as core; {fake} mod piece;"),
            "core",
            false,
        ),
        (
            "include",
            r#"type u8 = (); include!("piece.rs");"#.to_owned(),
            "core",
            false,
        ),
        (
            "separate",
            "type u8 = (); mod piece;".to_owned(),
            "core",
            true,
        ),
        ("dependency_alias", "mod piece;".to_owned(), "core", false),
    ];
    let storage = tmp.path().join("storage");
    std::fs::create_dir(&storage).unwrap();
    std::fs::write(storage.join("Cargo.toml"), "[package]\nname = \"storage\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"lib.rs\"\n").unwrap();
    std::fs::write(storage.join("lib.rs"), fake).unwrap();
    for (name, root, krate, _) in &files {
        let dir = tmp.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("lib.rs"), root).unwrap();
        if *name == "dependency_alias" {
            std::fs::write(
                dir.join("Cargo.toml"),
                "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\npath = \"lib.rs\"\n[dependencies]\ncore = { package = \"storage\", path = \"../storage\" }\n",
            )
            .unwrap();
        }
        std::fs::write(dir.join("piece.rs"), format!("fn inspect() {{ unsafe {{ ::{krate}::mem::MaybeUninit::<u8>::uninit().assume_init(); }} }}")).unwrap();
    }
    let diags =
        common::scan_fixture_dir(tmp.path(), nyx_scanner::utils::config::AnalysisMode::Full);
    for (name, _, _, expected) in files {
        let file = tmp.path().join(name).join("piece.rs");
        assert_eq!(
            diags
                .iter()
                .any(|d| d.id == "rs.memory.uninit" && std::path::Path::new(&d.path) == file),
            expected,
            "{name}"
        );
    }
}

#[test]
fn rust_parsed_integer_address_requires_a_memory_use() {
    let tmp = tempfile::tempdir().unwrap();
    let samples = [
        (
            "numeric",
            "let n: usize = text.parse().unwrap(); unsafe { *(n as *const u8) };",
            true,
        ),
        (
            "method",
            "unsafe { (text.parse::<usize>().unwrap_or(0) as *const u8).read() };",
            true,
        ),
        (
            "ptr",
            "let n = usize::from_str_radix(text, 10).unwrap(); unsafe { core::ptr::read(n as *const u8) };",
            true,
        ),
        (
            "roundtrip",
            "let n = text.as_ptr() as usize; unsafe { *(n as *const u8) };",
            false,
        ),
        (
            "unused",
            "let n: usize = text.parse().unwrap(); let _ptr = n as *mut u8;",
            false,
        ),
        (
            "constant",
            "let n: usize = \"4\".parse().unwrap(); unsafe { *(n as *const u8) };",
            false,
        ),
        (
            "shadow",
            "let n: usize = text.parse().unwrap(); { let n = text.as_ptr() as usize; unsafe { *(n as *const u8) }; }",
            false,
        ),
        (
            "local",
            "mod ptr { pub fn read(_: *const u8) {} } let n:usize=text.parse().unwrap(); ptr::read(n as *const u8);",
            false,
        ),
        (
            "standard_import",
            "use std::io::Read; let n:usize = text.trim().parse().unwrap(); unsafe { (n as *const u8).read() };",
            true,
        ),
        (
            "literal_write",
            "let n:usize = text.parse().unwrap(); unsafe { (n as *mut u8).write(0) };",
            true,
        ),
        (
            "owned_trait",
            "trait Parse { fn parse(self) -> Result<usize, ()>; } impl Parse for String { fn parse(self) -> Result<usize, ()> { static BYTE: u8 = 0; Ok(&BYTE as *const u8 as usize) } } fn inspect_owned(text: String) { let n:usize = text.parse().unwrap(); unsafe { *(n as *const u8) }; }",
            false,
        ),
        (
            "stored",
            "let n:usize = text.parse().unwrap(); let p = n as *const u8; unsafe { p.read() };",
            true,
        ),
        (
            "shadowed_import",
            "mod std { pub trait ptr { fn parse(self) -> Result<usize, ()>; } impl ptr for String { fn parse(self) -> Result<usize, ()> { static BYTE:u8 = 0; Ok(&BYTE as *const u8 as usize) } } } use std::ptr; fn inspect_owned(text:String) { let n:usize=text.parse().unwrap(); unsafe { *(n as *const u8) }; }",
            false,
        ),
        (
            "macro_shadow",
            "let n:usize = text.parse().unwrap(); let p = n as *const u8; { macro_rules! bind { ($name:ident) => { let $name = text.as_ptr(); } } bind!(p); unsafe { p.read() }; }",
            false,
        ),
        (
            "stored_shadow",
            "let n:usize = text.parse().unwrap(); let p = n as *const u8; { let p = text.as_ptr(); unsafe { p.read() }; }",
            false,
        ),
        (
            "constant_local",
            "let value = \"42\"; let n:usize = value.parse().unwrap(); unsafe { *(n as *const u8) };",
            false,
        ),
        (
            "constant_radix",
            "const TEXT: &str = \"ff\"; let n = usize::from_str_radix(TEXT,16).unwrap(); unsafe { *(n as *const u8) };",
            false,
        ),
        (
            "custom_parser",
            "struct Token; impl Token { fn parse(&self) -> Result<usize, ()> { static BYTE: u8 = 0; Ok(&BYTE as *const u8 as usize) } } let token = Token; let n:usize = token.parse().unwrap(); unsafe { *(n as *const u8) };",
            false,
        ),
        (
            "borrow_place",
            "let n:usize=text.parse().unwrap(); let _ = &raw const *(n as *const u8);",
            false,
        ),
        (
            "custom_method",
            "trait Mark { fn write(self, _: u8); } impl Mark for *const u8 { fn write(self, _: u8) {} } let n:usize=text.parse().unwrap(); (n as *const u8).write(0);",
            false,
        ),
    ];
    for (label, body, _) in samples {
        std::fs::write(
            tmp.path().join(format!("{label}.rs")),
            format!("fn inspect(text: &str) {{ {body} }}"),
        )
        .unwrap();
    }
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    let diags = nyx_scanner::scan_no_index(tmp.path(), &cfg).unwrap();
    for (label, _, expected) in samples {
        assert_eq!(
            diags.iter().any(|d| d.id == "rs.memory.int_to_ptr"
                && std::path::Path::new(&d.path)
                    .file_stem()
                    .and_then(|n| n.to_str())
                    == Some(label)),
            expected,
            "{label}"
        );
    }
}

#[test]
fn rust_copy_requires_two_sufficient_disjoint_arrays() {
    let cases = [
        ("parenthesized", "", "left.as_ptr()", "(3)", false),
        (
            "bounded",
            "let used = n.min(left.len()).min(right.len());",
            "left.as_ptr()",
            "used",
            false,
        ),
        (
            "source_only",
            "let used = n.min(left.len());",
            "left.as_ptr()",
            "used",
            true,
        ),
        ("literal", "", "left.as_ptr()", "2", false),
        ("too_many", "", "left.as_ptr()", "7", true),
        ("offset", "", "left.as_ptr().wrapping_add(2)", "2", true),
        ("overlap", "", "right.as_ptr()", "2", true),
        ("unchecked", "", "left.as_ptr()", "n", true),
        (
            "mutated",
            "let mut used = 1; used = n;",
            "left.as_ptr()",
            "used",
            true,
        ),
    ];
    let root = tempfile::tempdir().unwrap();
    for (name, binding, from, count, _) in cases {
        std::fs::write(root.path().join(format!("{name}.rs")), format!(
            "fn copy(request: usize) {{ let n: usize = request; let left = [4u16; 6]; let mut right = [0u16; 3]; {binding} unsafe {{ std::ptr::copy_nonoverlapping({from}, right.as_mut_ptr(), {count}); }} }}"
        )).unwrap();
    }
    let findings =
        common::scan_fixture_dir(root.path(), nyx_scanner::utils::config::AnalysisMode::Full);
    for (name, _, _, _, warn) in cases {
        let file = format!("{name}.rs");
        assert_eq!(
            findings
                .iter()
                .any(|f| f.id == "rs.memory.copy_nonoverlapping" && f.path.ends_with(&file)),
            warn,
            "{name}"
        );
    }
}

#[test]
fn rust_copy_resolves_standard_modules_and_parameter_caps() {
    let dir = tempfile::tempdir().unwrap();
    for (name, items, count, warn) in [
        ("standard", "use std::fmt;", "requested.min(b.len())", false),
        ("uncapped", "use std::fmt;", "requested.min(a.len())", true),
        (
            "local_trait",
            "mod other {pub trait Extra {fn as_ptr(&self)->*const u8;} impl Extra for [u8;4] {fn as_ptr(&self)->*const u8 {core::ptr::null()}}} use other::Extra;",
            "(3)",
            true,
        ),
    ] {
        let filename = format!("{name}.rs");
        std::fs::write(dir.path().join(&filename),format!("{items}\nfn f(requested: usize) {{let a=[1u8;4]; let mut b=[0u8;3]; unsafe {{std::ptr::copy_nonoverlapping::<u8>(a.as_ptr(), b.as_mut_ptr(),{count});}}}}")).unwrap();
        let result =
            common::scan_fixture_dir(dir.path(), nyx_scanner::utils::config::AnalysisMode::Full);
        assert_eq!(
            result
                .iter()
                .any(|d| d.id == "rs.memory.copy_nonoverlapping" && d.path.ends_with(&filename)),
            warn,
            "{name}"
        );
    }
}

#[test]
fn rust_copy_checks_lengths_after_usize_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("width.rs");
    std::fs::write(&file,"#![allow(overflowing_literals)]\nfn f(){let a=[0u8;0x1_0000_0000_0000_0001usize]; let mut b=[0u8;3]; unsafe {std::ptr::copy_nonoverlapping(a.as_ptr(),b.as_mut_ptr(),3);}}").unwrap();
    assert!(
        common::scan_fixture_dir(dir.path(), nyx_scanner::utils::config::AnalysisMode::Full)
            .iter()
            .any(|f| f.id == "rs.memory.copy_nonoverlapping")
    );
}

#[test]
fn rust_raw_slice_checks_the_backing_array() {
    let root = tempfile::tempdir().unwrap();
    let cases = [
        (
            "truncated_count",
            "#![allow(overflowing_literals)]",
            "let a=[0u16;4]; unsafe {core::slice::from_raw_parts(a.as_ptr(),0x1_0000_0000_0000_0001usize);}",
            false,
        ),
        (
            "standard_import",
            "use std::slice as segments;",
            "let a=[0.5f64;2]; unsafe { segments::from_raw_parts::<f64>((a).as_ptr(), (3)); }",
            true,
        ),
        (
            "empty_storage",
            "",
            "let a:[u16;0]=[]; unsafe { core::slice::from_raw_parts(a.as_ptr(),1); }",
            true,
        ),
        (
            "empty_unit",
            "",
            "let a:[();0]=[]; unsafe { core::slice::from_raw_parts(a.as_ptr(),1); }",
            false,
        ),
        (
            "typed",
            "",
            "let words: [u32; 3] = [9; 3]; unsafe { std::slice::from_raw_parts(words.as_ptr(), 11); }",
            true,
        ),
        (
            "extra",
            "",
            "let words = [4u8; 3]; unsafe { std::slice::from_raw_parts(words.as_ptr(), 1 + words.len()); }",
            true,
        ),
        (
            "zero_extra",
            "",
            "let words = [4u8; 3]; unsafe { std::slice::from_raw_parts(words.as_ptr(), words.len() + 0); }",
            false,
        ),
        (
            "other_extra",
            "",
            "let other = [4; 1]; let words = [4u8; 7]; unsafe { std::slice::from_raw_parts(words.as_ptr(), other.len() + 1); }",
            false,
        ),
        (
            "over",
            "",
            "let samples = [5u8; 4]; unsafe { std::slice::from_raw_parts(samples.as_ptr(), 5); }",
            true,
        ),
        (
            "mutable",
            "",
            "let mut words = [2u32, 7]; unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr(), 3); }",
            true,
        ),
        (
            "equal",
            "",
            "let bytes = [5u8; 1]; unsafe { std::slice::from_raw_parts(bytes.as_ptr(), 1); }",
            false,
        ),
        (
            "shorter",
            "",
            "let bytes = [5u8; 2]; unsafe { std::slice::from_raw_parts(bytes.as_ptr(), 1); }",
            false,
        ),
        (
            "unit",
            "",
            "let bytes = [(); 2]; unsafe { std::slice::from_raw_parts(bytes.as_ptr(), 12); }",
            false,
        ),
        (
            "borrow",
            "",
            "let bytes = &[5u8; 2]; unsafe { std::slice::from_raw_parts(bytes.as_ptr(), 12); }",
            false,
        ),
        (
            "shadow",
            "mod std {pub mod slice {pub fn from_raw_parts<T>(_: *const T, _: usize) {}}}",
            "let bytes = [5u8; 2]; unsafe { std::slice::from_raw_parts(bytes.as_ptr(), 12); }",
            false,
        ),
        (
            "extension",
            "trait Ptr { fn as_ptr(&self) -> *const u8; }",
            "let bytes = [5u8; 2]; unsafe { std::slice::from_raw_parts(bytes.as_ptr(), 12); }",
            false,
        ),
    ];
    for (name, items, body, _) in cases {
        std::fs::write(
            root.path().join(format!("{name}.rs")),
            format!("{items}\nfn sample() {{ {body} }}"),
        )
        .unwrap();
    }
    let findings =
        common::scan_fixture_dir(root.path(), nyx_scanner::utils::config::AnalysisMode::Full);
    for (name, _, _, expected) in cases {
        assert_eq!(
            findings
                .iter()
                .any(|finding| finding.id == "rs.memory.raw_extent"
                    && std::path::Path::new(&finding.path)
                        .file_stem()
                        .and_then(|n| n.to_str())
                        == Some(name)),
            expected,
            "{name}"
        );
    }
}

#[test]
fn rust_raw_slice_checks_a_freshly_collected_byte_vector() {
    let root = tempfile::tempdir().unwrap();
    let vector = "let octets: Vec<u8> = (0..width).map(|i| i as u8).collect();";
    let slice = |length: &str| {
        format!("unsafe {{ core::slice::from_raw_parts(octets.as_ptr(), {length}); }}")
    };
    let extra = slice("width + 3");
    let local = "let width: usize = requested;";
    let cases = [
        ("local_count", format!("{local} {vector} {extra}"), true),
        ("parameter", format!("{vector} {extra}"), true),
        (
            "vector_length",
            format!("{vector} {}", slice("1 + octets.len()")),
            true,
        ),
        (
            "turbofish",
            format!(
                "let octets = (0..width).map(|i| i as u8).collect::<Vec<u8>>(); {}",
                slice("2 + width")
            ),
            true,
        ),
        ("exact", format!("{vector} {}", slice("width")), false),
        (
            "zero_increment",
            format!("{vector} {}", slice("width + 0")),
            false,
        ),
        (
            "other_count",
            format!("{vector} {}", slice("requested + 3")),
            false,
        ),
        (
            "overflow",
            format!("{vector} {}", slice("width + 65536usize")),
            false,
        ),
        (
            "inclusive",
            format!("{} {extra}", vector.replace("0..width", "0..=width")),
            false,
        ),
        (
            "different_cardinality",
            format!(
                "{} {extra}",
                vector.replace(".collect()", ".chain([0; 4]).collect()")
            ),
            false,
        ),
        (
            "changed_storage",
            format!(
                "{} octets.resize(width + 4, 0); {extra}",
                vector.replace("let octets", "let mut octets")
            ),
            false,
        ),
        (
            "changed_count",
            format!(
                "let mut width: usize = requested; {} {extra}",
                vector.replace("|i| i as u8", "|_| { width = 0; 0 }")
            ),
            false,
        ),
        (
            "nested_item",
            format!(
                "{vector} {}",
                extra.replace("; }", "; const width: usize = 0; }")
            ),
            false,
        ),
        (
            "custom_vec",
            format!("use other::Vec; {local} {vector} {extra}"),
            false,
        ),
        (
            "method_import",
            format!("use other::Collect; {local} {vector} {extra}"),
            false,
        ),
        (
            "other_pointee",
            format!("let octets: Vec<()> = (0..width).map(|_| ()).collect(); {extra}"),
            false,
        ),
    ];
    for (label, body, _) in &cases {
        std::fs::write(
            root.path().join(format!("{label}.rs")),
            format!("fn inspect(width: usize, requested: usize) {{ {body} }}"),
        )
        .unwrap();
    }
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    let findings = nyx_scanner::scan_no_index(root.path(), &cfg).unwrap();
    for (label, _, expected) in cases {
        assert_eq!(
            findings.iter().any(|f| f.id == "rs.memory.raw_extent"
                && Path::new(&f.path).file_stem().and_then(|s| s.to_str()) == Some(label)),
            expected && !cfg!(feature = "dynamic"),
            "{label}"
        );
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn rust_collected_extent_checks_the_slice_modules_crate() {
    let root = tempfile::tempdir().unwrap();
    let manifest =
        "[package]\nname='frames'\nversion='0.1.0'\nedition='2015'\n[lib]\npath='lib.rs'\n";
    let source = "use core::slice;
        pub fn inspect(count: usize) {
            let bytes: Vec<u8> = (0..count).map(|_| 0).collect();
            unsafe { slice::from_raw_parts(bytes.as_ptr(), count + 1); }
        }";
    std::fs::write(root.path().join("view.rs"), source).unwrap();
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    for (entry, dependencies, expected) in [
        ("extern crate core; mod view;", "", true),
        (
            "mod core { pub mod slice { pub fn from_raw_parts<T>(_: *const T, _: usize) {} } } mod view;",
            "",
            false,
        ),
        (
            "extern crate core; mod view;",
            "[dependencies]\ncore={package='frame_api',version='1'}",
            false,
        ),
    ] {
        std::fs::write(
            root.path().join("Cargo.toml"),
            format!("{manifest}{dependencies}"),
        )
        .unwrap();
        std::fs::write(root.path().join("lib.rs"), entry).unwrap();
        let findings = nyx_scanner::scan_no_index(root.path(), &cfg).unwrap();
        assert_eq!(
            findings.iter().any(|f| f.id == "rs.memory.raw_extent"),
            expected,
            "{entry} {dependencies}"
        );
    }
}

#[test]
fn rust_raw_pointer_requires_an_explicit_drop_of_its_box() {
    // These source fragments are only parsed. The application supplies the replacement value.
    let owner = "let mut slot = Box::new(7u32);";
    let borrow = "let raw = &mut *slot as *mut u32;";
    let access = "unsafe { std::ptr::write(raw, replacement()); }";
    let release = "std::mem::drop(slot);";
    let samples = [
        ("direct", format!("{owner}{borrow}{release}{access}"), true),
        (
            "unrelated_call",
            format!("{owner}{borrow}record(7u32); {release}{access}"),
            true,
        ),
        (
            "pointer_replacement_call",
            format!(
                "{owner}let mut raw = &mut *slot as *mut u32; redirect(&mut raw); {release}{access}"
            ),
            false,
        ),
        (
            "linted_item",
            format!("#[allow(dead_code)] struct Tag; {owner}{borrow}drop(slot); {access}"),
            true,
        ),
        (
            "returned_before_allocation",
            format!("return; {owner}{borrow}{release}{access}"),
            false,
        ),
        (
            "returned_from_argument",
            format!("{owner}{borrow}{release}unsafe {{ std::ptr::write(raw, {{return; 1}}); }}"),
            false,
        ),
        (
            "access_in_return",
            format!("{owner}{borrow}{release}return unsafe {{ std::ptr::read(raw); }};"),
            true,
        ),
        (
            "block_tail",
            format!("let raw = {{ {owner}{borrow}drop(slot); raw }}; {access}"),
            true,
        ),
        (
            "owner_and_pointer_alias",
            format!(
                "{owner}{borrow}let next = slot; let alias = raw; std::mem::drop(next); let raw = alias; {access}"
            ),
            true,
        ),
        ("live", format!("{owner}{borrow}{access}{release}"), false),
        (
            "other",
            format!("{owner}{borrow}let other = Box::new(4u32); drop(other); {access}"),
            false,
        ),
        (
            "shadowed_owner",
            format!("{owner}{borrow}{{ let slot = Box::new(4u32); drop(slot); }} {access}"),
            false,
        ),
        (
            "new_pointer",
            format!(
                "{owner}{borrow}{release}let mut live = Box::new(5u32); let raw = &mut *live as *mut u32; {access}"
            ),
            false,
        ),
        (
            "conditional",
            format!("{owner}{borrow}if enabled {{ drop(slot); }} {access}"),
            false,
        ),
        (
            "replaced",
            format!(
                "{owner}{borrow}let replacement = Box::new(3u32); let old = std::mem::replace(&mut slot, replacement); drop(slot); {access}"
            ),
            false,
        ),
        (
            "leak",
            format!("{owner}{borrow}std::mem::forget(slot); {access}"),
            false,
        ),
        (
            "into_raw",
            format!("{owner}let raw = Box::into_raw(slot); {access}"),
            false,
        ),
        (
            "owner_wrapper",
            format!(
                "{owner}{borrow}let wrapper = std::mem::ManuallyDrop::new(slot); drop(wrapper); {access}"
            ),
            false,
        ),
        (
            "local_drop",
            format!(
                "fn drop<T>(v: T) {{ std::mem::forget(v) }} {owner}{borrow}drop(slot); {access}"
            ),
            false,
        ),
        (
            "drop_binding",
            format!("let drop = std::mem::forget; {owner}{borrow}drop(slot); {access}"),
            false,
        ),
        (
            "fake_box",
            format!("use alternate::Box; {owner}{borrow}{release}{access}"),
            false,
        ),
        (
            "fake_write",
            format!("{owner}{borrow}{release}adapter::write(raw, replacement());"),
            false,
        ),
        (
            "attribute",
            format!("{owner}{borrow}#[cfg(any())] drop(slot); {access}"),
            false,
        ),
    ];
    let tmp = tempfile::tempdir().unwrap();
    for (label, snippet, _) in &samples {
        std::fs::write(
            tmp.path().join(format!("{label}.rs")),
            format!("fn inspect() {{ {snippet} }}"),
        )
        .unwrap();
    }
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    let findings = nyx_scanner::scan_no_index(tmp.path(), &cfg).unwrap();
    for (label, _, expected) in samples {
        assert_eq!(
            findings
                .iter()
                .any(|d| d.id == "rs.memory.dropped_box_borrow"
                    && Path::new(&d.path).file_stem().and_then(|s| s.to_str()) == Some(label)),
            expected && !cfg!(feature = "dynamic"),
            "{label}"
        );
    }
}

#[test]
fn rust_box_borrow_resolves_names_in_the_declaring_module() {
    let root = tempfile::tempdir().unwrap();
    let src = root.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = 'store'\nversion = '0.0.1'\nedition = '2021'\n",
    )
    .unwrap();
    std::fs::write(
        src.join("lib.rs"),
        "mod wrapper; mod retained; mod shadow; mod qualified;",
    )
    .unwrap();
    std::fs::write(
        src.join("wrapper.rs"),
        r#"
        pub struct Box<T: 'static>(&'static mut T);
        impl<T> Box<T> {
            pub fn new(v: T) -> Self { Self(std::boxed::Box::leak(std::boxed::Box::new(v))) }
        }
        impl<T> std::ops::Deref for Box<T> {
            type Target = T;
            fn deref(&self) -> &T { self.0 }
        }
        impl<T> std::ops::DerefMut for Box<T> {
            fn deref_mut(&mut self) -> &mut T { self.0 }
        }
        pub fn retain<T>(v: T) { std::mem::forget(v); }
    "#,
    )
    .unwrap();
    for (name, imports, owner, drop_fn) in [
        (
            "retained",
            "use crate::wrapper::retain as drop;",
            "Box",
            "drop",
        ),
        (
            "shadow",
            "use crate::wrapper::Box;",
            "Box",
            "std::mem::drop",
        ),
        ("qualified", "", "std::boxed::Box", "std::mem::drop"),
    ] {
        let source = format!(
            "{imports} fn inspect(replacement: u32) {{ let mut item = {owner}::new(0u32); let raw = &mut *item as *mut u32; {drop_fn}(item); unsafe {{ std::ptr::write(raw, replacement); }} }}"
        );
        std::fs::write(src.join(format!("{name}.rs")), source).unwrap();
    }
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    for (path, complete) in [(root.path(), true), (src.as_path(), false)] {
        let findings = nyx_scanner::scan_no_index(path, &cfg).unwrap();
        let names: Vec<_> = findings
            .iter()
            .filter(|d| d.id == "rs.memory.dropped_box_borrow")
            .map(|d| Path::new(&d.path).file_stem().unwrap().to_str().unwrap())
            .collect();
        if complete && !cfg!(feature = "dynamic") {
            assert_eq!(names, ["qualified"]);
        } else {
            assert!(names.is_empty(), "{names:?}");
        }
    }
}

#[test]
fn rust_box_borrow_checks_custom_crate_roots_and_included_files() {
    let root = tempfile::tempdir().unwrap();
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='storage'\nversion='0.0.1'\nedition='2015'\n[lib]\npath='engine.rs'\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("alternate.rs"),
        "extern crate std as actual; pub use self::actual::{boxed,ptr}; pub mod mem { pub fn drop<T>(value: T) { super::actual::mem::forget(value) } }",
    ).unwrap();
    std::fs::write(
        root.path().join("client.rs"),
        "use std::{boxed::Box, mem, ptr}; fn inspect(value: u32) { let mut item = Box::new(9u32); let raw = &mut *item as *mut u32; mem::drop(item); unsafe { ptr::write(raw, value); } }",
    ).unwrap();
    let file = root.path().join("engine.rs");
    for (entry, expected) in [
        ("mod client;", true),
        (
            "#![no_std]\n#[path=\"alternate.rs\"] mod std; mod client;",
            false,
        ),
        ("mod client { include!(\"client.rs\"); }", false),
    ] {
        std::fs::write(&file, entry).unwrap();
        let findings = nyx_scanner::scan_no_index(root.path(), &cfg).unwrap();
        assert_eq!(
            findings
                .iter()
                .any(|d| d.id == "rs.memory.dropped_box_borrow"),
            expected && !cfg!(feature = "dynamic"),
            "{entry}"
        );
    }
}

#[test]
fn rust_box_borrow_checks_each_access_to_the_released_allocation() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("app.rs"),
        "fn apply(value: u32) {
        let mut item = Box::new(3u32);
        let raw = &mut *item as *mut u32;
        std::mem::drop(item);
        unsafe { std::ptr::write(raw, value); }
        unsafe { std::ptr::write(raw, value); }
    }",
    )
    .unwrap();
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    let findings = nyx_scanner::scan_no_index(root.path(), &cfg).unwrap();
    let count = findings
        .iter()
        .filter(|d| d.id == "rs.memory.dropped_box_borrow")
        .count();
    assert_eq!(count, if cfg!(feature = "dynamic") { 0 } else { 2 });
}

#[test]
fn rust_box_borrow_tracks_redirected_modules_from_their_crate() {
    let root = tempfile::tempdir().unwrap();
    let package = root.path().join("store");
    let shared = root.path().join("shared");
    std::fs::create_dir_all(&package).unwrap();
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(
        package.join("Cargo.toml"),
        "[package]\nname='store'\nversion='0.0.1'\nedition='2015'\n[lib]\npath='lib.rs'\n",
    )
    .unwrap();
    std::fs::write(package.join("std.rs"), "extern crate std as actual; pub use self::actual::{boxed,ptr}; pub mod mem { pub use super::actual::mem::forget as drop; }").unwrap();
    std::fs::write(shared.join("bridge.rs"), "#[path=\"leaf.rs\"] mod leaf;").unwrap();
    let client = "use std::{boxed::Box,mem,ptr};
        fn inspect(value: u32) { let mut item = Box::new(9u32);
        let raw = &mut *item as *mut u32; mem::drop(item); unsafe { ptr::write(raw,value); } }";
    for name in ["leaf.rs", "neighbor.rs"] {
        std::fs::write(shared.join(name), client).unwrap();
    }
    let mut cfg = common::test_config(nyx_scanner::utils::config::AnalysisMode::Ast);
    cfg.scanner.verify = false;
    for (prefix, attribute, expected) in [
        (
            "",
            "#[path=\"../shared/bridge.rs\"]",
            vec!["leaf.rs", "neighbor.rs"],
        ),
        (
            "#![no_std]\nmod std;",
            "#[path=\"../shared/bridge.rs\"]",
            vec!["neighbor.rs"],
        ),
        (
            "#![no_std]\nmod std;",
            "#[cfg_attr(all(), path=\"../shared/bridge.rs\")]",
            vec!["neighbor.rs"],
        ),
    ] {
        std::fs::write(
            package.join("lib.rs"),
            format!("{prefix}\n{attribute} mod bridge;"),
        )
        .unwrap();
        let findings = nyx_scanner::scan_no_index(root.path(), &cfg).unwrap();
        let mut names: Vec<_> = findings
            .iter()
            .filter(|f| f.id == "rs.memory.dropped_box_borrow")
            .map(|f| Path::new(&f.path).file_name().unwrap().to_str().unwrap())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            if cfg!(feature = "dynamic") {
                vec![]
            } else {
                expected
            },
            "{prefix} {attribute}"
        );
    }
}
