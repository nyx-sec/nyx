use nyx_scanner::{labels::Cap, scan_no_index, utils::Config};
use std::fs;

#[test]
fn c_variadic_calls_bind_only_fixed_arguments() {
    for (ext, split) in [("c", false), ("c", true), ("cpp", false), ("cpp", true)] {
        for (args, expected) in [
            ("record, 7", true),
            ("record", true),
            ("\"status\", record", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let caller = format!(
                r#"#include <stdio.h>
void report(const char *, ...);
void submit(FILE *src) {{
    char record[40];
    fgets(record, sizeof record, src);
    report({args});
}}
"#
            );
            let wrapper = r#"#include <stdio.h>
void report(const char *path, ...) {
    FILE *f = fopen(path, "r");
    if (f) fclose(f);
}
"#;
            let path = dir.path().join(format!("submit.{ext}"));
            if split {
                fs::write(path, caller).unwrap();
                fs::write(dir.path().join(format!("report.{ext}")), wrapper).unwrap();
            } else {
                fs::write(path, caller + wrapper).unwrap();
            }
            let mut cfg = Config::default();
            cfg.scanner.verify = false;
            let findings = scan_no_index(dir.path(), &cfg).unwrap();
            let path_flow = findings.iter().any(|f| {
                f.id.starts_with("taint-")
                    && f.evidence
                        .as_ref()
                        .is_some_and(|e| e.sink_caps & Cap::FILE_IO.bits() != 0)
            });
            assert_eq!(path_flow, expected, "{ext} split={split} args={args}");
        }
    }
}

#[test]
fn c_variadic_preprocessor_definitions_keep_both_possible_bodies() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("reader.c"),
        r#"#include <stdio.h>
#ifdef EXTENDED
static void inspect(char *path, ...) {
    FILE *stream = fopen(path, "r");
    if (stream) fclose(stream);
}
#else
static void inspect(char *path) { (void)path; }
#endif
void read_record(FILE *input) {
    char line[64];
    if (fgets(line, sizeof line, input))
        inspect(line);
}
"#,
    )
    .unwrap();
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &cfg).unwrap();
    assert!(findings.iter().any(|f| {
        f.id.starts_with("taint-")
            && f.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & Cap::FILE_IO.bits() != 0)
    }));
}

#[test]
fn c_variadic_indexed_graph_survives_a_cache_upgrade_and_reopen() {
    use nyx_scanner::{
        callgraph::build_call_graph, commands::index::build_index,
        commands::scan::scan_with_index_parallel, database::index::Indexer,
        summary::merge_summaries, symbol::Lang,
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("sources");
    fs::create_dir(&root).unwrap();
    for (file, code) in [
        (
            "reader.c",
            "int record(int, const char *, ...);\nint read_c(void) { return record(2, \"line\", 4, 5); }",
        ),
        (
            "record.c",
            "int record(int, const char *text, ...) { return text[0]; }",
        ),
        (
            "reader.cpp",
            "int record(double);\nint record(int, const char *, ...);\nint read_fixed() { return record(0.5); }\nint read_cpp() { return record(3, \"entry\", 7); }\nint defaulted(const char *, int = 0, ...);\nint read_default() { return defaulted(\"entry\"); }",
        ),
        (
            "record.cpp",
            "int defaulted(const char *text, int level = 0, ...) { return text[level]; }\nint record(double sample) { return (int)sample; }\nint record(int, const char *text, ...) { return text[0]; }",
        ),
        (
            "overloads.cpp",
            r#"int choose(int first, int second) { return first + second; }
int choose(const char *text, ...) { return text[0]; }
int read_overload() { return choose("entry", 1); }"#,
        ),
    ] {
        fs::write(root.join(file), code).unwrap();
    }
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    let database = dir.path().join("graph.sqlite");
    build_index("readers", &root, &database, &cfg, false).unwrap();
    // Start the next scan with the preceding cache layout and unchanged sources.
    {
        let conn = rusqlite::Connection::open(&database).unwrap();
        for table in [
            "function_summaries",
            "ssa_function_summaries",
            "ssa_function_bodies",
            "auth_check_summaries",
        ] {
            conn.execute_batch(&format!(
                "ALTER TABLE {table} RENAME COLUMN variadic_min_arity TO old_signature"
            ))
            .unwrap();
        }
        conn.execute("UPDATE nyx_metadata SET value = CAST(value AS INTEGER) - 1 WHERE key = 'schema_version'", []).unwrap();
    }
    for _ in 0..2 {
        let pool = Indexer::init(&database).unwrap();
        scan_with_index_parallel("readers", pool.clone(), &cfg, false, &root).unwrap();
        let idx = Indexer::from_pool("readers", &pool).unwrap();
        let summaries = merge_summaries(idx.load_all_summaries().unwrap(), root.to_str());
        let call_graph = build_call_graph(&summaries, &[]);
        let choice = call_graph
            .unresolved_ambiguous
            .iter()
            .find(|call| call.caller.name == "read_overload" && call.callee_name == "choose")
            .expect("arity alone cannot select this overload");
        assert_eq!(choice.candidates.len(), 2);
        let graph = call_graph.graph;
        for (caller, target, lang, arity, minimum) in [
            ("read_c", "record", Lang::C, 2, Some(2)),
            ("read_cpp", "record", Lang::Cpp, 2, Some(2)),
            ("read_fixed", "record", Lang::Cpp, 1, None),
            ("read_default", "defaulted", Lang::Cpp, 2, Some(1)),
        ] {
            let from = graph
                .node_indices()
                .find(|n| graph[*n].name == caller)
                .unwrap();
            let targets: Vec<_> = graph.neighbors(from).map(|n| &graph[n]).collect();
            assert_eq!(targets.len(), 1, "{caller} -> {targets:?}");
            let key = targets[0];
            assert_eq!(
                (
                    key.name.as_str(),
                    key.lang,
                    key.arity,
                    key.variadic_min_arity
                ),
                (target, lang, Some(arity), minimum)
            );
        }
    }
}

#[test]
fn c_variadic_header_defaults_are_visible_only_to_including_callers() {
    use nyx_scanner::{commands::scan::scan_with_index_parallel, database::index::Indexer};
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("src");
    fs::create_dir(&source).unwrap();
    let header = source.join("labels.hpp");
    let write_header = |default: &str| {
        fs::write(
            &header,
            format!("void archive(const char *, unsigned mode{default}, ...);\n"),
        )
        .unwrap();
    };
    write_header(" = 0");
    fs::write(
        source.join("writer.cpp"),
        r#"#include "labels.hpp"
#include <stdio.h>
void archive(const char *path, unsigned mode, ...) {
    FILE *log = fopen(path, "r");
    if (log) fclose(log);
}
"#,
    )
    .unwrap();
    let call = r#"#include <stdio.h>
static void collect(FILE *src) {
    char name[60];
    fgets(name, sizeof name, src);
    archive(name);
}
"#;
    fs::write(
        source.join("visible.cpp"),
        format!("#include \"labels.hpp\"\n{call}"),
    )
    .unwrap();
    fs::write(
        source.join("required.cpp"),
        format!("void archive(const char *, unsigned, ...);\n{call}"),
    )
    .unwrap();
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    let db = dir.path().join("headers.sqlite");
    for (default, expected) in [(" = 0", true), ("", false), (" = 0", true)] {
        write_header(default);
        let pool = Indexer::init(&db).unwrap();
        let indexed = scan_with_index_parallel("headers", pool, &cfg, false, &source).unwrap();
        let direct = scan_no_index(&source, &cfg).unwrap();
        for findings in [indexed, direct] {
            let path_flow = |file: &str| {
                findings.iter().any(|f| {
                    f.id.starts_with("taint-")
                        && f.evidence.as_ref().is_some_and(|e| {
                            e.sink_caps & Cap::FILE_IO.bits() != 0
                                && e.source
                                    .as_ref()
                                    .is_some_and(|src| src.path.ends_with(file))
                        })
                })
            };
            assert_eq!(path_flow("visible.cpp"), expected);
            assert!(!path_flow("required.cpp"));
        }
    }
}

#[test]
fn c_variadic_output_and_format_operands_remain_distinct() {
    use nyx_scanner::{commands::index::build_index, database::index::Indexer};
    let data = tempfile::tempdir().unwrap();
    let root = data.path().join("sources");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("report.c"),
        r#"#include <stdarg.h>
#include <stdio.h>
#include <string.h>
void bounded(char *out, size_t total, const char *fmt, va_list rest) {
    vsnprintf(out, total, fmt, rest);
}
const char *diagnostic(const char *selector) {
#ifdef VERBOSE
    switch (*selector) { case 0: return "empty"; default: break; }
    return "other";
#else
    if (*selector) return "some"; else return "none";
#endif
}
const char *forward(const char *data) { return data; }
void report(FILE *in) {
    char title[48];
    char out[64] = "";
    fgets(title, sizeof title, in);
    printf("%s", diagnostic(title));
    printf("%s", forward(title));
    size_t end = 15;
    if (title[end] != '\0') strncat(out, title, end);
    else strcat(out, title);
    printf("%s", out);
    if (title[end] != '\0') strncat(out, title, end);
    else { title[end] = 'x'; strcat(out, title); }
}
"#,
    )
    .unwrap();
    let db = data.path().join("slots.sqlite");
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    build_index("slots", &root, &db, &cfg, false).unwrap();
    let pool = Indexer::init(&db).unwrap();
    let idx = Indexer::from_pool("slots", &pool).unwrap();
    let summaries = idx.load_all_summaries().unwrap();
    assert_eq!(
        summaries
            .iter()
            .find(|s| s.name == "bounded")
            .unwrap()
            .tainted_sink_params,
        vec![2]
    );
    let source = fs::read_to_string(root.join("report.c")).unwrap();
    let findings = scan_no_index(&root, &cfg).unwrap();
    let output = |stmt: &str| {
        let line = source.lines().position(|s| s.trim() == stmt).unwrap() + 1;
        findings.iter().any(|f| {
            f.line == line
                && f.id.starts_with("taint-")
                && f.evidence
                    .as_ref()
                    .is_some_and(|e| e.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
    };
    assert!(!output("printf(\"%s\", diagnostic(title));"));
    assert!(output("printf(\"%s\", forward(title));"));
    assert!(!output("else strcat(out, title);"));
    assert!(output("printf(\"%s\", out);"));
    assert!(output("else { title[end] = 'x'; strcat(out, title); }"));
}
