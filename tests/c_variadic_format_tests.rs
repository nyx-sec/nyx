use nyx_scanner::{labels::Cap, scan_no_index, utils::Config};
use std::{collections::BTreeSet, fs};

#[test]
fn only_the_format_parameter_reaches_va_list_format_sinks() {
    let source = r#"#include <stdarg.h>
#include <stdio.h>
#include <syslog.h>
void render(FILE *stream, va_list args) {
    char text[128];
    char output[128];
    if (!fgets(text, sizeof(text), stream)) return;
    vprintf(text, args); // format
    vprintf("status", args);
    vfprintf(stream, text, args); // format
    vfprintf(stream, "status", args);
    vsnprintf(output, sizeof(output), text, args); // format
    vsnprintf(output, sizeof(output), "%s", args);
    syslog(LOG_NOTICE, text); // format
    syslog(LOG_NOTICE, "%s", text);
}
"#;
    check_format_lines("render.c", source);
}

fn check_format_lines(name: &str, source: &str) {
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join(name), source).unwrap();
    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// format"))
        .map(|(index, _)| index + 1)
        .collect();
    let found: BTreeSet<_> = scan_no_index(project.path(), &Config::default())
        .unwrap()
        .into_iter()
        .filter(|finding| {
            finding
                .evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::FMT_STRING.bits() != 0)
        })
        .map(|finding| finding.line)
        .collect();
    assert_eq!(found, expected, "{source}");
}

#[test]
fn wide_builder_carries_the_format_for_both_layouts() {
    for (call, from_format) in [
        ("vswprintf(output, text, args);", true),
        ("vswprintf(output, 128, text, args);", true),
        (
            r#"vswprintf(output, wcstoul(text, 0, 10), L"status", args);"#,
            false,
        ),
    ] {
        let marker = if from_format { " // format" } else { "" };
        let source = format!(
            r#"
#include <wchar.h>
#include <stdarg.h>
#include <stdio.h>
void render(FILE *stream, va_list args) {{
    wchar_t text[128];
    wchar_t output[128];
    if (!fgetws(text, 128, stream)) return;
    {call}{marker}
    vwprintf(output, args);{marker}
}}
"#
        );
        check_format_lines("render.c", &source);
    }
}

#[test]
fn only_library_buffer_builders_feed_the_destination() {
    for (declaration, call, library) in [
        ("", "::std::vsnprintf(output, 128, text, args);", true),
        (
            "namespace audit { void vsnprintf(char*, size_t, const char*, va_list); }",
            "audit::vsnprintf(output, 128, text, args);",
            false,
        ),
        (
            "struct Audit { void vsnprintf(char*, size_t, const char*, va_list); };",
            "Audit receiver; receiver.vsnprintf(output, 128, text, args);",
            false,
        ),
        (
            "int vsnprintf(char*, size_t, const char*, va_list, int);",
            "vsnprintf(output, 128, text, args, 1);",
            false,
        ),
        (
            "using Writer = void (*)(char*, size_t, const char*, va_list); extern Writer writer;",
            "Writer vsnprintf = writer; vsnprintf(output, 128, text, args);",
            false,
        ),
    ] {
        let marker = if library { " // format" } else { "" };
        let source = format!(
            r#"
#include <cstdio>
#include <cstdarg>
{declaration}
void render(FILE *stream, va_list args) {{
    char text[128];
    char output[128];
    if (!fgets(text, 128, stream)) return;
    {call}{marker}
    vprintf(output, args);{marker}
}}
"#
        );
        check_format_lines("render.cpp", &source);
    }
}

#[test]
fn local_declarations_shadow_unqualified_format_calls() {
    check_format_lines(
        "render.cpp",
        r#"
#include <cstdio>
#include <cstdarg>
namespace audit {
void vprintf(const char*, va_list) {}
void show(FILE *stream, va_list args) {
    char text[128];
    if (!fgets(text, 128, stream)) return;
    vprintf(text, args);
    std::vprintf(text, args); // format
}
}
void imported(FILE *stream, va_list args) {
    using audit::vprintf;
    char text[128];
    if (!fgets(text, 128, stream)) return;
    vprintf(text, args);
    std::vprintf(text, args); // format
}
void dispatch(FILE *stream, va_list args, void (*vprintf)(const char*, va_list)) {
    char text[128];
    if (!fgets(text, 128, stream)) return;
    vprintf(text, args);
    ::vprintf(text, args); // format
}
"#,
    );
}

#[test]
fn va_list_output_requires_written_data() {
    check_format_lines(
        "render.c",
        r#"
#include <stdio.h>
#include <stdarg.h>
va_list *lookup_args(const char *);
void measure(FILE *stream, va_list args) {
    char text[64];
    char output[64] = "fixed";
    if (!fgets(text, 64, stream)) return;
    vsnprintf(output, 0, text, args); // format
    vprintf(output, args);
    vsnprintf(output, 1, text, args); // format
    vprintf(output, args);
}
void render(FILE *stream, va_list args) {
    char text[64];
    char fixed[64];
    char variable[64];
    if (!fgets(text, 64, stream)) return;
    va_list *chosen = lookup_args(text);
    vsnprintf(fixed, 64, "100%% ready", *chosen);
    vprintf(fixed, args);
    vsnprintf(variable, 64, "%s", *chosen);
    vprintf(variable, args); // format
}
"#,
    );
}

#[test]
fn format_calls_inside_an_error_handler_are_not_fallthrough() {
    let code = r#"#include <stdarg.h>
#include <stdio.h>
void report(const char *err, va_list ap) {
    if (err && *err) { vfprintf(stderr, err, ap); }
    va_end(ap);
}
void format_after(int err, const char *text, va_list ap) {
    if (err) { fputc('?', stderr); } // fallthrough
    vfprintf(stderr, text, ap);
}
void compound_after(int err, const char *text, va_list ap) {
    if (err && text) { fputc('?', stderr); } // fallthrough
    vfprintf(stderr, text, ap);
}

void success_body_only(int err, int flag, const char *text, va_list ap) {
    if (err && flag) { fputc('?', stderr); }
    else { vfprintf(stderr, text, ap); }
}

void only_error_continues(int err, const char *text, va_list ap) {
    if (err) { fputc('?', stderr); } // fallthrough
    else { return; }
    vfprintf(stderr, text, ap);
    return;
}

void empty_error_arm(int err, int flag, const char *text, va_list ap) {
    if (err && flag) {} // fallthrough
    else { return; }
    vfprintf(stderr, text, ap);
}

void nested_error(int err, int error, const char *text, va_list ap) {
    if (err) {
        if (error) { fputc('?', stderr); } // fallthrough
        vfprintf(stderr, text, ap);
    }
}
"#;
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("report.c"), code).unwrap();
    let lines: BTreeSet<_> = scan_no_index(directory.path(), &Config::default())
        .unwrap()
        .into_iter()
        .filter(|d| d.id == "cfg-error-fallthrough")
        .map(|d| d.line)
        .collect();
    let expected = code
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("// fallthrough"))
        .map(|(i, _)| i + 1)
        .collect::<BTreeSet<_>>();
    assert_eq!(lines, expected);
}
