use nyx_scanner::{labels::Cap, scan_no_index, utils::Config};
use std::{collections::BTreeSet, fs};

#[test]
fn only_the_format_parameter_reaches_va_list_format_sinks() {
    let project = tempfile::tempdir().unwrap();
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
    fs::write(project.path().join("render.c"), source).unwrap();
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
    assert_eq!(found, expected);
}
