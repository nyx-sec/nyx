use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};

#[test]
fn returned_function_uses_captures_from_its_own_factory_call() {
    let source = r#"
from django.http import HttpResponse
from django.utils.safestring import mark_safe
from html import escape

def make_reader(raw):
    def read():
        return raw.strip()
    return read

def make_escaped_reader(raw):
    def read():
        return escape(raw)
    return read

def make_reader_ignoring_capture(raw, value):
    def read():
        unused = raw
        return value
    return read

def make_reader_after_reassignment(raw):
    def read():
        return raw.strip()
    raw = 'fixed'
    return read

def captured_input(request):
    raw = request.META.get('HTTP_X_FORWARDED_FOR', '')
    reader = make_reader(raw)
    alias = reader
    raw = 'fixed'
    data = alias()
    return HttpResponse(mark_safe('<div>' + str(data) + '</div>'))  # xss

def independent_calls(request):
    raw = request.META.get('HTTP_X_FORWARDED_FOR', '')
    safe_reader = make_reader('fixed')
    unsafe_reader = make_reader(raw)
    safe_data = safe_reader()
    unsafe_data = unsafe_reader()
    HttpResponse(mark_safe(safe_data))
    return HttpResponse(mark_safe(unsafe_data))  # xss

def ignored_capture(request):
    raw = request.META.get('HTTP_X_FORWARDED_FOR', '')
    reader = make_reader_ignoring_capture(raw, 'fixed')
    data = reader()
    return HttpResponse(mark_safe(data))

def reassigned_capture(request):
    raw = request.META.get('HTTP_X_FORWARDED_FOR', '')
    reader = make_reader_after_reassignment(raw)
    data = reader()
    return HttpResponse(mark_safe(data))

def replaced_reader(request):
    raw = request.META.get('HTTP_X_FORWARDED_FOR', '')
    reader = make_reader(raw)
    reader = lambda: 'fixed'
    data = reader()
    return HttpResponse(mark_safe(data))

def sanitized_capture(request):
    raw = request.META.get('HTTP_X_FORWARDED_FOR', '')
    reader = make_escaped_reader(raw)
    data = reader()
    return HttpResponse(data)

def inline_invocation(request):
    raw = request.META.get('HTTP_X_FORWARDED_FOR', '')
    safe_reader = make_escaped_reader(raw)
    unsafe_reader = make_reader(raw)
    HttpResponse(safe_reader())
    return HttpResponse(unsafe_reader())  # xss
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("views.py"), source).unwrap();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
    let mut lines: Vec<_> = findings
        .iter()
        .filter(|finding| {
            finding
                .evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .map(|finding| finding.line)
        .collect();
    lines.sort_unstable();
    lines.dedup();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# xss").then_some(i + 1))
        .collect();
    assert_eq!(lines, expected, "{findings:#?}");
}
