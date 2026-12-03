use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};

#[test]
fn django_response_writes_check_the_html_payload() {
    assert_html_findings(
        r#"
from django import http
from html import escape

Response = http.HttpResponse

def partitioned(request):
    value, _, _rest = str(request.COOKIES.get('name', '')).partition(':')
    response = Response(content_type='text/html')
    writer = response
    writer.write('<p>' + str(value) + '</p>')  # xss
    return response

def keyword_content(request):
    response = Response()
    response.write(content=request.GET.get('name', ''))  # xss
    return response

def inline(request):
    response = Response()
    response.write(request.COOKIES.get('name', ''))  # xss
    return response

def escaped(request):
    value = escape(request.GET.get('name', ''))
    response = Response()
    response.write('<p>' + str(value) + '</p>')
    return response

def plain_text(request):
    value = request.GET.get('name', '')
    response = Response('', 'text/plain; charset=utf-8')
    response.write(value)
    return response

def header_override(request):
    response = Response(content_type='text/plain')
    response['Content-Type'] = 'text/html'
    response.write(request.GET.get('name', ''))  # xss
    return response

def late_header_override(request):
    response = Response(content_type='text/plain')
    response.write(request.GET.get('name', ''))  # xss
    response.headers['content-type'] = 'text/html'
    return response

def other_writer(request, stream):
    stream.write(request.GET.get('name', ''))

def rebound_writer(request, stream):
    response = Response()
    response = stream
    response.write(request.GET.get('name', ''))

def shadowed_constructor(request, Response):
    response = Response()
    response.write(request.GET.get('name', ''))
"#,
    );
}

#[test]
fn django_response_writes_honor_finite_tokens_on_the_checked_value() {
    assert_html_findings(
        r#"
from django.http import HttpResponse
from re import fullmatch as matches

def partitioned(request):
    value, _, _rest = str(request.GET.get('sort', '')).partition(':')
    if not matches('^(name|size)$', str(value)):
        return HttpResponse(status=400)
    alias = value
    response = HttpResponse()
    response.write('<p>' + str(alias) + '</p>')
    return response

def stripped(request):
    raw = request.META.get('HTTP_SORT', '')
    normalize = lambda text: text.strip()
    value = normalize(raw)
    if not matches('name|size', str(value)):
        return HttpResponse(status=400)
    response = HttpResponse()
    response.write('<p>' + str(value) + '</p>')
    return response

def rebound(request):
    value = request.GET.get('sort', '')
    if not matches('name|size', str(value)):
        return HttpResponse(status=400)
    value = request.GET.get('other', '')
    response = HttpResponse()
    response.write('<p>' + str(value) + '</p>')  # xss
    return response

def broad_pattern(request):
    value = request.GET.get('sort', '')
    if not matches('name|.*', str(value)):
        return HttpResponse(status=400)
    response = HttpResponse()
    response.write('<p>' + str(value) + '</p>')  # xss
    return response

def different_value(request):
    value = request.GET.get('sort', '')
    other = request.GET.get('other', '')
    if not matches('name|size', str(value)):
        return HttpResponse(status=400)
    response = HttpResponse()
    response.write('<p>' + str(other) + '</p>')  # xss
    return response

def dynamic_markup(request):
    value = request.GET.get('kind', '')
    if not matches('name|size', str(value)):
        return HttpResponse(status=400)
    response = HttpResponse()
    response.write('<' + str(value) + '>')  # xss
    return response
"#,
    );
}

fn assert_html_findings(source: &str) {
    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join("views.py"), source).unwrap();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    let diagnostics = nyx_scanner::scan_no_index(workspace.path(), &config).unwrap();
    let mut actual: Vec<_> = diagnostics
        .iter()
        .filter(|diag| {
            diag.evidence
                .as_ref()
                .is_some_and(|ev| ev.sink_caps & Cap::HTML_ESCAPE.bits() != 0)
        })
        .map(|diag| diag.line)
        .collect();
    actual.sort_unstable();
    actual.dedup();
    let expected: Vec<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# xss").then_some(i + 1))
        .collect();
    assert_eq!(actual, expected, "{diagnostics:#?}");
}
