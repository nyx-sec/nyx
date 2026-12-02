use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};

fn assert_html_findings(source: &str, mode: AnalysisMode) {
    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join("app.py"), source).unwrap();
    let mut config = Config::default();
    config.scanner.mode = mode;
    let diagnostics = nyx_scanner::scan_no_index(workspace.path(), &config).unwrap();
    let mut actual: Vec<_> = diagnostics
        .iter()
        .filter(|diag| {
            diag.id.starts_with("py.xss.")
                || diag
                    .evidence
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

#[test]
fn flask_routes_model_only_the_html_response_payload() {
    let source = r#"
import flask as web
from fastapi import APIRouter
from flask import Blueprint, jsonify as json_response, request
from markupsafe import escape as esc

app = web.Flask(__name__)
bp = Blueprint("public", __name__)

@app.route('/text')
def text():
    name = request.args.get('name', '')
    return f'Hello {name}'  # xss

@bp.get('/inline')
def inline():
    return f'<p>{request.args["name"]}</p>'  # xss

@app.post('/accumulate')
def accumulated():
    body = 'Welcome '
    name = request.form.get('name', '')
    body += '{}!'.format(name)
    return body  # xss

@app.route('/tuple')
def tuple_response():
    return (request.args.get('name'), 200, {'Content-Type': 'text/html'})  # xss

def register(app):
    @app.route('/registered')
    def registered():
        return 'Hello ' + request.args.get('name')  # xss

def register_typed(app: web.Flask):
    @app.get('/query')
    def query():
        return request.query_string.decode('utf-8')  # xss

def register_other(router: APIRouter):
    @router.route('/different-framework')
    def other():
        return f'{request.args.get("name")}'

@unknown_router.route('/unknown')
def unknown():
    return f'{request.args.get("name")}'

@app.route('/mixed')
def mixed():
    name = request.args.get('name')
    return f'{esc(name)} {name}'  # xss

@app.route('/escaped')
def escaped():
    name = esc(request.args.get('name'))
    return '<p>' + name + '</p>'

@app.route('/escaped-inline')
def escaped_inline():
    return f'<p>{esc(request.args.get("name"))}</p>'

@app.route('/json-literal')
def json_literal():
    return {'name': request.args.get('name')}, 200

@app.route('/json-local')
def json_local():
    body = {}
    body['name'] = request.args.get('name')
    return body

@app.route('/json-wrapper')
def json_wrapper():
    return json_response(name=request.args.get('name'))

@app.route('/explicit-type')
def explicit_type():
    return request.args.get('name'), 200, {'CONTENT-TYPE': 'text/plain; charset=utf-8'}

@app.route('/response-object')
def response_object():
    body = web.Response(request.args.get('name'), mimetype='text/plain')
    return body

@app.route('/dynamic-media')
def dynamic_media():
    name = request.args.get('name')
    media = request.args.get('media')
    body = web.Response(name, content_type=media, mimetype='text/plain')
    return body  # xss

@app.route('/headers-only')
def headers_only():
    name = request.args.get('name')
    return 'ok', 200, {'X-Display-Name': name}

def unrelated_helper():
    name = request.args.get('name')
    return f'<p>{name}</p>'
"#;
    assert_html_findings(source, AnalysisMode::Full);
}

#[test]
fn make_response_fallback_checks_the_whole_body() {
    let source = r#"
from flask import Flask, make_response, request
from html import escape as escape_html

app = Flask(__name__)

@app.route('/safe')
def safe():
    value = escape_html(request.args.get('name'))
    return make_response(f'<p>{value}</p>')

@app.route('/safe-inline')
def safe_inline():
    return make_response(f'<p>{escape_html(request.args.get("name"))}</p>')

@app.route('/unsafe')
def unsafe():
    value = request.args.get('name')
    return make_response(f'<p>{escape_html(value)} {value}</p>')  # xss

@app.route('/possible-reassignment')
def possible_reassignment():
    value = escape_html(request.args.get('name'))
    if request.args.get('other'):
        value = request.args.get('other')
    return make_response(f'<p>{value}</p>')  # xss

@app.route('/different-escape')
def different_escape():
    def escape_html(value):
        return value
    value = request.args.get('name')
    return make_response(f'<p>{escape_html(value)}</p>')  # xss

@app.route('/plain')
def plain():
    value = request.args.get('name')
    return make_response(f'Hello {value}', 200, {'Content-Type': 'text/plain'})

@app.route('/only-status')
def only_status():
    return make_response('hello', 100 + int(request.args.get('status')))
"#;
    assert_html_findings(source, AnalysisMode::Ast);
    assert_html_findings(source, AnalysisMode::Full);
}

#[test]
fn make_response_tuple_keeps_header_taint_out_of_the_html_body() {
    let source = r#"
from flask import Flask, make_response, request
from flask.helpers import make_response as response_from

app = Flask(__name__)

@app.route('/header')
def header():
    body = ''
    value = request.args.get('value')
    body += 'fixed body'
    body = make_response((body, {'X-Display-Name': value}))
    return body

@app.route('/body')
def reflected_body():
    value = request.args.get('value')
    body = value
    return response_from((body, 200, {'X-Display-Name': 'fixed'}))  # xss

@app.route('/header-used-as-html')
def reflected_header():
    value = request.args.get('value')
    response = make_response(('fixed body', {'X-Display-Name': value}))
    text = response.headers['X-Display-Name']
    return text  # xss

@app.route('/other-helper')
def custom_response():
    def make_response(parts):
        return parts[1]['X-Display-Name']
    body = ''
    value = request.args.get('value')
    body += 'fixed body'
    return make_response((body, {'X-Display-Name': value}))  # xss
"#;
    assert_html_findings(source, AnalysisMode::Full);
}

#[test]
fn make_response_accepts_positional_and_tuple_status_and_header_forms() {
    let source = r#"
from flask import Flask, make_response, request
from flask.helpers import make_response as response_from

app = Flask(__name__)

@app.route('/positional-headers')
def positional_headers():
    value = request.args.get('value')
    body = ''
    body += 'fixed'
    response = make_response(body, [('X-Display-Name', value)])
    return response

@app.route('/positional-body')
def positional_body():
    value = request.args.get('value')
    return response_from(value, '200 OK', [('X-Display-Name', 'fixed')])  # xss

@app.route('/tuple-headers')
def tuple_headers():
    value = request.args.get('value')
    return make_response(('fixed body', '200 OK', [('X-Display-Name', value)]))

@app.route('/status-only')
def status_only():
    value = request.args.get('value')
    return response_from((value, '200 OK'))  # xss

@app.route('/plain')
def plain():
    value = request.args.get('value')
    response = response_from((value, 200, [('Content-Type', 'text/plain')]))
    return response
"#;
    assert_html_findings(source, AnalysisMode::Full);
}

#[test]
fn flask_resolves_only_proven_local_collection_elements() {
    let source = r#"
from flask import Flask, request

app = Flask(__name__)

@app.route('/constant-cell')
def constant_cell():
    entries = {}
    entries['safe'] = 'fixed'
    entries['other'] = request.args.get('query')
    value = entries['other']
    value = entries['safe']
    return f'<p>{value}</p>'

@app.route('/tainted-cell')
def tainted_cell():
    entries = {}
    entries['safe'] = 'fixed'
    entries['other'] = request.args.get('query')
    safe_value = entries['safe']
    value = entries['other']
    return f'<p>{safe_value} {value}</p>'  # xss

@app.route('/shifted-list')
def shifted_list():
    value = 'no query'
    query = request.args.get('query')
    if query:
        entries = []
        entries.append('discard')
        entries.append(query)
        entries.append('fixed')
        entries.pop(0)
        value = entries[1]
    return f'<p>{value}</p>'

@app.route('/shifted-taint')
def shifted_taint():
    entries = ['discard', request.args.get('query'), 'fixed']
    entries.pop(0)
    value = entries[0]
    return f'<p>{value}</p>'  # xss

@app.route('/aliased-cell')
def aliased_cell():
    entries = {'slot': 'fixed', 'other': request.args.get('unrelated')}
    alias = entries
    alias['slot'] = request.args.get('query')
    value = entries['slot']
    return f'<p>{value}</p>'  # xss

@app.route('/dynamic-key')
def dynamic_key():
    entries = {'slot': 'fixed'}
    entries[request.args.get('key')] = request.args.get('query')
    value = entries['slot']
    return f'<p>{value}</p>'  # xss
"#;
    assert_html_findings(source, AnalysisMode::Full);
}
