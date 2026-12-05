use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, utils::config::Config};

fn assert_insecure_cookie_lines(code: &str) {
    let mut actual: Vec<_> = bench_run_ast_queries(
        code.as_bytes(),
        Path::new("src/handler.py"),
        &Config::default(),
    )
    .into_iter()
    .filter(|finding| finding.id == "py.config.insecure_cookie_secure")
    .map(|finding| finding.line)
    .collect();
    actual.sort_unstable();
    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("# insecure").then_some(index + 1))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn checks_secure_flag_on_proven_response_receivers() {
    assert_insecure_cookie_lines(
        r#"import flask as web
from werkzeug.wrappers import Response as Reply

app = web.Flask(__name__)

def handler(options):
    from flask import make_response as create
    response = "sample body"
    response = create(response)
    response.set_cookie('session', 'value', secure=False)  # insecure
    response.set_cookie('session', 'value', secure=True)
    alias = response
    secure = False
    alias.set_cookie(key='session', value='value', secure=secure)  # insecure
    alias.set_cookie('session', 'value', None, None, '/', None, False)  # insecure
    alias.set_cookie('session', 'value', None, None, '/', None, True)
    alias.set_cookie('session', 'value', httponly=True)  # insecure
    alias.set_cookie('session', 'value', **options)
    alias.set_cookie('session', 'value', secure=options['secure'])
    web.make_response('preview').set_cookie('session', 'value', secure=False)  # insecure
    app.make_response('preview').set_cookie('session', 'value', secure=False)  # insecure
    Reply().set_cookie('session', 'value', secure=False)  # insecure

def typed(response: Reply):
    response.set_cookie('session', 'value', secure=False)  # insecure
"#,
    );
}

#[test]
fn ignores_unrelated_factories_and_ambiguous_receivers() {
    assert_insecure_cookie_lines(
        r#"import flask as web
from flask import make_response

def unrelated(make_response, web, obj):
    make_response('preview').set_cookie('name', secure=False)
    web.Response().set_cookie('name', secure=False)
    obj.set_cookie('name', secure=False)

def reassigned(flag):
    response = make_response('preview')
    if flag:
        response = Other()
    response.set_cookie('name', secure=False)

def branch_local(flag):
    if flag:
        response = web.Response()
        response.set_cookie('name', secure=False)  # insecure
    else:
        other = Other()
        other.set_cookie('name', secure=False)

def multiple_iterations(items):
    response = make_response('preview')
    for item in items:
        response.set_cookie('name', secure=False)
        response = item

def different_factory():
    from .helpers import make_response
    make_response('preview').set_cookie('name', secure=False)

def pattern_capture(data):
    match data:
        case {"factory": make_response}:
            make_response('preview').set_cookie('name', secure=False)
"#,
    );
    assert_insecure_cookie_lines(
        r#"from flask import make_response
from unknown import *
make_response('preview').set_cookie('name', secure=False)
from flask import make_response
make_response('preview').set_cookie('name', secure=False)  # insecure
"#,
    );
}
