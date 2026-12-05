use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, labels::Cap, scan_no_index, utils::config::Config};

fn marked_lines(source: &str, marker: &str) -> Vec<usize> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with(marker).then_some(index + 1))
        .collect()
}

fn assert_ast_lines(source: &str) {
    let mut lines: Vec<_> = bench_run_ast_queries(
        source.as_bytes(),
        Path::new("src/handler.py"),
        &Config::default(),
    )
    .into_iter()
    .filter(|diag| matches!(diag.id.as_str(), "py.code_exec.eval" | "py.code_exec.exec"))
    .map(|diag| diag.line)
    .collect();
    lines.sort_unstable();
    assert_eq!(lines, marked_lines(source, "# finding"));
}

#[test]
fn eval_and_exec_use_proven_local_values_and_branches() {
    assert_ast_lines(
        r#"FIXED = '1 + 2'

def constants(value):
    fixed = '1 + '
    digit = 2
    code = fixed + f'{digit}'
    eval(code)
    exec(FIXED)
    limit = 106
    selected = '1 + 2' if 7 * 18 + limit > 200 else value
    exec(selected)
    flipped = value if 7 * 18 + limit > 200 else '1 + 2'
    eval(flipped)  # finding
    eval(code, globals=None, locals=None)
    exec(code, globals=value)  # finding
    check = '1 + 2' if 3 / 2 == 1 else value
    eval(check)  # finding
    eval(f'{digit:{value}}')  # finding

def shadows_module_constant(FIXED):
    eval(FIXED)  # finding

def uncertain_rebinding(flag, value):
    expression = '1 + 2'
    if flag:
        expression = value
    exec(expression)  # finding

def loop_rebinding(values):
    source = '1 + 2'
    for value in values:
        eval(source)  # finding
        source = value

def local_collection(value, key):
    options = {'fixed': '1 + 2', 'user': value}
    source = options['fixed']
    exec(source)
    eval(options['user'])  # finding
    eval(options[key])  # finding

def tuple_key_write(value):
    options = {'selected': value}
    options['selected',] = '1 + 2'
    code = options['selected']
    exec(code)  # finding

def rebind_in_comprehension(values):
    code = '1 + 2'
    [(code := value) for value in values]
    exec(code)  # finding

def keep_comprehension_loop_target_local(values):
    code = '1 + 2'
    [code for code in values]
    eval(code)

def rebind_in_default(value):
    code = '1 + 2'
    def identity(arg=(code := value)):
        return arg
    eval(code)  # finding
"#,
    );
}

#[test]
fn proof_bails_out_when_python_may_normalize_identifiers() {
    assert_ast_lines(
        r#"def normalized(value):
    KEY = '1 + 2'
    KEY = value
    exec(KEY)  # finding
"#,
    );
}

#[test]
fn request_derived_code_still_has_a_taint_finding() {
    let source = r#"from flask import request

def preview():
    code = request.args.get('expression')
    return eval(code)  # finding
"#;
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("handler.py"), source).unwrap();
    let diags = scan_no_index(temp.path(), &Config::default()).unwrap();
    assert!(
        diags.iter().any(|diag| {
            diag.id.starts_with("taint-")
                && marked_lines(source, "# finding").contains(&diag.line)
                && diag
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::CODE_EXEC.bits() != 0)
        }),
        "{diags:#?}"
    );
}
