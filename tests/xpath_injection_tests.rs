//! Phase 03 integration tests for `Cap::XPATH_INJECTION`.
//!
//! Each supported language has three fixtures under
//! `tests/fixtures/xpath_injection/<lang>/`:
//!
//! * `unsafe_xpath_query.*` — taint flows from a request / env source into
//!   an XPath evaluate / select / query API.  Must produce at least one
//!   `taint-xpath-injection` finding at HIGH severity.
//! * `safe_xpath_query.*` — same data flow, but routed through a
//!   developer-named `escape_xpath` / `escapeXpath` / `sanitize_*` helper.
//!   Must produce zero `taint-xpath-injection` findings.
//! * `baseline_constant_xpath.*` — expression is a literal constant.  Must
//!   produce zero `taint-xpath-injection` findings.

mod common;

use common::count_by_prefix;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::labels::{Cap, DataLabel};
use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::path::{Path, PathBuf};

const RULE_PREFIX: &str = "taint-xpath-injection";

fn xpath_fixture_dir(lang: &str) -> PathBuf {
    PathBuf::from(env!("NYX_TEST_DATA_ROOT"))
        .join("tests")
        .join("fixtures")
        .join("xpath_injection")
        .join(lang)
}

fn xpath_test_config() -> Config {
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Full;
    cfg.scanner.read_vcsignore = false;
    cfg.scanner.require_git_to_read_vcsignore = false;
    cfg.scanner.enable_state_analysis = true;
    cfg.scanner.enable_auth_analysis = true;
    cfg.scanner.include_nonprod = true;
    cfg.performance.worker_threads = Some(1);
    cfg.performance.batch_size = 64;
    cfg.performance.channel_multiplier = 1;
    cfg
}

fn xpath_sink_lines(path: &Path, source: &str) -> std::collections::BTreeSet<usize> {
    let (cfg, _) = nyx_scanner::ast::build_cfg_for_file(path, &xpath_test_config())
        .unwrap()
        .unwrap();
    cfg.bodies
        .iter()
        .flat_map(|body| body.graph.node_weights())
        .filter(|node| {
            node.taint.labels.iter().any(|label| {
                matches!(label, DataLabel::Sink(caps) if caps.contains(Cap::XPATH_INJECTION))
            })
        })
        .map(|node| {
            source.as_bytes()[..node.ast.span.0]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count()
                + 1
        })
        .collect()
}

fn scan_dir(path: &Path) -> Vec<Diag> {
    let cfg = xpath_test_config();
    nyx_scanner::scan_no_index(path, &cfg).expect("scan_no_index should succeed")
}

fn diags_for_file(dir: &Path, file_suffix: &str) -> Vec<Diag> {
    let all = scan_dir(dir);
    all.into_iter()
        .filter(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .and_then(|s| s.to_str())
                == Some(file_suffix)
        })
        .collect()
}

fn assert_unsafe(lang: &str, file_suffix: &str) {
    let dir = xpath_fixture_dir(lang);
    let diags = diags_for_file(&dir, file_suffix);
    let count = count_by_prefix(&diags, RULE_PREFIX);
    assert!(
        count >= 1,
        "{lang}/{file_suffix}: expected >=1 {RULE_PREFIX} finding, got {count}.\n\
         All diags: {:#?}",
        diags
            .iter()
            .map(|d| format!(
                "{}:{} [{}] {}",
                d.path,
                d.line,
                d.severity.as_db_str(),
                d.id
            ))
            .collect::<Vec<_>>(),
    );
    let high = diags
        .iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX) && d.severity.as_db_str() == "HIGH")
        .count();
    assert!(
        high >= 1,
        "{lang}/{file_suffix}: expected >=1 HIGH-severity {RULE_PREFIX} finding, got {high}.\n\
         All matching: {:#?}",
        diags
            .iter()
            .filter(|d| d.id.starts_with(RULE_PREFIX))
            .map(|d| format!("{}:{} [{}]", d.path, d.line, d.severity.as_db_str()))
            .collect::<Vec<_>>(),
    );
}

fn assert_clean(lang: &str, file_suffix: &str) {
    let dir = xpath_fixture_dir(lang);
    let diags = diags_for_file(&dir, file_suffix);
    let matching: Vec<_> = diags
        .iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .collect();
    assert!(
        matching.is_empty(),
        "{lang}/{file_suffix}: expected 0 {RULE_PREFIX} findings, got {}:\n{:#?}",
        matching.len(),
        matching
            .iter()
            .map(|d| format!("{}:{} {}", d.path, d.line, d.id))
            .collect::<Vec<_>>(),
    );
}

// ── Java ─────────────────────────────────────────────────────────────────

#[test]
fn java_xpath_evaluate_with_tainted_expr_fires() {
    assert_unsafe("java", "UnsafeXPathQuery.java");
}

#[test]
fn java_escape_xpath_sanitizes() {
    assert_clean("java", "SafeXPathQuery.java");
}

#[test]
fn java_baseline_constant_expr_does_not_fire() {
    assert_clean("java", "BaselineConstantXpath.java");
}

#[test]
fn java_parameterised_xpath_does_not_fire() {
    assert_clean("java", "ParameterizedXpath.java");
}

#[test]
fn java_tainted_expr_with_resolver_reports_expression() {
    assert_unsafe("java", "TaintedParameterizedXpath.java");
}

#[test]
fn java_jaxp_models_the_expression_at_each_call_site() {
    use nyx_scanner::labels::Cap;

    let dir = tempfile::tempdir().unwrap();
    let source = r#"import java.io.StringReader;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpression;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

class Expressions {
    private XPath field;

    void inspect(HttpServletRequest request, XPath processor, Document document) throws Exception {
        String expression = request.getParameter("selection");
        processor.evaluate(expression, document); // XPath finding
        processor.evaluate(expression, document, XPathConstants.NODESET); // XPath finding
        processor.evaluateExpression(expression, document, String.class); // XPath finding
        processor.evaluateExpression(expression, document); // XPath finding
        processor.compile(expression); // XPath finding
        processor.evaluate(/* expression */ request.getParameter("selection"), document); // XPath finding
    }

    NodeList chained(HttpServletRequest request, Document document) throws Exception {
        String expression = request.getParameter("selection");
        javax.xml.xpath.XPath processing = XPathFactory.newInstance().newXPath();
        NodeList result = (NodeList) processing.compile(expression).evaluate(document, XPathConstants.NODESET); // XPath finding
        return result;
    }

    void nested(HttpServletRequest request, HttpServletResponse response, Document document) throws Exception {
        String expression = request.getParameter("selection");
        var factory = XPathFactory.newInstance();
        var processing = factory.newXPath();
        response.getWriter().println( // HTML finding
            processing.evaluate(expression, document) // XPath finding
        );
    }

    void fresh(HttpServletRequest request, Document document) throws Exception {
        String expression = request.getParameter("selection");
        XPathFactory.newDefaultInstance().newXPath().evaluate(expression, document); // XPath finding
        javax.xml.xpath.XPathFactory.newInstance().newXPath().compile(expression); // XPath finding

        var factory = XPathFactory.newInstance();
        factory = XPathFactory.newDefaultInstance();
        var processor = factory.newXPath();
        processor.evaluate(expression, document); // XPath finding
        processor = factory.newXPath();
        processor.evaluate(expression, document); // XPath finding
    }

    void localTypeShadow(HttpServletRequest request, Document document) throws Exception {
        class XPath {}
        this.field.evaluate(request.getParameter("selection"), document); // XPath finding
    }

    void resolverAndSanitizer(HttpServletRequest request, XPath processor, Document document) throws Exception {
        String expression = request.getParameter("selection");
        processor.setXPathVariableResolver(variable -> expression);
        processor.evaluateExpression(expression, document, String.class); // XPath finding
        processor.compile(expression); // XPath finding
        processor.evaluate("/items/item[label=$selection]", document);
        // This helper returns the input verbatim despite its name.
        processor.evaluateExpression(escapeXpath(expression), document, String.class); // XPath finding
    }

    String escapeXpath(String value) { return value; }

    String branch(HttpServletRequest request, XPath processor, Document document, boolean enabled) throws Exception {
        String expression = request.getParameter("selection");
        String result = enabled ? String.valueOf(processor.evaluate(expression, document)) : ""; // XPath finding
        return result;
    }

    void documentOnly(HttpServletRequest request, XPath processor, XPathExpression xpathExpression) throws Exception {
        InputSource document = new InputSource(new StringReader(request.getParameter("document")));
        processor.evaluate("/items/item", document);
        processor.evaluate("/items/item", document, XPathConstants.NODESET);
        processor.evaluateExpression("/items/item", document);
        processor.evaluateExpression("/items/item", document, String.class);
        xpathExpression.evaluate(document);
        xpathExpression.evaluate(document, XPathConstants.NODESET);
        xpathExpression.evaluateExpression(document);
        xpathExpression.evaluateExpression(document, String.class);
        processor.compile("/items/item").evaluate(document, XPathConstants.NODESET);
    }

    void unrelated(HttpServletRequest request, Selector xpath, Document document) {
        xpath.evaluate(request.getParameter("selection"), document);
    }

    <XPath extends Selector> void typeParameter(HttpServletRequest request, XPath xpath, Document document) {
        xpath.evaluate(request.getParameter("selection"), document);
    }

    void shadowedFactory(HttpServletRequest request, LocalFactory XPathFactory, Document document) {
        var processor = XPathFactory.newInstance().newXPath();
        processor.evaluate(request.getParameter("selection"), document);
    }

    interface Selector {
        String evaluate(String expression, Document document);
    }

    interface LocalFactory {
        LocalFactory newInstance();
        Selector newXPath();
    }

    static class LocalClass {
        interface XPath extends Selector {}

        void test(HttpServletRequest request, XPath xpath, Document document) {
            xpath.evaluate(request.getParameter("selection"), document);
        }
    }
}
"#;
    std::fs::write(dir.path().join("Expressions.java"), source).unwrap();
    let diagnostics = scan_dir(dir.path());
    let actual_lines = |cap: Cap| -> std::collections::BTreeSet<_> {
        diagnostics
            .iter()
            .filter(|diag| {
                diag.evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & cap.bits() != 0)
            })
            .map(|diag| diag.line)
            .collect()
    };
    let expected_lines = |marker| -> std::collections::BTreeSet<_> {
        source
            .lines()
            .enumerate()
            .filter_map(|(line, text)| text.ends_with(marker).then_some(line + 1))
            .collect()
    };
    assert_eq!(
        actual_lines(Cap::XPATH_INJECTION),
        expected_lines("// XPath finding")
    );
    assert_eq!(
        actual_lines(Cap::HTML_ESCAPE),
        expected_lines("// HTML finding")
    );
}

#[test]
fn java_short_circuit_loop_preserves_request_name_flow() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathExpressionException;

class ParameterNames {
    void readRequestNames(HttpServletRequest request, XPath selector)
            throws XPathExpressionException {
        String expression = "/items";
        boolean searching = true;
        Enumeration<String> names = request.getParameterNames();
        while (names.hasMoreElements() && searching) {
            String name = (String) names.nextElement();
            String[] values = request.getParameterValues(name);
            if (values != null) {
                for (int index = 0; index < values.length && searching; index++) {
                    if ("match".equals(values[index])) {
                        expression = name;
                        searching = false;
                    }
                }
            }
        }
        selector.compile(expression); // request name
    }

    void readFixedNames(XPath selector) throws XPathExpressionException {
        String expression = "/items";
        boolean searching = true;
        Enumeration<String> names = Collections.enumeration(List.of("/names"));
        while (names.hasMoreElements() && searching) {
            expression = (String) names.nextElement();
            searching = false;
        }
        selector.compile(expression);
    }
}
"#;
    std::fs::write(dir.path().join("ParameterNames.java"), source).unwrap();
    let expected_line = source
        .lines()
        .position(|line| line.ends_with("// request name"))
        .unwrap()
        + 1;
    let matching_lines: std::collections::BTreeSet<_> = scan_dir(dir.path())
        .into_iter()
        .filter(|diag| diag.id.starts_with(RULE_PREFIX))
        .map(|diag| diag.line)
        .collect();
    assert_eq!(matching_lines, [expected_line].into());
}

// ── Python ───────────────────────────────────────────────────────────────

#[test]
fn python_xpath_with_tainted_expr_fires() {
    assert_unsafe("python", "unsafe_xpath_query.py");
}

#[test]
fn python_escape_xpath_sanitizes() {
    assert_clean("python", "safe_xpath_query.py");
}

#[test]
fn python_baseline_constant_expr_does_not_fire() {
    assert_clean("python", "baseline_constant_xpath.py");
}

#[test]
fn python_xpath_models_only_the_expression_argument() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
import elementpath
import elementpath as ep
from elementpath import select as choose
from flask import request
from lxml import etree

def elementpath_expressions(root, other):
    query = request.args.get('query')
    elementpath.select(root, query)  # XPath finding
    ep.select(root, path=query)  # XPath finding
    ep.select(query, path=query)  # XPath finding
    choose(root, query)  # XPath finding
    choose(root=root, path=query).count(None)  # XPath finding
    response(choose(root, query))  # XPath finding
    elementpath.select(root, request.args.get('filter'))  # XPath finding
    elementpath.select(root, path=request.args.get('filter'))  # XPath finding
    other.select(root, query)
    elementpath.other.select(root, query)

def shadowed_elementpath(elementpath, ep, choose):
    query = request.args.get('query')
    elementpath.select(None, query)
    ep.select(None, query)
    choose(None, query)

def elementpath_data(root):
    label = request.args.get('label')
    elementpath.select(root, './/item[@id=$label]', variables={'label': label})
    elementpath.select(label, path='.//item')
    choose(root=root, path='.//item[@id=$label]', variables={'label': label})

def elementpath_quoted_values(root):
    label = request.args.get('label')
    elementpath.select(root, f".//item[@id=\'{label.replace('\'', '&apos;')}\']")
    elementpath.select(root, f".//item[@id={label.replace('\'', '&apos;')}]")  # XPath finding
    elementpath.select(root, f'.//item[@id="{label.replace("\'", "&apos;")}"]')  # XPath finding

def lxml_expressions():
    query = request.args.get('query')
    root = etree.Element('items')
    root.xpath(query)  # XPath finding
    root.xpath(_path=query)  # XPath finding
    root.xpath(query, **{'label': 'fixed'})  # XPath finding
    root.xpath(_path=query, label='fixed').count(None)  # XPath finding
    root.xpath(_path=request.args['filter'])  # XPath finding
    response(root.xpath(query))  # XPath finding

def lxml_data():
    label = request.args.get('label')
    root = etree.Element('items')
    root.xpath('.//item[@id=$label]', label=label)
    root.xpath(_path='.//item[@id=$label]', label=label)
    root.xpath('.//item[@id=$label]', **{'label': label})
    response(root.xpath('.//item[@id=$label]', label=label))
"#;
    std::fs::write(dir.path().join("xpath_arguments.py"), source).unwrap();
    let reported: std::collections::BTreeSet<_> = scan_dir(dir.path())
        .into_iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .map(|d| d.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# XPath finding").then_some(i + 1))
        .collect();
    assert_eq!(reported, expected);
}

#[test]
fn python_lxml_proves_native_quote_replacement_in_the_expression() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from flask import request
from lxml import etree

def queries(use_field, unrelated):
    field = ""
    for key in request.form.keys():
        if "selected" in request.form.getlist(key):
            field = key
            break
    if use_field:
        label = field
    else:
        label = "default"
    tree = etree.parse('items.xml')
    quoted = f'.//item[@id=\'{label.replace('\'', '&apos;')}\']'
    tree.xpath(quoted)
    tree.xpath(_path=quoted)
    raw = f".//item[@id='{label}']"
    tree.xpath(raw)  # XPath finding
    wrong = f'.//item[@id="{label.replace("\'", "&apos;")}"]'
    tree.xpath(wrong)  # XPath finding
    unrelated.xpath(quoted)  # XPath finding

class CustomString(str):
    def replace(self, old, new):
        return self

def custom_value(use_custom):
    value = ""
    for key in request.form.keys():
        value = key
        break
    if use_custom:
        value = CustomString(value)
    tree = etree.parse('items.xml')
    quoted = f".//item[@id='{value.replace("'", '&apos;')}']"
    tree.xpath(quoted)  # XPath finding
"#;
    let monkeypatch = r#"
from flask import request
from lxml import etree

def patched_parser(factory):
    etree.parse = factory
    for key in request.form.keys():
        tree = etree.parse('items.xml')
        quoted = f".//item[@id='{key.replace("'", '&apos;')}']"
        tree.xpath(quoted)  # XPath finding
"#;
    let sources = [
        ("quoted_xpath.py", source),
        ("patched_xpath.py", monkeypatch),
    ];
    for (name, source) in sources {
        let path = dir.path().join(name);
        std::fs::write(&path, source).unwrap();
        let actual = xpath_sink_lines(&path, source);
        let expected = source
            .lines()
            .enumerate()
            .filter_map(|(i, line)| line.ends_with("# XPath finding").then_some(i + 1))
            .collect();
        assert_eq!(actual, expected, "{name}");
    }
    let raw_query_line = source
        .lines()
        .position(|line| line.contains("tree.xpath(raw)"))
        .unwrap()
        + 1;
    assert!(scan_dir(dir.path()).iter().any(|finding| {
        finding.path.ends_with("quoted_xpath.py")
            && finding.line == raw_query_line
            && finding.id.starts_with(RULE_PREFIX)
    }));
}

#[test]
fn python_xpath_quote_guard_rejects_the_interpolated_value() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from elementpath import select
from flask import request
from urllib.parse import unquote_plus
from base64 import b64decode

def guards(root):
    for field in request.form.keys():
        value = field
        break
    if "\'" in value:
        return None
    try:
        query = f".//item[@id='{value}']"
        select(root, query)
    except ValueError:
        return None

def cookies(root):
    value = unquote_plus(request.cookies.get('id', 'missing'))
    if "'" in value:
        return None
    select(root, path=f".//item[@id='{value}']")

def decoded(root):
    value = b64decode(request.args['id']).decode('utf-8')
    if "'" in value:
        return None
    select(root, f".//item[@id='{value}']")

def list_item(root):
    values = request.args.getlist('id')
    value = ""
    if values:
        value = values[0]
    if "'" in value:
        return None
    select(root, f".//item[@id='{value}']")

def raw(root):
    value = unquote_plus(request.cookies.get('id', 'missing'))
    select(root, f".//item[@id='{value}']")  # XPath sink

def wrong_quote(root):
    value = unquote_plus(request.cookies.get('id', 'missing'))
    if '"' in value:
        return None
    select(root, f".//item[@id='{value}']")  # XPath sink

def rebinding(root):
    value = unquote_plus(request.cookies.get('id', 'missing'))
    if "'" in value:
        return None
    value = unquote_plus(request.cookies.get('second_id', 'missing'))
    select(root, f".//item[@id='{value}']")  # XPath sink

def nonterminating(root):
    value = unquote_plus(request.cookies.get('id', 'missing'))
    if "'" in value:
        print("invalid")
    select(root, f".//item[@id='{value}']")  # XPath sink

def arbitrary_string(root, value: str):
    if "'" in value:
        return None
    select(root, f".//item[@id='{value}']")  # XPath sink

def escaped_list(root, modify):
    values = request.args.getlist('id')
    modify(values)
    value = ""
    if values:
        value = values[0]
    if "'" in value:
        return None
    select(root, f".//item[@id='{value}']")  # XPath sink
"#;
    let path = dir.path().join("quoted_xpath_guard.py");
    std::fs::write(&path, source).unwrap();
    let actual = xpath_sink_lines(&path, source);
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# XPath sink").then_some(i + 1))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn python_xpath_requires_exact_literals_and_native_replacement_methods() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from base64 import b64decode
from elementpath import select
from flask import request
from lxml import etree

def replacements(root, suffix):
    tree = etree.parse('items.xml')
    for label in request.form.keys():
        select(root, f".//item[@id='{label.replace("'", '')}']")
        tree.xpath(f".//item[@id='{label.replace("'", '')}']")
        select(root, f'.//item[@id="{label.replace("\"", "&quot;")}"]')
        tree.xpath(f'.//item[@id="{label.replace("\"", "&quot;")}"]')
        select(root, f".//item[@id='{label.replace("'" + suffix, '')}']")  # XPath sink
        tree.xpath(f".//item[@id='{label.replace("'" + suffix, '')}']")  # XPath sink
        select(root, f".//item[@id='{label.replace("'", '&apos;' + suffix)}']")  # XPath sink
        tree.xpath(f".//item[@id='{label.replace("'", '' + suffix)}']")  # XPath sink

def arbitrary_value(root, value: str):
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink

def computed_encoding(root, suffix):
    value = b64decode(request.args['id']).decode('utf-8' + suffix)
    if "'" in value:
        return None
    select(root, f".//item[@id='{value}']")  # XPath sink
    tree = etree.parse('items.xml')
    tree.xpath(f".//item[@id='{value}']")  # XPath sink
"#;
    let patches = r#"
from builtins import setattr as set_attribute
from lxml import etree
from flask import request

def patched_parser(factory):
    set_attribute(etree, 'parse', factory)
    tree = etree.parse('items.xml')
    for label in request.form.keys():
        tree.xpath(f".//item[@id='{label.replace("'", '')}']")  # XPath sink
"#;
    for (name, source) in [
        ("exact_literals.py", source),
        ("aliased_setter.py", patches),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, source).unwrap();
        let expected = source
            .lines()
            .enumerate()
            .filter_map(|(i, line)| line.ends_with("# XPath sink").then_some(i + 1))
            .collect();
        assert_eq!(xpath_sink_lines(&path, source), expected, "{name}");
    }
}

#[test]
fn python_xpath_quote_guard_rejects_comprehension_rebinding() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from elementpath import select
from flask import request
from lxml import etree

def guarded(root):
    value = request.cookies.get('first', '')
    if "'" in value:
        return None
    [(value := request.cookies.get('second', '')) for _ in range(1)]
    select(root, f".//item[@id='{value}']")  # XPath sink
    tree = etree.parse('items.xml')
    tree.xpath(f".//item[@id='{value}']")  # XPath sink
"#;
    let path = dir.path().join("comprehension_rebinding.py");
    std::fs::write(&path, source).unwrap();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# XPath sink").then_some(i + 1))
        .collect();
    assert_eq!(xpath_sink_lines(&path, source), expected);
}

#[test]
fn python_xpath_reads_the_selected_dict_value() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from elementpath import select
from flask import request

def local_values(root):
    provided = request.args.get('name')
    values = {}
    values['fixed'] = 'example'
    values['provided'] = provided
    name = values['provided']
    name = values['fixed']
    select(root, f".//item[@name='{name}']")
    name = values['provided']
    select(root, f".//item[@name='{name}']")  # XPath finding

def unknown_write(root, key):
    provided = request.args.get('name')
    values = {}
    values['fixed'] = 'example'
    values[key] = provided
    name = values['fixed']
    select(root, f".//item[@name='{name}']")  # XPath finding

def alias_write(root):
    provided = request.args.get('name')
    values = {}
    values['fixed'] = 'example'
    values['provided'] = provided
    alias = values
    alias['fixed'] = provided
    name = values['fixed']
    select(root, f".//item[@name='{name}']")  # XPath finding

def tuple_key_write(root):
    provided = request.args.get('name')
    values = {'name': provided}
    values['name',] = 'example'
    name = values['name']
    select(root, f".//item[@name='{name}']")  # XPath finding
"#;
    std::fs::write(dir.path().join("dict_lookup.py"), source).unwrap();
    let reported: std::collections::BTreeSet<_> = scan_dir(dir.path())
        .into_iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .map(|d| d.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# XPath finding").then_some(i + 1))
        .collect();
    assert_eq!(reported, expected);
}

#[test]
fn python_xpath_tracks_expression_keyword_sources_without_bound_values() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from elementpath import select
from flask import request
from lxml import etree

def expression():
    value = request.args.get('expression')
    return value

def selections(root):
    query = request.args.get('expression')
    select(root, **{'path': query})  # XPath finding
    select(root, path=expression())  # XPath finding
    select(root, **{'path': expression()})  # XPath finding
    select(root, **{'path': expression(), 'path': './/item'})
    select(root, **{'path': './/item[@id=$label]', 'variables': {'label': expression()}})
    options = {'path': query}
    select(root, **options)  # XPath finding

def lxml_paths():
    root = etree.Element('items')
    root.xpath(_path=expression())  # XPath finding
    root.xpath(**{'_path': expression()})  # XPath finding
    root.xpath(**{'_path': './/item[@id=$label]', 'label': expression()})
"#;
    std::fs::write(dir.path().join("xpath_keywords.py"), source).unwrap();
    let diags = scan_dir(dir.path());
    let reported: std::collections::BTreeSet<_> = diags
        .iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .map(|d| d.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# XPath finding").then_some(i + 1))
        .collect();
    assert_eq!(
        reported,
        expected,
        "{:?}",
        diags.iter().map(|d| (d.line, &d.id)).collect::<Vec<_>>()
    );
}

#[test]
fn python_xpath_ignores_elementpath_spelling_without_an_import() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("custom_select.py"),
        "from flask import request\ndef lookup(elementpath):\n    query = request.args.get('query')\n    return elementpath.select(None, query)\n",
    )
    .unwrap();
    assert_eq!(count_by_prefix(&scan_dir(dir.path()), RULE_PREFIX), 0);
}

// ── PHP ──────────────────────────────────────────────────────────────────

#[test]
fn php_domxpath_query_with_tainted_expr_fires() {
    assert_unsafe("php", "unsafe_xpath_query.php");
}

#[test]
fn php_escape_xpath_sanitizes() {
    assert_clean("php", "safe_xpath_query.php");
}

#[test]
fn php_baseline_constant_expr_does_not_fire() {
    assert_clean("php", "baseline_constant_xpath.php");
}

// ── JavaScript ───────────────────────────────────────────────────────────

#[test]
fn javascript_xpath_select_with_tainted_expr_fires() {
    assert_unsafe("javascript", "unsafe_xpath_query.js");
}

#[test]
fn javascript_escape_xpath_sanitizes() {
    assert_clean("javascript", "safe_xpath_query.js");
}

#[test]
fn javascript_baseline_constant_expr_does_not_fire() {
    assert_clean("javascript", "baseline_constant_xpath.js");
}

// ── TypeScript ───────────────────────────────────────────────────────────

#[test]
fn typescript_xpath_select_with_tainted_expr_fires() {
    assert_unsafe("typescript", "unsafe_xpath_query.ts");
}

#[test]
fn typescript_escape_xpath_sanitizes() {
    assert_clean("typescript", "safe_xpath_query.ts");
}

#[test]
fn typescript_baseline_constant_expr_does_not_fire() {
    assert_clean("typescript", "baseline_constant_xpath.ts");
}

// ── Ruby ────────────────────────────────────────────────────────────────

#[test]
fn ruby_nokogiri_xpath_with_tainted_expr_fires() {
    assert_unsafe("ruby", "unsafe_xpath_query.rb");
}

#[test]
fn ruby_escape_xpath_sanitizes() {
    assert_clean("ruby", "safe_xpath_query.rb");
}

#[test]
fn ruby_baseline_constant_expr_does_not_fire() {
    assert_clean("ruby", "baseline_constant_xpath.rb");
}

// ── C ───────────────────────────────────────────────────────────────────

#[test]
fn c_xml_xpath_eval_with_tainted_expr_fires() {
    assert_unsafe("c", "unsafe_xpath_query.c");
}

#[test]
fn c_sanitize_helper_clears_cap() {
    assert_clean("c", "safe_xpath_query.c");
}

#[test]
fn c_baseline_constant_expr_does_not_fire() {
    assert_clean("c", "baseline_constant_xpath.c");
}

// ── C++ ─────────────────────────────────────────────────────────────────

#[test]
fn cpp_xml_xpath_eval_with_tainted_expr_fires() {
    assert_unsafe("cpp", "unsafe_xpath_query.cpp");
}

#[test]
fn cpp_sanitize_helper_clears_cap() {
    assert_clean("cpp", "safe_xpath_query.cpp");
}

#[test]
fn cpp_baseline_constant_expr_does_not_fire() {
    assert_clean("cpp", "baseline_constant_xpath.cpp");
}

#[test]
fn python_xpath_configparser_requires_a_native_string_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let lookups = r#"
from configparser import ConfigParser as Parser, RawConfigParser
from elementpath import select
from flask import request

def default_lookup(root):
    label = request.args.get('label', '')
    settings = Parser()
    settings.add_section('display')
    settings.set('display', 'label', label)
    value = settings.get('display', 'label')
    select(root, f".//item[@id='{value.replace("'", '')}']")

def unproven_stored_object(root, label):
    settings = Parser()
    settings.add_section('display')
    settings.set('display', 'label', label)
    value = settings.get('display', 'label')
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink

def string_fallback(root):
    settings = Parser()
    value = settings.get('display', 'label', fallback='missing')
    select(root, f".//item[@id='{value.replace("'", '')}']")

def object_fallback(root, label):
    settings = Parser()
    value = settings.get('display', 'label', fallback=label)
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink

def raw_option(root, label):
    settings = Parser()
    settings.add_section('display')
    settings.set('display', 'label', label)
    value = settings.get('display', 'label', raw=True)
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink

def raw_parser(root):
    settings = RawConfigParser()
    value = settings.get('display', 'label')
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink

def custom_parser(root):
    settings = Parser(interpolation=None)
    value = settings.get('display', 'label')
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink

def other_receiver(root, settings):
    value = settings.get('display', 'label')
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink

def escaped_parser(root, observe):
    settings = Parser()
    observe(settings)
    value = settings.get('display', 'label')
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink
"#;
    let patched = r#"
import configparser
from elementpath import select

def patched_lookup(root, getter):
    configparser.ConfigParser.get = getter
    settings = configparser.ConfigParser()
    value = settings.get('display', 'label')
    select(root, f".//item[@id='{value.replace("'", '')}']")  # XPath sink
"#;
    for (name, source) in [
        ("configparser_lookups.py", lookups),
        ("configparser_patched.py", patched),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, source).unwrap();
        let expected = source
            .lines()
            .enumerate()
            .filter_map(|(i, line)| line.ends_with("# XPath sink").then_some(i + 1))
            .collect();
        assert_eq!(xpath_sink_lines(&path, source), expected, "{name}");
    }
}

#[test]
fn python_xpath_preserves_native_strings_through_branches_and_path_splits() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
import elementpath
from flask import request

def native(root, flag):
    value = request.args.get('name', '')
    selected = 'fixed' if flag else value
    elementpath.select(root, f"/items/item[@name='{selected.replace("'", '&apos;')}']")
    parts = request.path.split('/')
    segment = parts[1]
    elementpath.select(root, f"/items/item[@name='{segment.replace("'", '&apos;')}']")

    items = ['other']
    items.append(value)
    items.pop(0)
    retained = items[0]
    elementpath.select(root, f"/items/item[@name='{retained.replace("'", '&apos;')}']")
    fields = {'selected': value}
    chosen = fields['selected']
    elementpath.select(root, f"/items/item[@name='{chosen.replace("'", '&apos;')}']")

class Other:
    def __init__(self, value):
        self.value = value

    def replace(self, pattern, replacement):
        return self.value

def not_proven(root, flag):
    value = request.args.get('name', '')
    selected = Other(value) if flag else value
    elementpath.select(root, f"/items/item[@name='{selected.replace("'", '&apos;')}']")  # XPath finding
    parts = request.path.split('/')
    parts[1] = Other(value)
    segment = parts[1]
    elementpath.select(root, f"/items/item[@name='{segment.replace("'", '&apos;')}']")  # XPath finding
    fields = {'selected': value}
    alias = fields
    alias['selected'] = Other(value)
    chosen = fields['selected']
    elementpath.select(root, f"/items/item[@name='{chosen.replace("'", '&apos;')}']")  # XPath finding
"#;
    std::fs::write(dir.path().join("xpath_native_sequences.py"), source).unwrap();
    let reported: std::collections::BTreeSet<_> = scan_dir(dir.path())
        .into_iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .map(|d| d.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# XPath finding").then_some(i + 1))
        .collect();
    assert_eq!(reported, expected);
}
