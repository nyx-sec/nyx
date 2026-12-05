use nyx_scanner::commands::index::build_index;
use nyx_scanner::commands::scan::scan_with_index_parallel;
use nyx_scanner::database::index::Indexer;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::collections::BTreeSet;

#[test]
fn imported_wrappers_use_the_exact_request_method_return() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("helpers")).unwrap();
    std::fs::write(dir.path().join("helpers/__init__.py"), "").unwrap();
    std::fs::write(
        dir.path().join("helpers/accessors.py"),
        r#"
from flask import Request as FlaskRequest, request

class Wrapped:
    def __init__(self, original: FlaskRequest):
        self.original = original

    def by_field(self, name):
        return self.original.args.get(name)

    def by_proxy(self, name):
        return request.args.get(name)

    def fixed(self, name):
        return 'fixed.txt'

class Other:
    def __init__(self, original):
        self.original = original

    def by_field(self, name):
        return self.original.args.get(name)
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("helpers/no_input.py"),
        r#"
class Wrapped:
    def __init__(self, request):
        pass

    def by_field(self, name):
        return 'fixed.txt'

    def by_proxy(self, name):
        return 'fixed.txt'
"#,
    )
    .unwrap();
    let caller = r#"
from flask import request
from helpers.accessors import Wrapped as Query, Other
from helpers.no_input import Wrapped as Safe

def paths():
    wrapper = Query(request)
    alias = wrapper
    via_field = alias.by_field('name')
    open(via_field)  # finding
    via_proxy = wrapper.by_proxy('name')
    open(via_proxy)  # finding
    fixed = wrapper.fixed('name')
    open(fixed)
    independent = Safe(request)
    decoy = independent.by_field('name')
    open(decoy)
    other = Other(request)
    decoy = other.by_field('name')
    open(decoy)

def shadowed(Query):
    unrelated = Query(request)
    decoy = unrelated.by_field('name')
    open(decoy)
"#;
    let path = dir.path().join("routes.py");
    std::fs::write(&path, caller).unwrap();
    std::fs::write(
        dir.path().join("mutations.py"),
        r#"
from flask import request
from helpers.accessors import Wrapped

def replaced():
    wrapper = Wrapped(request)
    wrapper.by_field = lambda name: 'fixed.txt'
    value = wrapper.by_field('name')
    open(value)
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("constructor_replaced.py"),
        r#"
from flask import request
from helpers import accessors

class Fixed:
    def __init__(self, original):
        pass

    def by_field(self, name):
        return 'fixed.txt'

def replaced():
    accessors.Wrapped = Fixed
    wrapper = accessors.Wrapped(request)
    value = wrapper.by_field('name')
    open(value)
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("field_replaced.py"),
        r#"
from flask import request
from helpers.accessors import Wrapped
from types import SimpleNamespace

def replaced():
    wrapper = Wrapped(request)
    alias = wrapper
    alias.original = SimpleNamespace(args={'name': 'fixed.txt'})
    value = wrapper.by_field('name')
    open(value)
"#,
    )
    .unwrap();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    config.performance.worker_threads = Some(1);
    let static_findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
    let db_dir = tempfile::tempdir().unwrap();
    let db = db_dir.path().join("wrappers.sqlite");
    build_index("wrappers", dir.path(), &db, &config, false).unwrap();
    let indexed_findings = scan_with_index_parallel(
        "wrappers",
        Indexer::init(&db).unwrap(),
        &config,
        false,
        dir.path(),
    )
    .unwrap();
    let expected: BTreeSet<_> = caller
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("# finding").then_some(index + 1))
        .collect();
    for (mode, findings) in [("static", static_findings), ("indexed", indexed_findings)] {
        let file_flows: Vec<_> = findings
            .iter()
            .filter(|finding| {
                finding.id.starts_with("taint-unsanitised-flow")
                    && finding
                        .evidence
                        .as_ref()
                        .is_some_and(|evidence| evidence.sink_caps & Cap::FILE_IO.bits() != 0)
            })
            .collect();
        assert!(
            file_flows
                .iter()
                .all(|finding| finding.path.ends_with("routes.py")),
            "{mode}: {findings:#?}"
        );
        let actual: BTreeSet<_> = file_flows.iter().map(|finding| finding.line).collect();
        assert_eq!(actual, expected, "{mode}: {findings:#?}");
    }
}
