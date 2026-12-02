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
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
    assert!(
        !findings.iter().any(|finding| {
            finding.path.ends_with("mutations.py")
                && finding.id.starts_with("taint-unsanitised-flow")
                && finding
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::FILE_IO.bits() != 0)
        }),
        "{findings:#?}"
    );
    let actual: BTreeSet<_> = findings
        .iter()
        .filter(|finding| {
            finding.path.ends_with("routes.py")
                && finding.id.starts_with("taint-unsanitised-flow")
                && finding
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::FILE_IO.bits() != 0)
        })
        .map(|finding| finding.line)
        .collect();
    let expected = caller
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("# finding").then_some(index + 1))
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}
