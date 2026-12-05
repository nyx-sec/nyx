use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::collections::BTreeSet;

fn assert_path_findings(source: &str) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("views.py"), source).unwrap();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
    let reported: BTreeSet<_> = findings
        .iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .filter(|d| {
            d.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & Cap::FILE_IO.bits() != 0)
        })
        .map(|d| d.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# path finding").then_some(i + 1))
        .collect();
    assert_eq!(reported, expected, "{findings:#?}");
}

#[test]
fn pathlib_methods_carry_the_path_through_joins() {
    assert_path_findings(
        r#"
from flask import request
from pathlib import Path as FilePath

def branches():
    path = FilePath(request.args.get('name'))
    if path.exists():  # path finding
        return True
    return False

def returns():
    import pathlib as files
    root = files.Path('/srv/library')
    name = request.args.get('name')
    path = root / name
    return path.exists()  # path finding

def joined_read():
    import pathlib
    root = pathlib.Path('/srv/library')
    name = request.args.get('name')
    path = root / name
    return path.read_text()  # path finding

def composed_read():
    root = FilePath('/srv/library')
    path = (root / request.args.get('name')).resolve()
    message = 'File contents'
    message += (
        f'File {str(path)}:'
        f'{str(path.read_text()[:1000])}'  # path finding
    )
    return message
"#,
    );
}

#[test]
fn pathlib_checks_require_a_tainted_unconfined_path() {
    assert_path_findings(
        r#"
from flask import request
from pathlib import Path

def confined():
    root = Path('/srv/library').resolve()
    path = (root / request.args.get('name')).resolve()
    path.relative_to(root)
    if path.exists():
        return path.read_text()
    return None

def fixed():
    return Path('/srv/library/index').exists()

def mimics_path(Path):
    path = Path(request.args.get('name'))
    return path.exists()

def unrelated(repository):
    return repository.exists(request.args.get('name'))

def open_file():
    handle = open('/srv/library/index')
    return handle.exists(request.args.get('name'))
"#,
    );
}

#[test]
fn pathlib_uses_the_receiver_for_contents_and_open_modes() {
    assert_path_findings(
        r#"
from flask import request
from pathlib import Path

def fixed_paths():
    contents = request.args.get('contents')
    path = Path('/srv/library/index')
    path.write_text(contents)
    Path('/srv/library/index').write_text(request.args.get('contents'))
    path.open(contents)
    return str(Path('/srv/library/index').write_text(contents))

def dynamic_paths():
    name = request.args.get('name')
    path = Path(name)
    path.write_text('fixed')  # path finding
    Path(name).write_text('fixed')  # path finding
    Path(request.args.get('name')).write_text('fixed')  # path finding
    (Path('/srv/library') / name).open('r')  # path finding
    return str(Path(name).open('r'))  # path finding
"#,
    );
}
