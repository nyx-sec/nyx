use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::collections::BTreeSet;

#[test]
fn configparser_store_tracks_the_selected_option_and_receiver() {
    let source = r#"
from configparser import ConfigParser as Parser
import configparser
from flask import request
from pathlib import Path

def on_alias():
    value = request.args.get('name')
    config = Parser()
    config.add_section('files')
    config.set('files', 'safe', 'index.txt')
    config.set('files', 'User', value)
    alias = config
    section = 'files'
    key = 'USER'
    path = alias.get(section, key)
    Path(path).read_text()  # finding
    path = config.get('files', 'safe')
    Path(path).read_text()

def writes_on_one_branch(flag):
    config = configparser.RawConfigParser()
    config.add_section('files')
    config.set('files', 'name', 'fixed.txt')
    if flag:
        value = request.args.get('name')
        config.set('files', 'name', value)
    path = config.get('files', 'name', raw=True)
    Path(path).read_text()  # finding

def separates_objects_and_sections():
    left = Parser()
    right = Parser()
    left.add_section('files')
    right.add_section('files')
    left.add_section('private')
    value = request.args.get('name')
    left.set('files', 'name', value)
    left.set('private', 'name', 'private.txt')
    right.set('files', 'name', 'fixed.txt')
    first = left.get('private', 'name')
    second = right.get('files', 'name')
    Path(first).read_text()
    Path(second).read_text()
    left.set('files', 'name', 'fixed.txt')
    fresh = left.get('files', 'name')
    Path(fresh).read_text()

def unrelated(Parser):
    config = Parser()
    value = request.args.get('name')
    config.set('files', 'name', value)
    path = config.get('files', 'name')
    Path(path).read_text()

def interpolation_and_default_selection(flag):
    config = Parser()
    config.add_section('files')
    value = request.args.get('name')
    config.set('DEFAULT', 'name', value)
    config.set('files', 'ref', '%(name)s')
    chosen = config.get('files', 'ref')
    Path(chosen).read_text()  # finding
    raw = config.get('files', 'ref', raw=True)
    Path(raw).read_text()
    if flag:
        config.set('files', 'name', 'fixed.txt')
    maybe_default = config.get('files', 'name', raw=True)
    Path(maybe_default).read_text()  # finding
    config.set('files', 'name', 'always-fixed.txt')
    definite = config.get('files', 'name', raw=True)
    Path(definite).read_text()

def clears_only_removed_options_and_sections():
    config = Parser()
    config.add_section('files')
    config.add_section('private')
    value = request.args.get('name')
    config.set('files', 'name', value)
    config.set('private', 'name', value)
    config.remove_option('files', 'name')
    chosen = config.get('files', 'name', fallback='fixed.txt')
    Path(chosen).read_text()
    remaining = config.get('private', 'name')
    Path(remaining).read_text()  # finding
    config.remove_section('private')
    removed = config.get('private', 'name', fallback='fixed.txt')
    Path(removed).read_text()

def interpolation_selects_referenced_options():
    config = Parser()
    config.add_section('files')
    value = request.args.get('name')
    config.set('DEFAULT', 'name', value)
    config.set('DEFAULT', 'default_ref', '%(name)s')
    config.set('files', 'name', 'fixed.txt')
    config.set('files', 'other', value)
    config.set('files', 'ref', '%(NAME)s')
    config.set('files', 'escaped', '%%(other)s')
    config.set('files', 'nested', '%(link)s')
    config.set('files', 'link', '%(other)s')
    fixed = config.get('files', 'ref')
    Path(fixed).read_text()
    default_ref = config.get('files', 'default_ref')
    Path(default_ref).read_text()
    escaped = config.get('files', 'escaped')
    Path(escaped).read_text()
    nested = config.get('files', 'nested')
    Path(nested).read_text()  # finding

def missing_sections_do_not_inherit_defaults(flag):
    config = Parser()
    config.add_section('files')
    value = request.args.get('name')
    config.set('DEFAULT', 'name', value)
    if flag:
        config.remove_section('files')
    maybe_present = config.get('files', 'name', fallback='fixed.txt')
    Path(maybe_present).read_text()  # finding
    config.remove_section('files')
    removed = config.get('files', 'name', fallback='fixed.txt')
    Path(removed).read_text()
    config.add_section('files')
    restored = config.get('files', 'name', fallback='fixed.txt')
    Path(restored).read_text()  # finding
    config.clear()
    cleared = config.get('files', 'name', fallback='fixed.txt')
    Path(cleared).read_text()
    config.read_dict({'files': {}})
    loaded = config.get('files', 'name', fallback='fixed.txt')
    Path(loaded).read_text()  # finding
"#;
    let dirname = tempfile::tempdir().unwrap();
    std::fs::write(dirname.path().join("views.py"), source).unwrap();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    let findings = nyx_scanner::scan_no_index(dirname.path(), &config).unwrap();
    let actual: BTreeSet<_> = findings
        .iter()
        .filter(|finding| {
            finding.id.starts_with("taint-unsanitised-flow")
                && finding
                    .evidence
                    .as_ref()
                    .is_some_and(|evidence| evidence.sink_caps & Cap::FILE_IO.bits() != 0)
        })
        .map(|finding| finding.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with("# finding").then_some(index + 1))
        .collect();
    assert_eq!(actual, expected, "{findings:#?}");
}
