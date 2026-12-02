use super::*;

#[test]
fn env_read_through_parameter_widens_the_helper_summary() {
    let src = b"const char *var(const char *n) { return getenv(n); }\nconst char *home(void) { return getenv(\"HOME\"); }\n";
    let fc = parse_to_file_cfg(src, "c", Language::from(tree_sitter_c::LANGUAGE));
    let caps = |name: &str| {
        fc.summaries
            .iter()
            .find(|(k, _)| k.name == name)
            .map(|(_, s)| s.source_caps)
            .unwrap()
    };
    assert_eq!(caps("var"), crate::labels::Cap::all());
    assert_eq!(caps("home"), crate::labels::Cap::OPERATOR_CONFIG);
}

#[test]
fn env_read_of_a_variable_the_file_writes_keeps_attacker_caps() {
    use crate::labels::Cap;
    let src = b"import os\ndef f(v):\n    os.environ['APP_DIR'] = v\n    a = os.environ['APP_DIR']\n    b = os.environ['HOME']\n";
    let fc = parse_to_file_cfg(src, "python", Language::from(tree_sitter_python::LANGUAGE));
    assert_eq!(env_source_caps(&fc, src, "a = "), Cap::all());
    assert_eq!(env_source_caps(&fc, src, "b = "), Cap::OPERATOR_CONFIG);

    let src =
        b"package main\nfunc f(v string) {\n os.Setenv(v, \"x\")\n a := os.Getenv(\"HOME\")\n}\n";
    let fc = parse_to_file_cfg(src, "go", Language::from(tree_sitter_go::LANGUAGE));
    assert_eq!(env_source_caps(&fc, src, "a :="), Cap::all());

    let src = b"function f(v) { process.env.TOOL = v; const a = process.env.TOOL; const b = process.env.HOME; }\n";
    let fc = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert_eq!(env_source_caps(&fc, src, "const a"), Cap::all());
    assert_eq!(env_source_caps(&fc, src, "const b"), Cap::OPERATOR_CONFIG);
}

#[test]
fn env_read_beside_a_variable_named_like_its_path_is_unproven() {
    use crate::labels::Cap;
    let src = b"function f(){ const PORT = process.env.PORT; const a = process.env.HOME + env; }\n";
    let fc = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert_eq!(
        env_source_caps(&fc, src, "const PORT"),
        Cap::OPERATOR_CONFIG
    );
    assert_eq!(env_source_caps(&fc, src, "const a"), Cap::all());
}
