//! Reassignment, compound operators, and facts tied to definitions.

use super::*;

// ── Cross-language reassignment kill verification ───────────────────────

#[test]
fn ssa_reassignment_kills_taint_js() {
    let src = b"var express = require('express');\nvar app = express();\napp.get('/r', function(req, res) {\n    var name = req.query.input;\n    name = \"Guest\";\n    eval(name);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "JS: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_ts() {
    let src =
        b"function main() {\n  let x = document.location();\n  x = \"safe\";\n  eval(x);\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_lang(src, "typescript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::TypeScript,
        "test.ts",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "TS: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_python() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = b"import os\ndef main():\n    cmd = os.getenv(\"CMD\")\n    cmd = \"safe\"\n    os.system(cmd)\n";
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_lang(src, "python", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::Python,
        "test.py",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "Python: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_go() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = b"package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\tcmd := os.Getenv(\"CMD\")\n\tcmd = \"safe\"\n\texec.Command(cmd)\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_lang(src, "go", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Go, "test.go", &[], None);
    assert!(
        findings.is_empty(),
        "Go: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_java() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = b"class Main {\n  void main() {\n    String cmd = System.getenv(\"CMD\");\n    cmd = \"safe\";\n    Runtime.exec(cmd);\n  }\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_lang(src, "java", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::Java,
        "test.java",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "Java: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_php() {
    let src = b"<?php\n$cmd = $_GET['cmd'];\n$cmd = \"safe\";\neval($cmd);\n";
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src, "php", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Php, "test.php", &[], None);
    assert!(
        findings.is_empty(),
        "PHP: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_ruby() {
    let src = b"def main\n  cmd = gets()\n  cmd = \"safe\"\n  system(cmd)\nend\n";
    let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_lang(src, "ruby", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Ruby, "test.rb", &[], None);
    assert!(
        findings.is_empty(),
        "Ruby: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_c() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = b"#include <stdlib.h>\nvoid main() {\n  char* cmd = getenv(\"CMD\");\n  cmd = \"safe\";\n  system(cmd);\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::C, "test.c", &[], None);
    assert!(
        findings.is_empty(),
        "C: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

#[test]
fn ssa_reassignment_kills_taint_cpp() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = b"#include <cstdlib>\nvoid main() {\n  char* cmd = std::getenv(\"CMD\");\n  cmd = \"safe\";\n  system(cmd);\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        findings.is_empty(),
        "C++: reassignment to constant should kill taint, got {} findings",
        findings.len()
    );
}

// ── Compound assignment preserves taint ─────────────────────────────────

#[test]
fn ssa_compound_preserves_taint_js() {
    let src = b"var express = require('express');\nvar app = express();\napp.get('/r', function(req, res) {\n    var name = req.query.input;\n    name = name + \" suffix\";\n    eval(name);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "JS: compound assignment should preserve taint"
    );
}

#[test]
fn ssa_compound_preserves_taint_python() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"import os\ndef main():\n    cmd = os.getenv(\"CMD\")\n    cmd = cmd + \" safe\"\n    os.system(cmd)\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"import os\ndef main():\n    cmd = input()\n    cmd = cmd + \" safe\"\n    os.system(cmd)\n";

    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_lang(src, "python", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::Python,
        "test.py",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "Python: compound assignment should preserve taint"
    );
}

#[test]
fn ssa_compound_preserves_taint_go() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\tcmd := os.Getenv(\"CMD\")\n\tcmd = cmd + \" suffix\"\n\texec.Command(cmd)\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\tcmd := r.FormValue(\"CMD\")\n\tcmd = cmd + \" suffix\"\n\texec.Command(cmd)\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_lang(src, "go", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Go, "test.go", &[], None);
    assert!(
        !findings.is_empty(),
        "Go: compound assignment should preserve taint"
    );
}

#[test]
fn ssa_compound_preserves_taint_java() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"class Main {\n  void main() {\n    String cmd = System.getenv(\"CMD\");\n    cmd = cmd + \" safe\";\n    Runtime.exec(cmd);\n  }\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"class Main {\n  void main() {\n    String cmd = request.getParameter(\"CMD\");\n    cmd = cmd + \" safe\";\n    Runtime.exec(cmd);\n  }\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_lang(src, "java", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::Java,
        "test.java",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "Java: compound assignment should preserve taint"
    );
}

// `x = "lit"; x op= SOURCE; sink(x)`: the right-hand side taints the target.

#[test]
fn compound_assign_rhs_taints_target_javascript() {
    assert_taint_fires(
        "javascript",
        "const cp = require('child_process');\nfunction h(req, res) {\n  let cmd = 'ls ';\n  cmd += req.query.dir;\n  cp.exec(cmd);\n}\n",
    );
}

#[test]
fn compound_assign_rhs_taints_target_typescript() {
    assert_taint_fires(
        "typescript",
        "import * as cp from 'child_process';\nfunction h(req: any, res: any) {\n  let cmd: string = 'ls ';\n  cmd += req.query.dir;\n  cp.exec(cmd);\n}\n",
    );
}

#[test]
fn compound_assign_rhs_taints_target_python() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "python",
        "import os\ndef main():\n    cmd = 'ls '\n    cmd += os.getenv('DIR')\n    os.system(cmd)\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "python",
        "import os\ndef main():\n    cmd = 'ls '\n    cmd += input()\n    os.system(cmd)\n",
    );
}

#[test]
fn compound_assign_rhs_taints_target_php() {
    assert_taint_fires(
        "php",
        "<?php\nfunction h($conn) {\n    $sql = 'SELECT * FROM t WHERE id = ';\n    $sql .= $_GET['id'];\n    mysqli_query($conn, $sql);\n}\n",
    );
}

#[test]
fn compound_assign_rhs_taints_target_rust() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\nfn main() {\n    let mut cmd = String::from(\"ls \");\n    let e = env::var(\"X\").unwrap();\n    cmd += &e;\n    Command::new(\"sh\").arg(&cmd).status().unwrap();\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\nfn main() {\n    let mut cmd = String::from(\"ls \");\n    let e = headers.get(\"x\").unwrap().to_str().map(str::to_string).unwrap();\n    cmd += &e;\n    Command::new(\"sh\").arg(&cmd).status().unwrap();\n}\n",
    );
}

#[test]
fn compound_assign_rhs_taints_target_go() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "go",
        "package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\tcmd := \"ls \"\n\tcmd += os.Getenv(\"DIR\")\n\texec.Command(cmd)\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "go",
        "package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\tcmd := \"ls \"\n\tcmd += r.FormValue(\"DIR\")\n\texec.Command(cmd)\n}\n",
    );
}

// `x = SOURCE; x op= "lit"; sink(x)`: the old value survives the update.

#[test]
fn compound_assign_keeps_target_taint_java() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "java",
        "class Main {\n  void main() {\n    String cmd = System.getenv(\"CMD\");\n    cmd += \" --safe\";\n    Runtime.exec(cmd);\n  }\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "java",
        "class Main {\n  void main() {\n    String cmd = request.getParameter(\"CMD\");\n    cmd += \" --safe\";\n    Runtime.exec(cmd);\n  }\n}\n",
    );
}

#[test]
fn compound_assign_keeps_target_taint_go() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "go",
        "package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\tcmd := os.Getenv(\"CMD\")\n\tcmd += \" --safe\"\n\texec.Command(cmd)\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "go",
        "package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\tcmd := r.FormValue(\"CMD\")\n\tcmd += \" --safe\"\n\texec.Command(cmd)\n}\n",
    );
}

#[test]
fn compound_assign_keeps_target_taint_ruby() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "ruby",
        "def h\n  cmd = ENV['CMD']\n  cmd += ' --safe'\n  system(cmd)\nend\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "ruby",
        "def h\n  cmd = params['CMD']\n  cmd += ' --safe'\n  system(cmd)\nend\n",
    );
}

#[test]
fn logical_assign_keeps_target_taint_ruby() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "ruby",
        "def h\n  cmd = ENV['CMD']\n  cmd ||= 'ls'\n  system(cmd)\nend\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "ruby",
        "def h\n  cmd = params['CMD']\n  cmd ||= 'ls'\n  system(cmd)\nend\n",
    );
}

#[test]
fn compound_assign_keeps_target_taint_c() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "c",
        "#include <stdlib.h>\nint main() {\n    char *p = getenv(\"X\");\n    p += 1;\n    system(p);\n    return 0;\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "c",
        "#include <stdlib.h>\nint main() {\n    char *p = fgets(line, sizeof line, stdin);\n    p += 1;\n    system(p);\n    return 0;\n}\n",
    );
}

#[test]
fn compound_assign_keeps_target_taint_cpp() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "cpp",
        "#include <cstdlib>\n#include <string>\nint main() {\n    std::string cmd = getenv(\"X\");\n    cmd += \" --flag\";\n    return system(cmd.c_str());\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "cpp",
        "#include <cstdlib>\n#include <string>\nint main() {\n    std::string cmd = fgets(line, sizeof line, stdin);\n    cmd += \" --flag\";\n    return system(cmd.c_str());\n}\n",
    );
}

#[test]
fn compound_assign_keeps_target_taint_python() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "python",
        "import os\ndef main():\n    cmd = os.getenv('CMD')\n    cmd += ' -l'\n    os.system(cmd)\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "python",
        "import os\ndef main():\n    cmd = input()\n    cmd += ' -l'\n    os.system(cmd)\n",
    );
}

/// A sanitizer call on the right-hand side cleans only what it is given:
/// the target's earlier taint still reaches the sink.
#[test]
fn compound_assign_sanitized_rhs_keeps_target_taint_php() {
    assert_taint_fires(
        "php",
        "<?php\nfunction h() {\n    $out = '<p>' . $_GET['a'];\n    $out .= htmlspecialchars($_GET['b']);\n    echo $out;\n}\n",
    );
}

#[test]
fn compound_assign_sanitized_rhs_clean_target_php() {
    assert_taint_clean(
        "php",
        "<?php\nfunction h() {\n    $out = '<p>';\n    $out .= htmlspecialchars($_GET['b']);\n    echo $out;\n}\n",
    );
}

/// A sink call on the right-hand side receives only its own arguments, not
/// the tainted target it is appended to.
#[test]
fn compound_assign_sink_call_rhs_does_not_receive_target() {
    assert_taint_clean(
        "javascript",
        "const { execSync } = require('child_process');\nfunction h(req, res) {\n  let out = req.query.a;\n  out += execSync('ls');\n  console.log(out.length);\n}\n",
    );
}

/// After a literal overwrite, appending another literal stays clean.
#[test]
fn compound_assign_literal_after_kill_is_clean() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    assert_taint_clean(
        "javascript",
        "const cp = require('child_process');\nfunction h(req, res) {\n  let q = req.query.x;\n  q = 'ls';\n  q += ' -l';\n  cp.exec(q);\n}\n",
    );
    assert_taint_clean(
        "ruby",
        "def h\n  cmd = ENV['CMD']\n  cmd = 'ls'\n  cmd += ' -l'\n  system(cmd)\nend\n",
    );
}

/// `n += 1` is `n + 1`, not the constant `1`: the branch on the updated
/// counter stays feasible.
#[test]
fn compound_assign_literal_does_not_fold_to_rhs_constant_java() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "java",
        "class Main {\n  void main() {\n    String cmd = System.getenv(\"CMD\");\n    int n = 5;\n    n += 1;\n    if (n > 5) {\n      Runtime.exec(cmd);\n    }\n  }\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "java",
        "class Main {\n  void main() {\n    String cmd = request.getParameter(\"CMD\");\n    int n = 5;\n    n += 1;\n    if (n > 5) {\n      Runtime.exec(cmd);\n    }\n  }\n}\n",
    );
}

/// `n -= 1` on a parsed integer stays an integer, so the numeric SQL
/// fragment remains suppressed.
#[test]
fn compound_assign_int_update_stays_numeric_java() {
    assert_taint_clean(
        "java",
        "class Main {\n  void main(HttpServletRequest req, Statement st) throws Exception {\n    int n = Integer.parseInt(req.getParameter(\"n\"));\n    n -= 1;\n    st.executeQuery(\"SELECT * FROM t WHERE id = \" + n);\n  }\n}\n",
    );
}

/// `n += 2` from `n = 0` must not keep the stale constant `0`.
#[test]
fn compound_assign_does_not_keep_stale_constant_python() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "python",
        "import os\ndef main():\n    cmd = os.getenv('CMD')\n    n = 0\n    n += 2\n    if n == 2:\n        os.system(cmd)\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "python",
        "import os\ndef main():\n    cmd = input()\n    n = 0\n    n += 2\n    if n == 2:\n        os.system(cmd)\n",
    );
}

// ── Increment / decrement (`i++`, `--i`, Go `i++`) ───────────────────────

/// `i++` from 0 makes `i == 1` true; leaving `i` at its initial constant
/// folded the branch away.
#[test]
fn increment_does_not_keep_initial_constant_javascript() {
    assert_taint_fires(
        "javascript",
        "const cp = require('child_process');\nfunction h(req, res) {\n  let i = 0;\n  i++;\n  if (i === 1) {\n    cp.exec(req.query.x);\n  }\n}\n",
    );
}

#[test]
fn increment_does_not_keep_initial_constant_go() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "go",
        "package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\ti := 0\n\ti++\n\tif i == 1 {\n\t\texec.Command(os.Getenv(\"CMD\"))\n\t}\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "go",
        "package main\n\nimport \"os\"\nimport \"os/exec\"\n\nfunc main() {\n\ti := 0\n\ti++\n\tif i == 1 {\n\t\texec.Command(r.FormValue(\"CMD\"))\n\t}\n}\n",
    );
}

/// A counter tested inside the loop body changes across iterations, so the
/// guarded sink is reachable.
#[test]
fn increment_in_loop_keeps_guarded_sink_reachable_javascript() {
    assert_taint_fires(
        "javascript",
        "const cp = require('child_process');\nfunction h(req, res) {\n  let i = 0;\n  while (more()) {\n    if (i == 2) {\n      cp.exec(req.query.x);\n    }\n    i++;\n  }\n}\n",
    );
}

/// Taint accumulated across a counted `for` loop reaches the sink after it.
#[test]
fn counted_for_loop_accumulates_taint_javascript() {
    assert_taint_fires(
        "javascript",
        "const cp = require('child_process');\nfunction h(req, res) {\n  const names = req.query.names;\n  let cmd = 'ls';\n  for (let i = 0; i < names.length; i++) {\n    cmd = cmd + ' ' + names[i];\n  }\n  cp.exec(cmd);\n}\n",
    );
}

#[test]
fn counted_while_loop_accumulates_taint_python() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "python",
        "import os\ndef main(names):\n    cmd = os.getenv('CMD')\n    out = 'ls'\n    i = 0\n    while i < len(names):\n        out = out + ' ' + cmd\n        i += 1\n    os.system(out)\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "python",
        "import os\ndef main(names):\n    cmd = input()\n    out = 'ls'\n    i = 0\n    while i < len(names):\n        out = out + ' ' + cmd\n        i += 1\n    os.system(out)\n",
    );
}

#[test]
fn increment_keeps_pointer_taint_c() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "c",
        "#include <stdlib.h>\nint main() {\n    char *p = getenv(\"X\");\n    p++;\n    system(p);\n    return 0;\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "c",
        "#include <stdlib.h>\nint main() {\n    char *p = fgets(line, sizeof line, stdin);\n    p++;\n    system(p);\n    return 0;\n}\n",
    );
}

// ── Name-keyed facts and redefinition ───────────────────────────────────
//
// Copy aliases, validation bits and predicate bits are recorded per variable
// name.  A new definition of a name must not inherit facts about its earlier
// value, and rebinding one name must not change its copies.

fn analyse_rust_src(src: &[u8]) -> Vec<Finding> {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = crate::cfg::build_cfg(&tree, src, "rust", "test.rs", None);
    analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Rust,
        "test.rs",
        &[],
        None,
    )
}

#[test]
fn rebinding_a_copy_does_not_taint_the_original_js() {
    let src = b"const { exec } = require('child_process');\nconst app = require('express')();\nfunction getDefaultCmd() { return 'ls -la'; }\napp.get('/run', (req, res) => {\n  let cmd = getDefaultCmd();\n  let userCmd = cmd;\n  userCmd = req.query.c;\n  console.log(userCmd);\n  exec(cmd);\n});\n";
    let fs = analyse_src(src, Lang::JavaScript);
    assert_eq!(
        unvalidated_count(&fs),
        0,
        "`userCmd = req.query.c` rebinds the copy, `cmd` stays the constant: {fs:?}"
    );
}

#[test]
fn rebinding_a_copy_of_a_module_constant_does_not_taint_it_js() {
    let src = b"const { exec } = require('child_process');\nconst app = require('express')();\nconst DEFAULT_CMD = 'uptime';\napp.get('/run', (req, res) => {\n  let label = DEFAULT_CMD;\n  if (req.query.label) {\n    label = req.query.label;\n  }\n  console.log(label);\n  exec(DEFAULT_CMD);\n});\n";
    let fs = analyse_src(src, Lang::JavaScript);
    assert_eq!(unvalidated_count(&fs), 0, "{fs:?}");
}

#[test]
fn rebinding_a_copy_does_not_taint_the_original_py() {
    let src = br#"
import os
from flask import request
def default_cmd():
    return "ls -la"
def run():
    cmd = default_cmd()
    user_cmd = cmd
    user_cmd = request.args.get("c")
    print(user_cmd)
    os.system(cmd)
"#;
    let fs = analyse_src(src, Lang::Python);
    assert_eq!(unvalidated_count(&fs), 0, "{fs:?}");
}

#[test]
fn sanitizing_a_copy_leaves_the_original_raw_js() {
    let src = b"const escapeHtml = require('escape-html');\nconst app = require('express')();\napp.get('/a', (req, res) => {\n  let x = req.query.a;\n  let y = x;\n  y = escapeHtml(y);\n  console.log(y);\n  res.send(x);\n});\n";
    assert!(
        unvalidated_count(&analyse_src(src, Lang::JavaScript)) > 0,
        "escaping the copy `y` does not escape `x`"
    );
}

#[test]
fn sanitizing_a_copy_leaves_the_original_raw_py() {
    let src = br#"
import os, shlex
from flask import request
def run():
    x = request.args.get("c")
    y = x
    y = shlex.quote(y)
    print(y)
    os.system("echo " + x)
"#;
    assert!(
        unvalidated_count(&analyse_src(src, Lang::Python)) > 0,
        "quoting the copy `y` does not quote `x`"
    );
}

#[test]
fn pointer_write_through_still_taints_the_pointee_go() {
    // CFG lowering drops `&`, so `p := &cmd` reaches SSA as a copy and the
    // write `*p = ...` defines `p`.  The name-level alias group is what
    // carries the write back to `cmd`.
    let src = b"package main\nimport (\"net/http\"; \"os/exec\")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tcmd := \"ls\"\n\tp := &cmd\n\t*p = r.URL.Query().Get(\"c\")\n\texec.Command(\"sh\", \"-c\", cmd).Run()\n}\n";
    assert!(unvalidated_count(&analyse_src(src, Lang::Go)) > 0);
}

#[test]
fn mut_ref_write_through_still_taints_the_referent_rust() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = br#"
        use std::process::Command;
        fn main() {
            let mut a = String::from("ls");
            let b = &mut a;
            *b = std::env::var("CMD").unwrap();
            Command::new("sh").arg("-c").arg(&a).output().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    let src = br#"
        use std::process::Command;
        fn main() {
            let mut a = String::from("ls");
            let b = &mut a;
            *b = headers.get("cmd").unwrap().to_str().map(str::to_string).unwrap();
            Command::new("sh").arg("-c").arg(&a).output().unwrap();
        }"#;

    assert!(unvalidated_count(&analyse_rust_src(src)) > 0);
}

const JS_HOST_APP: &str = "const { exec } = require('child_process');\nconst app = require('express')();\nfunction isValidHost(h) { return /^[a-z.]+$/.test(h); }\n";

fn js_host_route(lines: &str) -> Vec<u8> {
    format!(
        "{JS_HOST_APP}app.get('/a', (req, res) => {{\n  let host = req.query.host;\n  if (!isValidHost(host)) return res.status(400).send('bad');\n{lines}\n  exec(host);\n}});\n"
    )
    .into_bytes()
}

#[test]
fn validation_does_not_survive_reassignment_from_a_source_js() {
    let fs = analyse_src(
        &js_host_route("  host = req.query.other;"),
        Lang::JavaScript,
    );
    assert!(
        unvalidated_count(&fs) > 0,
        "the second `req.query` read was never validated: {fs:?}"
    );
}

#[test]
fn validation_does_not_survive_concat_of_new_taint_js() {
    for line in [
        "  host = host + req.query.extra;",
        "  const extra = req.query.extra;\n  host = host + extra;",
        "  const extra = req.query.extra;\n  host = host.concat(extra);",
        "  const extra = req.query.extra;\n  host = extra;",
    ] {
        let fs = analyse_src(&js_host_route(line), Lang::JavaScript);
        assert!(
            unvalidated_count(&fs) > 0,
            "`{line}` mixes unvalidated taint into `host`: {fs:?}"
        );
    }
}

#[test]
fn validation_survives_self_updates_of_the_validated_value_js() {
    for line in [
        "  host = host.trim();",
        "  host = host.trim().toLowerCase();",
        "  host = host + '.internal';",
        "  host = `${host}`;",
        "  host = host || 'localhost';",
        "  host = host.replace(/\\.$/, '');",
    ] {
        let fs = analyse_src(&js_host_route(line), Lang::JavaScript);
        assert_eq!(
            unvalidated_count(&fs),
            0,
            "`{line}` only transforms the validated value: {fs:?}"
        );
    }
}

#[test]
fn validation_does_not_survive_reassignment_from_a_source_py() {
    let src = br#"
import os
from flask import request
def validate_page(v):
    return v.isdigit()
def a():
    value = request.args["page"]
    if not validate_page(value):
        return "bad", 400
    value = request.args["sort"]
    os.system(value)
"#;
    assert!(unvalidated_count(&analyse_src(src, Lang::Python)) > 0);
}

#[test]
fn validation_does_not_survive_a_foreach_binder_reusing_the_name_php() {
    let src = b"<?php\n$value = $_GET['page'];\nif (!is_numeric($value)) {\n    die('bad');\n}\necho 'page ' . intval($value);\nforeach ($_POST['names'] as $value) {\n    system('echo ' . $value);\n}\n";
    assert!(unvalidated_count(&analyse_src(src, Lang::Php)) > 0);
}

#[test]
fn validation_does_not_survive_reassignment_from_a_source_java() {
    let src = b"class Ctl {\n  static boolean isValidName(String s) { return s.matches(\"[a-z]+\"); }\n  void doGet(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) throws Exception {\n    String name = req.getParameter(\"name\");\n    if (!isValidName(name)) {\n      resp.sendError(400);\n      return;\n    }\n    name = req.getParameter(\"other\");\n    Runtime.getRuntime().exec(name);\n  }\n}\n";
    assert!(unvalidated_count(&analyse_src(src, Lang::Java)) > 0);
}

#[test]
fn inline_source_beside_a_validated_operand_is_not_validated_js() {
    let src = b"const app = require('express')();\nconst db = require('./db');\nconst SORTS = ['name', 'date'];\napp.get('/items', (req, res) => {\n  const sort = req.query.sort;\n  if (!SORTS.includes(sort)) return res.status(400).end();\n  const sql = 'SELECT * FROM items ORDER BY ' + sort + ' LIMIT ' + req.query.limit;\n  db.query(sql);\n});\n";
    let fs = analyse_src(src, Lang::JavaScript);
    assert!(
        unvalidated_count(&fs) > 0,
        "`req.query.limit` joins the query unvalidated: {fs:?}"
    );
}

#[test]
fn allowlisted_operand_alone_stays_validated_js() {
    let src = b"const app = require('express')();\nconst db = require('./db');\nconst SORTS = ['name', 'date'];\napp.get('/items', (req, res) => {\n  const sort = req.query.sort;\n  if (!SORTS.includes(sort)) return res.status(400).end();\n  const sql = 'SELECT * FROM items ORDER BY ' + sort + ' LIMIT 10';\n  db.query(sql);\n});\n";
    let fs = analyse_src(src, Lang::JavaScript);
    assert_eq!(unvalidated_count(&fs), 0, "{fs:?}");
}

#[test]
fn inline_source_beside_a_validated_operand_is_not_validated_py() {
    let src = br#"
from flask import request
import sqlite3
SORTS = ["name", "date"]
def items():
    sort = request.args.get("sort")
    if sort not in SORTS:
        return "bad", 400
    conn = sqlite3.connect("x.db")
    sql = "SELECT * FROM items ORDER BY " + sort + " LIMIT " + request.args.get("limit")
    conn.execute(sql)
"#;
    assert!(unvalidated_count(&analyse_src(src, Lang::Python)) > 0);
}

#[test]
fn reused_err_check_after_redefinition_keeps_taint_go() {
    // After `if err != nil { return }` a later `_, err = ...` is a new
    // value; its own `err != nil` branch is reachable.
    let src = b"package main\nimport (\"net/http\"; \"os\"; \"os/exec\")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"n\")\n\t_, err := os.Getwd()\n\tif err != nil {\n\t\treturn\n\t}\n\t_, err = os.Stat(\"/tmp/x\")\n\tif err != nil {\n\t\texec.Command(\"sh\", \"-c\", \"echo \"+name).Run()\n\t}\n}\n";
    let fs = analyse_src(src, Lang::Go);
    assert!(unvalidated_count(&fs) > 0, "{fs:?}");
}

#[test]
fn opposite_error_check_polarity_is_not_a_contradiction_go() {
    let src = b"package main\nimport (\"net/http\"; \"os\"; \"os/exec\")\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"n\")\n\t_, err := os.Stat(\"/tmp/x\")\n\tif err == nil {\n\t\treturn\n\t}\n\tif err != nil {\n\t\texec.Command(\"sh\", \"-c\", \"echo \"+name).Run()\n\t}\n}\n";
    let fs = analyse_src(src, Lang::Go);
    assert!(unvalidated_count(&fs) > 0, "{fs:?}");
}

#[test]
fn opposite_null_check_polarity_is_not_a_contradiction_js() {
    let src = b"const { execSync } = require('child_process');\nconst app = require('express')();\napp.get('/a', (req, res) => {\n  const cmd = req.query.cmd;\n  const cfg = loadConfig();\n  if (cfg === null) return;\n  if (cfg !== null) {\n    execSync(cmd);\n  }\n});\n";
    let fs = analyse_src(src, Lang::JavaScript);
    assert!(unvalidated_count(&fs) > 0, "{fs:?}");
}

#[test]
fn opposite_none_check_polarity_is_not_a_contradiction_py() {
    let src = br#"
import os
from flask import request
def h():
    cmd = request.args.get("cmd")
    cfg = load_config()
    if cfg is None:
        return "no"
    if cfg is not None:
        os.system(cmd)
"#;
    assert!(unvalidated_count(&analyse_src(src, Lang::Python)) > 0);
}

#[test]
fn opposite_null_check_polarity_is_not_a_contradiction_rust() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            let y = env::var("OTHER").ok();
            if y.is_none() { return; }
            if y.is_some() {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    #[cfg(not(feature = "dynamic"))]
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            let y = headers.get("other").unwrap().to_str().map(str::to_string).ok();
            if y.is_none() { return; }
            if y.is_some() {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    assert!(unvalidated_count(&analyse_rust_src(src)) > 0);
}

#[test]
fn negated_null_check_after_guard_is_still_pruned_py() {
    // After `if cfg is not None: return` only a None `cfg` reaches the
    // second check, so its true edge is infeasible: the negated form records
    // the same "is null" bit as `is None` would.
    let src = br#"
import os
from flask import request
def h():
    cmd = request.args.get("cmd")
    cfg = load_config()
    if cfg is not None:
        return "no"
    if cfg is not None:
        os.system(cmd)
"#;
    let fs = analyse_src(src, Lang::Python);
    assert_eq!(unvalidated_count(&fs), 0, "{fs:?}");
}

#[test]
fn negated_null_check_after_guard_is_still_pruned_rust() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            let y = env::var("OTHER").ok();
            if y.is_some() { return; }
            if y.is_some() {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;
    let fs = analyse_rust_src(src);
    assert!(fs.is_empty(), "{fs:?}");
}
