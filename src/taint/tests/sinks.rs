//! Sink arguments, receiver classification, and effect boundaries.

use super::*;

// ── Sink checks: interpolated parameterized queries ──────────────────────

#[test]
fn interpolated_query_text_with_placeholder_still_fires() {
    let py = b"import sqlite3\nfrom flask import request\n\ndef f():\n    sort = request.args.get(\"sort\")\n    limit = request.args.get(\"limit\")\n    cur = sqlite3.connect(\"a.db\").cursor()\n    cur.execute(f\"SELECT * FROM users ORDER BY {sort} LIMIT ?\", (limit,))\n";
    assert!(
        !analyse_src(py, Lang::Python).is_empty(),
        "py: the interpolated ORDER BY column is injectable even with a bound LIMIT"
    );
    let py_concat = b"import sqlite3\nfrom flask import request\n\ndef f():\n    sort = request.args.get(\"sort\")\n    cur = sqlite3.connect(\"a.db\").cursor()\n    cur.execute(\"SELECT * FROM users ORDER BY \" f\"{sort}\" \" LIMIT ?\", (10,))\n";
    assert!(!analyse_src(py_concat, Lang::Python).is_empty());
    let rb = b"class UsersController < ApplicationController\n  def search\n    q = params[:q]\n    @users = User.where(\"name LIKE '%#{q}%' AND active = ?\", true)\n  end\nend\n";
    assert!(
        !analyse_src(rb, Lang::Ruby).is_empty(),
        "rb: interpolation in the where fragment is injectable"
    );
}

#[test]
fn bound_value_next_to_constant_interpolation_stays_quiet() {
    // The interpolated part is a constant and the user value is bound: the
    // bind value is not the injection vector.
    let py = b"import sqlite3\nfrom flask import request\nTABLE = \"users\"\n\ndef f():\n    uid = request.args.get(\"id\")\n    cur = sqlite3.connect(\"a.db\").cursor()\n    cur.execute(f\"SELECT * FROM {TABLE} WHERE id = ?\", (uid,))\n";
    assert!(
        analyse_src(py, Lang::Python).is_empty(),
        "py: a bound value must not fire just because the query text is interpolated"
    );
    let rb = b"class UsersController < ApplicationController\n  def by_table\n    q = params[:q]\n    @users = User.where(\"#{User.table_name}.name = ?\", q)\n  end\nend\n";
    assert!(analyse_src(rb, Lang::Ruby).is_empty());
}

// ── Sink checks: tainted receiver with literal arguments ─────────────────

#[test]
fn tainted_path_receiver_with_literal_args_reaches_the_sink() {
    for call in [
        "p.write_text(\"pwned\")",
        "p.read_text(\"utf-8\")",
        "p.open(\"w\")",
        "p.read_bytes()",
    ] {
        let src = format!(
            "from pathlib import Path\nfrom flask import request\n\ndef f():\n    p = Path(request.args[\"f\"])\n    {call}\n"
        );
        assert!(
            !analyse_src(src.as_bytes(), Lang::Python).is_empty(),
            "{call}: the receiver is the attacker's path"
        );
    }
}

#[test]
fn untainted_path_receiver_with_literal_args_stays_quiet() {
    let src = b"from pathlib import Path\n\ndef f():\n    p = Path(\"/srv/static/index.html\")\n    p.write_text(\"x\")\n    return p.read_text(\"utf-8\")\n";
    assert!(analyse_src(src, Lang::Python).is_empty());
}

#[test]
fn tainted_http_client_receiver_with_literal_path_reaches_the_sink() {
    let src = b"require 'net/http'\nclass ProxyController < ApplicationController\n  def status\n    http = Net::HTTP.new(params[:host], 80)\n    res = http.get(\"/status\")\n  end\nend\n";
    assert!(
        !analyse_src(src, Lang::Ruby).is_empty(),
        "Net::HTTP.new(tainted host).get(literal) requests the attacker's host"
    );
    let fixed = b"require 'net/http'\nclass ProxyController < ApplicationController\n  def status\n    http = Net::HTTP.new(\"internal.example.com\", 80)\n    res = http.get(\"/status\")\n  end\nend\n";
    assert!(analyse_src(fixed, Lang::Ruby).is_empty());
}

#[test]
fn tainted_untyped_receiver_with_literal_args_stays_quiet() {
    // A receiver with no handle type is not the sink subject: the literal
    // argument call has no payload.
    let src = b"var express = require('express');\nvar app = express();\napp.get('/x', function(req, res) {\n  var re = new RegExp(req.query.r);\n  re.exec('abc');\n  res.send('ok');\n});\n";
    assert!(analyse_src(src, Lang::JavaScript).is_empty());
}

/// Run the taint engine on `src` and return `(sink line-independent cap bits)`
/// for each finding, so tests can tell the SQL finding from a response one.
fn sql_result_flow_caps(
    src: &[u8],
    lang_name: &str,
    lang: Lang,
    ts: tree_sitter::Language,
    file: &str,
) -> Vec<u32> {
    let file_cfg = parse_lang(src, lang_name, ts);
    analyse_file(&file_cfg, &file_cfg.summaries, None, lang, file, &[], None)
        .iter()
        .map(|f| f.effective_sink_caps.bits())
        .collect()
}

/// The rows a parameterised query returns do not carry the bound value's
/// taint, so reaching `res.send` is clean (JS, pg-style gate).
#[test]
fn js_sql_bind_param_result_is_clean() {
    let src = br#"const { Pool } = require('pg');
const pool = new Pool();
async function handler(req, res) {
  const id = req.query.id;
  const r = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
  res.send(r.rows);
}
"#;
    let ts = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let caps = sql_result_flow_caps(src, "javascript", Lang::JavaScript, ts, "test.js");
    assert!(
        caps.is_empty(),
        "bound value must not taint the result; got {caps:?}"
    );
}

/// Tainted SQL text still fires the SQLi finding, and the rows keep the
/// taint, so they still reach the response sink.
#[test]
fn js_sql_text_taint_fires_and_result_stays_tainted() {
    let src = br#"const { Pool } = require('pg');
const pool = new Pool();
async function handler(req, res) {
  const id = req.query.id;
  const r = await pool.query('SELECT * FROM users WHERE id = ' + id);
  res.send(r.rows);
}
"#;
    let ts = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let caps = sql_result_flow_caps(src, "javascript", Lang::JavaScript, ts, "test.js");
    let sql = crate::labels::Cap::SQL_QUERY.bits();
    assert!(
        caps.iter().any(|c| c & sql != 0),
        "missing SQLi finding: {caps:?}"
    );
    assert!(
        caps.iter().any(|c| c & sql == 0),
        "result of a tainted query text must still reach the response sink: {caps:?}"
    );
}

/// Python DB-API: a bound parameter does not taint the fetched rows.
#[test]
fn python_sql_bind_param_result_is_clean() {
    let src = br#"
import sqlite3
from flask import Flask, request, jsonify
def handler():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    rows = cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    conn.close()
    return jsonify(rows)
"#;
    let ts = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let caps = sql_result_flow_caps(src, "python", Lang::Python, ts, "test.py");
    assert!(
        caps.is_empty(),
        "bound value must not taint the rows; got {caps:?}"
    );
}

/// Python DB-API: tainted query text still fires and the rows stay tainted.
#[test]
fn python_sql_text_taint_fires() {
    let src = br#"
import sqlite3
from flask import Flask, request, jsonify
def handler():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    rows = cur.execute("SELECT * FROM users WHERE id = " + uid)
    conn.close()
    return jsonify(rows)
"#;
    let ts = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let caps = sql_result_flow_caps(src, "python", Lang::Python, ts, "test.py");
    let sql = crate::labels::Cap::SQL_QUERY.bits();
    assert!(
        caps.iter().any(|c| c & sql != 0),
        "missing SQLi finding: {caps:?}"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn php_public_address_check_clears_ssrf_on_resolved_url() {
    const CHECK: &str = "FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE";
    let head = "<?php\n$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n";
    let reject = format!("if (filter_var($ip, {CHECK}) === false) {{ exit; }}\n");
    // Each fetch goes to the checked URL with a curl handle that does not
    // follow redirects (libcurl's default, or CURLOPT_FOLLOWLOCATION off).
    let safe = [
        format!("{head}{reject}$ch = curl_init($url);\n$r = curl_exec($ch);\n"),
        format!(
            "{head}if (!filter_var($ip, {CHECK})) {{ die('no'); }}\n$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);\n$r = curl_exec($ch);\ncurl_close($ch);\n"
        ),
        format!(
            "{head}if (filter_var($ip, {CHECK})) {{ $ch = curl_init(); curl_setopt($ch, CURLOPT_URL, $url); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, 0); $r = curl_exec($ch); }}\n"
        ),
        format!(
            "{head}{reject}error_log('fetch ' . $url);\n$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\n$r = curl_exec($ch);\n"
        ),
    ];
    for src in &safe {
        assert_eq!(php_findings(src.as_bytes()), 0, "{src}");
    }
    let vulnerable = [
        // Loopback passes without the reserved-range flag.
        format!(
            "{head}if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE) === false) {{ exit; }}\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // The request is made on the reject edge.
        format!(
            "{head}if (filter_var($ip, {CHECK}) === false) {{ $r = file_get_contents($url); exit; }}\n"
        ),
        // A string built from the checked URL names another host.
        format!("{head}{reject}$target = $url . '@10.0.0.1/';\n$r = file_get_contents($target);\n"),
        // The user part is checked, not the host.
        format!(
            "<?php\n$url = $_GET['url'];\n$user = parse_url($url, PHP_URL_USER);\n$ip = gethostbyname($user);\nif (filter_var($ip, {CHECK}) === false) {{ exit; }}\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // The checked address was not resolved from the fetched URL.
        format!(
            "<?php\n$url = $_GET['url'];\n$ip = gethostbyname($_GET['h']);\nif (filter_var($ip, {CHECK}) === false) {{ exit; }}\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // file_get_contents follows redirects with the default context.
        format!("{head}{reject}$r = file_get_contents($url);\n"),
        // curl follows redirects once CURLOPT_FOLLOWLOCATION is on.
        format!(
            "{head}{reject}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);\n$r = curl_exec($ch);\n"
        ),
        // A run-time option value may turn redirects on.
        format!(
            "{head}{reject}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, $follow);\n$r = curl_exec($ch);\n"
        ),
        // An option array may turn redirects on.
        format!(
            "{head}{reject}$ch = curl_init($url);\ncurl_setopt_array($ch, [CURLOPT_FOLLOWLOCATION => true]);\n$r = curl_exec($ch);\n"
        ),
        // A derived string reaches a local fetch wrapper.
        format!(
            "<?php\nfunction fetch($t) {{ $c = curl_init($t); return curl_exec($c); }}\n$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n{reject}echo fetch($url . '@127.0.0.1/');\n"
        ),
    ];
    for src in &vulnerable {
        assert!(php_ssrf_findings(src) >= 1, "{src}");
    }
}

#[cfg(not(feature = "dynamic"))]
/// SSRF findings of a PHP source, for the public-address check tests.
fn php_ssrf_findings(src: &str) -> usize {
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src.as_bytes(), "php", lang);
    analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Php,
        "test.php",
        &[],
        None,
    )
    .iter()
    .filter(|f| f.effective_sink_caps.contains(Cap::SSRF))
    .count()
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn php_public_address_check_needs_the_proven_handle_and_string() {
    const CHECK: &str = "if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) { die('blocked'); }\n";
    let head = format!(
        "$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n{CHECK}"
    );
    let safe = [
        // A constant default joins the checked URL before a curl fetch.
        format!(
            "<?php\n{head}if (!preg_match('/\\.xml$/', $url)) {{ $url = 'https://example.com/default.xml'; }}\n$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);\n$r = curl_exec($ch);\n"
        ),
        // Inside a function, the handle set up and run with nothing between.
        format!(
            "<?php\nfunction fetch_meta() {{\n{head}$ch = curl_init();\ncurl_setopt($ch, CURLOPT_URL, $url);\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, 0);\n$out = curl_exec($ch);\ncurl_close($ch);\nreturn htmlspecialchars($out);\n}}\necho fetch_meta();\n"
        ),
        // Top-level script inside try, with protocol options.
        format!(
            "<?php\ntry {{\n{head}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_RETURNTRANSFER, true);\ncurl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);\ncurl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);\ncurl_setopt($ch, CURLOPT_TIMEOUT, 10);\n$m = curl_exec($ch);\ncurl_close($ch);\necho htmlspecialchars($m);\n}} catch (Throwable $e) {{\nerror_log($e->getMessage());\n}}\n"
        ),
    ];
    for src in &safe {
        assert_eq!(php_ssrf_findings(src), 0, "{src}");
    }
    let vulnerable = [
        // The handle comes from a factory that turns redirects on.
        format!(
            "<?php\nfunction http_handle() {{ $ch = curl_init(); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); return $ch; }}\nfunction proxy() {{\n{head}$ch = http_handle();\ncurl_setopt($ch, CURLOPT_URL, $url);\n$d = curl_exec($ch);\necho htmlspecialchars($d);\n}}\nproxy();\n"
        ),
        // The handle is kept on the object; the constructor turns redirects on.
        format!(
            "<?php\nclass W {{\nprivate $ch;\npublic function __construct() {{ $this->ch = curl_init(); curl_setopt($this->ch, CURLOPT_FOLLOWLOCATION, true); }}\npublic function send() {{\n{head}$ch = $this->ch;\ncurl_setopt($ch, CURLOPT_URL, $url);\nreturn curl_exec($ch);\n}}\n}}\n"
        ),
        // A copy of a template handle that follows redirects.
        format!(
            "<?php\n$tpl = curl_init();\ncurl_setopt($tpl, CURLOPT_FOLLOWLOCATION, true);\n{head}$ch = curl_copy_handle($tpl);\ncurl_setopt($ch, CURLOPT_URL, $url);\necho htmlspecialchars(curl_exec($ch));\n"
        ),
        // A phi joins the checked URL with a default before file_get_contents.
        format!(
            "<?php\n{head}if (!preg_match('/\\.png$/i', $url)) {{ $url = 'https://example.com/a.png'; }}\n$img = file_get_contents($url);\n"
        ),
        // The same through if/else into another variable.
        format!(
            "<?php\n{head}if (isset($_GET['d'])) {{ $src = 'https://example.com/rss.xml'; }} else {{ $src = $url; }}\n$x = file_get_contents($src);\n"
        ),
        // A top-level helper reaches the handle through `global`.
        format!(
            "<?php\nfunction tune() {{ global $ch; curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); }}\n{head}$ch = curl_init($url);\ntune();\n$r = curl_exec($ch);\n"
        ),
        // An included file may set options on the handle.
        format!(
            "<?php\n{head}$ch = curl_init($url);\ninclude __DIR__ . '/curl_defaults.php';\n$r = curl_exec($ch);\n"
        ),
        // One branch creates a handle that follows redirects.
        format!(
            "<?php\n{head}if (isset($_GET['f'])) {{ $ch = curl_init(); curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); }} else {{ $ch = curl_init(); }}\ncurl_setopt($ch, CURLOPT_URL, $url);\n$r = curl_exec($ch);\n"
        ),
        // A function makes its handle global and calls a helper that tunes it.
        format!(
            "<?php\nfunction tune() {{ global $ch; curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); }}\nfunction fetch() {{\nglobal $ch;\n{head}$ch = curl_init($url);\ntune();\nreturn curl_exec($ch);\n}}\necho fetch();\n"
        ),
        // The URL is rebuilt after the check; SSA copy propagation shows the
        // rebuilt string as the checked value.
        format!(
            "<?php\n{head}$url = $url . '@127.0.0.1:6379/';\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        format!(
            "<?php\n{head}$target = $url . '@127.0.0.1/';\n$ch = curl_init();\ncurl_setopt($ch, CURLOPT_URL, $target);\n$r = curl_exec($ch);\n"
        ),
        // `extract` may overwrite the checked variable.
        format!("<?php\n{head}extract($_POST);\n$ch = curl_init($url);\n$r = curl_exec($ch);\n"),
        // A run-time value is computed between creating and running the handle.
        format!(
            "<?php\nfunction ua() {{ global $ch; curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true); return 'x'; }}\n{head}$ch = curl_init($url);\ncurl_setopt($ch, CURLOPT_USERAGENT, ua());\n$r = curl_exec($ch);\n"
        ),
        // The filtered variable is reassigned from another lookup before the
        // filter; copy propagation folds the assignment away.
        format!(
            "<?php\n$url = $_GET['url'];\n$host = parse_url($url, PHP_URL_HOST);\n$ip = gethostbyname($host);\n$pub = gethostbyname('example.com');\n$ip = $pub;\n{CHECK}$ch = curl_init($url);\n$r = curl_exec($ch);\n"
        ),
        // Control: the checked URL fetched directly with file_get_contents.
        format!("<?php\n{head}$img = file_get_contents($url);\n"),
    ];
    for src in &vulnerable {
        assert!(php_ssrf_findings(src) >= 1, "{src}");
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn reading_process_output_keeps_the_next_call_independent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.js");
    std::fs::write(
        path,
        br#"const {execFileSync, execSync} = require('node:child_process');
        function report() {
            const network = execFileSync('iwgetid', ['--raw']).toString();
            const count = execFileSync('node', ['-p','42']).toString();
            console.log(network);
            return execSync('echo ' + count);
        }"#,
    )
    .unwrap();
    let findings = crate::scan_no_index(dir.path(), &crate::utils::Config::default()).unwrap();
    assert!(
        !findings
            .iter()
            .any(|f| f.id.starts_with("taint-unsanitised-flow"))
    );
}
