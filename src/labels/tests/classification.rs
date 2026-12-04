use super::super::receivers::aliased_receiver_text;
use super::*;

#[test]
fn handler_param_names_exact_and_prefix() {
    // Exact names still match.
    assert!(is_js_ts_handler_param_name("cmd"));
    assert!(is_js_ts_handler_param_name("input"));
    assert!(is_js_ts_handler_param_name("userId"));
    assert!(is_js_ts_handler_param_name("USERID"));
    // camelCase `user*` prefix.
    assert!(is_js_ts_handler_param_name("userCmd"));
    assert!(is_js_ts_handler_param_name("userData"));
    assert!(is_js_ts_handler_param_name("userPath"));
    // snake_case prefix.
    assert!(is_js_ts_handler_param_name("user_cmd"));
    // Bare `user` does not match (no distinguishing suffix).
    assert!(!is_js_ts_handler_param_name("user"));
    assert!(!is_js_ts_handler_param_name("userx"));
    // Other names unaffected.
    assert!(!is_js_ts_handler_param_name("url"));
    assert!(!is_js_ts_handler_param_name("value"));
}

#[test]
fn classify_none_extra_unchanged() {
    // Built-in rule: innerHTML → Sink(HTML_ESCAPE)
    let result = classify("javascript", "innerHTML", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::HTML_ESCAPE)));

    // Non-existent should still be None
    let result = classify("javascript", "myCustomFunc", None);
    assert_eq!(result, None);
}

#[test]
fn classify_extra_rules_take_priority() {
    let extras = vec![RuntimeLabelRule {
        matchers: vec!["escapeHtml".into()],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: false,
    }];

    let result = classify("javascript", "escapeHtml", Some(&extras));
    assert_eq!(result, Some(DataLabel::Sanitizer(Cap::HTML_ESCAPE)));

    // Built-in rules still work
    let result = classify("javascript", "innerHTML", Some(&extras));
    assert_eq!(result, Some(DataLabel::Sink(Cap::HTML_ESCAPE)));
}

#[test]
fn classify_extra_overrides_builtin() {
    // Override innerHTML to be a sanitizer (contrived but tests priority)
    let extras = vec![RuntimeLabelRule {
        matchers: vec!["innerHTML".into()],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: false,
    }];

    let result = classify("javascript", "innerHTML", Some(&extras));
    assert_eq!(result, Some(DataLabel::Sanitizer(Cap::HTML_ESCAPE)));
}

#[test]
fn classify_location_href_is_sink() {
    let result = classify("javascript", "location.href", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::URL_ENCODE)));
}

#[test]
fn classify_bare_href_is_none() {
    // Bare "href" should NOT be a sink, only "location.href" and variants
    let result = classify("javascript", "href", None);
    assert_eq!(result, None);
}

#[test]
fn classify_case_insensitive_is_default() {
    let extras = vec![RuntimeLabelRule {
        matchers: vec!["myCustomSink".into()],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: false,
    }];
    // Default case_sensitive=false: case-insensitive match
    let result = classify("javascript", "MYCUSTOMSINK", Some(&extras));
    assert_eq!(result, Some(DataLabel::Sink(Cap::HTML_ESCAPE)));
}

#[test]
fn classify_case_sensitive_exact_match() {
    let extras = vec![RuntimeLabelRule {
        matchers: vec!["MyExactSink".into()],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: true,
    }];
    // Exact case matches
    let result = classify("javascript", "MyExactSink", Some(&extras));
    assert_eq!(result, Some(DataLabel::Sink(Cap::HTML_ESCAPE)));
    // Wrong case does NOT match
    let result = classify("javascript", "myexactsink", Some(&extras));
    assert_eq!(result, None);
}

#[test]
fn classify_case_sensitive_prefix() {
    let extras = vec![RuntimeLabelRule {
        matchers: vec!["Sanitize_".into()],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: true,
    }];
    // Correct case prefix matches
    let result = classify("javascript", "Sanitize_input", Some(&extras));
    assert_eq!(result, Some(DataLabel::Sanitizer(Cap::HTML_ESCAPE)));
    // Wrong case does NOT match
    let result = classify("javascript", "sanitize_input", Some(&extras));
    assert_eq!(result, None);
}

// CVE Hunt Session 2 (Go CVE-2024-31450 Owncast path traversal):
// mutating filesystem helpers (`os.Remove`, `os.WriteFile`,
// `os.RemoveAll`, `ioutil.WriteFile`) sink path-traversal flows that
// the prior Go ruleset only saw on the read side (`os.Open`,
// `os.ReadFile`).
#[test]
fn classify_go_os_remove_is_file_io_sink() {
    let result = classify("go", "os.Remove", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::FILE_IO)));
}

#[test]
fn classify_go_os_write_file_is_file_io_sink() {
    let result = classify("go", "os.WriteFile", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::FILE_IO)));
}

#[test]
fn classify_go_os_remove_all_is_file_io_sink() {
    let result = classify("go", "os.RemoveAll", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::FILE_IO)));
}

// Listing, creating, moving, linking and permission calls take a path too.
// Metadata reads and the symlink resolver a confinement check uses do not.
#[test]
fn classify_go_path_operations_are_file_io_sinks() {
    for callee in [
        "os.ReadDir",
        "os.MkdirAll",
        "os.Rename",
        "os.Symlink",
        "os.Link",
        "os.Chmod",
        "ioutil.ReadDir",
        "filepath.WalkDir",
        "http.Dir",
    ] {
        assert_eq!(
            classify("go", callee, None),
            Some(DataLabel::Sink(Cap::FILE_IO)),
            "{callee}"
        );
    }
    for callee in [
        "os.Stat",
        "os.Lstat",
        "filepath.EvalSymlinks",
        "filepath.Abs",
    ] {
        assert_eq!(classify("go", callee, None), None, "{callee}");
    }
}

// CVE Hunt Session 6 (Go CVE-2026-41422 daptin SQL injection): goqu's
// raw SQL literal builders `goqu.L(s)` / `goqu.Lit(s)` insert `s`
// verbatim into the generated query.  Modeled by name as SQL_QUERY
// sinks; the safe siblings `goqu.I` (identifier), `goqu.C`, `goqu.T`,
// `goqu.V`, `goqu.SUM`, `goqu.COUNT`, etc. are typed and stay
// unlabeled.
#[test]
fn classify_go_goqu_l_is_sql_query_sink() {
    let result = classify("go", "goqu.L", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::SQL_QUERY)));
}

#[test]
fn classify_go_goqu_lit_is_sql_query_sink() {
    let result = classify("go", "goqu.Lit", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::SQL_QUERY)));
}

#[test]
fn classify_go_goqu_i_is_not_sink() {
    let result = classify("go", "goqu.I", None);
    assert_eq!(result, None);
}

// CVE-2024-37896 (gin-vue-admin ORDER BY injection):
// GORM query-builder methods take a raw SQL fragment at arg 0.  The
// terminal / assigned form (`db = db.Order(x)`) resolves by suffix on a
// `db`-named receiver; the `GormDb.<verb>` variant covers `gorm.Open`-typed
// receivers with other names.  Each is also a payload-arg-0 gate so the
// parameterised `db.Where("col = ?", val)` form stays silent.
#[test]
fn classify_go_gorm_order_is_sql_query_sink() {
    assert_eq!(
        classify("go", "db.Order", None),
        Some(DataLabel::Sink(Cap::SQL_QUERY))
    );
}

#[test]
fn classify_go_gorm_where_and_group_are_sql_query_sinks() {
    assert_eq!(
        classify("go", "db.Where", None),
        Some(DataLabel::Sink(Cap::SQL_QUERY))
    );
    assert_eq!(
        classify("go", "db.Group", None),
        Some(DataLabel::Sink(Cap::SQL_QUERY))
    );
}

#[test]
fn classify_go_gorm_typed_order_is_sql_query_sink() {
    assert_eq!(
        classify("go", "GormDb.Order", None),
        Some(DataLabel::Sink(Cap::SQL_QUERY))
    );
}

#[test]
fn classify_go_gorm_where_gate_targets_payload_arg_zero() {
    let no_kw = |_: &str| None;
    let no_kw_present = |_: &str| false;
    let result = classify_gated_sink("go", "db.Where", |_| None, no_kw, no_kw_present);
    let m = result
        .iter()
        .find(|m| m.label == DataLabel::Sink(Cap::SQL_QUERY))
        .expect("expected SQL_QUERY gate for db.Where");
    // SQL string at arg 0; bind values at arg 1+ travel the parameterised
    // path and must not be scanned for taint.
    assert_eq!(m.payload_args, &[0]);
}

#[test]
fn classify_go_non_gorm_db_method_is_not_sink() {
    // A non-GORM builder method must not become a SQL sink just because the
    // receiver ends in `db`.
    assert_eq!(classify("go", "db.Limit", None), None);
    assert_eq!(classify("go", "db.Offset", None), None);
}

// CVE Hunt Session 2 (Go CVE-2023-3188 Owncast SSRF):
// `http.DefaultClient.Get/Post/Head/Do/PostForm` is the idiomatic Go
// SSRF sink shape (`http.DefaultClient` is the package-level shared
// `*http.Client`).  These callees migrated from a flat `Sink(SSRF)`
// rule to destination-aware gated sinks so that DATA_EXFIL gates can
// coexist on the same callee (e.g. `http.DefaultClient.Post(url, _,
// body)` carries SSRF on arg 0 and DATA_EXFIL on arg 2).  The
// assertions below check the gate registration rather than the flat
// classifier output.
#[test]
fn classify_go_http_default_client_get_is_ssrf_gate() {
    let no_kw = |_: &str| None;
    let no_kw_present = |_: &str| false;
    let result = classify_gated_sink(
        "go",
        "http.DefaultClient.Get",
        |_| None,
        no_kw,
        no_kw_present,
    );
    assert!(
        result.iter().any(|m| m.label == DataLabel::Sink(Cap::SSRF)),
        "expected SSRF gate match, got {result:?}"
    );
}

#[test]
fn classify_go_http_default_client_post_is_ssrf_and_data_exfil_gate() {
    let no_kw = |_: &str| None;
    let no_kw_present = |_: &str| false;
    let result = classify_gated_sink(
        "go",
        "http.DefaultClient.Post",
        |_| None,
        no_kw,
        no_kw_present,
    );
    assert!(
        result.iter().any(|m| m.label == DataLabel::Sink(Cap::SSRF)),
        "expected SSRF gate match, got {result:?}"
    );
    assert!(
        result
            .iter()
            .any(|m| m.label == DataLabel::Sink(Cap::DATA_EXFIL)),
        "expected DATA_EXFIL gate match, got {result:?}"
    );
}

#[test]
fn classify_go_http_default_client_do_is_data_exfil_gate() {
    let no_kw = |_: &str| None;
    let no_kw_present = |_: &str| false;
    let result = classify_gated_sink(
        "go",
        "http.DefaultClient.Do",
        |_| None,
        no_kw,
        no_kw_present,
    );
    assert!(
        result
            .iter()
            .any(|m| m.label == DataLabel::Sink(Cap::DATA_EXFIL)),
        "expected DATA_EXFIL gate match, got {result:?}"
    );
}

#[test]
fn classify_go_user_client_get_is_not_ssrf_sink() {
    // `client.Get` on a user-named *http.Client variable does not match
    // by name.  A client is reached through its declared type instead:
    // the `HttpClient.*` gates (see `go_typed_client_gates_split_url_and_body`).
    let result = classify("go", "client.Get", None);
    assert_eq!(result, None);
}

// CVE Hunt Session 3 (Ruby CVE-2020-8130 rake `Kernel#open` CMDI):
// bare `open(path)` interprets a leading `|` as a shell pipe.  The
// `=` exact-match sigil distinguishes the dangerous bare-callee form
// from `File.open` / `IO.open` / `URI.open`, each of which has its
// own non-piping semantics.  Without the sigil, the suffix-with-
// boundary matcher would over-fire on every `X.open` call.
#[test]
fn classify_javascript_set_value_is_proto_pollution_gate() {
    let no_kw = |_: &str| None;
    let no_kw_present = |_: &str| false;
    let result = classify_gated_sink("javascript", "setValue", |_| None, no_kw, no_kw_present);
    assert!(
        result
            .iter()
            .any(|m| m.label == DataLabel::Sink(Cap::PROTOTYPE_POLLUTION)),
        "expected PROTOTYPE_POLLUTION gate match for bare `setValue`, got {result:?}"
    );
}

#[test]
fn classify_javascript_dot_prop_set_is_proto_pollution_gate() {
    let no_kw = |_: &str| None;
    let no_kw_present = |_: &str| false;
    let result = classify_gated_sink("javascript", "dotProp.set", |_| None, no_kw, no_kw_present);
    assert!(
        result
            .iter()
            .any(|m| m.label == DataLabel::Sink(Cap::PROTOTYPE_POLLUTION)),
        "expected PROTOTYPE_POLLUTION gate match for `dotProp.set`, got {result:?}"
    );
}

#[test]
fn classify_ruby_bare_open_is_shell_escape_sink() {
    let result = classify("ruby", "open", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::SHELL_ESCAPE)));
}

#[test]
fn classify_ruby_bare_system_exec_are_shell_escape_sinks() {
    // The receiver-less Kernel#system / Kernel#exec primitives keep the
    // SHELL_ESCAPE classification via the `=system` / `=exec` exact-match
    // matchers (CVE-2026-42087 regression guard).
    assert_eq!(
        classify("ruby", "system", None),
        Some(DataLabel::Sink(Cap::SHELL_ESCAPE))
    );
    assert_eq!(
        classify("ruby", "exec", None),
        Some(DataLabel::Sink(Cap::SHELL_ESCAPE))
    );
}

#[test]
fn classify_ruby_receiver_exec_is_not_shell_escape_sink() {
    // `conn.exec(sql)` on a typed receiver must NOT pick up the bare
    // Kernel#exec SHELL_ESCAPE label — the `=exec` exact-match sigil only
    // fires on the receiver-less form so the type-qualified
    // `DatabaseConnection.exec` SQL sink can take over.  Core of the
    // CVE-2026-42087 cmdi-misclassification fix.
    let result = classify_all("ruby", "conn.exec", None);
    assert!(!result.contains(&DataLabel::Sink(Cap::SHELL_ESCAPE)));
}

#[test]
fn classify_ruby_database_connection_exec_is_sql_sink() {
    // Type-qualified raw `pg` driver sink: the resolver rewrites a
    // DatabaseConnection-typed `conn.exec(sql)` to `DatabaseConnection.exec`.
    assert_eq!(
        classify("ruby", "DatabaseConnection.exec", None),
        Some(DataLabel::Sink(Cap::SQL_QUERY))
    );
    assert_eq!(
        classify("ruby", "DatabaseConnection.exec_query", None),
        Some(DataLabel::Sink(Cap::SQL_QUERY))
    );
}

#[test]
fn classify_ruby_database_connection_exec_params_is_not_sink() {
    // The parameterised `exec_params` / `exec_prepared` forms use libpq
    // `$1` placeholders and are the documented safe API — they must not be
    // SQL sinks (CVE-2026-42087 patched form).
    let result = classify_all("ruby", "DatabaseConnection.exec_params", None);
    assert!(!result.contains(&DataLabel::Sink(Cap::SQL_QUERY)));
}

#[test]
fn classify_ruby_file_open_is_not_shell_escape_sink() {
    // The exact-match sigil on `=open` must NOT fire on `File.open`.
    // `File.open` is a separate FILE_IO sink (existing rule); the
    // CMDI rule must not double-classify it.
    let result = classify_all("ruby", "File.open", None);
    // FILE_IO from the existing `File.open` matcher is allowed.
    assert!(result.contains(&DataLabel::Sink(Cap::FILE_IO)));
    // SHELL_ESCAPE from the new bare-`open` matcher must NOT appear.
    assert!(!result.contains(&DataLabel::Sink(Cap::SHELL_ESCAPE)));
}

#[test]
fn classify_ruby_io_open_is_not_shell_escape_sink() {
    // `IO.open` takes a file descriptor, never pipes.  The bare-
    // open CMDI rule must leave it alone.
    let result = classify("ruby", "IO.open", None);
    assert_ne!(result, Some(DataLabel::Sink(Cap::SHELL_ESCAPE)));
}

#[test]
fn classify_ruby_uri_open_remains_ssrf_sink() {
    // `URI.open` is the existing SSRF sink.  Adding `=open` as a
    // CMDI rule must not break or shadow it.
    let result = classify("ruby", "URI.open", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::SSRF)));
}

#[test]
fn classify_ruby_openuri_open_uri_is_ssrf_sink() {
    // OpenURI.open_uri is the canonical low-level URI fetcher that
    // URI.open delegates to. CarrierWave / Paperclip / similar gems
    // route SSRF-vulnerable downloads through it directly.
    // CVE-2021-21288 (CarrierWave) regression guard.
    let result = classify("ruby", "OpenURI.open_uri", None);
    assert_eq!(result, Some(DataLabel::Sink(Cap::SSRF)));
}

#[test]
fn classify_java_apache_httpclient_request_constructors_are_ssrf_sinks() {
    // CVE-2024-39954 (Apache EventMesh): the target URL is bound on the
    // request object at construction, so `new HttpGet(url)` /
    // `new HttpOptions(url)` and the rest of the Apache HttpClient request
    // family are the SSRF interception point.  Constructor calls classify
    // with the bare type name as the callee (KINDS maps
    // `object_creation_expression` to `Kind::CallFn`).
    for ctor in [
        "HttpGet",
        "HttpPost",
        "HttpPut",
        "HttpDelete",
        "HttpHead",
        "HttpOptions",
        "HttpTrace",
        "HttpPatch",
    ] {
        let result = classify_all("java", ctor, None);
        assert!(
            result.contains(&DataLabel::Sink(Cap::SSRF)),
            "expected `{ctor}` to be an SSRF sink, got {result:?}"
        );
    }
}

#[test]
fn classify_java_apache_httpclient_constructors_are_case_sensitive() {
    // The bare request-type matchers are case-sensitive so a lowercase
    // method/var named `httpget` does not widen into an SSRF sink.
    let result = classify_all("java", "httpget", None);
    assert!(
        !result.contains(&DataLabel::Sink(Cap::SSRF)),
        "lowercase `httpget` must not match the SSRF constructor rule, got {result:?}"
    );
}

#[test]
fn classify_case_sensitive_suffix_boundary() {
    let extras = vec![RuntimeLabelRule {
        matchers: vec!["RunQuery".into()],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
    }];
    // Correct case with dot boundary
    let result = classify("javascript", "db.RunQuery", Some(&extras));
    assert_eq!(result, Some(DataLabel::Sink(Cap::SQL_QUERY)));
    // Wrong case does NOT match
    let result = classify("javascript", "db.runquery", Some(&extras));
    assert_eq!(result, None);
}

#[test]
fn classify_cpp_sto_family_is_sanitizer() {
    // full `std::sto*` family (including 64-bit and `long
    // double` variants) clears every taint cap that flows through it,
    // matching the existing `std::stoi`/`std::stol` rule.
    for callee in [
        "std::stoi",
        "std::stol",
        "std::stoll",
        "std::stoul",
        "std::stoull",
        "std::stof",
        "std::stod",
        "std::stold",
    ] {
        assert_eq!(
            classify("cpp", callee, None),
            Some(DataLabel::Sanitizer(Cap::all())),
            "{callee} should be a Cap::all() sanitizer",
        );
    }
}

#[test]
fn classify_all_single_label() {
    let result = classify_all("javascript", "innerHTML", None);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0], DataLabel::Sink(Cap::HTML_ESCAPE));
}

#[test]
fn classify_all_dual_label_php() {
    let result = classify_all("php", "file_get_contents", None);
    assert!(result.len() >= 2, "expected dual label, got {:?}", result);
    assert!(
        result.contains(&DataLabel::Source(Cap::all())),
        "expected Source(all), got {:?}",
        result
    );
    assert!(
        result.contains(&DataLabel::Sink(Cap::SSRF)),
        "expected Sink(SSRF), got {:?}",
        result
    );
}

#[test]
fn classify_all_dual_label_java() {
    let result = classify_all("java", "readObject", None);
    assert!(result.len() >= 2, "expected dual label, got {:?}", result);
    assert!(
        result.contains(&DataLabel::Source(Cap::all())),
        "expected Source(all), got {:?}",
        result
    );
    assert!(
        result.contains(&DataLabel::Sink(Cap::DESERIALIZE)),
        "expected Sink(DESERIALIZE), got {:?}",
        result
    );
}

fn sink_caps_of(labels: &[DataLabel]) -> Cap {
    labels.iter().fold(Cap::empty(), |acc, l| match l {
        DataLabel::Sink(c) => acc | *c,
        _ => acc,
    })
}

#[test]
fn python_redirect_is_open_redirect_not_ssrf() {
    let caps = sink_caps_of(&classify_all("python", "redirect", None));
    assert!(caps.contains(Cap::OPEN_REDIRECT));
    assert!(!caps.contains(Cap::SSRF));
}

#[test]
fn python_exec_is_a_sink_only_as_the_builtin() {
    let sink =
        |text: &str| classify_all("python", text, None).contains(&DataLabel::Sink(Cap::CODE_EXEC));
    assert!(sink("exec"));
    assert!(sink("builtins.exec"));
    // ORM and UI methods named `exec`.
    assert!(!sink("session.exec"));
    assert!(!sink("self.session.exec"));
    assert!(!sink("QDialog.exec"));
    // `eval` stays a suffix match: `df.eval` and `redis.eval` evaluate their argument.
    assert!(sink("eval"));
    assert!(sink("df.eval"));
}

#[test]
fn python_getoutput_helpers_are_shell_sinks() {
    for callee in ["subprocess.getoutput", "subprocess.getstatusoutput"] {
        assert!(
            classify_all("python", callee, None).contains(&DataLabel::Sink(Cap::SHELL_ESCAPE)),
            "{callee}"
        );
    }
}

#[test]
fn python_request_param_accessors_are_sources() {
    for text in [
        "request.query_params",
        "request.path_params",
        "request.view_args",
        "self.request.query_params",
    ] {
        assert_eq!(
            classify("python", text, None),
            Some(DataLabel::Source(Cap::all())),
            "{text}"
        );
    }
}

#[test]
fn python_render_calls_sanitize_html_but_template_source_does_not() {
    let html = DataLabel::Sanitizer(Cap::HTML_ESCAPE);
    assert!(classify_all("python", "render_template", None).contains(&html));
    assert!(classify_all("python", "flask.render_template", None).contains(&html));
    assert!(classify_all("python", "render_to_string", None).contains(&html));
    let ssti = classify_all("python", "render_template_string", None);
    assert!(!ssti.contains(&html));
    assert!(ssti.contains(&DataLabel::Sink(Cap::CODE_EXEC)));
}

/// Publishes `imports` as the active Python import view while `f` runs.
fn with_python_imports<R>(imports: &[(&str, &str)], f: impl FnOnce() -> R) -> R {
    let map: std::collections::HashMap<String, String> = imports
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    crate::ssa::type_facts::with_file_imports(Some(&map), f)
}

#[test]
fn python_from_import_names_classify_as_their_qualified_callee() {
    // Without the view the bare names match nothing.
    assert!(classify_all("python", "check_output", None).is_empty());
    assert!(classify_all("python", "escape", None).is_empty());
    with_python_imports(
        &[
            ("check_output", "subprocess.check_output"),
            ("escape", "html.escape"),
            ("quote", "shlex.quote"),
            ("co", "subprocess.check_output"),
            ("sp", "subprocess"),
        ],
        || {
            let sink = |t: &str| sink_caps_of(&classify_all("python", t, None));
            assert!(sink("check_output").contains(Cap::SHELL_ESCAPE));
            // Aliased binding and aliased module.
            assert!(sink("co").contains(Cap::SHELL_ESCAPE));
            assert!(sink("sp.check_output").contains(Cap::SHELL_ESCAPE));
            assert!(
                classify_all("python", "escape", None)
                    .contains(&DataLabel::Sanitizer(Cap::HTML_ESCAPE))
            );
            assert!(
                classify_all("python", "quote", None)
                    .contains(&DataLabel::Sanitizer(Cap::SHELL_ESCAPE))
            );
            // The written spelling keeps every label it had.
            assert!(sink("subprocess.check_output").contains(Cap::SHELL_ESCAPE));
            // Names that are not import bindings are unaffected.
            assert!(classify_all("python", "helper", None).is_empty());
            // `classify` agrees with `classify_all`.
            assert_eq!(
                classify("python", "check_output", None),
                Some(DataLabel::Sink(Cap::SHELL_ESCAPE))
            );
        },
    );
}

#[test]
fn python_werkzeug_secure_filename_confines_a_path() {
    let file_io = DataLabel::Sanitizer(Cap::FILE_IO);
    // A project's own `secure_filename` is not trusted.
    assert!(!classify_all("python", "secure_filename", None).contains(&file_io));
    assert!(classify_all("python", "werkzeug.utils.secure_filename", None).contains(&file_io));
    with_python_imports(
        &[("secure_filename", "werkzeug.utils.secure_filename")],
        || assert!(classify_all("python", "secure_filename", None).contains(&file_io)),
    );
    with_python_imports(&[("secure_filename", "app.util.secure_filename")], || {
        assert!(!classify_all("python", "secure_filename", None).contains(&file_io))
    });
}

#[test]
fn python_plain_module_import_adds_no_qualified_spelling() {
    let without = classify_all("python", "os.system", None);
    with_python_imports(&[("os", "os")], || {
        assert_eq!(crate::labels::python_import_qualified("os.system"), None);
        assert_eq!(classify_all("python", "os.system", None), without);
    });
}

#[test]
fn python_import_view_does_not_leak_into_other_languages() {
    with_python_imports(&[("check_output", "subprocess.check_output")], || {
        assert!(classify_all("ruby", "check_output", None).is_empty());
        assert!(classify_all("javascript", "check_output", None).is_empty());
    });
}

#[test]
fn python_from_import_names_pick_up_gated_sinks() {
    let gated = |text: &str, shell: &'static str| {
        classify_gated_sink(
            "python",
            text,
            |_| None,
            move |kw| (kw == "shell").then(|| shell.to_string()),
            |kw| kw == "shell",
        )
    };
    assert!(gated("run", "True").is_empty());
    with_python_imports(&[("run", "subprocess.run")], || {
        assert!(!gated("run", "True").is_empty());
        assert!(gated("run", "False").is_empty());
    });
}

/// Publishes the imports of the Go file `src` while `f` runs, after entering
/// the file's first function when it has one.
fn with_go_file<R>(src: &str, f: impl FnOnce() -> R) -> R {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let root = tree.root_node();
    let code = src.as_bytes();
    crate::cfg::with_go_imports(crate::cfg::go_imports(root, code), || {
        let mut cursor = root.walk();
        if let Some(func) = root
            .named_children(&mut cursor)
            .find(|n| n.kind() == "function_declaration")
        {
            crate::cfg::enter_go_function(func, code);
        }
        f()
    })
}

const GO_ALIASED_IMPORTS: &str = "package p\n\nimport (\n\ttext_template \"text/template\"\n\thtml_template \"html/template\"\n\tosexec \"os/exec\"\n\tnethttp \"net/http\"\n\t\"strings\"\n)\n";

#[test]
fn go_import_alias_classifies_as_the_default_package_name() {
    let sink = |t: &str| sink_caps_of(&classify_all("go", t, None));
    // Without the view an alias matches nothing.
    assert!(!sink("text_template.New.Parse").contains(Cap::SSTI));
    assert!(!sink("osexec.Command").contains(Cap::SHELL_ESCAPE));
    with_go_file(GO_ALIASED_IMPORTS, || {
        assert!(sink("text_template.New.Parse").contains(Cap::SSTI));
        assert!(sink("html_template.New.Parse").contains(Cap::SSTI));
        assert!(sink("osexec.Command").contains(Cap::SHELL_ESCAPE));
        assert!(sink("html_template.HTML").contains(Cap::HTML_ESCAPE));
        assert!(
            classify_all("go", "text_template.HTMLEscapeString", None)
                .contains(&DataLabel::Sanitizer(Cap::HTML_ESCAPE))
        );
        assert_eq!(
            classify("go", "osexec.Command", None),
            Some(DataLabel::Sink(Cap::SHELL_ESCAPE))
        );
        // The written default spelling is unchanged, and a root that is not
        // an import, or an unaliased import, gets no second spelling.
        assert!(sink("template.New.Parse").contains(Cap::SSTI));
        assert!(!sink("tt.New.Parse").contains(Cap::SSTI));
        assert!(crate::labels::receivers::go_import_qualified("strings.Join").is_empty());
        // The view is Go's alone.
        assert!(classify_all("python", "osexec.Command", None).is_empty());
    });
}

#[test]
fn go_import_alias_picks_up_gated_sinks() {
    let gated = |text: &str| classify_gated_sink("go", text, |_| None, |_| None, |_| false);
    assert!(!gated("http.Get").is_empty());
    assert!(gated("nethttp.Get").is_empty());
    with_go_file(GO_ALIASED_IMPORTS, || {
        assert_eq!(gated("nethttp.Get"), gated("http.Get"));
    });
}

#[test]
fn go_import_alias_rebound_by_a_local_keeps_its_own_labels() {
    let src = "package p\n\nimport osexec \"os/exec\"\n\nfunc run(c string) {\n\tosexec := newRunner()\n\tosexec.Command(c)\n}\n";
    with_go_file(src, || {
        assert!(classify_all("go", "osexec.Command", None).is_empty());
    });
}

#[test]
fn go_request_receiver_alias_scopes_classification() {
    clear_receiver_aliases();
    assert_eq!(classify("go", "req.Header.Get", None), None);
    {
        let _outer = push_receiver_aliases(vec![
            ("w".to_string(), None),
            (
                "req".to_string(),
                go_request_receiver_prefix("*http.Request"),
            ),
        ]);
        assert_eq!(
            classify("go", "req.Header.Get", None),
            Some(DataLabel::Source(Cap::all()))
        );
        assert!(
            classify_all("go", "req.URL.Query().Get", None)
                .contains(&DataLabel::Source(Cap::all()))
        );
        // Bare identifiers and non-identifier roots are never aliased.
        assert_eq!(aliased_receiver_text("req"), None);
        assert_eq!(aliased_receiver_text("x := req.Body"), None);
        {
            // An inner closure formal of another type shadows `req`.
            let _inner = push_receiver_aliases(vec![("req".to_string(), None)]);
            assert_eq!(classify("go", "req.Header.Get", None), None);
        }
        assert_eq!(
            aliased_receiver_text("req.Body").as_deref(),
            Some("Request.Body")
        );
    }
    assert_eq!(classify("go", "req.Header.Get", None), None);
    // A frame without typed formals is not pushed onto an empty stack.
    let untyped = push_receiver_aliases(vec![("req".to_string(), None)]);
    assert!(!untyped.was_pushed());
}

#[test]
fn go_struct_field_alias_classifies_through_the_formal() {
    clear_receiver_aliases();
    let _frame = push_receiver_aliases(vec![
        (
            "ctx.Req".to_string(),
            go_request_receiver_prefix("*http.Request"),
        ),
        ("ctx".to_string(), None),
    ]);
    assert_eq!(
        aliased_receiver_text("ctx.Req.URL.Path").as_deref(),
        Some("Request.URL.Path")
    );
    assert!(
        classify_all("go", "ctx.Req.URL.Query().Get", None)
            .contains(&DataLabel::Source(Cap::all()))
    );
    // Another field of the struct, and the struct itself, are not aliased.
    assert_eq!(aliased_receiver_text("ctx.Other.URL.Path"), None);
    assert_eq!(aliased_receiver_text("ctx.Req"), None);
    {
        // An inner formal named `ctx` of another type shadows the field.
        let _inner = push_receiver_aliases(vec![("ctx".to_string(), None)]);
        assert_eq!(aliased_receiver_text("ctx.Req.URL.Path"), None);
    }
}

#[test]
fn go_request_receiver_prefix_maps_declared_types() {
    assert_eq!(go_request_receiver_prefix("*http.Request"), Some("Request"));
    assert_eq!(go_request_receiver_prefix("http.Request"), Some("Request"));
    assert_eq!(
        go_request_receiver_prefix("* gin.Context"),
        Some("GinContext")
    );
    assert_eq!(
        go_request_receiver_prefix("echo.Context"),
        Some("EchoContext")
    );
    assert_eq!(go_request_receiver_prefix("context.Context"), None);
    assert_eq!(go_request_receiver_prefix("*http.Response"), None);
}

#[test]
fn go_binders_are_output_param_sources() {
    assert_eq!(
        output_param_source_positions("go", "c.ShouldBindJSON"),
        Some(&[0usize][..])
    );
    assert_eq!(
        output_param_source_positions("go", "ctx.BindQuery"),
        Some(&[0usize][..])
    );
    assert_eq!(output_param_source_positions("go", "c.Query"), None);
}

#[test]
fn fetched_response_body_is_remote_content() {
    // Response sources carry the HTML cap alone, whatever the client or
    // helper is called.
    for callee in ["fetch", "axios.request", "api.getQueryResults"] {
        assert_eq!(
            infer_source_kind(Cap::REMOTE_CONTENT, callee),
            SourceKind::RemoteContent,
            "{callee}"
        );
    }
    assert_ne!(
        infer_source_kind(Cap::HTML_ESCAPE, "custom"),
        SourceKind::RemoteContent
    );
    // Flask's raw query string still carries its request origin.
    assert_eq!(
        infer_source_kind(Cap::HTML_ESCAPE, "request.query_string"),
        SourceKind::UserInput
    );
    assert_eq!(infer_source_kind(Cap::all(), "fetch"), SourceKind::Unknown);
    assert_eq!(SourceKind::RemoteContent.sensitivity(), Sensitivity::Plain);
}
