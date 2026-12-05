use super::*;

#[test]
fn classify_go_echo_sinks_with_runtime_rules() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::Echo],
        inspected_langs: std::collections::HashSet::new(),
    };
    let rules = go::framework_rules(&ctx);
    let extras = rules.to_vec();

    // `c.HTML` / `c.HTMLBlob` write raw HTML.
    assert_eq!(
        classify("go", "c.HTML", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    assert_eq!(
        classify("go", "c.HTMLBlob", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    // `c.String` is text/plain and `c.JSON` is HTML-escaped JSON.
    assert_eq!(classify("go", "c.String", Some(&extras)), None);
    assert_eq!(classify("go", "c.JSON", Some(&extras)), None);

    // Without Echo framework, these should not match
    let empty = go::framework_rules(&FrameworkContext::default());
    assert_eq!(classify("go", "c.HTML", Some(&empty)), None);
}

#[test]
fn classify_go_gin_responses_are_not_html_sinks() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::Gin],
        inspected_langs: std::collections::HashSet::new(),
    };
    let extras = go::framework_rules(&ctx);
    // `c.String` is text/plain; `c.HTML(code, name, obj)` executes a
    // named html/template, which escapes `obj`.
    assert_eq!(classify("go", "c.String", Some(&extras)), None);
    assert_eq!(classify("go", "c.HTML", Some(&extras)), None);
    assert_eq!(
        classify("go", "c.Query", Some(&extras)),
        Some(DataLabel::Source(Cap::all()))
    );
}

#[test]
fn classify_go_response_writers_and_json_marshal() {
    for writer in [
        "fmt.Fprintf",
        "fmt.Fprint",
        "fmt.Fprintln",
        "io.WriteString",
    ] {
        assert_eq!(
            classify("go", writer, None),
            Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
            "{writer}"
        );
    }
    assert_eq!(
        classify("go", "HttpResponse.Write", None),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE))
    );
    // Bare `w.Write` has no label: only a typed receiver resolves.
    assert_eq!(classify("go", "w.Write", None), None);
    assert_eq!(
        classify("go", "json.Marshal", None),
        Some(DataLabel::Sanitizer(Cap::HTML_ESCAPE))
    );
    assert_eq!(classify("go", "json.Unmarshal", None), None);
}

#[test]
fn classify_go_router_params_are_sources() {
    for src in ["mux.Vars", "chi.URLParam", "chi.URLParamFromCtx"] {
        assert_eq!(
            classify("go", src, None),
            Some(DataLabel::Source(Cap::all())),
            "{src}"
        );
    }
}

#[test]
fn classify_go_command_context_and_serve_file_gates() {
    let gate = |callee: &str| {
        classify_gated_sink("go", callee, |_| None, |_| None, |_| false)
            .into_iter()
            .map(|g| (g.label, g.payload_args.to_vec()))
            .collect::<Vec<_>>()
    };
    // The context at arg 0 is not part of the command.
    let cmd = gate("exec.CommandContext");
    assert_eq!(cmd.len(), 1);
    assert_eq!(cmd[0].0, DataLabel::Sink(Cap::SHELL_ESCAPE));
    assert!(!cmd[0].1.contains(&0));
    assert!(cmd[0].1.contains(&1) && cmd[0].1.contains(&2));
    assert_eq!(
        gate("http.ServeFile"),
        vec![(DataLabel::Sink(Cap::FILE_IO), vec![2])]
    );
}

#[test]
fn go_typed_client_gates_split_url_and_body() {
    let gates = |callee: &str| {
        let mut out: Vec<(DataLabel, Vec<usize>)> =
            classify_gated_sink("go", callee, |_| None, |_| None, |_| false)
                .into_iter()
                .map(|g| (g.label, g.payload_args.to_vec()))
                .collect();
        out.sort_by_key(|(_, p)| p.clone());
        out
    };
    assert_eq!(
        gates("HttpClient.Post"),
        vec![
            (DataLabel::Sink(Cap::SSRF), vec![0]),
            (DataLabel::Sink(Cap::DATA_EXFIL), vec![2]),
        ]
    );
    assert_eq!(
        gates("HttpClient.Do"),
        vec![(DataLabel::Sink(Cap::DATA_EXFIL), vec![0])]
    );
    // Case-sensitive: a lowercase `.get` on an untyped receiver never
    // matches, and the bare user-named receiver has no gate.
    assert!(gates("httpclient.get").is_empty());
    assert!(gates("client.Get").is_empty());
}

#[test]
fn go_typed_formals_alias_to_type_qualified_rules() {
    clear_receiver_aliases();
    {
        let _frame = push_receiver_aliases(vec![
            ("w".to_string(), Some("HttpResponse")),
            ("c".to_string(), Some("HttpClient")),
        ]);
        assert_eq!(
            classify("go", "w.Write", None),
            Some(DataLabel::Sink(Cap::HTML_ESCAPE))
        );
        let ssrf = classify_gated_sink("go", "c.Get", |_| None, |_| None, |_| false);
        assert_eq!(ssrf.len(), 1);
        assert_eq!(ssrf[0].label, DataLabel::Sink(Cap::SSRF));
        assert_eq!(ssrf[0].payload_args, &[0]);
        assert_eq!(receiver_alias_prefix("w"), Some("HttpResponse"));
        assert_eq!(receiver_alias_prefix("other"), None);
    }
    assert_eq!(classify("go", "w.Write", None), None);
    assert!(classify_gated_sink("go", "c.Get", |_| None, |_| None, |_| false).is_empty());
}

#[test]
fn go_sqlx_type_proof_does_not_introduce_a_generic_db_receiver() {
    let prefix = crate::ssa::type_facts::TypeKind::SqlxDb
        .label_prefix()
        .unwrap();
    let _frame = push_receiver_aliases(vec![("handle".into(), Some(prefix))]);
    let sql = DataLabel::Sink(Cap::SQL_QUERY);
    let query_positions = |call| {
        classify_gated_sink("go", call, |_| None, |_| None, |_| false)
            .into_iter()
            .find(|gate| gate.label == sql)
            .map(|gate| gate.payload_args)
    };
    assert!(classify_all("go", "handle.QueryxContext", None).contains(&sql));
    assert_eq!(query_positions("handle.QueryxContext"), Some(&[1][..]));
    assert!(!classify_all("go", "handle.QueryContext", None).contains(&sql));
    assert_eq!(query_positions("handle.QueryContext"), None);
    assert_eq!(query_positions("db.QueryContext"), Some(&[1][..]));
}

#[test]
fn classify_javascript_koa_runtime_rules() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::Koa],
        inspected_langs: std::collections::HashSet::new(),
    };
    let extras = javascript::framework_rules(&ctx);

    assert_eq!(
        classify("javascript", "ctx.query", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("javascript", "ctx.cookies.get", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("javascript", "ctx.body", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    assert_eq!(
        classify("javascript", "ctx.response.body", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    // A redirect navigates the browser (open redirect, not SSRF); header
    // setters are CRLF-injection sinks, not XSS sinks.
    assert_eq!(
        classify("javascript", "ctx.redirect", Some(&extras)),
        Some(DataLabel::Sink(Cap::OPEN_REDIRECT)),
    );
    assert_eq!(
        classify("javascript", "ctx.set", Some(&extras)),
        Some(DataLabel::Sink(Cap::HEADER_INJECTION)),
    );

    let empty = javascript::framework_rules(&FrameworkContext::default());
    assert_eq!(classify("javascript", "ctx.query", Some(&empty)), None);
}

#[test]
fn classify_typescript_fastify_runtime_rules() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::Fastify],
        inspected_langs: std::collections::HashSet::new(),
    };
    let extras = typescript::framework_rules(&ctx);

    assert_eq!(
        classify("typescript", "request.query", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("typescript", "reply.send", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    assert_eq!(
        classify("typescript", "reply.redirect", Some(&extras)),
        Some(DataLabel::Sink(Cap::OPEN_REDIRECT)),
    );
    assert_eq!(
        classify("typescript", "reply.header", Some(&extras)),
        Some(DataLabel::Sink(Cap::HEADER_INJECTION)),
    );

    let empty = typescript::framework_rules(&FrameworkContext::default());
    assert_eq!(classify("typescript", "request.query", Some(&empty)), None);
}

#[test]
fn classify_ruby_sinatra_template_sinks() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::Sinatra],
        inspected_langs: std::collections::HashSet::new(),
    };
    let rules = ruby::framework_rules(&ctx);
    let extras = rules.to_vec();

    assert_eq!(
        classify("ruby", "erb", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    assert_eq!(
        classify("ruby", "haml", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );

    // Without Sinatra, erb should not match
    let empty = ruby::framework_rules(&FrameworkContext::default());
    assert_eq!(classify("ruby", "erb", Some(&empty)), None);
}

#[test]
fn classify_rust_axum_runtime_rules() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::Axum],
        inspected_langs: std::collections::HashSet::new(),
    };
    let extras = rust::framework_rules(&ctx);

    assert_eq!(
        classify("rust", "Path<String>", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("rust", "HeaderMap.get(\"x-user\")", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("rust", "Html(name)", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    assert_eq!(
        classify("rust", "Redirect::to(next)", Some(&extras)),
        Some(DataLabel::Sink(Cap::OPEN_REDIRECT)),
    );

    let empty = rust::framework_rules(&FrameworkContext::default());
    assert_eq!(classify("rust", "Html(name)", Some(&empty)), None);
}

#[test]
fn classify_rust_actix_runtime_rules() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::ActixWeb],
        inspected_langs: std::collections::HashSet::new(),
    };
    let extras = rust::framework_rules(&ctx);

    assert_eq!(
        classify("rust", "web::Json<String>", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("rust", "HttpRequest.match_info()", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("rust", "HttpResponse.body(payload)", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
}

#[test]
fn classify_rust_rocket_runtime_rules() {
    use crate::utils::project::{DetectedFramework, FrameworkContext};

    let ctx = FrameworkContext {
        frameworks: vec![DetectedFramework::Rocket],
        inspected_langs: std::collections::HashSet::new(),
    };
    let extras = rust::framework_rules(&ctx);

    assert_eq!(
        classify("rust", "CookieJar.get_private(\"sid\")", Some(&extras)),
        Some(DataLabel::Source(Cap::all())),
    );
    assert_eq!(
        classify("rust", "content::RawHtml(name)", Some(&extras)),
        Some(DataLabel::Sink(Cap::HTML_ESCAPE)),
    );
    assert_eq!(
        classify("rust", "Redirect::to(next)", Some(&extras)),
        Some(DataLabel::Sink(Cap::OPEN_REDIRECT)),
    );
}
