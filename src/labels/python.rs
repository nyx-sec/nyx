use crate::labels::{
    Cap, DataLabel, EnvSourceRules, GateActivation, GateMatch, Kind, LabelRule, ParamConfig,
    RuntimeLabelRule, SinkGate,
};
use crate::utils::project::{DetectedFramework, FrameworkContext};
use phf::{Map, phf_map};

/// Environment reads (`os.getenv`, `os.environ`), one rule set per environment
/// source policy (`EnvSourcePolicy`).  The registry puts the active set in front
/// of [`RULES`].
pub static ENV_SOURCES: EnvSourceRules = EnvSourceRules {
    attacker: &[LabelRule {
        matchers: &["os.getenv", "os.environ"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    }],
    operator: &[LabelRule {
        matchers: &["os.getenv", "os.environ"],
        label: DataLabel::Source(Cap::OPERATOR_CONFIG),
        case_sensitive: false,
    }],
};

pub static RULES: &[LabelRule] = &[
    // ─────────── Sources ───────────
    LabelRule {
        matchers: &[
            "request.args",
            "request.form",
            "request.json",
            "request.headers",
            "request.cookies",
            "request.files",
            "request.data",
            "request.values",
            "request.environ",
            "request.url",
            "request.base_url",
            "request.host",
            "request.match_info",
            "request.rel_url",
            "request.query",
            "request.path",
            // DRF / Starlette / FastAPI query and path parameters, Flask
            // URL rule arguments.
            "request.query_params",
            "request.path_params",
            "request.view_args",
            // Common alias: from flask import request as flask_request
            "flask_request.args",
            "flask_request.form",
            "flask_request.json",
            "flask_request.headers",
            "flask_request.cookies",
            "flask_request.files",
            "flask_request.data",
            "flask_request.values",
            // Flask request methods (method-call form of the attributes above)
            "request.get_data",
            "request.get_json",
            "flask_request.get_data",
            "flask_request.get_json",
            "input",
        ],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    // The raw query is reflected when a Flask view writes it into HTML.
    LabelRule {
        matchers: &["request.query_string"],
        label: DataLabel::Source(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // Session stores: session cookies / DRF / Django auth carry auth material
    // the operator did not intend to leak.  `infer_source_kind` maps `session`
    // callees to `SourceKind::Cookie` (Sensitive) so flowing into an outbound
    // request payload fires `DATA_EXFIL`.  Case-sensitive: lowercase `session`
    // here is the Flask global / Django request attribute; the capitalised
    // `requests.Session` constructor is a client object, not a source, and
    // must not be tagged.
    //
    // The matchers cover both attribute access (`request.session.user_id`,
    // resolved as the attribute text) and the bare `session.<method>`
    // pattern that follows `from flask import session`.  The `=session`
    // exact-match form fires only when the call is the bare top-level
    // `session(...)` so accidental field projections like
    // `obj.client.session` (chained-receiver lowering) don't get
    // mis-labelled as sources.
    LabelRule {
        matchers: &[
            "request.session",
            "flask_request.session",
            "flask.session",
            "django.contrib.sessions",
            "=session",
            "session.get",
            "session.pop",
        ],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: true,
    },
    // Django-specific sources (case-sensitive to avoid request.get() dict method FP)
    LabelRule {
        matchers: &[
            "request.GET",
            "request.POST",
            "request.META",
            "request.body",
        ],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: true,
    },
    LabelRule {
        matchers: &["sys.argv"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["open"],
        label: DataLabel::Sink(Cap::FILE_IO),
        case_sensitive: false,
    },
    // Phase 13 — pathlib / aiofiles / shutil path-traversal sinks.
    // Chained constructor + method shapes (`Path(p).read_text()`) reduce
    // via paren-strip to the matcher text below; the path argument is
    // the sink payload.  Receiver-bound shapes (`p = Path(...);
    // p.read_text()`) are not covered here without a `pathlib.Path`
    // TypeKind override and are left for a future phase.
    LabelRule {
        matchers: &[
            "Path.open",
            "Path.read_text",
            "Path.write_text",
            "Path.read_bytes",
            "Path.write_bytes",
            // Receiver-bound shapes (`p = Path(name); p.read_text()`)
            // resolve via the `TypeKind::FileHandle` constructor mapping
            // for `Path(...)` in `ssa/type_facts.rs`, which lets the
            // type-qualified resolver rewrite `p.read_text` →
            // `FileHandle.read_text` against the matchers below.
            "FileHandle.open",
            "FileHandle.read_text",
            "FileHandle.write_text",
            "FileHandle.read_bytes",
            "FileHandle.write_bytes",
            "PathlibPath.exists",
            "PathlibPath.open",
            "PathlibPath.read_text",
            "PathlibPath.write_text",
            "PathlibPath.read_bytes",
            "PathlibPath.write_bytes",
            "aiofiles.open",
            "shutil.copy",
            "shutil.copy2",
            "shutil.copyfile",
            "shutil.move",
            "shutil.rmtree",
        ],
        label: DataLabel::Sink(Cap::FILE_IO),
        case_sensitive: true,
    },
    LabelRule {
        matchers: &[
            "argparse.parse_args",
            "urllib.request.urlopen",
            "requests.get",
            "requests.post",
        ],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    // ───────── Sanitizers ──────────
    LabelRule {
        matchers: &["html.escape", "cgi.escape"],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // Autoescaping template renders: arg 0 is a template file name, so a
    // tainted context value is escaped on output (Jinja2 and Django both
    // autoescape by default).  `render_template_string` takes template
    // source and stays a CODE_EXEC sink below; it never matches here
    // because the suffix match is anchored at the end of the callee.
    LabelRule {
        matchers: &["render_template", "render_to_string"],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: true,
    },
    LabelRule {
        matchers: &["shlex.quote"],
        label: DataLabel::Sanitizer(Cap::SHELL_ESCAPE),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &[
            "bleach.clean",
            "markupsafe.escape",
            "django.utils.html.escape",
        ],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // Type coercion sanitizers
    LabelRule {
        matchers: &["int", "float", "bool"],
        label: DataLabel::Sanitizer(Cap::all()),
        case_sensitive: true,
    },
    LabelRule {
        matchers: &["urllib.parse.quote", "urllib.parse.quote_plus"],
        label: DataLabel::Sanitizer(Cap::URL_ENCODE),
        case_sensitive: false,
    },
    // SQLAlchemy bound-parameter sanitizer.  Values passed as keyword
    // arguments to `text("…:name…").bindparams(name=value)` are bound
    // by the driver, so injection cannot break out of the literal
    // context.  The accompanying SQL-string check (py.sqli.text_format)
    // already flags the `text(f"…")` shape at construction, so this
    // sanitizer only clears flow when the SQL is a literal and the
    // values reach the engine via bindparams.  Recognises both the
    // method form (`text(…).bindparams(...)`) and the bare call form.
    LabelRule {
        matchers: &["bindparams", ".bindparams"],
        label: DataLabel::Sanitizer(Cap::SQL_QUERY),
        case_sensitive: false,
    },
    // Path canonicalization.  `abspath`, `normpath`, `realpath` and
    // `Path.resolve()` do not confine a path: they fold `..` (or make it
    // absolute) but still return `/etc/passwd` for `/etc/passwd`.  They are
    // path primitives in the PathFact domain, where a `startswith` /
    // `is_relative_to` containment check against a root clears the sink.
    // `basename` keeps only the final component, which does confine.
    // `posixpath.basename` splits on `/` alone, so on a Windows host a `..\`
    // component survives it; it is not listed.
    LabelRule {
        matchers: &["os.path.basename", "ntpath.basename"],
        label: DataLabel::Sanitizer(Cap::FILE_IO),
        case_sensitive: false,
    },
    // werkzeug's `secure_filename` keeps only ASCII letters, digits, `_`, `.`
    // and `-`, so no path separator survives, and strips leading dots: its
    // result is a single file name.  Matched on the qualified name only
    // (`from werkzeug.utils import secure_filename` resolves to it), so a
    // project's own `secure_filename` is not trusted.
    LabelRule {
        matchers: &["werkzeug.utils.secure_filename", "werkzeug.secure_filename"],
        label: DataLabel::Sanitizer(Cap::FILE_IO),
        case_sensitive: false,
    },
    // ─────────── Sinks ─────────────
    // Flask sinks
    LabelRule {
        matchers: &["render_template_string"],
        label: DataLabel::Sink(Cap::CODE_EXEC),
        case_sensitive: false,
    },
    // Jinja2 / string.Template, tainted template string enables SSTI
    LabelRule {
        matchers: &["Template"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: true,
    },
    LabelRule {
        matchers: &["make_response"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // Django sinks
    LabelRule {
        matchers: &["HttpResponse", "mark_safe"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // Flask Markup, bypasses auto-escaping
    LabelRule {
        matchers: &["Markup"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: true,
    },
    // `eval` stays a suffix matcher: `df.eval(expr)` and `redis.eval(script)`
    // evaluate their argument.  `exec` is the builtin only (`=exec`); as a
    // method name it is far more often an ORM call (SQLModel
    // `session.exec(select(..))`) or a Qt event loop than code execution.
    LabelRule {
        matchers: &["eval", "=exec", "builtins.exec"],
        label: DataLabel::Sink(Cap::CODE_EXEC),
        case_sensitive: false,
    },
    #[cfg(feature = "dynamic")]
    LabelRule {
        matchers: &[
            "os.system",
            "os.popen",
            "subprocess.check_output",
            "subprocess.check_call",
            // Both always run the command through /bin/sh.
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
        ],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
    },
    #[cfg(not(feature = "dynamic"))]
    LabelRule {
        matchers: &[
            "os.system",
            "os.popen",
            "subprocess.check_output",
            "subprocess.check_call",
            // Both always run the command through /bin/sh.
            "subprocess.getoutput",
            "subprocess.getstatusoutput",
            "asyncio.create_subprocess_shell",
        ],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["cursor.execute", "cursor.executemany", "sqlalchemy.text"],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
    },
    // Django ORM raw SQL execution
    LabelRule {
        matchers: &["objects.raw"],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
    },
    #[cfg(not(feature = "dynamic"))]
    // Raw SQL text passed positionally or as `query=` / `sql=`; the bind
    // values that follow are parameters.  Gated to arg 0 in `GATED_SINKS`.
    // Prisma Client Python `query_raw` / `execute_raw` (CVE-2024-5225) and
    // pandas `read_sql(sql, con, params=..)`.
    LabelRule {
        matchers: &[
            "query_raw",
            "execute_raw",
            "pandas.read_sql",
            "pandas.read_sql_query",
        ],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
    },
    // Phase 15 — receiver-typed ORM sinks. `SqlAlchemySession.execute`
    // / `SqlAlchemySession.scalar` / `SqlAlchemySession.scalars` etc.
    // are produced when the receiver carries `TypeKind::SqlAlchemySession`
    // (set by `constructor_type` for `sessionmaker()` / `Session(engine)` /
    // `engine.connect()`).  `DjangoQuerySet.raw` / `DjangoQuerySet.extra`
    // fire on `Model.objects.raw(sql)` / `Model.objects.extra(...)` shapes
    // when the receiver was tagged via the `Model.objects` access path.
    // `ActiveRecordRelation` is registered in `labels/ruby.rs`.
    LabelRule {
        matchers: &[
            "SqlAlchemySession.execute",
            "SqlAlchemySession.scalar",
            "SqlAlchemySession.scalars",
            "SqlAlchemySession.exec_driver_sql",
            "DjangoQuerySet.raw",
            "DjangoQuerySet.extra",
        ],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
    },
    // SQL injection: sqlite3 / SQLAlchemy / generic DB connection execute.
    // `cur` / `cursor` are the canonical psycopg2 / aiopg / aiosqlite cursor
    // aliases; `cur.execute(q)` on a DB cursor is unambiguous and was a recall
    // gap (dvpwa blind-SQLi uses `cur.execute`). `match_suffix_cs` is
    // word-boundary anchored, so `cur.execute` does not collide with
    // `cursor.execute`.
    LabelRule {
        matchers: &[
            "conn.execute",
            "connection.execute",
            "session.execute",
            "engine.execute",
            "db.execute",
            "cur.execute",
            "cur.executemany",
            "cursor.executescript",
            "cur.executescript",
        ],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &[
            "send_file",
            // aiohttp file response — sends file at the supplied path,
            // semantically identical to Flask's send_file (CVE-2024-23334).
            "FileResponse",
            "web.FileResponse",
            "aiohttp.web.FileResponse",
        ],
        label: DataLabel::Sink(Cap::FILE_IO),
        case_sensitive: false,
    },
    // Outbound HTTP — flat SSRF sinks for read-shaped methods (GET / HEAD)
    // that don't carry a body.  `requests.get/head` and `httpx.get/head` are
    // destination-aware gates in GATED_SINKS (like the body-bearing methods
    // POST / PUT / PATCH / DELETE / request), so SSRF fires on the URL
    // position and a tainted `params=` / `headers=` does not make a constant
    // endpoint an SSRF sink; the body methods also attach the
    // cross-boundary `DATA_EXFIL` cap to body kwargs as a separate gate.
    // `urllib.request.urlopen` stays flat: its argument is a Request object
    // whose payload-vs-URL split happens at `urllib.request.Request`
    // construction (gated below).
    LabelRule {
        matchers: &[
            "urllib.request.urlopen",
            "aiohttp.get",
            "aiohttp.head",
            "HttpClient.get",
            "HttpClient.head",
            "HttpClient.send",
        ],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
    },
    #[cfg(feature = "dynamic")]
    LabelRule {
        matchers: &[
            "pickle.loads",
            "pickle.load",
            "yaml.load", // unsafe unless SafeLoader
            "yaml.unsafe_load",
            "yaml.full_load",
            "shelve.open",
        ],
        label: DataLabel::Sink(Cap::DESERIALIZE),
        case_sensitive: false,
    },
    #[cfg(not(feature = "dynamic"))]
    LabelRule {
        matchers: &[
            "pickle.loads",
            "pickle.load",
            "yaml.load", // unsafe unless SafeLoader
            "yaml.unsafe_load",
            "yaml.full_load",
            "shelve.open",
            // pickle-compatible loaders: each runs `__reduce__` payloads
            // (`marshal` builds code objects).
            "pickle.Unpickler",
            "_pickle.loads",
            "cPickle.loads",
            "cloudpickle.loads",
            "cloudpickle.load",
            "dill.loads",
            "dill.load",
            "marshal.loads",
            "marshal.load",
            "jsonpickle.decode",
            "joblib.load",
            "pandas.read_pickle",
        ],
        label: DataLabel::Sink(Cap::DESERIALIZE),
        case_sensitive: false,
    },
    // ─── LDAP injection sinks ───
    //
    // python-ldap exposes module-level `ldap.search_s` / `ldap.search_ext_s`
    // and method-style `conn.search_s(base, scope, filter)` after `conn =
    // ldap.initialize(url)`.  Suffix matching on the method names catches both
    // the qualified form (`ldap.search_s`, matched as a literal) and the
    // bound-receiver form (`conn.search_s` ends with `search_s`).  ldap3 uses
    // `Connection(server, ...)` whose `.search(...)` accepts a filter kwarg /
    // positional; receiver typing tags the connection as `TypeKind::LdapClient`
    // so type-qualified resolution rewrites `conn.search` → `LdapClient.search`.
    LabelRule {
        matchers: &[
            "ldap.search_s",
            "ldap.search_ext_s",
            "search_s",
            "search_ext_s",
            "LdapClient.search",
            "ldap3.Connection.search",
        ],
        label: DataLabel::Sink(Cap::LDAP_INJECTION),
        case_sensitive: true,
    },
    // ─── LDAP-filter sanitizers ───
    //
    // python-ldap: `ldap.filter.escape_filter_chars(s)` and ldap3's
    // `ldap3.utils.conv.escape_filter_chars(s)` both apply RFC 4515 escaping
    // to filter metacharacters.  Suffix matching on `escape_filter_chars`
    // covers both the fully-qualified import and the bare-name destructured
    // import (`from ldap.filter import escape_filter_chars`).
    LabelRule {
        matchers: &[
            "escape_filter_chars",
            "ldap.filter.escape_filter_chars",
            "ldap3.utils.conv.escape_filter_chars",
        ],
        label: DataLabel::Sanitizer(Cap::LDAP_INJECTION),
        case_sensitive: false,
    },
    // ─── XPath injection sinks ───
    //
    // lxml: `tree.xpath(expr)` / `etree.XPath(expr)` accept an
    // attacker-influenceable expression string.  ElementTree's
    // `find` / `findall` / `findtext` accept the same kind of XPath subset
    // and admit injection when the path is built by string concatenation.
    // Suffix matching on the bare method names catches both
    // `lxml.etree._Element.xpath(...)` and `tree.xpath(...)` shapes.
    LabelRule {
        matchers: &[
            "xpath",
            "lxml.etree.XPath",
            "etree.XPath",
            "ElementTree.find",
            "ElementTree.findall",
            "ElementTree.findtext",
        ],
        label: DataLabel::Sink(Cap::XPATH_INJECTION),
        case_sensitive: true,
    },
    // ─── XPath escape sanitizers ───
    //
    // No standard library helper escapes XPath metacharacters; project-local
    // `escape_xpath` / `xpath_escape` are the developer-named equivalents.
    LabelRule {
        matchers: &["escape_xpath", "xpath_escape"],
        label: DataLabel::Sanitizer(Cap::XPATH_INJECTION),
        case_sensitive: false,
    },
    // ─── Header / CRLF injection sinks ───
    //
    // Flask / Werkzeug response APIs that write a single header value:
    // `response.headers.add(name, val)`, `response.set_cookie(name, val)`,
    // and the bare subscript-set form `response.headers[name] = val`.
    // The subscript-set form is picked up via the LHS-subscript
    // classification path in `cfg/mod.rs::push_node`: the LHS object's
    // member-expression text matches `response.headers` /
    // `self.response.headers` and tags the assignment as a HEADER_INJECTION
    // sink.
    LabelRule {
        matchers: &["headers.add", "headers.set", "set_cookie"],
        label: DataLabel::Sink(Cap::HEADER_INJECTION),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["response.headers", "self.response.headers", "resp.headers"],
        label: DataLabel::Sink(Cap::HEADER_INJECTION),
        case_sensitive: false,
    },
    // ─── Header / CRLF sanitizers ───
    LabelRule {
        matchers: &["strip_crlf", "escape_header", "sanitize_header"],
        label: DataLabel::Sanitizer(Cap::HEADER_INJECTION),
        case_sensitive: false,
    },
    // ─── Open redirect sinks ───
    //
    // Flask `redirect(url)`, Django `HttpResponseRedirect(url)`, FastAPI /
    // Starlette `RedirectResponse(url=...)`.  Tainted URL flowing to any of
    // these without an allowlist check is an open-redirect vector.
    LabelRule {
        matchers: &[
            "redirect",
            "flask.redirect",
            "django.shortcuts.redirect",
            "HttpResponseRedirect",
            "RedirectResponse",
        ],
        label: DataLabel::Sink(Cap::OPEN_REDIRECT),
        case_sensitive: true,
    },
    LabelRule {
        matchers: &[
            "validate_redirect_url",
            "is_safe_redirect",
            "strip_scheme",
            "ensure_relative_url",
            "assert_relative_path",
            "is_relative_url",
        ],
        label: DataLabel::Sanitizer(Cap::OPEN_REDIRECT),
        case_sensitive: false,
    },
    // ─── SSTI sinks ───
    //
    // Template-engine constructors / `from_string` factories that accept the
    // template *source string* as arg 0.  `flask.render_template` takes a
    // file PATH (not source) so does NOT match here — the safe API stays
    // clean by name.
    LabelRule {
        matchers: &[
            "=Template",
            "jinja2.Template",
            "jinja2.Environment.from_string",
            "Environment.from_string",
            // `compile_expression` is jinja2-specific terminology (it returns a
            // callable from an inline expression source).  Bare suffix lets the
            // rule fire on idiomatic instance shapes (`env.compile_expression(s)`)
            // without a `jinja2.Environment` TypeKind.
            "compile_expression",
            "mako.template.Template",
            "Template.render",
        ],
        label: DataLabel::Sink(Cap::SSTI),
        case_sensitive: true,
    },
    // Template-loader paths: a tainted `name` lets the attacker swap the
    // resolved template behind the renderer.  Mako's `TemplateLookup.get_template`
    // and Jinja2's `Environment.get_template` / `select_template` /
    // `loader.get_source` all take a template name (path-like) as arg 0.
    // Modeling these as SSTI sinks captures the loader-path attack — the
    // file resolver itself becomes the gadget when the name is attacker-controlled.
    LabelRule {
        matchers: &[
            "TemplateLookup.get_template",
            "Environment.get_template",
            "Environment.select_template",
            "loader.get_source",
            // Bare-suffix forms for the idiomatic instance shapes
            // (`env.get_template(name)`, `lookup.get_template(name)`).
            "get_template",
            "select_template",
        ],
        label: DataLabel::Sink(Cap::SSTI),
        case_sensitive: true,
    },
    // ─── XXE sinks ───
    //
    // Python's stock `xml.sax.parseString` / `xml.sax.parse` parsers are
    // XXE-vulnerable by default; `xml.dom.minidom.parseString` /
    // `xml.dom.minidom.parse` likewise resolve external entities through
    // the underlying expat parser unless the entity-loader is hardened.
    // Each entry is the dotted-module suffix; bare `parseString` / `parse`
    // are intentionally avoided to prevent collisions with JSON parsers
    // (`json.loads`), `lxml.etree.fromstring` is excluded — modern lxml
    // disables external entities by default and would over-fire here.
    LabelRule {
        matchers: &[
            "xml.sax.parseString",
            "xml.sax.parse",
            "xml.dom.minidom.parseString",
            "xml.dom.minidom.parse",
            "xml.dom.pulldom.parseString",
            "xml.dom.pulldom.parse",
        ],
        label: DataLabel::Sink(Cap::XXE),
        case_sensitive: true,
    },
    // `defusedxml.*` is the canonical hardened drop-in: every parser in
    // the package strips external-entity / DTD resolution and raises on
    // the patterns that would otherwise XXE.  Treat any defusedxml
    // call as an XXE sanitizer.
    LabelRule {
        matchers: &[
            "defusedxml.ElementTree.fromstring",
            "defusedxml.ElementTree.parse",
            "defusedxml.minidom.parseString",
            "defusedxml.minidom.parse",
            "defusedxml.sax.parseString",
            "defusedxml.sax.parse",
            "defusedxml.pulldom.parseString",
            "defusedxml.pulldom.parse",
            "defusedxml.lxml.fromstring",
            "defusedxml.lxml.parse",
        ],
        label: DataLabel::Sanitizer(Cap::XXE),
        case_sensitive: true,
    },
];

/// Method-call validators that strip caps from their *receiver* (and
/// any equivalence-class-shaped args) on success, instead of clearing
/// the return value.  Distinct from `RULES`'s `Sanitizer` label, which
/// only clears the return — a poor fit for idioms whose effect is
/// raise-on-failure rather than value-replacement.
///
/// Modeled idioms:
///
/// * `path.relative_to(base)` (pathlib) — raises `ValueError` if `path`
///   is not under `base`.  After a successful return, the receiver is
///   path-contained in `base`.  Strips `Cap::FILE_IO`.  Motivated by
///   CVE-2024-23334 (aiohttp StaticResource symlink-bypass) where the
///   patched code calls `filepath.relative_to(self._directory)` inside
///   a try/except and serves `filepath` afterwards.
pub static RECEIVER_VALIDATORS: &[(&str, Cap)] = &[
    ("relative_to", Cap::FILE_IO),
    (".relative_to", Cap::FILE_IO),
];

/// ElementPath accepts the expression after the XML root, or as `path=`.
/// The caller supplies the callee resolved through a Python import binding.
pub(crate) fn imported_elementpath_selector(qualified: &str) -> Option<GateMatch> {
    (qualified == "elementpath.select").then_some(GateMatch {
        label: DataLabel::Sink(Cap::XPATH_INJECTION),
        payload_args: &[1],
        object_destination_fields: &["path"],
    })
}

pub static GATED_SINKS: &[SinkGate] = &[
    // lxml's XPath expression is the first argument (`_path=`).
    // Its options and keyword variable bindings are evaluated as data.
    SinkGate {
        callee_matcher: "xpath",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::XPATH_INJECTION),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["_path"],
        },
    },
    // `Popen(cmd, shell=True)` after `from subprocess import Popen`.  Like the
    // qualified forms below, an absent `shell` keyword means argv form, which
    // never starts a shell; the shell-array shape `Popen(["bash", "-c", x])`
    // is recognised separately from the call's argument list.
    SinkGate {
        callee_matcher: "Popen",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[("shell", &["True", "true"])],
        activation: GateActivation::ValueMatch,
    },
    // subprocess.run(cmd, shell=True), multi-kwarg gate using the new
    // presence-aware mechanism.  Payload is arg 1 (after receiver offset
    // applied by the CFG layer when the call is modelled method-style).
    SinkGate {
        callee_matcher: "subprocess.run",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[("shell", &["True", "true"])],
        activation: GateActivation::ValueMatch,
    },
    SinkGate {
        callee_matcher: "subprocess.call",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[("shell", &["True", "true"])],
        activation: GateActivation::ValueMatch,
    },
    SinkGate {
        callee_matcher: "subprocess.Popen",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[("shell", &["True", "true"])],
        activation: GateActivation::ValueMatch,
    },
    // ── Outbound HTTP clients (SSRF + cross-boundary data exfiltration) ───
    //
    // Body-bearing methods (POST / PUT / PATCH / DELETE / request) are
    // gated by destination so that:
    //   * SSRF fires only when taint reaches the URL position (arg 0).
    //   * `DATA_EXFIL` fires only when taint reaches a body kwarg (`data` /
    //     `json` / `files` for requests / aiohttp; `content` / `data` /
    //     `json` / `files` for httpx).
    // The pair lets a single `requests.post(taintedUrl, data=secret)` call
    // report SSRF on the URL flow and DATA_EXFIL on the body flow as
    // independent findings rather than a conflated combined cap.
    //
    // CFG-level kwarg-aware extraction (see `extract_destination_kwarg_pairs`)
    // walks `keyword_argument` siblings and routes matching idents into the
    // gate's `destination_uses` so the SSA sink scan only fires when the
    // body kwarg itself is tainted.
    //
    // The source-sensitivity gate in `ast.rs` strips DATA_EXFIL when the
    // contributing source is `Sensitivity::Plain` (raw `request.args`,
    // `request.form`), so plain user input forwarded to a POST body does
    // not surface — only sensitive sources (cookies, sessions, env, headers)
    // produce a DATA_EXFIL finding.
    // Flask `send_from_directory(directory, path)` runs `path` through
    // werkzeug's `safe_join`, which rejects `..` and absolute paths, so only a
    // tainted `directory` is a file-read sink, given positionally or as
    // the `directory=` keyword.
    SinkGate {
        callee_matcher: "send_from_directory",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::FILE_IO),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["directory"],
        },
    },
    // `requests.get` / `head` and `httpx.get` / `head`: the URL is the first
    // positional argument or the `url=` keyword.  `params=`, `headers=` and
    // the other keywords do not choose the host, so a tainted query parameter
    // on a constant endpoint is not SSRF.
    SinkGate {
        callee_matcher: "requests.get",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["url"],
        },
    },
    SinkGate {
        callee_matcher: "requests.head",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["url"],
        },
    },
    SinkGate {
        callee_matcher: "httpx.get",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["url"],
        },
    },
    SinkGate {
        callee_matcher: "httpx.head",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["url"],
        },
    },
    SinkGate {
        callee_matcher: "requests.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "requests.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "requests.put",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "requests.put",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "requests.patch",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "requests.patch",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "requests.delete",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "requests.delete",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json", "files"],
        },
    },
    // requests.request(method, url, ...) — note the URL is at arg 1, not
    // arg 0; method is at arg 0.  Body kwargs at arg 2+ via kwarg expansion.
    SinkGate {
        callee_matcher: "requests.request",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "requests.request",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json", "files"],
        },
    },
    // httpx — `content` is httpx's raw-bytes body kwarg; `data` covers
    // form-encoded; `json` covers JSON-encoded; `files` covers multipart.
    SinkGate {
        callee_matcher: "httpx.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "httpx.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "httpx.put",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "httpx.put",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "httpx.patch",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "httpx.patch",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "httpx.delete",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "httpx.delete",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    // httpx.request(method, url, ...) — same shape as requests.request.
    SinkGate {
        callee_matcher: "httpx.request",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "httpx.request",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    // Type-qualified variants: `requests.Session()`, `httpx.Client()`,
    // `httpx.AsyncClient()`, `aiohttp.ClientSession()` instances all resolve
    // to the synthetic `HttpClient.<method>` callee text via
    // `resolve_type_qualified_labels`.  Covering both module-level and
    // type-qualified forms ensures `s = requests.Session(); s.post(url, data=x)`
    // and `client = httpx.AsyncClient(); await client.post(url, json=x)` both
    // fire SSRF on the URL and DATA_EXFIL on the body kwarg.
    SinkGate {
        callee_matcher: "HttpClient.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.put",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.put",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.patch",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.patch",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.delete",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.delete",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.request",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.request",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    // aiohttp module-level (`aiohttp.post`, `aiohttp.put`, etc.) — uncommon
    // in real code (idiomatic usage is `async with aiohttp.ClientSession()`),
    // covered for completeness.  ClientSession.<method> dispatches via the
    // type-qualified `HttpClient.<method>` gates above.
    SinkGate {
        callee_matcher: "aiohttp.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "aiohttp.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json"],
        },
    },
    SinkGate {
        callee_matcher: "aiohttp.put",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "aiohttp.put",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json"],
        },
    },
    SinkGate {
        callee_matcher: "aiohttp.request",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "aiohttp.request",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json"],
        },
    },
    // Chained-construction variants: `httpx.AsyncClient().post(url, json=x)`
    // / `httpx.Client().post(url, ...)` / `aiohttp.ClientSession().post(...)`.
    // Chain-normalisation strips `()` between dots so the callee text
    // becomes `httpx.AsyncClient.post`; gate matching applies to that
    // normalised form so the chained shape is covered without binding to
    // an intermediate variable.
    SinkGate {
        callee_matcher: "httpx.AsyncClient.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "httpx.AsyncClient.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "httpx.Client.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "httpx.Client.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["content", "data", "json", "files"],
        },
    },
    SinkGate {
        callee_matcher: "aiohttp.ClientSession.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "aiohttp.ClientSession.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json"],
        },
    },
    SinkGate {
        callee_matcher: "requests.Session.post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "requests.Session.post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data", "json", "files"],
        },
    },
    // urllib.request.urlopen(req) — when req is a `urllib.request.Request`
    // built with the `data` kwarg, that kwarg becomes the POST body.  The
    // gate fires on `Request(url, data=tainted)` directly: the constructor
    // does not egress, but the convention is that wrapping data in a Request
    // means egress is imminent (the urllib.request.Request → urlopen path).
    // This is a heuristic — the real egress happens at urlopen, but tracking
    // the data flow through the constructor is a fair static approximation.
    SinkGate {
        callee_matcher: "urllib.request.Request",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &["data"],
        },
    },
    // ── SQL execute payload-arg gating (Phase 15 deferred fix) ────────────
    //
    // The flat label rules above already classify these callees as
    // `Sink(SQL_QUERY)` on every argument.  The DB-API convention is that
    // arg 0 is the SQL string and arg 1+ are parameterised bind values
    // (`cursor.execute("SELECT * FROM t WHERE id = %s", (user_id,))`).  Tainted
    // bind values are SAFE because the driver escapes them; tainted SQL is
    // the SQLi vector.  These Destination-activation gates carry the same
    // `Sink(SQL_QUERY)` label so they dedupe against the flat rule, but
    // their `payload_args: &[0]` propagates into `sink_payload_args`,
    // narrowing the SSA sink scan to arg 0 only.
    SinkGate {
        callee_matcher: "cursor.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "cursor.executemany",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "cur.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "cur.executemany",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "cursor.executescript",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "cur.executescript",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "conn.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "connection.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "session.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "engine.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "db.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "objects.raw",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // Receiver-typed forms; same payload shape (sql at arg 0).
    SinkGate {
        callee_matcher: "SqlAlchemySession.execute",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "SqlAlchemySession.scalar",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "SqlAlchemySession.scalars",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "SqlAlchemySession.exec_driver_sql",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    #[cfg(not(feature = "dynamic"))]
    // The `os.exec*` / `os.spawn*` / `posix_spawn` families and
    // `asyncio.create_subprocess_exec` start the program they are given with
    // no shell.  Only the program position is a sink: it picks which binary
    // runs (`execvp(getenv("P"), ..)` in C is reported the same way).  The
    // argv that follows is argv form, which `subprocess` without
    // `shell=True` does not report either, and which the self-restart idiom
    // `os.execv(sys.executable, [sys.executable] + sys.argv)` fills from the
    // program's own command line.  `spawn*` take a constant `mode` first.
    SinkGate::payload_positions("os.execl", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.execle", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.execlp", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.execlpe", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.execv", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.execve", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.execvp", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.execvpe", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.spawnl", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[1]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.spawnle", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[1]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.spawnlp", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[1]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions(
        "os.spawnlpe",
        DataLabel::Sink(Cap::SHELL_ESCAPE),
        true,
        &[1],
    ),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.spawnv", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[1]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.spawnve", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[1]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("os.spawnvp", DataLabel::Sink(Cap::SHELL_ESCAPE), true, &[1]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions(
        "os.spawnvpe",
        DataLabel::Sink(Cap::SHELL_ESCAPE),
        true,
        &[1],
    ),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions(
        "os.posix_spawn",
        DataLabel::Sink(Cap::SHELL_ESCAPE),
        true,
        &[0],
    ),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions(
        "os.posix_spawnp",
        DataLabel::Sink(Cap::SHELL_ESCAPE),
        true,
        &[0],
    ),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions(
        "asyncio.create_subprocess_exec",
        DataLabel::Sink(Cap::SHELL_ESCAPE),
        true,
        &[0],
    ),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("query_raw", DataLabel::Sink(Cap::SQL_QUERY), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions("execute_raw", DataLabel::Sink(Cap::SQL_QUERY), true, &[0]),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions(
        "pandas.read_sql",
        DataLabel::Sink(Cap::SQL_QUERY),
        true,
        &[0],
    ),
    #[cfg(not(feature = "dynamic"))]
    SinkGate::payload_positions(
        "pandas.read_sql_query",
        DataLabel::Sink(Cap::SQL_QUERY),
        true,
        &[0],
    ),
    SinkGate {
        callee_matcher: "DjangoQuerySet.raw",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "DjangoQuerySet.extra",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
];

/// Prototype-pollution-style gates for Python.  Opt-in via the
/// `NYX_PYTHON_PROTO_POLLUTION` env var (see
/// `super::env_python_proto_pollution`); when enabled they are merged
/// into the language's `GATED_REGISTRY` slice at startup.
///
/// Coverage is deliberately narrow: the `dict.update(target, src)`
/// class-method form (where the first arg is the target and the second
/// is the source) is the canonical attack shape for `__class__` /
/// `__dict__` pollution in Python frameworks that thread user input
/// through configuration objects.  The bound-method form
/// (`config.update(req_data)`) is handled by the suffix-matched
/// `dict.update` callee text only when the receiver text literally
/// equals `dict`, keeping the gate from over-firing on every `update`
/// method in the codebase.
pub static PROTO_POLLUTION_GATES: &[SinkGate] = &[
    // `dict.update(target, src)` — class-method form.  Argument-role
    // gating: only `src` (arg 1) taint activates; tainted target alone
    // is benign.
    SinkGate {
        callee_matcher: "dict.update",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::PROTOTYPE_POLLUTION),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `obj.__dict__.update(src)` — instance-attribute pollution shape.
    SinkGate {
        callee_matcher: "__dict__.update",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::PROTOTYPE_POLLUTION),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
];

pub static KINDS: Map<&'static str, Kind> = phf_map! {
    // control-flow
    "if_statement"          => Kind::If,
    "while_statement"       => Kind::While,
    "for_statement"         => Kind::For,

    "return_statement"      => Kind::Return,
    "raise_statement"       => Kind::Throw,
    "break_statement"       => Kind::Break,
    "continue_statement"    => Kind::Continue,

    // structure
    "module"                => Kind::SourceFile,
    "block"                 => Kind::Block,
    "else_clause"           => Kind::Block,
    "elif_clause"           => Kind::Block,
    "with_statement"        => Kind::Block,
    "with_clause"           => Kind::Block,
    "with_item"             => Kind::CallWrapper,
    "function_definition"   => Kind::Function,
    "lambda"                => Kind::Function,
    "try_statement"         => Kind::Try,
    "except_clause"         => Kind::Block,
    "finally_clause"        => Kind::Block,
    "class_definition"      => Kind::Block,
    "decorated_definition"  => Kind::Block,
    "match_statement"       => Kind::Switch,
    "case_clause"           => Kind::Block,

    // data-flow
    "call"                  => Kind::CallFn,
    "assignment"            => Kind::Assignment,
    // `x += y`: read-modify-write, see `cfg::rmw_assignment`.
    "augmented_assignment"  => Kind::Assignment,
    "expression_statement"  => Kind::CallWrapper,
    // tree-sitter-python emits `await x` as a named `await` node (no
    // `_expression` suffix, unlike JS/TS).  Map it to `AwaitForward` so
    // the SSA lowering forwards the awaited value 1:1, mirroring the
    // JS/TS contract.  Async-for in Python is plain `for_statement` with
    // an unnamed `async` token child; the iterator-text rewrite in
    // `cfg::push_node` covers both sync and async forms uniformly.
    "await"                 => Kind::AwaitForward,

    // trivia
    "comment"               => Kind::Trivia,
    ":"  => Kind::Trivia, ","  => Kind::Trivia,
    "("  => Kind::Trivia, ")"  => Kind::Trivia,
    "\n" => Kind::Trivia,
    "import_statement"      => Kind::Trivia,
    "import_from_statement" => Kind::Trivia,
};

pub static PARAM_CONFIG: ParamConfig = ParamConfig {
    params_field: "parameters",
    // Python parameters: bare identifiers, typed (`x: T`), defaulted
    // (`x=42`), and typed-with-default (`x: T = ...`).  Without the
    // typed forms, type-annotated handlers register zero arity and
    // their parameter taint never participates in summaries.
    param_node_kinds: &[
        "identifier",
        "typed_parameter",
        "default_parameter",
        "typed_default_parameter",
        // `*args` / `**kwargs`: without these the splat params are dropped,
        // registering wrong arity and never seeding caller taint into the
        // variadic positions.
        "list_splat_pattern",
        "dictionary_splat_pattern",
    ],
    self_param_kinds: &[],
    ident_fields: &["name"],
};

/// Framework-conditional rules for Python.
pub fn framework_rules(ctx: &FrameworkContext) -> Vec<RuntimeLabelRule> {
    let mut rules = Vec::new();

    if ctx.has(DetectedFramework::Django) {
        // QuerySet.extra(), raw SQL injection risk.
        // Framework-conditional because `extra` is too generic as a static matcher.
        rules.push(RuntimeLabelRule {
            matchers: vec!["extra".into()],
            label: DataLabel::Sink(Cap::SQL_QUERY),
            case_sensitive: false,
        });
    }

    rules
}

#[cfg(test)]
mod tests {
    use super::{KINDS, PARAM_CONFIG};
    use crate::labels::Kind;

    #[test]
    fn splat_params_are_extracted() {
        // `*args` (list_splat_pattern) and `**kwargs` (dictionary_splat_pattern)
        // must be recognised param nodes so arity registers correctly and the
        // variadic positions are seeded with caller taint.
        assert!(
            PARAM_CONFIG
                .param_node_kinds
                .contains(&"list_splat_pattern")
        );
        assert!(
            PARAM_CONFIG
                .param_node_kinds
                .contains(&"dictionary_splat_pattern")
        );
    }

    #[test]
    fn lambda_classified_as_function() {
        assert_eq!(KINDS.get("lambda"), Some(&Kind::Function));
    }

    #[test]
    fn function_definition_classified_as_function() {
        assert_eq!(KINDS.get("function_definition"), Some(&Kind::Function));
    }

    #[test]
    fn lambda_distinct_from_other_kinds() {
        // Ensure lambda doesn't accidentally map to Block or Other
        let kind = KINDS.get("lambda").unwrap();
        assert_ne!(*kind, Kind::Block);
        assert_ne!(*kind, Kind::Other);
    }
}
