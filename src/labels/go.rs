use crate::labels::{
    Cap, DataLabel, EnvSourceRules, GateActivation, Kind, LabelRule, ParamConfig, RuntimeLabelRule,
    SinkGate,
};
use crate::utils::project::{DetectedFramework, FrameworkContext};
use phf::{Map, phf_map};

/// Environment reads (`os.Getenv`, `os.LookupEnv`, `os.Environ`), one rule set
/// per environment source policy (`EnvSourcePolicy`).  The registry puts the
/// active set in front of [`RULES`].
pub static ENV_SOURCES: EnvSourceRules = EnvSourceRules {
    attacker: &[LabelRule {
        matchers: &["os.Getenv", "os.LookupEnv", "os.Environ"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    }],
    operator: &[LabelRule {
        matchers: &["os.Getenv", "os.LookupEnv", "os.Environ"],
        label: DataLabel::Source(Cap::OPERATOR_CONFIG),
        case_sensitive: false,
    }],
};

pub static RULES: &[LabelRule] = &[
    // ─────────── Sources ───────────
    LabelRule {
        matchers: &[
            "http.Request",
            "r.FormValue",
            "r.URL",
            "r.Body",
            "r.Header",
            "r.Header.Get",
            "r.Header.Values",
            "r.URL.Query",
            "r.URL.Query.Get",
            "r.Cookie",
            "r.Cookies",
            "Request.FormValue",
            "Request.URL",
        ],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    // `*http.Request` accessors keyed on the canonical `Request` receiver.
    // A formal declared `*http.Request` is classified with its root
    // identifier rewritten to `Request` whatever the binding is named
    // (`req.FormValue` → `Request.FormValue`, see
    // `request_receiver_prefix`), and a struct field named `Request` (gin's
    // `c.Request.Header.Get`) suffix-matches directly.  Case-sensitive so a
    // local that merely happens to be named `request` does not match.
    LabelRule {
        matchers: &[
            "Request.Body",
            "Request.Header",
            "Request.Header.Get",
            "Request.Header.Values",
            "Request.URL.Query",
            "Request.URL.Query.Get",
            "Request.Cookie",
            "Request.Cookies",
            "Request.PathValue",
            "Request.PostFormValue",
            "Request.Form",
            "Request.Form.Get",
            "Request.PostForm",
            "Request.PostForm.Get",
            "Request.FormFile",
            "Request.MultipartForm",
            "Request.Referer",
            "Request.UserAgent",
            "Request.RequestURI",
        ],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: true,
    },
    // Framework request contexts keyed on their declared type: a formal
    // `ctx *gin.Context` is classified as `GinContext.<method>` and a formal
    // `c echo.Context` as `EchoContext.<method>`.  The declared type is the
    // framework witness, so these do not wait on manifest detection the way
    // the receiver-name rules in `framework_rules` do.  The bind helpers
    // write the request body into their pointer argument; see
    // `OUTPUT_PARAM_SOURCES`.
    LabelRule {
        matchers: &[
            "GinContext.Param",
            "GinContext.Query",
            "GinContext.GetQuery",
            "GinContext.DefaultQuery",
            "GinContext.QueryArray",
            "GinContext.GetQueryArray",
            "GinContext.PostForm",
            "GinContext.GetPostForm",
            "GinContext.DefaultPostForm",
            "GinContext.PostFormArray",
            "GinContext.GetPostFormArray",
            "GinContext.GetHeader",
            "GinContext.Cookie",
            "GinContext.FormFile",
            "GinContext.GetRawData",
            "GinContext.Bind",
            "GinContext.BindJSON",
            "GinContext.BindQuery",
            "GinContext.BindUri",
            "GinContext.BindHeader",
            "GinContext.BindXML",
            "GinContext.BindYAML",
            "GinContext.BindWith",
            "GinContext.ShouldBind",
            "GinContext.ShouldBindJSON",
            "GinContext.ShouldBindQuery",
            "GinContext.ShouldBindUri",
            "GinContext.ShouldBindHeader",
            "GinContext.ShouldBindXML",
            "GinContext.ShouldBindYAML",
            "GinContext.ShouldBindWith",
            "GinContext.ShouldBindBodyWith",
            "EchoContext.Param",
            "EchoContext.QueryParam",
            "EchoContext.FormValue",
            "EchoContext.Bind",
        ],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: true,
    },
    // Router path parameters.  gorilla/mux `mux.Vars(r)` returns the route
    // variables as a `map[string]string`; chi `chi.URLParam(r, key)` and
    // `chi.URLParamFromCtx(ctx, key)` return one value.  The package
    // qualifier is specific to each router, so these do not wait on
    // manifest detection.
    LabelRule {
        matchers: &["mux.Vars", "chi.URLParam", "chi.URLParamFromCtx"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: true,
    },
    #[cfg(not(feature = "dynamic"))]
    // Archive entry names.  The author of a zip or tar file picks each
    // entry's name and link target, so `filepath.Join(dst, f.Name)` can
    // point outside `dst` (zip slip).  The receiver prefixes come from
    // `cfg::go_peer_values`, which binds them only to values proven to be an
    // `archive/zip` entry or an `archive/tar` header.  Only FILE_IO: a name
    // shown in a log line or a listing is not this weakness.
    LabelRule {
        matchers: &[
            "ZipEntry.Name",
            "ZipEntry.FileHeader.Name",
            "TarHeader.Name",
            "TarHeader.Linkname",
        ],
        label: DataLabel::Source(Cap::FILE_IO),
        case_sensitive: true,
    },
    #[cfg(not(feature = "dynamic"))]
    // golang.org/x/crypto/ssh requests delivered on a server channel: the
    // payload of an `exec`, `subsystem` or `env` request is whatever the SSH
    // client sent.  Bound through `cfg::go_peer_values` like the archive
    // prefixes above.
    LabelRule {
        matchers: &["SshRequest.Payload"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: true,
    },
    // ───────── Sanitizers ──────────
    LabelRule {
        matchers: &[
            "html.EscapeString",
            "template.HTMLEscapeString",
            "template.HTMLEscaper",
        ],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // encoding/json escapes `<`, `>`, `&`, U+2028 and U+2029 inside string
    // values by default (`json.Marshal`, `json.MarshalIndent`), so the bytes
    // cannot open a tag or script context.  This is the serialiser, not a
    // parser: decoding (`json.Unmarshal`) is not a sanitizer.
    LabelRule {
        matchers: &["json.Marshal", "json.MarshalIndent"],
        label: DataLabel::Sanitizer(Cap::HTML_ESCAPE),
        case_sensitive: true,
    },
    // Not header sanitizers: the escaped value still picks the host after a
    // `https://` prefix, and decoding it gives the raw value back.
    LabelRule {
        matchers: &["url.QueryEscape", "url.PathEscape"],
        label: DataLabel::Sanitizer(Cap::URL_ENCODE),
        case_sensitive: false,
    },
    // `filepath.Base` keeps only the final element.  `path.Base` splits on
    // `/` alone, so on a Windows host a `..\` component survives it; it is not
    // listed.
    // `filepath.Clean` is lexical and leaves `../../x` alone, so it is a
    // PathFact primitive that a `strings.HasPrefix` containment check clears,
    // not a sanitiser.
    LabelRule {
        matchers: &["filepath.Base"],
        label: DataLabel::Sanitizer(Cap::FILE_IO),
        case_sensitive: false,
    },
    // A parsed integer still controls the code point emitted by fmt's %c.
    LabelRule {
        matchers: &["strconv.Atoi", "strconv.ParseInt"],
        label: DataLabel::Sanitizer(Cap::all().difference(Cap::LOG_INJECTION)),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["strconv.ParseFloat", "strconv.ParseBool"],
        label: DataLabel::Sanitizer(Cap::all()),
        case_sensitive: false,
    },
    // ─────────── Sinks ─────────────
    LabelRule {
        matchers: &["exec.Command", "execabs.Command"],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &[
            "db.Query",
            "db.Exec",
            "db.QueryRow",
            "db.Prepare",
            // Phase 15 — GORM `db.Raw(sql)` raw-SQL passthrough.  GORM's
            // `*gorm.DB` is conventionally bound to a `db`-named receiver,
            // so the suffix `db.Raw` carries the GORM semantic without
            // colliding with stdlib `*sql.DB` (which has no `Raw` method).
            // The `GormDb.Raw` type-qualified variant in the receiver-typed
            // rule list below covers receivers tagged from `gorm.Open(...)`
            // with non-`db` names.
            "db.Raw",
            // Phase 15 — `database/sql`-context variants.  `db.QueryContext`,
            // `db.ExecContext`, `db.QueryRowContext`, `db.PrepareContext`
            // accept the SQL string at arg 1 (after `ctx`).  Receivers
            // typed as `*sql.DB` / `*sql.Tx` / `*sql.Stmt` resolve via
            // suffix-matching on `db.<verb>`; calls on differently-named
            // bound receivers (`tx.QueryContext(...)`) only suffix-match
            // when the receiver text ends with `db` (covers `userDb`,
            // `pgDb`, etc.).  More-precise receiver typing is in scope
            // for `DatabaseConnection.<verb>` rules below.
            "db.QueryContext",
            "db.ExecContext",
            "db.QueryRowContext",
            "db.PrepareContext",
            // goqu raw SQL literal builders: `goqu.L(s)` and the alias
            // `goqu.Lit(s)` insert `s` verbatim into the generated SQL with no
            // parameterisation.  CVE-2026-41422 (daptin) loops a user-controlled
            // `c.QueryArray("column")` value into `goqu.L(project)` to allow
            // arbitrary SELECT subqueries.  Modelled by name — `goqu.L` is the
            // documented escape hatch for raw SQL.  The safe siblings
            // `goqu.I` (identifier), `goqu.C` (column), `goqu.T` (table),
            // `goqu.V` (parameterised value), and the typed function
            // constructors (`goqu.COUNT`, `goqu.SUM`, …) are not sinks.
            "goqu.L",
            "goqu.Lit",
        ],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
    },
    // Phase 15 — receiver-typed Go ORM/raw-SQL sinks.  `*gorm.DB` (set by
    // `constructor_type` for `gorm.Open(...)`) exposes `Raw(sql)` and
    // `Exec(sql)` as raw-SQL passthrough; the type-qualified resolver
    // rewrites `db.Raw(...)` → `GormDb.Raw`.  `*sqlx.DB` likewise gets
    // `NamedExec` / `NamedQuery` / `Select` / `Get` rewriting via
    // `SqlxDb.<verb>`.  `DatabaseConnection.<verb>` covers the stdlib
    // `*sql.DB` / `*sql.Tx` receivers tagged by the existing
    // `sql.Open` / `sql.OpenDB` constructor mapping — currently the
    // chained QueryContext shape suffix-matches `db.QueryContext` above,
    // so `DatabaseConnection.QueryContext` is here for receivers whose
    // identifier text doesn't end in `db`.
    LabelRule {
        matchers: &[
            "GormDb.Raw",
            "GormDb.Exec",
            "SqlxDb.NamedExec",
            "SqlxDb.NamedQuery",
            "SqlxDb.Select",
            "SqlxDb.Get",
            "SqlxDb.MustExec",
            "DatabaseConnection.QueryContext",
            "DatabaseConnection.ExecContext",
            "DatabaseConnection.QueryRowContext",
            "DatabaseConnection.Query",
            "DatabaseConnection.Exec",
            "DatabaseConnection.QueryRow",
        ],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
    },
    // GORM query-builder methods that accept a raw SQL fragment at arg 0.
    // GORM's `*gorm.DB` is conventionally bound to a `db`-named receiver, so
    // the suffix `db.Where` / `db.Order` etc. carries the GORM semantic
    // (stdlib `*sql.DB` has none of these methods, so the suffix can't collide
    // with `database/sql`).  Each takes the SQL string at arg 0; the variadic
    // forms (`Where(query, args...)`, `Having`, `Or`, `Not`, `Joins`) send
    // subsequent positional args through the driver's parameterised path, so
    // payload-arg gating (`payload_args: &[0]` in `GATED_SINKS`) keeps the safe
    // `db.Where("col = ?", val)` shape silent while the raw-concat
    // `db.Where("col = '" + v + "'")` / `db.Order(userInput)` shapes fire.
    // `Order` / `Group` have no parameterised form (the whole arg is the
    // ORDER BY / GROUP BY clause) and so are always raw.  Motivated by
    // CVE-2024-37896 (gin-vue-admin export `db.Order(values.Get("order"))`).
    //
    // NOTE: only the *terminal* / assigned builder call resolves by suffix
    // (`db = db.Order(x)` → callee text `db.Order`); a builder chained before a
    // finisher (`db.Where(x).Find(&out)` → `db.Where.Find`) collapses to a
    // single Call whose suffix is the finisher, so the inner builder is not yet
    // recognised — that depends on the chained-method-call SSA-lowering split
    // tracked in CVE_DEFERRED.md.
    LabelRule {
        matchers: &[
            "db.Where",
            "db.Order",
            "db.Group",
            "db.Having",
            "db.Or",
            "db.Not",
            "db.Joins",
        ],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
    },
    // Receiver-typed GORM builder variants (case-sensitive), for receivers
    // tagged `GormDb` by `constructor_type` (`gorm.Open(...)`) whose identifier
    // text does not end in `db` (e.g. `tx := gorm.Open(...); tx.Order(x)`).
    LabelRule {
        matchers: &[
            "GormDb.Where",
            "GormDb.Order",
            "GormDb.Group",
            "GormDb.Having",
            "GormDb.Or",
            "GormDb.Not",
            "GormDb.Joins",
        ],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
    },
    // fmt.Printf/Sprintf write to stdout or build strings in memory, not
    // security sinks.  `fmt.Fprint*` and `io.WriteString` write to the
    // io.Writer at arg 0, which is often the http.ResponseWriter, so they are
    // XSS sinks.  When the writer is typed as something else (a
    // `*bytes.Buffer`, a `strings.Builder`, an `*os.File`, an `io.Writer`
    // formal, os.Stderr) the taint engine and `cfg-unguarded-sink` drop the
    // label; see `type_facts::is_go_writer_sink_callee`.
    LabelRule {
        matchers: &[
            "fmt.Fprintf",
            "fmt.Fprint",
            "fmt.Fprintln",
            "io.WriteString",
        ],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // `w.Write(b)` / `w.WriteString(s)` on a value typed `http.ResponseWriter`
    // (a formal or local declared with that type).  Reached only through
    // type-qualified resolution, so a `Write` on a buffer, file or hash is
    // never a sink.
    LabelRule {
        matchers: &["HttpResponse.Write", "HttpResponse.WriteString"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: true,
    },
    // Echo writes the string or bytes given to `c.HTML` / `c.HTMLBlob` as
    // `text/html` without escaping.  The typed form fires for a formal
    // declared `echo.Context` whatever it is named; the receiver-name form
    // waits on framework detection (`framework_rules`).
    LabelRule {
        matchers: &["EchoContext.HTML", "EchoContext.HTMLBlob"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: true,
    },
    LabelRule {
        matchers: &[
            "os.Open",
            "os.OpenFile",
            "os.Create",
            "ioutil.ReadFile",
            "os.ReadFile",
            // Mutating filesystem operations.  Path-traversal CVEs commonly
            // sink into delete/write rather than read (Owncast CVE-2024-31450
            // sinks into `os.Remove(filepath.Join(root, userInput))`).
            "os.Remove",
            "os.RemoveAll",
            "os.WriteFile",
            "ioutil.WriteFile",
            // The rest of the `os`, `io/ioutil` and `path/filepath` calls
            // that open, list, create, move, link or change the file at a
            // path.  Gates below keep mode, owner, size, flag, pattern and
            // callback arguments out of the payload.  `os.Stat` / `Lstat`
            // only report metadata and `filepath.EvalSymlinks` is the step a
            // confinement check resolves with, so they are not sinks.  The
            // `io/fs` helpers and `http.ServeFileFS` are left out because a
            // conforming `fs.FS` rejects names that fail `fs.ValidPath`.
            "os.ReadDir",
            "os.Readlink",
            "os.Mkdir",
            "os.MkdirAll",
            "os.MkdirTemp",
            "os.CreateTemp",
            "os.Rename",
            "os.Link",
            "os.Symlink",
            "os.Chmod",
            "os.Chown",
            "os.Lchown",
            "os.Chtimes",
            "os.Truncate",
            "os.Chdir",
            "os.DirFS",
            "os.CopyFS",
            "os.OpenRoot",
            "os.OpenInRoot",
            "ioutil.ReadDir",
            "ioutil.TempDir",
            "ioutil.TempFile",
            "filepath.Walk",
            "filepath.WalkDir",
            "filepath.Glob",
            // `http.Dir(root)` names the directory a `FileServer` serves.
            "http.Dir",
        ],
        label: DataLabel::Sink(Cap::FILE_IO),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["template.HTML", "template.JS", "template.CSS"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    // ── Outbound HTTP clients (SSRF) ───────────────────────────────────
    //
    // These are modeled as destination-aware gated sinks in `GATED_SINKS`
    // below.  A flat Sink rule alone would over-flag every positional
    // argument as SSRF (so a tainted body in `http.Post(url, contentType,
    // body)` would fire SSRF on the body).  When a flat Sink does exist, the
    // CFG gate pass still narrows it to each gate's payload positions.
    //
    // `net.Dial` / `net.DialTimeout` keep a flat rule; their gates below
    // narrow the package call to the address (arg 1).
    LabelRule {
        matchers: &["net.Dial", "net.DialTimeout"],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &[
            "md5.New",
            "md5.Sum",
            "sha1.New",
            "sha1.Sum",
            "des.NewCipher",
            "rc4.NewCipher",
        ],
        label: DataLabel::Sink(Cap::CRYPTO),
        case_sensitive: false,
    },
    // ─── LDAP injection sinks ───
    //
    // go-ldap (`github.com/go-ldap/ldap/v3`): `conn, _ := ldap.DialURL(url);
    // req := ldap.NewSearchRequest(base, scope, deref, sizeLimit, timeLimit,
    // typesOnly, filter, attrs, controls)`.  The filter argument (position 6)
    // is the LDAP-injection vector; passing the request to `conn.Search(req)`
    // executes the filter.  Type-qualified resolution rewrites `conn.Search`
    // → `LdapClient.Search` when the receiver was returned by
    // `ldap.DialURL` / `ldap.Dial` / `ldap.DialTLS` (see
    // [`crate::ssa::type_facts::constructor_type`]).  We also tag
    // `ldap.NewSearchRequest` directly so taint reaching the filter argument
    // surfaces at the construction call (matches the typical FP-free shape
    // where the request is built once and passed straight to `Search`).
    //
    // A distinguished name is injectable too: `uid=x,ou=admins` in a DN built
    // from input names another entry.  The write and bind requests take the
    // DN at the construction call (`ldap.NewModifyRequest(dn, ctrls)`, then
    // `conn.Modify(req)`), so the constructors are the sinks.  Gates below
    // keep passwords, flags and controls out of the payload.
    LabelRule {
        matchers: &[
            "LdapClient.Search",
            "LdapClient.SearchWithPaging",
            "ldap.NewSearchRequest",
            "ldap.NewModifyRequest",
            "ldap.NewAddRequest",
            "ldap.NewDelRequest",
            "ldap.NewModifyDNRequest",
            "ldap.NewModifyDNWithControlsRequest",
            "ldap.NewPasswordModifyRequest",
            "ldap.NewSimpleBindRequest",
            "LdapClient.Bind",
            "LdapClient.UnauthenticatedBind",
            "LdapClient.Compare",
        ],
        label: DataLabel::Sink(Cap::LDAP_INJECTION),
        case_sensitive: true,
    },
    // ─── LDAP sanitizers ───
    //
    // go-ldap exposes `ldap.EscapeFilter(s string) string` (RFC 4515 metachar
    // escaping) and `ldap.EscapeDN(s string) string` (RFC 4514).  Each covers
    // one context only: the one LDAP cap is cleared by either, and the sink
    // check restores the taint of a DN escaped with `EscapeFilter` or a
    // filter escaped with `EscapeDN` (`taint::ssa_transfer::sinks::go_ldap`).
    LabelRule {
        matchers: &["ldap.EscapeFilter", "ldap.EscapeDN"],
        label: DataLabel::Sanitizer(Cap::LDAP_INJECTION),
        case_sensitive: true,
    },
    // Header injection sinks (`w.Header().Set(name, val)`) are argument-role
    // aware and live in `GATED_SINKS`.
    //
    // ─── Header / CRLF sanitizers ───
    //
    // Project-local `stripCRLF` / `escapeHeader` helpers that strip `\r` and
    // `\n` from a value before it is written to a response header.
    LabelRule {
        matchers: &["stripCRLF", "stripCrlf", "escapeHeader", "sanitizeHeader"],
        label: DataLabel::Sanitizer(Cap::HEADER_INJECTION),
        case_sensitive: false,
    },
    // ─── Open redirect sinks ───
    //
    // `net/http` `http.Redirect(w, r, url, code)` writes a `Location` header
    // and a 3xx status from the supplied URL.  Without an allowlist check,
    // a tainted `url` is the canonical Go open-redirect vector.
    LabelRule {
        matchers: &["http.Redirect"],
        label: DataLabel::Sink(Cap::OPEN_REDIRECT),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &[
            "validateRedirectUrl",
            "isSafeRedirect",
            "stripScheme",
            "ensureRelativeUrl",
            "assertRelativePath",
            "isRelativeUrl",
        ],
        label: DataLabel::Sanitizer(Cap::OPEN_REDIRECT),
        case_sensitive: false,
    },
    // ─── SSTI sinks ───
    //
    // `text/template` and `html/template` parse a template source string via
    // `template.New(name).Parse(src)`.  After paren-group stripping the chain
    // text becomes `template.New.Parse`, so the suffix matcher catches both
    // packages (`text/template`, `html/template`); an import alias reads as
    // `template` through the file's import view.  Chains with builder calls
    // between `New` and `Parse`, `Must` wrappers and file loaders are read
    // from the AST through `GO_TEMPLATE_APIS` below.  `html/template`'s
    // auto-escaping applies during `Execute`, not `Parse`, so a tainted
    // source string still yields SSTI.
    LabelRule {
        matchers: &["template.New.Parse"],
        label: DataLabel::Sink(Cap::SSTI),
        case_sensitive: false,
    },
];

/// A Go template engine as the CFG reads it from a call chain.  The package
/// is identified by its import path, so an alias resolves and a local named
/// like the package does not.  A chain starts at a package function and
/// passes only through calls that return a template; the calls that take
/// template text or template files are the sink inputs.  A file loader reads
/// the file at the path and runs it as a template, so it carries `FILE_IO`
/// and `SSTI`.
pub(crate) struct GoTemplateApi {
    /// Import paths of the package; a `/vN` major version suffix also matches.
    pub(crate) import_paths: &'static [&'static str],
    /// Package functions that start a template without text (`New`).
    pub(crate) constructors: &'static [&'static str],
    /// Package functions whose first argument is a template (`Must`).
    pub(crate) wrappers: &'static [&'static str],
    /// Template methods that return a template and take no template text.
    pub(crate) builders: &'static [&'static str],
    /// Functions or methods whose first argument is template text.
    pub(crate) text: &'static [&'static str],
    /// Functions or methods whose arguments are template file paths or globs.
    pub(crate) files: &'static [&'static str],
}

/// `ParseFS` is left out: its files come from an `fs.FS`, usually `embed`.
pub(crate) static GO_TEMPLATE_APIS: &[GoTemplateApi] = &[
    GoTemplateApi {
        import_paths: &["text/template", "html/template"],
        constructors: &["New"],
        wrappers: &["Must"],
        builders: &["Funcs", "Delims", "Option", "New", "Lookup", "Clone"],
        text: &["Parse"],
        files: &["ParseFiles", "ParseGlob"],
    },
    // github.com/flosch/pongo2: `FromString(tpl string)`, `FromFile(filename
    // string)` and `Must(tpl *Template, err error)`.
    GoTemplateApi {
        import_paths: &["github.com/flosch/pongo2"],
        constructors: &[],
        wrappers: &["Must"],
        builders: &[],
        text: &["FromString"],
        files: &["FromFile"],
    },
    // github.com/aymerick/raymond (Handlebars): `Render(source, ctx)`,
    // `MustRender(source, ctx)`, `Parse(source)`, `MustParse(source)` and
    // `ParseFile(filePath)`.
    GoTemplateApi {
        import_paths: &["github.com/aymerick/raymond"],
        constructors: &[],
        wrappers: &[],
        builders: &[],
        text: &["Render", "MustRender", "Parse", "MustParse"],
        files: &["ParseFile"],
    },
];

/// Argument-role-aware Go sinks.  Two classes coexist on the outbound HTTP
/// surface, mirroring the JS/TS modeling:
///
///   * SSRF on the URL-bearing position of a one-shot request (`http.Get`,
///     `http.Post`, `http.NewRequest`, `http.DefaultClient.*`).
///   * `Cap::DATA_EXFIL` on the body / payload position when the source is
///     Sensitive (cookies, headers, env, db reads).  Gates fire only when
///     taint reaches the body argument, so a tainted URL alone never
///     activates DATA_EXFIL and a tainted body alone never activates SSRF.
///
/// `http.NewRequest` / `http.NewRequestWithContext` carry an SSRF gate on
/// their URL position only.  In Go's two-step idiom the actual network
/// call happens at `client.Do(req)`; body taint flows from the body
/// argument through the returned `*http.Request` via default arg → return
/// propagation, and then activates the `http.DefaultClient.Do` DATA_EXFIL
/// gate below.  Modeling NewRequest as a body propagator (rather than a
/// body sink) avoids duplicate findings on the idiomatic
/// `req, _ := http.NewRequest(...); client.Do(req)` shape.
pub static GATED_SINKS: &[SinkGate] = &[
    // ── SSRF gates (URL-bearing position) ────────────────────────────────
    // `http.Get(url)` — url is arg 0.
    SinkGate {
        callee_matcher: "http.Get",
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
    // `http.Head(url)` — url is arg 0.
    SinkGate {
        callee_matcher: "http.Head",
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
    // `http.Post(url, contentType, body)` — url is arg 0.
    SinkGate {
        callee_matcher: "http.Post",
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
    // `http.PostForm(url, data)` — url is arg 0.
    SinkGate {
        callee_matcher: "http.PostForm",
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
    // `http.NewRequest(method, url, body)` — url is arg 1.
    SinkGate {
        callee_matcher: "http.NewRequest",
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
    // `http.NewRequestWithContext(ctx, method, url, body)` — url is arg 2.
    SinkGate {
        callee_matcher: "http.NewRequestWithContext",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `http.DefaultClient.Get(url)` / `.Head(url)` — url is arg 0.
    SinkGate {
        callee_matcher: "http.DefaultClient.Get",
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
        callee_matcher: "http.DefaultClient.Head",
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
    // `http.DefaultClient.Post(url, contentType, body)` — url is arg 0.
    SinkGate {
        callee_matcher: "http.DefaultClient.Post",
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
    // `http.DefaultClient.PostForm(url, data)` — url is arg 0.
    SinkGate {
        callee_matcher: "http.DefaultClient.PostForm",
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
    // A `*http.Client` the code builds itself (`&http.Client{Timeout: t}`, a
    // formal or local declared `*http.Client`) is typed `HttpClient`, and
    // type-qualified resolution rewrites `c.Get(u)` to `HttpClient.Get`.  The
    // argument roles match the `http.DefaultClient.*` gates above.  These
    // names are case-sensitive so they never match a lowercase method on an
    // untyped receiver.
    SinkGate {
        callee_matcher: "HttpClient.Get",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.Head",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.Post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.PostForm",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `net.Dial(network, address)` and `net.DialTimeout(network, address,
    // timeout)` connect to `address`.  The network name only picks the
    // protocol and the timeout is a duration, so neither chooses the peer.
    // Exact text only: a field or receiver named `net` (`s.net.Dial(addr)`)
    // may have another signature, so it keeps the flat rule.
    SinkGate::payload_positions("=net.Dial", DataLabel::Sink(Cap::SSRF), false, &[1]),
    SinkGate::payload_positions("=net.DialTimeout", DataLabel::Sink(Cap::SSRF), false, &[1]),
    // ── DATA_EXFIL gates (body-bearing position) ─────────────────────────
    // `http.Post(url, contentType, body)` — body is arg 2.
    SinkGate {
        callee_matcher: "http.Post",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `http.PostForm(url, data)` — `data` (arg 1) is `url.Values`.  Form
    // bodies serialize the same operator state cookies / headers do, so a
    // tainted Sensitive value reaching the form payload is DATA_EXFIL.
    SinkGate {
        callee_matcher: "http.PostForm",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `http.DefaultClient.Do(req)` — `req` (arg 0) is the `*http.Request`
    // value.  Body taint introduced via either `http.NewRequest(_, _, body)`
    // (default arg → return propagation) or a later `req.Body = body` field
    // write reaches this sink through the request value.
    SinkGate {
        callee_matcher: "http.DefaultClient.Do",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `http.DefaultClient.PostForm(url, data)` — same as `http.PostForm`
    // but invoked through the package-level default `*http.Client`.
    SinkGate {
        callee_matcher: "http.DefaultClient.PostForm",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `http.DefaultClient.Post(url, contentType, body)` — body is arg 2.
    SinkGate {
        callee_matcher: "http.DefaultClient.Post",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // Typed `*http.Client` body positions, same roles as the
    // `http.DefaultClient.*` gates above.
    SinkGate {
        callee_matcher: "HttpClient.Do",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: true,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.Post",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: true,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "HttpClient.PostForm",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // ── Common third-party HTTP clients ─────────────────────────────────
    //
    // `go-resty/resty`: `client.R().SetBody(body).Post(url)` style.
    // `SetBody(body)` carries the body into the chained request; the
    // network call happens at the verb method.  We model the verb
    // methods (Get / Post / Put / Patch / Delete / Send / Execute) as
    // DATA_EXFIL gates with `payload_args: &[]` (empty), which engages
    // the receiver-tainted fallback in `collect_tainted_sink_vars`.  A
    // builder receiver carrying body taint from `SetBody` activates the
    // sink without us needing a positional body arg.
    SinkGate {
        callee_matcher: "resty.Request.Post",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "resty.Request.Put",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "resty.Request.Patch",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `imroc/req`: `req.Post(url, req.BodyJSON(payload))`, the `BodyJSON`
    // / `BodyXML` helpers wrap a tainted payload and pass it as arg 1+ of
    // the verb call.  Since the helper return value carries the body
    // taint, gating the verb on every payload arg is sufficient.
    SinkGate {
        callee_matcher: "req.Post",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1, 2, 3],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "req.Put",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: false,
        payload_args: &[1, 2, 3],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `exec.CommandContext(ctx, name, args...)` is `exec.Command` with a
    // leading `context.Context`.  The context is not part of the command, so
    // only the program name and its arguments are payloads.
    SinkGate {
        callee_matcher: "exec.CommandContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: true,
        payload_args: &[1, 2, 3, 4, 5, 6, 7, 8],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "execabs.CommandContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: true,
        payload_args: &[1, 2, 3, 4, 5, 6, 7, 8],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `os.StartProcess(name, argv, attr)` and the `syscall` spawns
    // (`Exec(argv0, argv, envv)`, `ForkExec` / `StartProcess(argv0, argv,
    // attr)`) run the program at arg 0 with the argv slice at arg 1.  The
    // environment and the process attributes are not part of the command.
    SinkGate {
        callee_matcher: "os.StartProcess",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: true,
        payload_args: &[0, 1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "syscall.Exec",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: true,
        payload_args: &[0, 1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "syscall.ForkExec",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: true,
        payload_args: &[0, 1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "syscall.StartProcess",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: true,
        payload_args: &[0, 1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `http.ServeFile(w, r, name)` opens and streams the file at `name`.  The
    // `..` rejection it applies looks at `r.URL.Path`, not at `name`, so a name
    // built from a query value or form field can still leave the served root.
    SinkGate {
        callee_matcher: "http.ServeFile",
        arg_index: 2,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::FILE_IO),
        case_sensitive: true,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `os.WriteFile(name, data, perm)`: only the name can leave a directory.
    // Exact text only, as for `net.Dial` above.
    SinkGate::payload_positions("=os.WriteFile", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions(
        "=ioutil.WriteFile",
        DataLabel::Sink(Cap::FILE_IO),
        false,
        &[0],
    ),
    // Path at arg 0, then a flag, mode, owner, time, size, name pattern,
    // source `fs.FS` or walk callback.  A `*Temp` pattern may not hold a
    // path separator, and `os.OpenInRoot` keeps its name inside the root.
    SinkGate::payload_positions("=os.OpenFile", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.Mkdir", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.MkdirAll", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.MkdirTemp", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.CreateTemp", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.Chmod", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.Chown", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.Lchown", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.Chtimes", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.Truncate", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.CopyFS", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions("=os.OpenInRoot", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions(
        "=ioutil.TempDir",
        DataLabel::Sink(Cap::FILE_IO),
        false,
        &[0],
    ),
    SinkGate::payload_positions(
        "=ioutil.TempFile",
        DataLabel::Sink(Cap::FILE_IO),
        false,
        &[0],
    ),
    SinkGate::payload_positions("=filepath.Walk", DataLabel::Sink(Cap::FILE_IO), false, &[0]),
    SinkGate::payload_positions(
        "=filepath.WalkDir",
        DataLabel::Sink(Cap::FILE_IO),
        false,
        &[0],
    ),
    // go-ldap: the base DN (0) and filter (6) of a search, the DN of a write
    // or bind, and the entry, new RDN and new superior (0, 1, 3) of a
    // ModifyDN.  Passwords, attribute values, limits and controls are sent
    // as BER values and cannot change which entry the operation names.
    SinkGate::payload_positions(
        "=ldap.NewSearchRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0, 6],
    ),
    SinkGate::payload_positions(
        "=ldap.NewModifyDNRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0, 1, 3],
    ),
    SinkGate::payload_positions(
        "=ldap.NewModifyDNWithControlsRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0, 1, 3],
    ),
    SinkGate::payload_positions(
        "=ldap.NewModifyRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0],
    ),
    SinkGate::payload_positions(
        "=ldap.NewAddRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0],
    ),
    SinkGate::payload_positions(
        "=ldap.NewDelRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0],
    ),
    SinkGate::payload_positions(
        "=ldap.NewPasswordModifyRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0],
    ),
    SinkGate::payload_positions(
        "=ldap.NewSimpleBindRequest",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0],
    ),
    SinkGate::payload_positions(
        "LdapClient.Bind",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0],
    ),
    SinkGate::payload_positions(
        "LdapClient.Compare",
        DataLabel::Sink(Cap::LDAP_INJECTION),
        true,
        &[0],
    ),
    // ── Response header writes (HEADER_INJECTION) ────────────────────────
    //
    // `http.ResponseWriter` exposes its header map through the `Header()`
    // METHOD, while `*http.Request` and `*http.Response` expose `Header` as a
    // struct FIELD.  Matching the call form `Header().Set` keeps the sink on
    // the response the server sends (`w.Header().Set`,
    // `c.Writer.Header().Set`, `c.Response().Header().Set`) and leaves
    // inbound-request rewrites (`r.Header.Set`) and outbound client requests
    // (`req.Header.Set`) alone.  The matcher sees the raw callee text, where
    // the call's parentheses are still present.
    //
    // Only the value (arg 1) is a payload, so a receiver that merely carries
    // taint does not fire.  net/http replaces CR and LF in header values with
    // spaces when it writes the response, so the risk here is an
    // attacker-chosen value in a header with meaning (`Location`,
    // `Set-Cookie`, `Access-Control-Allow-Origin`, `Content-Type`), not
    // response splitting.
    SinkGate {
        callee_matcher: "Header().Set",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::HEADER_INJECTION),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "Header().Add",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::HEADER_INJECTION),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // ── SQL execute payload-arg gating (Phase 15 deferred fix, Go) ────────
    //
    // Mirrors the Python resolution recorded in `python::GATED_SINKS`.  The
    // flat rules above already classify these callees as `Sink(SQL_QUERY)`
    // on every argument.  `database/sql` and the Go ORM/raw-SQL ecosystem
    // (GORM, sqlx, goqu) follow the convention that the SQL string is at
    // arg 0 (or arg 1 for the `*Context` variants whose first arg is a
    // `context.Context`); subsequent positional arguments are bind values
    // sent through the driver's parameterised path.  Tainted bind values
    // are SAFE; tainted SQL is the SQLi vector.
    //
    // Destination-activation gates carry the same `Sink(SQL_QUERY)` label
    // as the flat rule (cap dedupes against the flat label) and propagate
    // `payload_args: &[0]` (or `&[1]` for `*Context` shapes) into
    // `sink_payload_args`, narrowing the SSA sink scan to the SQL position.
    SinkGate {
        callee_matcher: "db.Query",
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
        callee_matcher: "db.Exec",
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
        callee_matcher: "db.QueryRow",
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
        callee_matcher: "db.Prepare",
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
        callee_matcher: "db.Raw",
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
    // `*Context` variants take `ctx` at arg 0 and the SQL string at arg 1.
    SinkGate {
        callee_matcher: "db.QueryContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "db.ExecContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "db.QueryRowContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "db.PrepareContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // goqu raw SQL literal builders.  Single arg, payload at 0.
    SinkGate {
        callee_matcher: "goqu.L",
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
        callee_matcher: "goqu.Lit",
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
    // Receiver-typed (case-sensitive, matching the flat rule): GORM / sqlx
    // / `*sql.DB` typed via `constructor_type`.  All take SQL at arg 0
    // EXCEPT the `*Context` variants on `DatabaseConnection` (context first)
    // and sqlx `Select` / `Get` (destination first), which take SQL at arg 1.
    SinkGate {
        callee_matcher: "GormDb.Raw",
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
        callee_matcher: "GormDb.Exec",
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
        callee_matcher: "SqlxDb.NamedExec",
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
        callee_matcher: "SqlxDb.NamedQuery",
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
        callee_matcher: "SqlxDb.Select",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "SqlxDb.Get",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "SqlxDb.MustExec",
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
        callee_matcher: "DatabaseConnection.Query",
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
        callee_matcher: "DatabaseConnection.Exec",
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
        callee_matcher: "DatabaseConnection.QueryRow",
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
        callee_matcher: "DatabaseConnection.QueryContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "DatabaseConnection.ExecContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "DatabaseConnection.QueryRowContext",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SQL_QUERY),
        case_sensitive: true,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // GORM query-builder gates: SQL fragment at arg 0, bind values at
    // arg 1+ travel the parameterised path (safe).  Mirrors db.Where /
    // db.Raw above.  CVE-2024-37896.
    SinkGate {
        callee_matcher: "db.Where",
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
        callee_matcher: "db.Order",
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
        callee_matcher: "db.Group",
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
        callee_matcher: "db.Having",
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
        callee_matcher: "db.Or",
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
        callee_matcher: "db.Not",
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
        callee_matcher: "db.Joins",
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
        callee_matcher: "GormDb.Where",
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
        callee_matcher: "GormDb.Order",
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
        callee_matcher: "GormDb.Group",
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
        callee_matcher: "GormDb.Having",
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
        callee_matcher: "GormDb.Or",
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
        callee_matcher: "GormDb.Not",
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
        callee_matcher: "GormDb.Joins",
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

pub static KINDS: Map<&'static str, Kind> = phf_map! {
    // control-flow
    "if_statement"             => Kind::If,
    "for_statement"            => Kind::For,

    "return_statement"         => Kind::Return,
    "break_statement"          => Kind::Break,
    "continue_statement"       => Kind::Continue,

    // structure
    "source_file"              => Kind::SourceFile,
    "block"                    => Kind::Block,
    "statement_list"           => Kind::Block,
    "function_declaration"     => Kind::Function,
    "method_declaration"       => Kind::Function,
    "func_literal"             => Kind::Function,
    "expression_switch_statement"  => Kind::Switch,
    "type_switch_statement"        => Kind::Switch,
    "expression_case"              => Kind::Block,
    "type_case"                    => Kind::Block,
    "default_case"                 => Kind::Block,
    // `select` runs exactly one ready case; lowered like a switch.
    "select_statement"             => Kind::Switch,
    "communication_case"           => Kind::Block,
    "go_statement"                 => Kind::Block,
    "defer_statement"              => Kind::Block,
    // `outer: for { ... }` wraps the whole labeled loop in a
    // labeled_statement; map to Block so the CFG builder recurses into the
    // inner statement instead of collapsing the loop body into one leaf Seq
    // node (mirrors c.rs / cpp.rs).
    "labeled_statement"            => Kind::Block,

    // data-flow
    "call_expression"          => Kind::CallFn,
    "assignment_statement"     => Kind::Assignment,
    // `i++` / `i--` statements: read-modify-write, see `cfg::rmw_assignment`.
    "inc_statement"            => Kind::Assignment,
    "dec_statement"            => Kind::Assignment,
    "short_var_declaration"    => Kind::CallWrapper,
    "expression_statement"     => Kind::CallWrapper,
    "var_declaration"          => Kind::CallWrapper,
    // `const x = "lit"` defines a name like `var x = "lit"` does, so a
    // constant is a constant to const-prop and to module-level URL prefixes.
    "const_declaration"        => Kind::CallWrapper,
    "type_assertion_expression" => Kind::Seq,

    // trivia
    "comment"                  => Kind::Trivia,
    ";"  => Kind::Trivia, ","  => Kind::Trivia,
    "("  => Kind::Trivia, ")"  => Kind::Trivia,
    "{"  => Kind::Trivia, "}"  => Kind::Trivia,
    "\n" => Kind::Trivia,
    "import_declaration"       => Kind::Trivia,
    "package_clause"           => Kind::Trivia,
};

/// Methods with a query-text gate on a concrete database receiver.
pub(crate) fn database_method(method: &str) -> bool {
    static METHODS: std::sync::LazyLock<std::collections::HashSet<&str>> =
        std::sync::LazyLock::new(|| {
            GATED_SINKS
                .iter()
                .filter_map(|gate| {
                    let (owner, method) = gate.callee_matcher.split_once('.')?;
                    matches!(owner, "DatabaseConnection" | "GormDb" | "SqlxDb").then_some(method)
                })
                .collect()
        });
    METHODS.contains(method)
}

pub static PARAM_CONFIG: ParamConfig = ParamConfig {
    params_field: "parameters",
    // `variadic_parameter_declaration` covers `func run(args ...string)`;
    // without it the variadic param is dropped, registering wrong arity and
    // never seeding caller taint into the variadic position.
    param_node_kinds: &["parameter_declaration", "variadic_parameter_declaration"],
    self_param_kinds: &[],
    ident_fields: &["name"],
};

/// Canonical receiver prefix for a request-carrying formal parameter type.
/// The prefix keys the type-qualified source rules above (`Request.*`,
/// `GinContext.*`, `EchoContext.*`).  Strips one pointer marker; everything
/// else, including unqualified or differently qualified `Context` types,
/// returns `None`.
pub fn request_receiver_prefix(type_text: &str) -> Option<&'static str> {
    match type_text.trim().trim_start_matches('*').trim() {
        "http.Request" => Some("Request"),
        "gin.Context" => Some("GinContext"),
        "echo.Context" => Some("EchoContext"),
        _ => None,
    }
}

/// True when `text` is a call of echo's name-keyed HTML sinks (`c.HTML`,
/// `c.HTMLBlob`) on a receiver the enclosing function declares as a gin
/// context.  The echo rules in [`framework_rules`] match on the receiver name
/// alone, so a file that imports both frameworks would otherwise treat gin's
/// `c.HTML(code, name, data)`, a named html/template that escapes `data`, as a
/// raw HTML write.  `declared_prefix` maps a receiver name to the canonical
/// prefix of its declared type.
pub fn name_rule_sink_contradicts_declared_type(
    text: &str,
    declared_prefix: impl Fn(&str) -> Option<&'static str>,
) -> bool {
    let Some((root, method)) = text.split_once('.') else {
        return false;
    };
    matches!(method, "HTML" | "HTMLBlob") && declared_prefix(root) == Some("GinContext")
}

/// Argument position of the program a Go process-spawn function takes, keyed
/// by package name and function.  `CommandContext` takes a
/// `context.Context` first.
fn spawn_program_position(package: &str, function: &str) -> Option<usize> {
    match (package, function) {
        ("exec" | "execabs", "Command")
        | ("os", "StartProcess")
        | ("syscall", "Exec" | "ForkExec" | "StartProcess") => Some(0),
        ("exec" | "execabs", "CommandContext") => Some(1),
        _ => None,
    }
}

/// Callee of a Go call with parentheses peeled (`(exec.Command)(p)`).
fn call_function(call: tree_sitter::Node) -> Option<tree_sitter::Node> {
    let mut function = call.child_by_field_name("function");
    while let Some(f) = function
        && f.kind() == "parenthesized_expression"
    {
        function = f.named_child(0);
    }
    function
}

/// Positional arguments of a Go call, comments skipped.
fn call_arguments(call: tree_sitter::Node) -> Vec<tree_sitter::Node> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .collect()
}

/// Program position of the process spawn a Go call looks like, read from the
/// last two segments of its callee the way the label matchers read them
/// (`exec.Command`, and also `s.syscall.Exec` or a local `os` variable's
/// `os.StartProcess`), or from the package an import alias stands for
/// (`osexec.Command`).  See [`package_call`] for whether it is the real one.
fn spawn_shape(call: tree_sitter::Node, code: &[u8]) -> Option<usize> {
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = call_function(call)?;
    let text = callee.utf8_text(code).ok()?;
    let (prefix, function) = text.rsplit_once('.')?;
    let package = prefix.rsplit_once('.').map_or(prefix, |(_, p)| p);
    spawn_program_position(package, function).or_else(|| {
        // Only a spawn function name is worth resolving the qualifier for.
        ["exec", "os", "syscall"]
            .iter()
            .any(|p| spawn_program_position(p, function).is_some())
            .then(|| aliased_package(callee, code))
            .flatten()
            .and_then(|p| spawn_program_position(&p, function))
    })
}

/// Default name of the package a `pkg.F` callee's qualifier imports under an
/// alias (`exec` for `osexec "os/exec"`), so code that reads the package by
/// name treats the alias like the plain import.  `None` for a qualifier that
/// is not an aliased import in scope.
fn aliased_package(callee: tree_sitter::Node, code: &[u8]) -> Option<String> {
    if callee.kind() != "selector_expression" {
        return None;
    }
    let import = crate::cfg::go_import_at(callee.child_by_field_name("operand")?, code)
        .filter(|i| i.aliased)?;
    crate::cfg::go_package_names(&import.path)
        .into_iter()
        .next()
}

/// `(package, function)` when the Go `call` calls a function of a package:
/// its callee is `pkg.F` with `pkg` an identifier that no local declaration
/// in scope at the call binds ([`name_bound_locally`]).  A field
/// (`s.syscall.Exec`), a local variable or a parameter named like a package
/// is not one.  Import aliases are not read; see [`package_call_resolved`].
pub fn package_call<'c>(call: tree_sitter::Node, code: &'c [u8]) -> Option<(&'c str, &'c str)> {
    let function = call_function(call)?;
    if function.kind() != "selector_expression" {
        return None;
    }
    let operand = function.child_by_field_name("operand")?;
    if operand.kind() != "identifier" {
        return None;
    }
    let package = operand.utf8_text(code).ok()?;
    if name_bound_locally(operand, package, code) {
        return None;
    }
    let field = function
        .child_by_field_name("field")?
        .utf8_text(code)
        .ok()?;
    Some((package, field))
}

/// [`package_call`] with an import alias read as the package's default name
/// (`exec` for `osexec.Command` with `osexec "os/exec"`).
fn package_call_resolved<'c>(
    call: tree_sitter::Node,
    code: &'c [u8],
) -> Option<(std::borrow::Cow<'c, str>, &'c str)> {
    let (package, field) = package_call(call, code)?;
    let package = match aliased_package(call_function(call)?, code) {
        Some(name) => std::borrow::Cow::Owned(name),
        None => std::borrow::Cow::Borrowed(package),
    };
    Some((package, field))
}

/// True when a declaration in the function around `at` binds `name` where
/// `at` sits: a parameter, receiver, named result or type parameter of an
/// enclosing function or function literal, an earlier `:=`, `var`, `const`
/// or `type` declaration in an enclosing statement list, an `if`, `for` or
/// `switch` initializer, a range or receive binder, or a type switch alias.
/// Go reads `name.F` as a package member only when none of these bind
/// `name`.
pub fn name_bound_locally(at: tree_sitter::Node, name: &str, code: &[u8]) -> bool {
    local_binding(at, name, code).is_some()
}

#[derive(Clone, Copy)]
struct LocalDecl {
    visible_from: usize,
    span: (usize, usize),
}

#[derive(Default)]
struct LocalDecls {
    scopes: std::collections::HashMap<usize, std::collections::HashMap<String, LocalDecl>>,
    reused: std::collections::HashSet<usize>,
}

/// Whether a separate block of this function declares another local with the
/// same name. Copy propagation's name-based alias groups join these bindings.
pub(crate) fn reused_local(id: tree_sitter::Node) -> bool {
    STATEMENT_DECLS.with_borrow(|index| {
        index
            .as_ref()
            .is_some_and(|i| i.reused.contains(&id.start_byte()))
    })
}

thread_local! {
    static STATEMENT_DECLS: std::cell::RefCell<Option<LocalDecls>> = const { std::cell::RefCell::new(None) };
}

/// Index declarations in statement lists once per Go file. Point lookups in a
/// function with many uses should not rescan its preceding statements.
pub(crate) fn with_local_declarations<R>(
    root: tree_sitter::Node,
    code: &[u8],
    run: impl FnOnce() -> R,
) -> R {
    let mut decls = LocalDecls::default();
    let mut first_decl = std::collections::HashMap::new();
    let mut functions = std::collections::HashMap::new();
    for decl in root
        .named_children(&mut root.walk())
        .filter(|n| n.kind() == "function_declaration")
    {
        if let Some(name) = decl
            .child_by_field_name("name")
            .and_then(|id| id.utf8_text(code).ok())
        {
            functions.insert(
                name.to_owned(),
                LocalDecl {
                    visible_from: 0,
                    span: (decl.start_byte(), decl.end_byte()),
                },
            );
        }
    }
    decls.scopes.insert(root.id(), functions);
    let mut nodes = vec![(root, root.id())];
    while let Some((n, owner)) = nodes.pop() {
        let owner = if matches!(
            n.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            n.id()
        } else {
            owner
        };
        if n.kind() == "statement_list" {
            let mut names = std::collections::HashMap::new();
            for stmt in n.named_children(&mut n.walk()) {
                let mut work = vec![stmt];
                while let Some(decl) = work.pop() {
                    let mut record = |id: tree_sitter::Node<'_>| {
                        if let Ok(name) = id.utf8_text(code) {
                            names.entry(name.to_owned()).or_insert(LocalDecl {
                                visible_from: stmt.end_byte(),
                                span: (id.start_byte(), id.end_byte()),
                            });
                        }
                    };
                    match decl.kind() {
                        "short_var_declaration" => {
                            if let Some(left) = decl.child_by_field_name("left") {
                                for id in left
                                    .named_children(&mut left.walk())
                                    .filter(|n| n.kind() == "identifier")
                                {
                                    record(id);
                                }
                            }
                        }
                        "var_declaration" | "var_spec_list" | "const_declaration"
                        | "type_declaration" => {
                            work.extend(decl.named_children(&mut decl.walk()));
                        }
                        "var_spec" | "const_spec" | "type_spec" | "type_alias" => {
                            for id in decl.children_by_field_name("name", &mut decl.walk()) {
                                record(id);
                            }
                        }
                        _ => {}
                    }
                }
            }
            if !names.is_empty() {
                for decl in names.values() {
                    let key = (owner, &code[decl.span.0..decl.span.1]);
                    if let Some(first) = first_decl.insert(key, decl.span.0) {
                        decls.reused.extend([first, decl.span.0]);
                    }
                }
                decls.scopes.insert(n.id(), names);
            }
        }
        nodes.extend(n.named_children(&mut n.walk()).map(|child| (child, owner)));
    }
    struct Restore(Option<LocalDecls>);
    impl Drop for Restore {
        fn drop(&mut self) {
            STATEMENT_DECLS.replace(self.0.take());
        }
    }
    let _restore = Restore(STATEMENT_DECLS.replace(Some(decls)));
    run()
}

/// A direct call of an unshadowed function declared in the current file.
pub(crate) fn file_function<'t>(
    callee: tree_sitter::Node<'t>,
    code: &[u8],
) -> Option<tree_sitter::Node<'t>> {
    let name = callee.utf8_text(code).ok()?;
    if callee.kind() != "identifier" || name_bound_locally(callee, name, code) {
        return None;
    }
    let mut root = callee;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let span = STATEMENT_DECLS
        .with(|v| Some(v.borrow().as_ref()?.scopes.get(&root.id())?.get(name)?.span))?;
    root.named_descendant_for_byte_range(span.0, span.1)
}

/// The declared identifier of the innermost local binding of `name` in scope
/// at `at` (see [`name_bound_locally`]), or `None` when only a package-level
/// declaration or an import can bind it.
pub fn local_binding<'t>(
    at: tree_sitter::Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<tree_sitter::Node<'t>> {
    local_binding_with(at, name, code, |list, before| {
        if list.kind() != "statement_list" {
            return None;
        }
        STATEMENT_DECLS.with_borrow(|index| {
            if let Some(index) = index {
                let decl = index.scopes.get(&list.id())?.get(name)?;
                return (decl.visible_from <= before)
                    .then(|| list.descendant_for_byte_range(decl.span.0, decl.span.1))
                    .flatten();
            }
            let mut cursor = list.walk();
            list.named_children(&mut cursor)
                .take_while(|s| s.end_byte() <= before)
                .find_map(|s| declaration_binding(s, name, code))
        })
    })
}

/// Resolve a Go local using the caller's lookup for preceding declarations.
pub(crate) fn local_binding_with<'t>(
    at: tree_sitter::Node<'t>,
    name: &str,
    code: &[u8],
    prior: impl Fn(tree_sitter::Node<'t>, usize) -> Option<tree_sitter::Node<'t>>,
) -> Option<tree_sitter::Node<'t>> {
    let mut child = at;
    while let Some(parent) = child.parent() {
        let before = |n: tree_sitter::Node| n.end_byte() <= child.start_byte();
        let bound = match parent.kind() {
            "function_declaration" | "method_declaration" | "func_literal" => {
                // Value parameters, receivers and results enter scope in the body.
                let lists: &[&str] = if parent.child_by_field_name("body") == Some(child) {
                    &["receiver", "type_parameters", "parameters", "result"]
                } else {
                    &["type_parameters"]
                };
                lists.iter().find_map(|f| {
                    parent
                        .child_by_field_name(f)
                        .and_then(|list| parameters_binding(list, name, code))
                })
            }
            "statement_list" | "var_spec_list" | "const_spec_list" => {
                prior(parent, child.start_byte())
            }
            "if_statement"
            | "expression_switch_statement"
            | "type_switch_statement"
            | "for_clause" => parent
                .child_by_field_name("initializer")
                .filter(|i| before(*i))
                .and_then(|i| declaration_binding(i, name, code))
                .or_else(|| {
                    if parent.kind() == "type_switch_statement"
                        && matches!(child.kind(), "type_case" | "default_case")
                    {
                        parent
                            .child_by_field_name("alias")
                            .and_then(|a| identifiers_binding(a, name, code))
                    } else {
                        None
                    }
                }),
            "for_statement"
                if parent
                    .child_by_field_name("body")
                    .is_some_and(|b| b.id() == child.id()) =>
            {
                let mut cursor = parent.walk();
                parent
                    .named_children(&mut cursor)
                    .find_map(|c| match c.kind() {
                        "for_clause" => c
                            .child_by_field_name("initializer")
                            .and_then(|i| declaration_binding(i, name, code)),
                        "range_clause" => declaration_binding(c, name, code),
                        _ => None,
                    })
            }
            "communication_case" => parent
                .child_by_field_name("communication")
                .filter(|c| c.id() != child.id())
                .and_then(|c| declaration_binding(c, name, code)),
            _ => None,
        };
        if bound.is_some() {
            return bound;
        }
        if matches!(parent.kind(), "function_declaration" | "method_declaration") {
            return None;
        }
        child = parent;
    }
    None
}

/// The expression the Go statement `stmt` assigns to `name` (`name := e`,
/// `name = e`, `var name = e`), or the call whose results it unpacks with
/// the result index (`a, name := f()`).
pub fn bound_expression<'t>(
    stmt: tree_sitter::Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<(tree_sitter::Node<'t>, Option<usize>)> {
    match bound_value(stmt, name, code)? {
        Bound::Value(value) => Some((value, None)),
        Bound::Result(call, index) => Some((call, Some(index))),
        Bound::Zero(_) | Bound::Append(..) => None,
    }
}

/// Whether the declaration or simple statement `stmt` binds `name`.
fn declaration_binds(stmt: tree_sitter::Node, name: &str, code: &[u8]) -> bool {
    declaration_binding(stmt, name, code).is_some()
}

/// The identifier with which the declaration or simple statement `stmt`
/// binds `name`.
pub(crate) fn declaration_binding<'t>(
    stmt: tree_sitter::Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<tree_sitter::Node<'t>> {
    let defines = || {
        let mut cursor = stmt.walk();
        stmt.children(&mut cursor).any(|c| c.kind() == ":=")
    };
    match stmt.kind() {
        "short_var_declaration" => stmt
            .child_by_field_name("left")
            .and_then(|l| identifiers_binding(l, name, code)),
        "range_clause" | "receive_statement" if defines() => stmt
            .child_by_field_name("left")
            .and_then(|l| identifiers_binding(l, name, code)),
        "labeled_statement" | "var_declaration" | "var_spec_list" | "const_declaration"
        | "type_declaration" => {
            let mut cursor = stmt.walk();
            stmt.named_children(&mut cursor)
                .find_map(|c| declaration_binding(c, name, code))
        }
        "var_spec" | "const_spec" | "type_spec" | "type_alias" => {
            let mut cursor = stmt.walk();
            stmt.children_by_field_name("name", &mut cursor)
                .find(|n| n.utf8_text(code).ok() == Some(name))
        }
        _ => None,
    }
}

/// Whether the identifier or expression list `list` names `name`.
fn identifiers_bind(list: tree_sitter::Node, name: &str, code: &[u8]) -> bool {
    identifiers_binding(list, name, code).is_some()
}

/// The identifier `name` in the identifier or expression list `list`.
fn identifiers_binding<'t>(
    list: tree_sitter::Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<tree_sitter::Node<'t>> {
    if list.kind() == "identifier" {
        return (list.utf8_text(code).ok() == Some(name)).then_some(list);
    }
    let mut cursor = list.walk();
    list.named_children(&mut cursor)
        .find(|c| c.kind() == "identifier" && c.utf8_text(code).ok() == Some(name))
}

/// A short declaration in the function body's block can reassign a formal.
pub(crate) fn redeclared_parameter<'t>(
    short: tree_sitter::Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<tree_sitter::Node<'t>> {
    let list = short.parent().filter(|n| n.kind() == "statement_list")?;
    let block = list.parent()?;
    let func = block.parent()?;
    if !matches!(
        func.kind(),
        "function_declaration" | "method_declaration" | "func_literal"
    ) || func.child_by_field_name("body") != Some(block)
    {
        return None;
    }
    ["receiver", "parameters", "result"]
        .iter()
        .find_map(|field| parameters_binding(func.child_by_field_name(field)?, name, code))
}

/// The identifier with which a parameter, receiver, result or type
/// parameter list declares `name`.
fn parameters_binding<'t>(
    list: tree_sitter::Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<tree_sitter::Node<'t>> {
    let mut cursor = list.walk();
    list.named_children(&mut cursor).find_map(|p| {
        if !matches!(
            p.kind(),
            "parameter_declaration"
                | "variadic_parameter_declaration"
                | "type_parameter_declaration"
        ) {
            return None;
        }
        let mut names = p.walk();
        p.children_by_field_name("name", &mut names)
            .find(|n| n.utf8_text(code).ok() == Some(name))
    })
}

/// True when the Go process-spawn `call` runs a fixed program that takes
/// every later argument as a plain argv entry.  `os/exec` and the `os` /
/// `syscall` spawns exec the program directly and never start a shell, so
/// the program is the only command position: when it is a string literal
/// naming a program that is not a shell, interpreter or wrapper
/// ([`super::is_command_runner_program`]) and cannot run commands through
/// its options ([`super::is_option_runner_program`]), caller data in the
/// other arguments cannot become a command.
///
/// A program held in a variable, a constant or an escaped string literal is
/// not proven, and neither is a callee in parentheses.  An import alias of
/// the package counts as the package.  A `.bat` or `.cmd` program is not
/// proven either:
/// Windows runs it through `cmd.exe`, which parses the arguments again.
pub fn spawn_call_runs_fixed_program(call: tree_sitter::Node, code: &[u8]) -> bool {
    if call.kind() != "call_expression"
        || call
            .child_by_field_name("function")
            .is_none_or(|f| f.kind() != "selector_expression")
    {
        return false;
    }
    let Some(position) =
        package_call_resolved(call, code).and_then(|(p, f)| spawn_program_position(&p, f))
    else {
        return false;
    };
    let Some(program) = call_arguments(call).get(position).copied() else {
        return false;
    };
    match plain_string_value(program, code) {
        Some(name) => {
            let lower = name.trim().to_ascii_lowercase();
            !lower.is_empty()
                && !lower.ends_with(".bat")
                && !lower.ends_with(".cmd")
                && !super::is_command_runner_program(&name)
                && !super::is_option_runner_program(&name)
        }
        None => false,
    }
}

/// True when `call` looks like a Go process spawn ([`spawn_shape`]) but
/// cannot start a command from caller data: its callee is a field, local
/// variable or parameter named like the package rather than the package
/// function ([`package_call`]), or it runs a fixed program
/// ([`spawn_call_runs_fixed_program`]).
pub fn spawn_call_is_benign(call: tree_sitter::Node, code: &[u8]) -> bool {
    spawn_shape(call, code).is_some()
        && (package_call(call, code).is_none() || spawn_call_runs_fixed_program(call, code))
}

/// True when `root` calls at least one Go process spawn ([`spawn_shape`]),
/// `accept` holds for every spawn it calls outside nested function literals,
/// and no other call there is a command sink.  One statement can hold
/// several calls (`a, b := exec.Command("ls", d), exec.Command(prog)`), and
/// the command label of its CFG node speaks for all of them.  A method called
/// on a call result (`exec.Command(..).Run`) is not classified: its text
/// classifies on the inner call, which the walk checks on its own.
pub fn spawn_calls_all(
    root: tree_sitter::Node,
    code: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
    mut accept: impl FnMut(tree_sitter::Node) -> bool,
) -> bool {
    let mut found = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "func_literal" && node.id() != root.id() {
            continue;
        }
        if node.kind() == "call_expression" {
            let function = call_function(node);
            let chained = function.is_some_and(|f| {
                f.kind() == "selector_expression"
                    && f.child_by_field_name("operand")
                        .is_some_and(|o| o.kind() == "call_expression")
            });
            let callee = function
                .and_then(|f| f.utf8_text(code).ok())
                .unwrap_or_default();
            if spawn_shape(node, code).is_some() {
                if !accept(node) {
                    return false;
                }
                found = true;
            } else if !chained
                && super::classify_all("go", callee, extra)
                    .iter()
                    .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE)))
            {
                return false;
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    found
}

/// True when the Go process spawn `call` re-executes the running program
/// with its own arguments: the program is the process's own executable
/// ([`expr_is_own_executable`]) and every argv entry is `os.Args`, a slice or
/// element of it, a string literal or the executable again.  Whoever chose
/// those arguments already chose how this program was started, so the spawn
/// runs nothing they could not run before (a graceful restart).  `resolve`
/// decides whether an identifier is bound to the executable.
pub fn spawn_reexecs_self(
    call: tree_sitter::Node,
    code: &[u8],
    resolve: &mut dyn FnMut(tree_sitter::Node) -> bool,
) -> bool {
    let Some((package, function)) = package_call_resolved(call, code) else {
        return false;
    };
    let Some(position) = spawn_program_position(&package, function) else {
        return false;
    };
    let args = call_arguments(call);
    let Some(program) = args.get(position).copied() else {
        return false;
    };
    if !expr_is_own_executable(program, code, resolve) || !os_args_only_read(call, code) {
        return false;
    }
    let rest = &args[position + 1..];
    if matches!(package.as_ref(), "exec" | "execabs") {
        rest.iter().all(|a| match a.kind() {
            "variadic_argument" => a.named_child(0).is_some_and(|e| is_own_args(e, code)),
            kind => is_string_literal(kind),
        })
    } else {
        rest.first().is_some_and(|argv| {
            is_own_args(*argv, code)
                || composite_elements(*argv).is_some_and(|elements| {
                    elements.iter().all(|e| {
                        is_string_literal(e.kind())
                            || is_own_args_element(*e, code)
                            || expr_is_own_executable(*e, code, resolve)
                    })
                })
        })
    }
}

/// True when the Go expression `expr` is the running program's own
/// executable: an identifier `resolve` proves is bound to the path
/// `os.Executable()` returns, or `filepath.Clean` of one.  `os.Args[0]` is
/// not: the process that started this one chose it, and any file of the
/// program can assign `os.Args` before the spawn reads it.
pub fn expr_is_own_executable(
    expr: tree_sitter::Node,
    code: &[u8],
    resolve: &mut dyn FnMut(tree_sitter::Node) -> bool,
) -> bool {
    match expr.kind() {
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|e| expr_is_own_executable(e, code, resolve)),
        "call_expression" => {
            package_call_resolved(expr, code).is_some_and(|(p, f)| p == "filepath" && f == "Clean")
                && {
                    let args = call_arguments(expr);
                    args.len() == 1 && expr_is_own_executable(args[0], code, resolve)
                }
        }
        "identifier" => resolve(expr),
        _ => false,
    }
}

/// What a Go statement assigns to one of the variables it binds.
enum Bound<'t> {
    /// `name := e`, `name = e` or `var name = e`: the expression paired with
    /// the name.
    Value(tree_sitter::Node<'t>),
    /// `var name T` without a value: the zero value of the type, if written.
    Zero(Option<tree_sitter::Node<'t>>),
    /// `a, b := f()`: result `index` of the one expression on the right.
    Result(tree_sitter::Node<'t>, usize),
    /// `name += e`: the target identifier and `e`.
    Append(tree_sitter::Node<'t>, tree_sitter::Node<'t>),
}

/// What the Go statement `stmt` (`:=`, a plain `=` or `+=`, or a `var`
/// declaration) assigns to `name`, `None` when it binds no such name or
/// assigns it another way.
fn bound_value<'t>(stmt: tree_sitter::Node<'t>, name: &str, code: &[u8]) -> Option<Bound<'t>> {
    fn list(n: Option<tree_sitter::Node<'_>>) -> Vec<tree_sitter::Node<'_>> {
        let Some(n) = n else {
            return Vec::new();
        };
        if n.kind() != "expression_list" {
            return vec![n];
        }
        let mut cursor = n.walk();
        n.named_children(&mut cursor).collect()
    }
    let operator = || {
        stmt.child_by_field_name("operator")
            .map(|o| o.kind())
            .unwrap_or_default()
    };
    let (targets, values) = match stmt.kind() {
        "short_var_declaration" => (
            list(stmt.child_by_field_name("left")),
            list(stmt.child_by_field_name("right")),
        ),
        "assignment_statement" if operator() == "=" => (
            list(stmt.child_by_field_name("left")),
            list(stmt.child_by_field_name("right")),
        ),
        "assignment_statement" if operator() == "+=" => {
            let (targets, values) = (
                list(stmt.child_by_field_name("left")),
                list(stmt.child_by_field_name("right")),
            );
            return match (targets.as_slice(), values.as_slice()) {
                ([target], [value])
                    if target.kind() == "identifier"
                        && target.utf8_text(code).ok() == Some(name) =>
                {
                    Some(Bound::Append(*target, *value))
                }
                _ => None,
            };
        }
        "var_declaration" | "var_spec_list" => {
            let mut cursor = stmt.walk();
            let specs: Vec<_> = stmt.named_children(&mut cursor).collect();
            return specs
                .into_iter()
                .filter(|s| declaration_binds(*s, name, code))
                .find_map(|s| bound_value(s, name, code));
        }
        "var_spec" => {
            let mut cursor = stmt.walk();
            let names: Vec<_> = stmt.children_by_field_name("name", &mut cursor).collect();
            let values = list(stmt.child_by_field_name("value"));
            if values.is_empty() && names.iter().any(|n| n.utf8_text(code).ok() == Some(name)) {
                return Some(Bound::Zero(stmt.child_by_field_name("type")));
            }
            (names, values)
        }
        _ => return None,
    };
    let i = targets
        .iter()
        .position(|t| t.kind() == "identifier" && t.utf8_text(code).ok() == Some(name))?;
    if values.len() == targets.len() {
        return Some(Bound::Value(values[i]));
    }
    match values.as_slice() {
        [value] => Some(Bound::Result(*value, i)),
        _ => None,
    }
}

/// True when the Go statement `stmt` (`:=`, a plain `=` or a `var`
/// declaration) binds `name` to the running program's own executable: an
/// expression [`expr_is_own_executable`] accepts, the path result of
/// `os.Executable()`, or that of `exec.LookPath`, `filepath.Abs` or
/// `filepath.EvalSymlinks` applied to one.
pub fn binding_is_own_executable(
    stmt: tree_sitter::Node,
    name: &str,
    code: &[u8],
    resolve: &mut dyn FnMut(tree_sitter::Node) -> bool,
) -> bool {
    let call = match bound_value(stmt, name, code) {
        Some(Bound::Value(value)) => return expr_is_own_executable(value, code, resolve),
        Some(Bound::Result(call, 0)) if call.kind() == "call_expression" => call,
        _ => return false,
    };
    let args = call_arguments(call);
    let package_call = package_call_resolved(call, code);
    match package_call.as_ref().map(|(p, f)| (p.as_ref(), *f)) {
        Some(("os", "Executable")) => args.is_empty(),
        Some(("exec" | "execabs", "LookPath") | ("filepath", "Abs" | "EvalSymlinks")) => {
            args.len() == 1 && expr_is_own_executable(args[0], code, resolve)
        }
        _ => false,
    }
}

/// True when the Go expression `expr` can only be a string spelled by
/// literals in the code: a string literal, a parenthesised expression or a
/// `+` of such expressions, or an identifier `resolve` proves holds one.
/// Calls, conversions, index and field reads and channel receives are not.
pub fn expr_is_literal_string(
    expr: tree_sitter::Node,
    resolve: &mut dyn FnMut(tree_sitter::Node) -> bool,
) -> bool {
    match expr.kind() {
        kind if is_string_literal(kind) => true,
        "parenthesized_expression" => expr
            .named_child(0)
            .is_some_and(|e| expr_is_literal_string(e, resolve)),
        "binary_expression" => {
            expr.child_by_field_name("operator")
                .is_some_and(|o| o.kind() == "+")
                && [
                    expr.child_by_field_name("left"),
                    expr.child_by_field_name("right"),
                ]
                .into_iter()
                .all(|side| side.is_some_and(|e| expr_is_literal_string(e, resolve)))
        }
        "identifier" => resolve(expr),
        _ => false,
    }
}

/// True when the Go statement `stmt` binds `name` to a string
/// [`expr_is_literal_string`] accepts, declares it `var name string` without
/// a value (the empty string), or appends such a string to a value of `name`
/// `resolve` accepts (`name += " -l"`).
pub fn binding_is_literal_string(
    stmt: tree_sitter::Node,
    name: &str,
    code: &[u8],
    resolve: &mut dyn FnMut(tree_sitter::Node) -> bool,
) -> bool {
    match bound_value(stmt, name, code) {
        Some(Bound::Value(value)) => expr_is_literal_string(value, resolve),
        Some(Bound::Zero(ty)) => ty.is_some_and(|t| {
            t.kind() == "type_identifier" && t.utf8_text(code).ok() == Some("string")
        }),
        Some(Bound::Append(target, value)) => {
            resolve(target) && expr_is_literal_string(value, resolve)
        }
        _ => false,
    }
}

/// The argument of a Go SQL call (`db.Query`, `tx.Exec`, `conn.QueryRow`)
/// that holds the SQL text, parentheses removed: the first one written as a
/// string literal or a binary expression.  Go SQL APIs take the text before
/// the bind values, and what may precede it (a context, a destination
/// pointer) is neither, so a concatenation after a literal is a bind value
/// (`db.Query("... LIKE ?", "%"+term+"%")`).
pub fn sql_text_argument(call: tree_sitter::Node) -> Option<tree_sitter::Node> {
    call_arguments(call).into_iter().find_map(|mut e| {
        while e.kind() == "parenthesized_expression" {
            e = e.named_child(0)?;
        }
        (is_string_literal(e.kind()) || e.kind() == "binary_expression").then_some(e)
    })
}

/// `os.Args` read through the `os` package.
fn is_os_args(node: tree_sitter::Node, code: &[u8]) -> bool {
    node.kind() == "selector_expression"
        && node
            .child_by_field_name("field")
            .is_some_and(|f| f.utf8_text(code).ok() == Some("Args"))
        && node.child_by_field_name("operand").is_some_and(|o| {
            o.kind() == "identifier"
                && o.utf8_text(code).ok() == Some("os")
                && !name_bound_locally(o, "os", code)
        })
}

/// True when the file around `node` only reads `os.Args`, so it still holds
/// the arguments the program was started with: every `os.Args` is indexed
/// for a read, measured with `len` or `cap`, ranged over, or passed whole or
/// sliced straight to a process spawn.  An assignment, `&os.Args[i]`, or
/// `os.Args` handed to `append`, `copy` or any other function could write
/// caller data into it (`append(os.Args[:1], q)` reuses its array).
fn os_args_only_read(node: tree_sitter::Node, code: &[u8]) -> bool {
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if !is_os_args(n, code) {
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
            continue;
        }
        let value = n
            .parent()
            .filter(|p| p.kind() == "slice_expression")
            .unwrap_or(n);
        if !value
            .parent()
            .is_some_and(|use_| reads_value(use_, value, code))
        {
            return false;
        }
    }
    true
}

/// Whether `use_`, the parent of `value` (`os.Args` or a slice of it), only
/// reads it: see [`os_args_only_read`].
fn reads_value<'t>(use_: tree_sitter::Node<'t>, value: tree_sitter::Node<'t>, code: &[u8]) -> bool {
    let call_of =
        |list: tree_sitter::Node<'t>| list.parent().filter(|c| c.kind() == "call_expression");
    let spawns = |call: Option<tree_sitter::Node<'t>>| {
        call.and_then(|c| package_call_resolved(c, code))
            .is_some_and(|(p, f)| spawn_program_position(&p, f).is_some())
    };
    match use_.kind() {
        "index_expression" => {
            use_.child_by_field_name("operand").map(|o| o.id()) == Some(value.id())
                && !is_written(use_)
        }
        "range_clause" => use_.child_by_field_name("right").map(|r| r.id()) == Some(value.id()),
        "argument_list" => {
            let call = call_of(use_);
            spawns(call)
                || call
                    .and_then(|c| c.child_by_field_name("function"))
                    .and_then(|f| f.utf8_text(code).ok())
                    .is_some_and(|f| matches!(f, "len" | "cap"))
        }
        "variadic_argument" => spawns(use_.parent().and_then(call_of)),
        _ => false,
    }
}

/// Whether the Go expression `expr` is assigned to, incremented or has its
/// address taken.
fn is_written(expr: tree_sitter::Node) -> bool {
    let Some(parent) = expr.parent() else {
        return false;
    };
    let target_of = |stmt: tree_sitter::Node, side: tree_sitter::Node| {
        stmt.kind() == "assignment_statement"
            && stmt.child_by_field_name("left").map(|l| l.id()) == Some(side.id())
    };
    match parent.kind() {
        "inc_statement" | "dec_statement" => true,
        "unary_expression" => parent
            .child_by_field_name("operator")
            .is_some_and(|o| o.kind() == "&"),
        "expression_list" => parent.parent().is_some_and(|s| target_of(s, parent)),
        _ => target_of(parent, expr),
    }
}

/// `os.Args` or a slice of it (`os.Args[1:]`).
fn is_own_args(node: tree_sitter::Node, code: &[u8]) -> bool {
    is_os_args(node, code)
        || (node.kind() == "slice_expression"
            && node
                .child_by_field_name("operand")
                .is_some_and(|o| is_os_args(o, code)))
}

/// One element of `os.Args` (`os.Args[0]`).
fn is_own_args_element(node: tree_sitter::Node, code: &[u8]) -> bool {
    node.kind() == "index_expression"
        && node
            .child_by_field_name("operand")
            .is_some_and(|o| is_os_args(o, code))
}

/// True when the Go identifier `ident` reads a local variable whose every
/// assignment the SSA form of its function shows: one declaration in the
/// enclosing function declaration binds the name, that declaration is in
/// scope at `ident`, nothing takes the variable's address, no function
/// literal assigns it, no range clause, select receive or parenthesised
/// target assigns it with `=`, and the function has no `goto`.  A shadowing
/// declaration (`if self, err := os.Executable(); ...`), a pointer (`p :=
/// &self; *p = q`), a closure (`func() { self = q }()`) or a select case
/// (`case self = <-ch:`) changes the variable where its SSA definitions do
/// not show it, and the Go CFG has no edge for a `goto`, so a jump over an
/// assignment leaves a definition reaching where it does not.
pub fn local_writes_visible(ident: tree_sitter::Node, code: &[u8]) -> bool {
    let Ok(name) = ident.utf8_text(code) else {
        return false;
    };
    if ident.kind() != "identifier" || name == "_" || !name_bound_locally(ident, name, code) {
        return false;
    }
    let mut function = ident;
    while !matches!(
        function.kind(),
        "function_declaration" | "method_declaration"
    ) {
        let Some(parent) = function.parent() else {
            return false;
        };
        function = parent;
    }
    let names = |node: tree_sitter::Node, field: &str| {
        let mut cursor = node.walk();
        node.children_by_field_name(field, &mut cursor)
            .filter(|n| n.utf8_text(code).ok() == Some(name))
            .count()
    };
    // Whether the target list `targets` writes the variable, counting only
    // targets in parentheses (`(name) = v`) unless `any_form`.
    let writes = |targets: Option<tree_sitter::Node>, any_form: bool| {
        targets.is_some_and(|t| {
            assigned_identifiers(t)
                .into_iter()
                .any(|(id, wrapped)| (any_form || wrapped) && id.utf8_text(code).ok() == Some(name))
        })
    };
    let mut declarations = 0;
    let mut stack = vec![(function, false)];
    while let Some((node, in_literal)) = stack.pop() {
        match node.kind() {
            "parameter_declaration"
            | "variadic_parameter_declaration"
            | "type_parameter_declaration" => declarations += names(node, "name"),
            "short_var_declaration" | "var_spec" | "const_spec" | "type_spec" | "type_alias" => {
                declarations += usize::from(declaration_binds(node, name, code));
            }
            "range_clause" | "receive_statement" => {
                if declaration_binds(node, name, code) {
                    declarations += 1;
                } else if writes(node.child_by_field_name("left"), true) {
                    return false;
                }
            }
            "type_switch_statement" => {
                declarations += usize::from(
                    node.child_by_field_name("alias")
                        .is_some_and(|a| identifiers_bind(a, name, code)),
                );
            }
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "&") =>
            {
                let mut operand = node.child_by_field_name("operand");
                while let Some(o) = operand
                    && o.kind() == "parenthesized_expression"
                {
                    operand = o.named_child(0);
                }
                if operand.is_some_and(|o| identifiers_bind(o, name, code)) {
                    return false;
                }
            }
            "assignment_statement" if writes(node.child_by_field_name("left"), in_literal) => {
                return false;
            }
            "inc_statement" | "dec_statement" if writes(node.named_child(0), in_literal) => {
                return false;
            }
            "goto_statement" => return false,
            _ => {}
        }
        let in_literal = in_literal || node.kind() == "func_literal";
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor).map(|c| (c, in_literal)));
    }
    declarations == 1
}

/// The identifiers a Go assignment target list (or single target) writes,
/// each with whether it was written in parentheses (`(x) = v`).
fn assigned_identifiers(targets: tree_sitter::Node) -> Vec<(tree_sitter::Node, bool)> {
    let list = if targets.kind() == "expression_list" {
        let mut cursor = targets.walk();
        targets.named_children(&mut cursor).collect()
    } else {
        vec![targets]
    };
    list.into_iter()
        .filter_map(|mut target| {
            let mut wrapped = false;
            while target.kind() == "parenthesized_expression" {
                target = target.named_child(0)?;
                wrapped = true;
            }
            (target.kind() == "identifier").then_some((target, wrapped))
        })
        .collect()
}

/// Elements of a Go composite literal without keys (`[]string{"a", b}`).
fn composite_elements(node: tree_sitter::Node) -> Option<Vec<tree_sitter::Node>> {
    if node.kind() != "composite_literal" {
        return None;
    }
    let body = node.child_by_field_name("body")?;
    let mut cursor = body.walk();
    let mut out = Vec::new();
    for element in body.named_children(&mut cursor) {
        match element.kind() {
            "literal_element" => out.push(element.named_child(0)?),
            "comment" => {}
            _ => return None,
        }
    }
    Some(out)
}

fn is_string_literal(kind: &str) -> bool {
    matches!(kind, "interpreted_string_literal" | "raw_string_literal")
}

/// True when `node` is a Go composite literal whose elements are all string
/// or integer literals (`[]string{"report", "--quiet"}`): a constant value.
pub fn composite_of_literals(node: tree_sitter::Node) -> bool {
    composite_elements(node).is_some_and(|elements| {
        elements
            .iter()
            .all(|e| is_string_literal(e.kind()) || e.kind() == "int_literal")
    })
}

/// Value of a Go string literal without escape sequences, `None` otherwise.
fn plain_string_value(node: tree_sitter::Node, code: &[u8]) -> Option<String> {
    match node.kind() {
        "interpreted_string_literal" => {
            let mut cursor = node.walk();
            if node
                .named_children(&mut cursor)
                .any(|c| c.kind() != "interpreted_string_literal_content")
            {
                return None;
            }
        }
        "raw_string_literal" => {}
        _ => return None,
    }
    let raw = node.utf8_text(code).ok()?;
    let body = raw.get(1..raw.len().checked_sub(1)?)?;
    Some(body.to_string())
}

/// Request binders that decode the request into the pointer passed at the
/// listed argument positions and return only an `error`
/// (`c.ShouldBindJSON(&in)`, `c.Bind(&in)`).  Consulted only when the call
/// already carries a `Source` label, so a same-named method on an unrelated
/// receiver is never treated as a binder.
pub static OUTPUT_PARAM_SOURCES: &[(&str, &[usize])] = &[
    ("Bind", &[0]),
    ("BindJSON", &[0]),
    ("BindQuery", &[0]),
    ("BindUri", &[0]),
    ("BindHeader", &[0]),
    ("BindXML", &[0]),
    ("BindYAML", &[0]),
    ("BindWith", &[0]),
    ("ShouldBind", &[0]),
    ("ShouldBindJSON", &[0]),
    ("ShouldBindQuery", &[0]),
    ("ShouldBindUri", &[0]),
    ("ShouldBindHeader", &[0]),
    ("ShouldBindXML", &[0]),
    ("ShouldBindYAML", &[0]),
    ("ShouldBindWith", &[0]),
    ("ShouldBindBodyWith", &[0]),
];

/// Framework-conditional rules for Go.
pub fn framework_rules(ctx: &FrameworkContext) -> Vec<RuntimeLabelRule> {
    let mut rules = Vec::new();

    if ctx.has(DetectedFramework::Gin) {
        rules.push(RuntimeLabelRule {
            matchers: vec![
                "c.Param".into(),
                "c.Query".into(),
                "c.PostForm".into(),
                "c.DefaultQuery".into(),
                "c.DefaultPostForm".into(),
                "c.GetHeader".into(),
                "c.Cookie".into(),
                "c.BindJSON".into(),
                "c.ShouldBindJSON".into(),
                // Array-returning sibling helpers.  `c.QueryArray("k")` returns
                // every value of repeated query param `k`; `c.PostFormArray`
                // and `c.GetQueryArray` / `c.GetPostFormArray` are the
                // documented `[]string` counterparts of the scalar methods
                // above.  CVE-2026-41422 (daptin) reads `c.QueryArray("column")`
                // and loops directly into a SQL_QUERY sink.
                "c.QueryArray".into(),
                "c.GetQueryArray".into(),
                "c.PostFormArray".into(),
                "c.GetPostFormArray".into(),
            ],
            label: DataLabel::Source(Cap::all()),
            case_sensitive: false,
        });
        // No gin response method is modelled as an XSS sink.  `c.String`
        // sends `text/plain`, `c.JSON` sends JSON, and `c.HTML(code, name,
        // obj)` executes a named html/template, which escapes `obj`.  Raw
        // HTML handed to a template still fires at `template.HTML`.
    }

    if ctx.has(DetectedFramework::Echo) {
        rules.push(RuntimeLabelRule {
            matchers: vec![
                "c.QueryParam".into(),
                "c.FormValue".into(),
                "c.Param".into(),
                "c.Bind".into(),
            ],
            label: DataLabel::Source(Cap::all()),
            case_sensitive: false,
        });
        // Echo `c.HTML(code, html)` and `c.HTMLBlob(code, b)` write raw
        // HTML.  `c.String` is `text/plain` and `c.JSON` is
        // `application/json` with encoding/json's HTML escaping, so neither
        // renders markup.
        rules.push(RuntimeLabelRule {
            matchers: vec!["c.HTML".into(), "c.HTMLBlob".into()],
            label: DataLabel::Sink(Cap::HTML_ESCAPE),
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
    fn labeled_statement_is_walkable_block() {
        // `outer: for { ... }` must be a Block so the CFG builder recurses
        // into the labeled loop body instead of collapsing it to a leaf Seq.
        assert_eq!(KINDS.get("labeled_statement"), Some(&Kind::Block));
    }

    #[test]
    fn variadic_param_is_extracted() {
        // `func run(args ...string)` emits variadic_parameter_declaration;
        // it must be a recognised param node so arity registers correctly.
        assert!(
            PARAM_CONFIG
                .param_node_kinds
                .contains(&"variadic_parameter_declaration")
        );
    }

    fn first_call_runs_fixed_program(src: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression" {
                return super::spawn_call_runs_fixed_program(node, src.as_bytes());
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        panic!("no call in {src}");
    }

    #[test]
    fn spawn_with_fixed_non_shell_program_is_argv_only() {
        let wrap = |call: &str| format!("package p\nfunc f(x string) {{ {call} }}\n");
        for call in [
            r#"exec.Command("ping", "-c", "1", x)"#,
            r#"exec.Command(`/usr/bin/nslookup`, x)"#,
            r#"exec.CommandContext(ctx, "ls", x)"#,
            r#"execabs.Command("pdftotext", x)"#,
            r#"os.StartProcess("/usr/bin/file", []string{"file", x}, nil)"#,
            r#"syscall.Exec("/bin/date", []string{"date", x}, nil)"#,
        ] {
            assert!(first_call_runs_fixed_program(&wrap(call)), "{call}");
        }
        for call in [
            r#"exec.Command(x, "--version")"#,
            r#"exec.Command("sh", "-c", x)"#,
            r#"exec.Command("python3", x)"#,
            r#"exec.Command("env", "ls", x)"#,
            r#"exec.Command("git", "clone", x)"#,
            r#"exec.Command("\x73h", "-c", x)"#,
            r#"exec.Command("", x)"#,
            r#"exec.CommandContext("ls", x)"#,
            r#"syscall.Exec("/bin/sh", []string{"sh", "-c", x}, nil)"#,
            r#"cli.Command("ping", x)"#,
            r#"exec.Command("convert", x, "out.png")"#,
            r#"exec.Command("watch", "-n", "1", x)"#,
            r#"exec.Command("nc", "-z", x, "80")"#,
            r#"exec.Command("hg", "clone", x)"#,
            r#"exec.Command("scripts/build.bat", x)"#,
            r#"exec.Command(`tools\deploy.CMD`, x)"#,
        ] {
            assert!(!first_call_runs_fixed_program(&wrap(call)), "{call}");
        }
    }

    #[test]
    fn every_spawn_in_a_statement_must_run_a_fixed_program() {
        let check = |body: &str| {
            let src = format!("package p\nfunc f(x, p string) {{ {body} }}\n");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
                .unwrap();
            let tree = parser.parse(&src, None).unwrap();
            let func = tree.root_node().named_child(1).unwrap();
            let mut stmt = func.child_by_field_name("body").unwrap();
            while matches!(stmt.kind(), "block" | "statement_list") {
                stmt = stmt.named_child(0).unwrap();
            }
            super::spawn_calls_all(stmt, src.as_bytes(), None, |c| {
                super::spawn_call_is_benign(c, src.as_bytes())
            })
        };
        assert!(check(r#"exec.Command("ls", x).Run()"#));
        assert!(check(
            r#"a, b := exec.Command("ls", x), exec.Command("cat", x)"#
        ));
        assert!(check(
            r#"c := exec.Command("ls", f(func() string { exec.Command(p).Run(); return x }))"#
        ));
        assert!(!check(r#"a, b := exec.Command("ls", x), exec.Command(p)"#));
        assert!(!check(
            r#"exec.Command("echo", out(exec.Command(p))).Run()"#
        ));
        assert!(!check(
            r#"return exec.Command("ls", x), exec.Command("sh", "-c", p)"#
        ));
        assert!(!check(
            r#"a, b := exec.Command("ls", x), (exec.Command)(p)"#
        ));
        assert!(!check(r#"fmt.Println(x)"#));
    }

    /// Parses `src` and runs `f` on the first call whose callee reads `callee`.
    fn with_call<T>(src: &str, callee: &str, f: impl FnOnce(tree_sitter::Node, &[u8]) -> T) -> T {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut found = None;
        while let Some(node) = stack.pop() {
            if node.kind() == "call_expression"
                && node
                    .child_by_field_name("function")
                    .and_then(|f| f.utf8_text(src.as_bytes()).ok())
                    == Some(callee)
                && found.is_none_or(|n: tree_sitter::Node| node.start_byte() < n.start_byte())
            {
                found = Some(node);
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        f(
            found.unwrap_or_else(|| panic!("no {callee} call in {src}")),
            src.as_bytes(),
        )
    }

    #[test]
    fn spawn_named_like_a_package_but_bound_locally_is_benign() {
        let benign = |src: &str, callee: &str| with_call(src, callee, super::spawn_call_is_benign);
        let body = |b: &str| format!("package p\nfunc f(q string, r runner) {{ {b} }}\n");
        for (b, callee) in [
            ("var os runner; os.StartProcess(q, nil)", "os.StartProcess"),
            ("os := r; os.StartProcess(q, nil)", "os.StartProcess"),
            ("s.syscall.Exec(q)", "s.syscall.Exec"),
            ("t.exec.Command(q).Run()", "t.exec.Command"),
            (
                "for _, exec := range rs { exec.Command(q) }",
                "exec.Command",
            ),
            (
                "if exec, ok := pick(); ok { exec.Command(q) }",
                "exec.Command",
            ),
            (
                "func(syscall runner) { syscall.Exec(q) }(r)",
                "syscall.Exec",
            ),
            (
                "switch os := v.(type) { case runner: os.StartProcess(q, nil) }",
                "os.StartProcess",
            ),
        ] {
            assert!(benign(&body(b), callee), "{b}");
        }
        assert!(benign(
            "package p\nfunc g(syscall runner, q string) { syscall.Exec(q) }\n",
            "syscall.Exec"
        ));
        assert!(benign(
            "package p\nfunc (exec runner) g(q string) { exec.Command(q) }\n",
            "exec.Command"
        ));
        for (b, callee) in [
            ("os.StartProcess(q, nil)", "os.StartProcess"),
            ("syscall.Exec(q, nil, nil)", "syscall.Exec"),
            ("exec.Command(q).Run()", "exec.Command"),
            ("{ exec := r; _ = exec }; exec.Command(q)", "exec.Command"),
            ("exec.Command(q); exec := r; _ = exec", "exec.Command"),
            (
                "os, err := os.StartProcess(q, nil, nil); _, _ = os, err",
                "os.StartProcess",
            ),
            ("for _, x := range rs { exec.Command(x) }", "exec.Command"),
        ] {
            assert!(!benign(&body(b), callee), "{b}");
        }
    }

    #[test]
    fn spawn_of_own_executable_with_own_arguments_reexecs_self() {
        let reexecs = |b: &str, callee: &str| {
            let src = format!("package p\nfunc f(q, self string, env []string) {{ {b} }}\n");
            with_call(&src, callee, |c, code| {
                super::spawn_reexecs_self(c, code, &mut |i| i.utf8_text(code).ok() == Some("self"))
            })
        };
        for (b, callee) in [
            (r#"exec.Command(self, "-child", "--")"#, "exec.Command"),
            ("exec.Command(self, os.Args[1:]...)", "exec.Command"),
            (
                "exec.CommandContext(ctx, filepath.Clean(self), os.Args[1:]...)",
                "exec.CommandContext",
            ),
            ("os.StartProcess(self, os.Args, attr)", "os.StartProcess"),
            (
                r#"syscall.Exec(self, []string{os.Args[0], "-child"}, env)"#,
                "syscall.Exec",
            ),
            (
                r#"syscall.ForkExec(self, []string{self, "-child"}, attr)"#,
                "syscall.ForkExec",
            ),
        ] {
            assert!(reexecs(b, callee), "{b}");
        }
        for (b, callee) in [
            // `os.Args[0]` is whatever the starting process put there.
            ("exec.Command(os.Args[0], os.Args[1:]...)", "exec.Command"),
            (
                "os.StartProcess(os.Args[0], os.Args, attr)",
                "os.StartProcess",
            ),
            (
                "exec.Command(filepath.Clean(os.Args[0]), os.Args[1:]...)",
                "exec.Command",
            ),
            ("exec.Command(os.Args[1], os.Args[2:]...)", "exec.Command"),
            ("exec.Command(self, q)", "exec.Command"),
            (r#"exec.Command(self, "-run="+q)"#, "exec.Command"),
            (
                "os.StartProcess(self, []string{q}, attr)",
                "os.StartProcess",
            ),
            (
                "os.StartProcess(self, append(os.Args, q), attr)",
                "os.StartProcess",
            ),
            (
                "var os runner; os.StartProcess(self, os.Args, nil)",
                "os.StartProcess",
            ),
            ("exec.Command(q, os.Args[1:]...)", "exec.Command"),
        ] {
            assert!(!reexecs(b, callee), "{b}");
        }
        // Self re-exec holds only while the file never writes `os.Args`.
        let spawn = "os.StartProcess(self, os.Args, attr)";
        for (before, reads) in [
            ("n := len(os.Args); _ = os.Args[n-1]", true),
            ("for _, a := range os.Args[1:] { _ = a }", true),
            (r#"exec.Command(self, os.Args[1:]...).Run()"#, true),
            ("os.Args[1] = q", false),
            ("os.Args = append(os.Args, q)", false),
            ("_ = append(os.Args[:1], q)", false),
            ("args := os.Args; args[1] = q", false),
            ("p := &os.Args[1]; *p = q", false),
            ("copy(os.Args[1:], []string{q})", false),
        ] {
            assert_eq!(
                reexecs(&format!("{before}; {spawn}"), "os.StartProcess"),
                reads,
                "{before}"
            );
        }
    }

    #[test]
    fn binding_of_own_executable_follows_path_helpers() {
        let binds = |stmt_src: &str, name: &str, others_are_self: bool| {
            let src = format!("package p\nfunc f(q, self string) {{ {stmt_src} }}\n");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
                .unwrap();
            let tree = parser.parse(&src, None).unwrap();
            let func = tree.root_node().named_child(1).unwrap();
            let mut stmt = func.child_by_field_name("body").unwrap();
            while matches!(stmt.kind(), "block" | "statement_list") {
                stmt = stmt.named_child(0).unwrap();
            }
            super::binding_is_own_executable(stmt, name, src.as_bytes(), &mut |_| others_are_self)
        };
        assert!(binds("self, err := os.Executable()", "self", false));
        assert!(!binds("self, err := os.Executable()", "err", false));
        assert!(binds("argv0, err := exec.LookPath(self)", "argv0", true));
        assert!(!binds(
            "argv0, err := exec.LookPath(os.Args[0])",
            "argv0",
            false
        ));
        assert!(!binds("argv0, err := exec.LookPath(q)", "argv0", false));
        assert!(binds("abs, _ := filepath.Abs(self)", "abs", true));
        assert!(!binds("abs, _ := filepath.Abs(self)", "abs", false));
        assert!(binds(
            "self, err = filepath.EvalSymlinks(self)",
            "self",
            true
        ));
        assert!(binds("x := self", "x", true));
        assert!(binds("var x = filepath.Clean(self)", "x", true));
        assert!(!binds("x := os.Args[0]", "x", false));
        assert!(!binds("var x = os.Args[0]", "x", false));
        assert!(!binds("x += self", "x", true));
        assert!(!binds("x := self + \"-old\"", "x", true));
    }

    #[test]
    fn binding_of_literal_string_reads_only_literals() {
        // `resolve` stands for the SSA walk: it accepts the name `lit`.
        let binds = |stmt_src: &str, name: &str| {
            let src = format!("package p\nfunc f(q, lit string) {{ {stmt_src} }}\n");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
                .unwrap();
            let tree = parser.parse(&src, None).unwrap();
            let func = tree.root_node().named_child(1).unwrap();
            let mut stmt = func.child_by_field_name("body").unwrap();
            while matches!(stmt.kind(), "block" | "statement_list") {
                stmt = stmt.named_child(0).unwrap();
            }
            let code = src.as_bytes();
            super::binding_is_literal_string(stmt, name, code, &mut |i| {
                i.utf8_text(code).ok() == Some("lit")
            })
        };
        for (stmt, name) in [
            ("x := \"date\"", "x"),
            ("x = `uptime`", "x"),
            ("x := \"SELECT \" + (lit + \"'\")", "x"),
            ("var x string", "x"),
            ("var x = \"a\"", "x"),
            ("var (y = q; x = lit)", "x"),
            ("lit += \" -l\"", "lit"),
            ("a, x := q, \"b\"", "x"),
        ] {
            assert!(binds(stmt, name), "{stmt}");
        }
        for (stmt, name) in [
            ("x := q", "x"),
            ("x := \"a\" + q", "x"),
            ("x := fmt.Sprintf(\"%s\", lit)", "x"),
            ("x := strings.Join([]string{lit}, \" \")", "x"),
            ("x := <-ch", "x"),
            ("x := items[0]", "x"),
            ("x := req.ID", "x"),
            ("x := string(lit)", "x"),
            ("var x Cmd", "x"),
            ("x, err := run()", "x"),
            ("lit += q", "lit"),
            ("x -= \"a\"", "x"),
            ("x := \"a\" - \"b\"", "x"),
        ] {
            assert!(!binds(stmt, name), "{stmt}");
        }
    }

    #[test]
    fn sql_text_argument_is_first_literal_or_concatenation() {
        let text = |call: &str| {
            let src = format!("package p\nfunc f() {{ {call} }}\n");
            let callee = call.split('(').next().unwrap();
            with_call(&src, callee, |c, code| {
                super::sql_text_argument(c).map(|a| a.utf8_text(code).unwrap().to_string())
            })
        };
        assert_eq!(
            text("db.Query(\"SELECT 1 WHERE n LIKE ?\", \"%\"+q+\"%\")").as_deref(),
            Some("\"SELECT 1 WHERE n LIKE ?\"")
        );
        assert_eq!(
            text("conn.Query(ctx, \"SELECT \"+q)").as_deref(),
            Some("\"SELECT \"+q")
        );
        assert_eq!(
            text("db.Exec((\"DELETE \" + q), x)").as_deref(),
            Some("\"DELETE \" + q")
        );
        assert_eq!(text("db.Query(query, args...)"), None);
    }

    #[test]
    fn local_writes_visible_needs_one_declaration_and_no_hidden_write() {
        let visible = |body: &str| {
            let src = format!("package p\nfunc f(q string) {{ {body}; use(self) }}\n");
            with_call(&src, "use", |c, code| {
                super::local_writes_visible(super::call_arguments(c)[0], code)
            })
        };
        for body in [
            "self, err := os.Executable(); _ = err",
            "self, err := os.Executable(); self, err = filepath.Abs(self); _ = err",
            "var self string; self = q",
            "self := q; select { case v := <-ch: self = v }",
            "self := q; func() { for _, s := range xs { _ = s } }()",
        ] {
            assert!(visible(body), "{body}");
        }
        for body in [
            // A package variable, not a local.
            "_ = q",
            "{ self, _ := os.Executable(); _ = self }",
            // Shadowing declarations.
            "self := q; if self, err := os.Executable(); err == nil { _ = self }",
            "self := q; { self := os.Args[0]; _ = self }",
            "self, _ := os.Executable(); g := func(self string) string { return self }; _ = g",
            // Writes through a pointer or from a function literal.
            "self, _ := os.Executable(); p := &self; *p = q",
            "self, _ := os.Executable(); set(&(self), q)",
            "self, _ := os.Executable(); func() { self = q }()",
            "self, _ := os.Executable(); go func() { self, _ = q, 1 }()",
            "self, _ := os.Executable(); defer func() { self = q }()",
            "self, _ := os.Executable(); func() { (self) = q }()",
            "self, _ := os.Executable(); func() { for _, self = range xs {} }()",
            "self, _ := os.Executable(); func() { select { case self = <-ch: } }()",
            // Assignments by a range clause, a select receive or a
            // parenthesised target.
            "self, _ := os.Executable(); for _, self = range xs {}",
            "self, _ := os.Executable(); select { case self = <-ch: }",
            "self, _ := os.Executable(); (self) = q",
            // A goto, whose jump the CFG does not model.
            "self := q; if q != \"\" { goto run }; self, _ = os.Executable(); run: _ = self",
        ] {
            assert!(!visible(body), "{body}");
        }
    }

    #[test]
    fn header_sink_is_response_side_and_value_only() {
        use crate::labels::{Cap, DataLabel, classify_all, classify_gated_sink};
        let header = |callee: &str| {
            classify_gated_sink("go", callee, |_| None, |_| None, |_| false)
                .into_iter()
                .filter(|g| g.label == DataLabel::Sink(Cap::HEADER_INJECTION))
                .map(|g| g.payload_args.to_vec())
                .collect::<Vec<_>>()
        };
        // `Header()` is a ResponseWriter method; only the value is a payload.
        assert_eq!(header("w.Header().Set"), vec![vec![1]]);
        assert_eq!(header("w.Header().Add"), vec![vec![1]]);
        assert_eq!(header("c.Writer.Header().Set"), vec![vec![1]]);
        // `Header` as a field belongs to *http.Request / *http.Response.
        assert!(header("r.Header.Set").is_empty());
        assert!(header("req.Header.Add").is_empty());
        assert!(
            !classify_all("go", "r.Header.Set", None)
                .contains(&DataLabel::Sink(Cap::HEADER_INJECTION))
        );
    }
}
