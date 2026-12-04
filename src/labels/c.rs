use crate::labels::{Cap, DataLabel, GateActivation, Kind, LabelRule, ParamConfig, SinkGate};
use phf::{Map, phf_map};

pub static RULES: &[LabelRule] = &[
    #[cfg(feature = "dynamic")]
    // ─────────── Sources ───────────
    LabelRule {
        matchers: &["getenv"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    #[cfg(not(feature = "dynamic"))]
    // ─────────── Sources ───────────
    LabelRule {
        matchers: &["getenv"],
        label: DataLabel::Source(Cap::OPERATOR_CONFIG),
        case_sensitive: false,
    },
    LabelRule {
        matchers: STDIO_INPUT_SOURCES,
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["read", "_read"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    // Network input sources
    LabelRule {
        matchers: &["recv", "recvfrom"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    },
    #[cfg(not(feature = "dynamic"))]
    // cjose JOSE header accessors.  A header is read to pick the key that
    // verifies the token (`kid`, `jku`, `x5u`), so it is attacker text from
    // the incoming JWT, before any signature check (CVE-2026-54430).
    LabelRule {
        matchers: &["cjose_header_get", "cjose_header_get_raw"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: true,
    },
    #[cfg(not(feature = "dynamic"))]
    // libarchive entry headers.  The author of the archive picks each
    // entry's path name and link targets; the header lands in the entry
    // argument (see `OUTPUT_PARAM_SOURCES`).  Only FILE_IO: a name shown in
    // a listing or a log line is not this weakness.  A reader the function
    // opens on the local file system (`archive_read_disk_new`) is dropped
    // by the CFG builder (`cfg::libarchive`).
    LabelRule {
        matchers: &["archive_read_next_header", "archive_read_next_header2"],
        label: DataLabel::Source(Cap::FILE_IO),
        case_sensitive: true,
    },
    // ───────── Sanitizers ──────────
    // Generic `sanitize_*` prefix: clears the full cap mask.  A function
    // named `sanitize_*` is a developer-asserted general-purpose
    // sanitizer; without a more specific signal (e.g. an explicit
    // sanitizer label rule with a narrower cap), assume it covers every
    // taint cap that flows through it.  Narrowing to a single cap (e.g.
    // HTML_ESCAPE) under-clears developer-named sanitizers and produces
    // FPs whenever the downstream sink belongs to a different cap (e.g.
    // FMT_STRING via printf), which is the typical case in C/C++ code.
    LabelRule {
        matchers: &["sanitize_"],
        label: DataLabel::Sanitizer(Cap::all()),
        case_sensitive: false,
    },
    // Type conversion sanitizers
    LabelRule {
        matchers: &["atoi", "atol", "strtol", "strtoul"],
        label: DataLabel::Sanitizer(Cap::all()),
        case_sensitive: false,
    },
    #[cfg(not(feature = "dynamic"))]
    // libcurl percent-encoding: the result is one opaque path or query
    // component, so it cannot change the host or path structure of a URL.
    LabelRule {
        matchers: &["curl_easy_escape", "curl_escape"],
        label: DataLabel::Sanitizer(Cap::SSRF.union(Cap::URL_ENCODE)),
        case_sensitive: true,
    },
    // ─────────── Sinks ─────────────
    LabelRule {
        matchers: &[
            "system", "popen", "exec", "execl", "execlp", "execle", "execve", "execvp",
        ],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["sprintf", "strcpy", "strcat"],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["fopen", "open"],
        label: DataLabel::Sink(Cap::FILE_IO),
        case_sensitive: false,
    },
    LabelRule {
        matchers: &["curl_easy_perform"],
        label: DataLabel::Sink(Cap::SSRF),
        case_sensitive: false,
    },
    // ─── LDAP injection sinks ───
    //
    // OpenLDAP / libldap surface: `ldap_search_s(ld, base, scope, filter, ...)`
    // and the asynchronous variant `ldap_search_ext_s(ld, base, scope, filter,
    // attrs, attrsonly, serverctrls, clientctrls, timeout, sizelimit, *res)`.
    // The filter argument (position 3) is the LDAP-injection vector.  No
    // standard libldap escape helper exists in the C surface; sanitisation is
    // typically caller-implemented (`sanitize_*` covers the developer-named
    // case via the existing prefix rule above).
    LabelRule {
        matchers: &["ldap_search_s", "ldap_search_ext_s"],
        label: DataLabel::Sink(Cap::LDAP_INJECTION),
        case_sensitive: false,
    },
    // ─── XPath injection sinks ───
    //
    // libxml2 evaluation entry points: `xmlXPathEvalExpression(expr, ctx)`,
    // `xmlXPathEval(expr, ctx)`, `xmlXPathCompile(expr)`.  The expression
    // string is arg 0 and is the canonical XPath-injection vector.
    LabelRule {
        matchers: &["xmlXPathEvalExpression", "xmlXPathEval", "xmlXPathCompile"],
        label: DataLabel::Sink(Cap::XPATH_INJECTION),
        case_sensitive: false,
    },
];

/// Gated sinks for C.
///
/// `curl_easy_setopt(handle, option, payload)` is libcurl's option-binding
/// interface; the option identifier at arg 1 selects which slot the payload
/// fills.  `CURLOPT_POSTFIELDS` and `CURLOPT_COPYPOSTFIELDS` carry the
/// request body, while other CURLOPT_* constants designate URL / auth / TLS
/// behaviour and are not DATA_EXFIL-relevant.  Gating on the macro identifier
/// keeps the rule from over-firing on `curl_easy_setopt(h, CURLOPT_URL, url)`
/// (covered separately by the `curl_easy_perform` SSRF flat sink).
///
/// Identifier-based activation is enabled via the macro-arg fallback in
/// `cfg::mod::classify_gated_sink` for `lang == "c"`.  Header-parsing
/// libraries (e.g. libmicrohttpd, mongoose) lack a stable surface and are
/// left to project-specific config.
pub static GATED_SINKS: &[SinkGate] = &[
    SinkGate {
        callee_matcher: "curl_easy_setopt",
        arg_index: 1,
        dangerous_values: &["CURLOPT_POSTFIELDS", "CURLOPT_COPYPOSTFIELDS"],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::DATA_EXFIL),
        case_sensitive: true,
        payload_args: &[2],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::ValueMatch,
    },
    // Format-string sinks: only the format parameter is dangerous. Tainted
    // data arguments paired with a literal format string are not format-string
    // vulnerabilities.
    SinkGate {
        callee_matcher: "printf",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::FMT_STRING),
        case_sensitive: false,
        payload_args: &[0],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // Output sinks: tainted values printed through a literal format string are
    // not format-string vulnerabilities, but they still represent an
    // attacker-controlled output flow in the real-world corpus.
    SinkGate {
        callee_matcher: "printf",
        arg_index: 0,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::HTML_ESCAPE),
        case_sensitive: false,
        payload_args: crate::labels::ALL_ARGS_PAYLOAD,
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "fprintf",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::FMT_STRING),
        case_sensitive: false,
        payload_args: &[1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    // `execv*` forms take the executable path at arg 0 and argv at arg 1.  BOTH
    // positions are attacker-relevant, and for different reasons:
    //
    //   * arg 1 (argv) carries argv-injection — smuggling extra flags into an
    //     otherwise fixed program.
    //   * arg 0 (path) decides *which binary runs at all*.  There is no shell
    //     here, so no metacharacter is needed: attacker control of arg 0 is
    //     direct arbitrary-program execution (CWE-78).
    //
    // An earlier revision listed only `[1]`, reasoning that arg 0 "is not
    // shell-parsed".  That conflates shell-metacharacter injection with
    // choose-the-executable, and it silently went from a gate-scoping detail to
    // a recall hole once `sink_payload_args` became authoritative for the SSA
    // sink scan: `execvp(getenv("PROG_PATH"), NULL)` has a constant at every
    // listed payload position, so the const-payload suppression swallowed it.
    SinkGate {
        callee_matcher: "execv",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
        payload_args: &[0, 1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "execve",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
        payload_args: &[0, 1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "execvp",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
        payload_args: &[0, 1],
        keyword_name: None,
        dangerous_kwargs: &[],
        activation: GateActivation::Destination {
            object_destination_fields: &[],
        },
    },
    SinkGate {
        callee_matcher: "execvpe",
        arg_index: 1,
        dangerous_values: &[],
        dangerous_prefixes: &[],
        label: DataLabel::Sink(Cap::SHELL_ESCAPE),
        case_sensitive: false,
        payload_args: &[0, 1],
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
    "do_statement"          => Kind::While,
    "switch_statement"      => Kind::Switch,
    "case_statement"        => Kind::Block,
    "labeled_statement"     => Kind::Block,

    "return_statement"      => Kind::Return,
    "break_statement"       => Kind::Break,
    "continue_statement"    => Kind::Continue,

    // structure
    "translation_unit"      => Kind::SourceFile,
    "compound_statement"    => Kind::Block,
    "else_clause"           => Kind::Block,
    "function_definition"   => Kind::Function,

    // data-flow
    "call_expression"       => Kind::CallFn,
    "assignment_expression" => Kind::Assignment,
    // `i++` / `--i`: read-modify-write, see `cfg::rmw_assignment`.
    "update_expression"     => Kind::Assignment,
    "declaration"           => Kind::CallWrapper,
    "expression_statement"  => Kind::CallWrapper,

    // trivia
    "comment"               => Kind::Trivia,
    ";"  => Kind::Trivia, ","  => Kind::Trivia,
    "("  => Kind::Trivia, ")"  => Kind::Trivia,
    "{"  => Kind::Trivia, "}"  => Kind::Trivia,
    "\n" => Kind::Trivia,
    "preproc_include"       => Kind::Trivia,
    "preproc_def"           => Kind::Trivia,
};

pub static PARAM_CONFIG: ParamConfig = ParamConfig {
    params_field: "parameters",
    param_node_kinds: &["parameter_declaration"],
    self_param_kinds: &[],
    ident_fields: &["declarator", "name"],
};

#[cfg(feature = "dynamic")]
/// Benchmark-driven output-parameter source positions for known C APIs.
/// Maps callee name → argument positions that receive Source taint.
pub static OUTPUT_PARAM_SOURCES: &[(&str, &[usize])] = &[
    ("recv", &[1]),     // recv(fd, buf, len, flags)
    ("recvfrom", &[1]), // recvfrom(fd, buf, len, flags, ...)
    ("read", &[1]),     // read(fd, buf, len), buf receives attacker bytes
    ("_read", &[1]),    // Microsoft CRT _read(fd, buf, count)
];
#[cfg(not(feature = "dynamic"))]
/// Benchmark-driven output-parameter source positions for known C APIs.
/// Maps callee name → argument positions that receive Source taint.
pub static OUTPUT_PARAM_SOURCES: &[(&str, &[usize])] = &[
    ("recv", &[1]),     // recv(fd, buf, len, flags)
    ("recvfrom", &[1]), // recvfrom(fd, buf, len, flags, ...)
    ("read", &[1]),     // read(fd, buf, len), buf receives attacker bytes
    ("_read", &[1]),    // Microsoft CRT _read(fd, buf, count)
    // archive_read_next_header(a, &entry) / archive_read_next_header2(a, entry)
    ("archive_read_next_header", &[1]),
    ("archive_read_next_header2", &[1]),
];

/// The C standard input readers and their wide-character, bounds-checked
/// (`_s`), locale (`_l`) and Microsoft generic-text (`_t`) twins.  Each twin
/// reads the same attacker bytes as its narrow form, so a `wchar_t` program
/// (`fgetws`, `wscanf`) is not blind where the `char` one is covered.  C++
/// calls the same functions, so `cpp::RULES` uses this list too.  The buffer
/// each one fills is in [`STDIO_INPUT_OUTPUT_PARAMS`].
pub(super) static STDIO_INPUT_SOURCES: &[&str] = &[
    "fgets",
    "fgetws",
    "_fgetts",
    "gets",
    "gets_s",
    "_getws",
    "_getws_s",
    "_getts",
    "_getts_s",
    "scanf",
    "wscanf",
    "scanf_s",
    "wscanf_s",
    "_tscanf",
    "_tscanf_s",
    "_scanf_l",
    "_wscanf_l",
    "_scanf_s_l",
    "_wscanf_s_l",
    "fscanf",
    "fwscanf",
    "fscanf_s",
    "fwscanf_s",
    "_ftscanf",
    "_ftscanf_s",
    "_fscanf_l",
    "_fwscanf_l",
    "_fscanf_s_l",
    "_fwscanf_s_l",
    "sscanf",
    "swscanf",
    "sscanf_s",
    "swscanf_s",
    "_stscanf",
    "_stscanf_s",
    "_sscanf_l",
    "_swscanf_l",
    "_sscanf_s_l",
    "_swscanf_s_l",
    "_snscanf",
    "_snwscanf",
    "_snscanf_s",
    "_snwscanf_s",
    "_snscanf_l",
    "_snwscanf_l",
    "_snscanf_s_l",
    "_snwscanf_s_l",
];

/// `scanf` family: the converted input lands in the pointers after the
/// format (and the locale of the `_l` forms).  The list is a fixed span of
/// trailing positions that covers the common conversion counts.  In the `_s`
/// forms the span also holds the by-value size after each `%s` buffer.
const SCAN_OUT_1: &[usize] = &[1, 2, 3, 4, 5, 6, 7, 8];
const SCAN_OUT_2: &[usize] = &[2, 3, 4, 5, 6, 7, 8];
const SCAN_OUT_3: &[usize] = &[3, 4, 5, 6, 7, 8];
const SCAN_OUT_4: &[usize] = &[4, 5, 6, 7, 8];

/// Buffers the [`STDIO_INPUT_SOURCES`] fill, by argument position.  The
/// `FILE *` or source string argument is never tainted.  Layouts follow C11
/// 7.21.6, 7.29.2 and Annex K and the Microsoft CRT reference.
pub(super) static STDIO_INPUT_OUTPUT_PARAMS: &[(&str, &[usize])] = &[
    // fgets(buf, n, stream), fgetws(wbuf, n, stream)
    ("fgets", &[0]),
    ("fgetws", &[0]),
    ("_fgetts", &[0]),
    // gets(buf), gets_s(buf, n), _getws(wbuf), _getws_s(wbuf, n)
    ("gets", &[0]),
    ("gets_s", &[0]),
    ("_getws", &[0]),
    ("_getws_s", &[0]),
    ("_getts", &[0]),
    ("_getts_s", &[0]),
    // scanf(fmt, ...), _scanf_l(fmt, locale, ...)
    ("scanf", SCAN_OUT_1),
    ("wscanf", SCAN_OUT_1),
    ("scanf_s", SCAN_OUT_1),
    ("wscanf_s", SCAN_OUT_1),
    ("_tscanf", SCAN_OUT_1),
    ("_tscanf_s", SCAN_OUT_1),
    ("_scanf_l", SCAN_OUT_2),
    ("_wscanf_l", SCAN_OUT_2),
    ("_scanf_s_l", SCAN_OUT_2),
    ("_wscanf_s_l", SCAN_OUT_2),
    // fscanf(stream, fmt, ...), _fscanf_l(stream, fmt, locale, ...)
    ("fscanf", SCAN_OUT_2),
    ("fwscanf", SCAN_OUT_2),
    ("fscanf_s", SCAN_OUT_2),
    ("fwscanf_s", SCAN_OUT_2),
    ("_ftscanf", SCAN_OUT_2),
    ("_ftscanf_s", SCAN_OUT_2),
    ("_fscanf_l", SCAN_OUT_3),
    ("_fwscanf_l", SCAN_OUT_3),
    ("_fscanf_s_l", SCAN_OUT_3),
    ("_fwscanf_s_l", SCAN_OUT_3),
    // sscanf(src, fmt, ...), _sscanf_l(src, fmt, locale, ...)
    ("sscanf", SCAN_OUT_2),
    ("swscanf", SCAN_OUT_2),
    ("sscanf_s", SCAN_OUT_2),
    ("swscanf_s", SCAN_OUT_2),
    ("_stscanf", SCAN_OUT_2),
    ("_stscanf_s", SCAN_OUT_2),
    ("_sscanf_l", SCAN_OUT_3),
    ("_swscanf_l", SCAN_OUT_3),
    ("_sscanf_s_l", SCAN_OUT_3),
    ("_swscanf_s_l", SCAN_OUT_3),
    // _snscanf(src, len, fmt, ...), _snscanf_l(src, len, fmt, locale, ...)
    ("_snscanf", SCAN_OUT_3),
    ("_snwscanf", SCAN_OUT_3),
    ("_snscanf_s", SCAN_OUT_3),
    ("_snwscanf_s", SCAN_OUT_3),
    ("_snscanf_l", SCAN_OUT_4),
    ("_snwscanf_l", SCAN_OUT_4),
    ("_snscanf_s_l", SCAN_OUT_4),
    ("_snwscanf_s_l", SCAN_OUT_4),
];

#[cfg(not(feature = "dynamic"))]
/// Output-parameter sources whose return value is only a status code
/// (`ARCHIVE_OK`, `ARCHIVE_EOF`, ...): the input lands in the output
/// argument and the returned integer carries none of it.  Shared by C++.
pub static STATUS_RETURN_OUTPUT_SOURCES: &[&str] =
    &["archive_read_next_header", "archive_read_next_header2"];

/// Arg-to-arg taint propagation for known C functions.
///
/// The C standard library builds strings and paths by writing into a
/// destination buffer passed as an *output* argument rather than through a
/// return value.  Unlike the arg→return default propagation that
/// `collect_args_taint` applies to unresolved calls, taint that lands in an
/// out-param is otherwise lost: `strlcat(dir, userInput, size)` leaves `dir`
/// clean, so a path assembled from attacker bytes and handed to `fopen()`
/// reads as untainted.  This under-propagation was the recall gap behind
/// CVE-2020-5221 (uftpd directory traversal): the FTP command bytes reach
/// `compose_path()`, which assembles `dir` via `strlcpy`/`strlcat`, resolves
/// it with `realpath(dir, rpath)`, and returns `rpath` to a `fopen()` sink —
/// every hop in that chain crosses an out-param the model did not track.
///
/// Each rule below propagates conditionally: the destination inherits taint
/// only when a source argument is already tainted, so constant-source copies
/// (`strcpy(dst, "literal")`) stay clean and do not manufacture false flows.
/// `from_args` for the `*printf`-into-buffer forms enumerate the format string
/// plus a conservative span of trailing variadic slots.
pub static ARG_PROPAGATIONS: &[super::ArgPropagation] = &[
    super::ArgPropagation {
        callee: "inet_pton",
        from_args: &[1],
        to_args: &[2],
    },
    super::ArgPropagation {
        callee: "inet_aton",
        from_args: &[0],
        to_args: &[1],
    },
    // ── String/buffer builders: dst = arg 0, source(s) = later args ──
    super::ArgPropagation {
        callee: "strcpy",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "strncpy",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "strcat",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "strncat",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "strlcpy",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "strlcat",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "stpcpy",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "memcpy",
        from_args: &[1],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "memmove",
        from_args: &[1],
        to_args: &[0],
    },
    // `snprintf(dst, size, fmt, ...)` / `sprintf(dst, fmt, ...)`: the tainted
    // bytes may be the format string or any trailing variadic argument.
    super::ArgPropagation {
        callee: "snprintf",
        from_args: &[2, 3, 4, 5, 6, 7],
        to_args: &[0],
    },
    super::ArgPropagation {
        callee: "sprintf",
        from_args: &[1, 2, 3, 4, 5, 6],
        to_args: &[0],
    },
    // `realpath(path, resolved)`: canonicalises `path` into `resolved` (arg 1).
    super::ArgPropagation {
        callee: "realpath",
        from_args: &[0],
        to_args: &[1],
    },
    // ── Wide, bounds-checked and Microsoft CRT twins of the rows above ──
    //
    // Layouts follow C11 7.24, 7.29.4 and Annex K and the Microsoft CRT
    // reference.  The `_s` string forms take the destination size as arg 1
    // in C, while their C++ template overloads on an array destination drop
    // it (`strcpy_s(buf, src)`), so the source may sit at arg 1 or 2.
    // `memcpy_s` has no such overload.
    into_dst("wcscpy", &[1]),
    into_dst("wcpcpy", &[1]),
    into_dst("_mbscpy", &[1]),
    into_dst("_tcscpy", &[1]),
    into_dst("strcpy_s", &[1, 2]),
    into_dst("wcscpy_s", &[1, 2]),
    into_dst("_mbscpy_s", &[1, 2]),
    into_dst("_mbscpy_s_l", &[1, 2]),
    into_dst("_tcscpy_s", &[1, 2]),
    into_dst("wcsncpy", &[1]),
    into_dst("_mbsncpy", &[1]),
    into_dst("_mbsncpy_l", &[1]),
    into_dst("_mbsnbcpy", &[1]),
    into_dst("_mbsnbcpy_l", &[1]),
    into_dst("_tcsncpy", &[1]),
    into_dst("strncpy_s", &[1, 2]),
    into_dst("_strncpy_s_l", &[1, 2]),
    into_dst("wcsncpy_s", &[1, 2]),
    into_dst("_wcsncpy_s_l", &[1, 2]),
    into_dst("_mbsncpy_s", &[1, 2]),
    into_dst("_mbsncpy_s_l", &[1, 2]),
    into_dst("_mbsnbcpy_s", &[1, 2]),
    into_dst("_mbsnbcpy_s_l", &[1, 2]),
    into_dst("_tcsncpy_s", &[1, 2]),
    into_dst("wcscat", &[1]),
    into_dst("_mbscat", &[1]),
    into_dst("_tcscat", &[1]),
    into_dst("strcat_s", &[1, 2]),
    into_dst("wcscat_s", &[1, 2]),
    into_dst("_mbscat_s", &[1, 2]),
    into_dst("_mbscat_s_l", &[1, 2]),
    into_dst("_tcscat_s", &[1, 2]),
    into_dst("wcsncat", &[1]),
    into_dst("_mbsncat", &[1]),
    into_dst("_mbsncat_l", &[1]),
    into_dst("_mbsnbcat", &[1]),
    into_dst("_mbsnbcat_l", &[1]),
    into_dst("_tcsncat", &[1]),
    into_dst("strncat_s", &[1, 2]),
    into_dst("_strncat_s_l", &[1, 2]),
    into_dst("wcsncat_s", &[1, 2]),
    into_dst("_wcsncat_s_l", &[1, 2]),
    into_dst("_mbsncat_s", &[1, 2]),
    into_dst("_mbsncat_s_l", &[1, 2]),
    into_dst("_mbsnbcat_s", &[1, 2]),
    into_dst("_mbsnbcat_s_l", &[1, 2]),
    into_dst("_tcsncat_s", &[1, 2]),
    into_dst("wcslcpy", &[1]),
    into_dst("wcslcat", &[1]),
    into_dst("wmemcpy", &[1]),
    into_dst("wmemmove", &[1]),
    into_dst("memcpy_s", &[2]),
    into_dst("wmemcpy_s", &[2]),
    into_dst("memmove_s", &[2]),
    into_dst("wmemmove_s", &[2]),
    // `swprintf(dst, n, fmt, ...)` has the C99 `snprintf` layout;
    // `_snprintf(dst, count, fmt, ...)` and the `_l` forms (locale after the
    // format) too.
    into_dst("swprintf", &[2, 3, 4, 5, 6, 7]),
    into_dst("_snprintf", &[2, 3, 4, 5, 6, 7]),
    into_dst("_snwprintf", &[2, 3, 4, 5, 6, 7]),
    into_dst("_sntprintf", &[2, 3, 4, 5, 6, 7]),
    into_dst("_snprintf_l", &[2, 3, 4, 5, 6, 7]),
    into_dst("_snwprintf_l", &[2, 3, 4, 5, 6, 7]),
    into_dst("_swprintf_l", &[2, 3, 4, 5, 6, 7]),
    into_dst("snprintf_s", &[2, 3, 4, 5, 6, 7]),
    into_dst("snwprintf_s", &[2, 3, 4, 5, 6, 7]),
    // `_snprintf_s(dst, size, count, fmt, ...)`; the C++ overload drops size.
    into_dst("_snprintf_s", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_snwprintf_s", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_sntprintf_s", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_snprintf_s_l", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_snwprintf_s_l", &[2, 3, 4, 5, 6, 7, 8]),
    // `sprintf_s(dst, size, fmt, ...)`; the C++ overload drops size.
    into_dst("sprintf_s", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("swprintf_s", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("_stprintf_s", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("_sprintf_s_l", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("_swprintf_s_l", &[1, 2, 3, 4, 5, 6, 7]),
    // `sprintf` layout without a size: `_swprintf(dst, fmt, ...)` (the
    // pre-standard `swprintf`), `_sprintf_l(dst, fmt, locale, ...)`.
    into_dst("_swprintf", &[1, 2, 3, 4, 5, 6]),
    into_dst("__swprintf_l", &[1, 2, 3, 4, 5, 6]),
    into_dst("_sprintf_l", &[1, 2, 3, 4, 5, 6]),
    into_dst("_stprintf", &[1, 2, 3, 4, 5, 6]),
    // Wide and multibyte conversions carry the text across: a wide input
    // line is narrowed with `wcstombs` before it reaches `fopen` or `system`.
    // The Annex K forms are `wcstombs_s(&len, dst, dstmax, src, n)`.
    into_dst("wcstombs", &[1]),
    into_dst("mbstowcs", &[1]),
    super::ArgPropagation {
        callee: "wcstombs_s",
        from_args: &[3],
        to_args: &[1],
    },
    super::ArgPropagation {
        callee: "mbstowcs_s",
        from_args: &[3],
        to_args: &[1],
    },
    // `_fullpath(abs, rel, max)`: the Microsoft CRT `realpath`, with the
    // output buffer first.
    into_dst("_fullpath", &[1]),
    into_dst("_wfullpath", &[1]),
    into_dst("_tfullpath", &[1]),
    // `InetPtonW(family, src, dst)`: the Winsock `inet_pton`.
    super::ArgPropagation {
        callee: "InetPtonW",
        from_args: &[1],
        to_args: &[2],
    },
];

/// A builder that writes its inputs into the destination at arg 0.
const fn into_dst(callee: &'static str, from_args: &'static [usize]) -> super::ArgPropagation {
    super::ArgPropagation {
        callee,
        from_args,
        to_args: &[0],
    }
}

#[cfg(test)]
mod tests {
    use crate::labels::{arg_propagation, output_param_source_positions};

    #[test]
    fn string_builders_propagate_source_into_destination() {
        // strlcpy/strlcat/strcpy/strncpy/strcat/strncat/stpcpy/memcpy/memmove:
        // dst is arg 0, source is a later arg.  Motivated by uftpd
        // CVE-2020-5221 (`strlcat(dir, path, …)` assembling a path from a
        // tainted argument).
        for callee in [
            "strcpy", "strncpy", "strcat", "strncat", "strlcpy", "strlcat", "stpcpy", "memcpy",
            "memmove",
        ] {
            let prop = arg_propagation("c", callee)
                .unwrap_or_else(|| panic!("{callee} should have an arg propagation"));
            assert_eq!(
                prop.to_args,
                &[0],
                "{callee} writes its destination at arg 0"
            );
            assert!(
                prop.from_args.contains(&1),
                "{callee} reads its source from arg 1"
            );
        }
    }

    #[test]
    fn snprintf_and_realpath_propagate_into_out_param() {
        // snprintf(dst, size, fmt, …): tainted bytes in the format or variadic
        // slots reach the destination buffer.
        let snp = arg_propagation("c", "snprintf").expect("snprintf propagation");
        assert_eq!(snp.to_args, &[0]);
        assert!(snp.from_args.contains(&2) && snp.from_args.contains(&3));
        // realpath(path, resolved): canonicalises arg 0 into arg 1.
        let rp = arg_propagation("c", "realpath").expect("realpath propagation");
        assert_eq!(rp.from_args, &[0]);
        assert_eq!(rp.to_args, &[1]);
    }

    #[test]
    fn cpp_shares_the_c_string_builder_propagations() {
        for callee in [
            "snprintf",
            "std::snprintf",
            "strncat",
            "std::memcpy",
            "realpath",
        ] {
            let c = arg_propagation("c", callee).expect("c propagation");
            let cpp = arg_propagation("cpp", callee)
                .unwrap_or_else(|| panic!("{callee} should propagate in C++"));
            assert!(std::ptr::eq(c, cpp), "{callee}");
        }
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn libarchive_entry_readers_fill_the_entry_argument() {
        use crate::labels::{infer_source_kind, output_param_source_returns_status};
        for lang in ["c", "cpp"] {
            assert_eq!(
                output_param_source_positions(lang, "archive_read_next_header"),
                Some(&[1][..])
            );
            // A short-circuit operand node is named by its whole text.
            assert_eq!(
                output_param_source_positions(
                    lang,
                    "archive_read_next_header2(a, e) == ARCHIVE_OK"
                ),
                Some(&[1][..])
            );
            assert!(output_param_source_returns_status(
                lang,
                "archive_read_next_header"
            ));
        }
        // Readers that also return the input keep the operand text as is.
        assert_eq!(
            output_param_source_positions("c", "sscanf(out, \"%d\", &n) < 1"),
            None
        );
        assert_eq!(output_param_source_positions("c", "fgets"), Some(&[0][..]));
        assert_eq!(output_param_source_positions("c", "(*cmp)"), None);
        assert!(!output_param_source_returns_status("c", "fgets"));
        assert!(!output_param_source_returns_status(
            "go",
            "archive_read_next_header"
        ));
        assert_eq!(
            infer_source_kind(crate::labels::Cap::FILE_IO, "archive_read_next_header"),
            crate::labels::SourceKind::UserInput
        );
    }

    #[test]
    fn scanf_family_and_read_taint_output_args() {
        // `scanf("%s", buf)` , buf is at arg 1.
        assert_eq!(
            output_param_source_positions("c", "scanf"),
            Some([1usize, 2, 3, 4, 5, 6, 7, 8].as_slice())
        );
        // `fscanf(stream, "%s", buf)` and `sscanf(src, "%s", buf)` , outputs at arg 2+.
        assert_eq!(
            output_param_source_positions("c", "fscanf"),
            Some([2usize, 3, 4, 5, 6, 7, 8].as_slice())
        );
        assert_eq!(
            output_param_source_positions("c", "sscanf"),
            Some([2usize, 3, 4, 5, 6, 7, 8].as_slice())
        );
        // `read(fd, buf, len)` , buf is at arg 1.
        assert_eq!(
            output_param_source_positions("c", "read"),
            Some([1usize].as_slice())
        );
        // Namespaced/qualified callees normalize to the last segment.
        assert_eq!(
            output_param_source_positions("c", "std::sscanf"),
            Some([2usize, 3, 4, 5, 6, 7, 8].as_slice())
        );
    }

    #[test]
    fn every_stdio_reader_has_a_buffer_layout() {
        use super::{STDIO_INPUT_OUTPUT_PARAMS, STDIO_INPUT_SOURCES};
        for name in STDIO_INPUT_SOURCES {
            assert!(
                STDIO_INPUT_OUTPUT_PARAMS.iter().any(|(n, _)| n == name),
                "{name} has no output layout"
            );
        }
        for (name, _) in STDIO_INPUT_OUTPUT_PARAMS {
            assert!(STDIO_INPUT_SOURCES.contains(name), "{name} is not a source");
        }
    }

    #[test]
    fn wide_and_bounded_readers_fill_the_buffer_of_their_narrow_twin() {
        // (twin, narrow form with the same layout)
        for (twin, narrow) in [
            ("fgetws", "fgets"),
            ("_getws", "gets"),
            ("gets_s", "gets"),
            ("wscanf", "scanf"),
            ("scanf_s", "scanf"),
            ("fwscanf", "fscanf"),
            ("fwscanf_s", "fscanf"),
            ("swscanf", "sscanf"),
            ("swscanf_s", "sscanf"),
        ] {
            for lang in ["c", "cpp"] {
                assert_eq!(
                    output_param_source_positions(lang, twin),
                    output_param_source_positions("c", narrow),
                    "{lang} {twin}"
                );
            }
        }
        // The stream of `fgetws(buf, n, stream)`, the stream and format of
        // `fwscanf`, and the input string of `swscanf` are never filled.
        assert_eq!(output_param_source_positions("c", "fgetws"), Some(&[0][..]));
        for (reader, first_out) in [
            ("fwscanf", 2),
            ("_fwscanf_l", 3),
            ("swscanf", 2),
            ("_snwscanf", 3),
            ("_snwscanf_l", 4),
            ("wscanf", 1),
            ("_wscanf_l", 2),
        ] {
            let positions = output_param_source_positions("c", reader).expect(reader);
            assert_eq!(positions.iter().min(), Some(&first_out), "{reader}");
        }
        assert_eq!(output_param_source_positions("c", "_read"), Some(&[1][..]));
        // `read` and `_read` stay C only (`std::istream::read(buf, n)`).
        assert_eq!(output_param_source_positions("cpp", "_read"), None);
        assert_eq!(
            output_param_source_positions("cpp", "std::fgetws"),
            Some(&[0][..])
        );
    }

    #[test]
    fn wide_and_bounded_builders_propagate_into_the_destination() {
        // (builder, source positions)
        for (callee, from) in [
            ("wcscpy", &[1][..]),
            ("wcsncpy", &[1]),
            ("wcscat", &[1]),
            ("wcsncat", &[1]),
            ("wmemcpy", &[1]),
            ("wmemmove", &[1]),
            ("strcpy_s", &[1, 2]),
            ("wcsncat_s", &[1, 2]),
            ("memcpy_s", &[2]),
            ("wcstombs", &[1]),
        ] {
            for lang in ["c", "cpp"] {
                let prop = arg_propagation(lang, callee)
                    .unwrap_or_else(|| panic!("{lang} {callee} should propagate"));
                assert_eq!(prop.from_args, from, "{callee}");
                assert_eq!(prop.to_args, &[0], "{callee}");
            }
        }
        // The size of `swprintf(dst, n, fmt, ...)` is not an input.
        let swp = arg_propagation("c", "swprintf").expect("swprintf");
        assert_eq!(swp.from_args.first(), Some(&2));
        // `_snwprintf_s(dst, size, count, fmt, ...)` or the C++ overload
        // `_snwprintf_s(dst, count, fmt, ...)`.
        let snw = arg_propagation("c", "_snwprintf_s").expect("_snwprintf_s");
        assert!(snw.from_args.contains(&2) && snw.from_args.contains(&3));
        let conv = arg_propagation("c", "wcstombs_s").expect("wcstombs_s");
        assert_eq!((conv.from_args, conv.to_args), (&[3][..], &[1][..]));
        // Microsoft upper-case spellings resolve the same way.
        assert!(arg_propagation("c", "WCSCPY").is_some());
    }
}
