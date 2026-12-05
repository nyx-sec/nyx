use crate::labels::{
    Cap, DataLabel, EnvSourceRules, GateActivation, Kind, LabelRule, ParamConfig, SinkGate,
};
use phf::{Map, phf_map};

/// Environment reads (`getenv`), one rule set per environment source policy
/// (`EnvSourcePolicy`).  The registry puts the active set in front of [`RULES`].
pub static ENV_SOURCES: EnvSourceRules = EnvSourceRules {
    attacker: &[LabelRule {
        matchers: &["getenv"],
        label: DataLabel::Source(Cap::all()),
        case_sensitive: false,
    }],
    operator: &[LabelRule {
        matchers: &["getenv"],
        label: DataLabel::Source(Cap::OPERATOR_CONFIG),
        case_sensitive: false,
    }],
};

pub static RULES: &[LabelRule] = &[
    // ─────────── Sources ───────────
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
    // The format-string gates of the printf family are in
    // `PRINTF_FORMAT_GATES`, shared with C++ and placed before these.
    //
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
    "_tscanf_l",
    "_scanf_s_l",
    "_wscanf_s_l",
    "_tscanf_s_l",
    "fscanf",
    "fwscanf",
    "fscanf_s",
    "fwscanf_s",
    "_ftscanf",
    "_ftscanf_s",
    "_fscanf_l",
    "_fwscanf_l",
    "_ftscanf_l",
    "_fscanf_s_l",
    "_fwscanf_s_l",
    "_ftscanf_s_l",
    "sscanf",
    "swscanf",
    "sscanf_s",
    "swscanf_s",
    "_stscanf",
    "_stscanf_s",
    "_sscanf_l",
    "_swscanf_l",
    "_stscanf_l",
    "_sscanf_s_l",
    "_swscanf_s_l",
    "_stscanf_s_l",
    "_snscanf",
    "_snwscanf",
    "_sntscanf",
    "_snscanf_s",
    "_snwscanf_s",
    "_sntscanf_s",
    "_snscanf_l",
    "_snwscanf_l",
    "_sntscanf_l",
    "_snscanf_s_l",
    "_snwscanf_s_l",
    "_sntscanf_s_l",
];

/// `scanf` family: the converted input lands in the pointers after the
/// format (and the locale of the `_l` forms).  The list is a fixed span of
/// trailing positions that covers the common conversion counts.  In the `_s`
/// forms the span also holds the by-value size after each `%s` buffer, which
/// [`bounded_scanf_size_args`] takes back out when the format is a literal.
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
    ("_tscanf_l", SCAN_OUT_2),
    ("_scanf_s_l", SCAN_OUT_2),
    ("_wscanf_s_l", SCAN_OUT_2),
    ("_tscanf_s_l", SCAN_OUT_2),
    // fscanf(stream, fmt, ...), _fscanf_l(stream, fmt, locale, ...)
    ("fscanf", SCAN_OUT_2),
    ("fwscanf", SCAN_OUT_2),
    ("fscanf_s", SCAN_OUT_2),
    ("fwscanf_s", SCAN_OUT_2),
    ("_ftscanf", SCAN_OUT_2),
    ("_ftscanf_s", SCAN_OUT_2),
    ("_fscanf_l", SCAN_OUT_3),
    ("_fwscanf_l", SCAN_OUT_3),
    ("_ftscanf_l", SCAN_OUT_3),
    ("_fscanf_s_l", SCAN_OUT_3),
    ("_fwscanf_s_l", SCAN_OUT_3),
    ("_ftscanf_s_l", SCAN_OUT_3),
    // sscanf(src, fmt, ...), _sscanf_l(src, fmt, locale, ...)
    ("sscanf", SCAN_OUT_2),
    ("swscanf", SCAN_OUT_2),
    ("sscanf_s", SCAN_OUT_2),
    ("swscanf_s", SCAN_OUT_2),
    ("_stscanf", SCAN_OUT_2),
    ("_stscanf_s", SCAN_OUT_2),
    ("_sscanf_l", SCAN_OUT_3),
    ("_swscanf_l", SCAN_OUT_3),
    ("_stscanf_l", SCAN_OUT_3),
    ("_sscanf_s_l", SCAN_OUT_3),
    ("_swscanf_s_l", SCAN_OUT_3),
    ("_stscanf_s_l", SCAN_OUT_3),
    // _snscanf(src, len, fmt, ...), _snscanf_l(src, len, fmt, locale, ...)
    ("_snscanf", SCAN_OUT_3),
    ("_snwscanf", SCAN_OUT_3),
    ("_sntscanf", SCAN_OUT_3),
    ("_snscanf_s", SCAN_OUT_3),
    ("_snwscanf_s", SCAN_OUT_3),
    ("_sntscanf_s", SCAN_OUT_3),
    ("_snscanf_l", SCAN_OUT_4),
    ("_snwscanf_l", SCAN_OUT_4),
    ("_sntscanf_l", SCAN_OUT_4),
    ("_snscanf_s_l", SCAN_OUT_4),
    ("_snwscanf_s_l", SCAN_OUT_4),
    ("_sntscanf_s_l", SCAN_OUT_4),
];

/// Argument positions that hold a buffer size rather than a buffer in a call
/// to a bounds-checked `scanf` reader (`scanf_s`, `fwscanf_s`,
/// `_snscanf_s_l`).  Each assigning `%c`, `%s` or `%[` conversion (and the
/// Microsoft `%C` and `%S`) takes its buffer and then the buffer size by
/// value (C11 K.3.5.3.2, Microsoft CRT reference), so the size receives none
/// of the input.  `literals` holds the string literal of each argument of
/// the call.  Empty for the other readers, for a format that is not a
/// literal, and for a format with a conversion this does not know: every
/// trailing argument then keeps the taint, as before.
pub(super) fn bounded_scanf_size_args(
    callee: &str,
    literals: &[Option<String>],
) -> smallvec::SmallVec<[usize; 4]> {
    let mut sizes = smallvec::SmallVec::new();
    let name = callee.as_bytes();
    let ends_with = |suffix: &[u8]| {
        name.len() >= suffix.len() && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    let locale = ends_with(b"_s_l");
    if !(locale || ends_with(b"_s")) {
        return sizes;
    }
    // `gets_s` and the other line readers have no format and fill arg 0.
    let Some(first_out) = STDIO_INPUT_OUTPUT_PARAMS
        .iter()
        .find(|(reader, _)| reader.eq_ignore_ascii_case(callee))
        .and_then(|(_, positions)| positions.iter().min().copied())
    else {
        return sizes;
    };
    // The format comes right before the outputs, or before the locale.
    let Some(format) = first_out
        .checked_sub(if locale { 2 } else { 1 })
        .and_then(|pos| literals.get(pos))
        .and_then(|literal| literal.as_deref())
    else {
        return sizes;
    };
    let bytes = format.as_bytes();
    let mut i = 0;
    let mut slot = first_out;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if bytes.get(i) == Some(&b'%') {
            i += 1;
            continue;
        }
        let suppressed = bytes.get(i) == Some(&b'*');
        if suppressed {
            i += 1;
        }
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        // Length modifiers, with the Microsoft `I32` / `I64` / `w` ones.
        while let Some(b'h' | b'l' | b'j' | b'z' | b't' | b'L' | b'q' | b'w' | b'I') = bytes.get(i)
        {
            i += 1;
            if bytes[i - 1] == b'I' {
                while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
        }
        let Some(&conversion) = bytes.get(i) else {
            break;
        };
        i += 1;
        let takes_size = match conversion {
            b'c' | b's' | b'C' | b'S' => true,
            b'[' => {
                // A `]` right after `[` or `[^` belongs to the set.
                if bytes.get(i) == Some(&b'^') {
                    i += 1;
                }
                if bytes.get(i) == Some(&b']') {
                    i += 1;
                }
                while bytes.get(i).is_some_and(|b| *b != b']') {
                    i += 1;
                }
                i += 1;
                true
            }
            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' | b'a' | b'A' | b'e' | b'E' | b'f' | b'F'
            | b'g' | b'G' | b'p' | b'n' => false,
            _ => return smallvec::SmallVec::new(),
        };
        if suppressed {
            continue;
        }
        if takes_size {
            sizes.push(slot + 1);
            slot += 2;
        } else {
            slot += 1;
        }
    }
    sizes
}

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
    // A va_list builder writes formatted bytes into the destination.
    into_dst("vsprintf", &[1, 2]),
    into_dst("vasprintf", &[1, 2]),
    into_dst("vsnprintf", &[2, 3]),
    into_dst("vswprintf", &[2, 3]),
    into_dst("_vsnprintf", &[2, 3]),
    into_dst("_vsnwprintf", &[2, 3]),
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
    into_dst("_strncpy_l", &[1]),
    into_dst("_wcsncpy_l", &[1]),
    into_dst("_tcsncpy_l", &[1]),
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
    into_dst("_strncat_l", &[1]),
    into_dst("_wcsncat_l", &[1]),
    into_dst("_tcsncat_l", &[1]),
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
    into_dst("_sntprintf_l", &[2, 3, 4, 5, 6, 7]),
    into_dst("_swprintf_l", &[2, 3, 4, 5, 6, 7]),
    into_dst("snprintf_s", &[2, 3, 4, 5, 6, 7]),
    into_dst("snwprintf_s", &[2, 3, 4, 5, 6, 7]),
    // `_snprintf_s(dst, size, count, fmt, ...)`; the C++ overload drops size.
    into_dst("_snprintf_s", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_snwprintf_s", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_sntprintf_s", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_snprintf_s_l", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_snwprintf_s_l", &[2, 3, 4, 5, 6, 7, 8]),
    into_dst("_sntprintf_s_l", &[2, 3, 4, 5, 6, 7, 8]),
    // `sprintf_s(dst, size, fmt, ...)`; the C++ overload drops size.
    into_dst("sprintf_s", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("swprintf_s", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("_stprintf_s", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("_sprintf_s_l", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("_swprintf_s_l", &[1, 2, 3, 4, 5, 6, 7]),
    into_dst("_stprintf_s_l", &[1, 2, 3, 4, 5, 6, 7]),
    // `sprintf` layout without a size: `_swprintf(dst, fmt, ...)` (the
    // pre-standard `swprintf`), `_sprintf_l(dst, fmt, locale, ...)`.
    into_dst("_swprintf", &[1, 2, 3, 4, 5, 6]),
    into_dst("__swprintf_l", &[1, 2, 3, 4, 5, 6]),
    into_dst("_sprintf_l", &[1, 2, 3, 4, 5, 6]),
    into_dst("_stprintf", &[1, 2, 3, 4, 5, 6]),
    into_dst("_stprintf_l", &[1, 2, 3, 4, 5, 6]),
    // The positional-argument forms `_sprintf_p(dst, size, fmt, ...)`.
    into_dst("_sprintf_p", &[2, 3, 4, 5, 6, 7]),
    into_dst("_swprintf_p", &[2, 3, 4, 5, 6, 7]),
    into_dst("_stprintf_p", &[2, 3, 4, 5, 6, 7]),
    into_dst("_sprintf_p_l", &[2, 3, 4, 5, 6, 7]),
    into_dst("_swprintf_p_l", &[2, 3, 4, 5, 6, 7]),
    into_dst("_stprintf_p_l", &[2, 3, 4, 5, 6, 7]),
    // Wide and multibyte conversions carry the text across: a wide input
    // line is narrowed with `wcstombs` before it reaches `fopen` or `system`.
    // The Annex K forms are `wcstombs_s(&len, dst, dstmax, src, n)`, and
    // their C++ overloads on an array destination drop `dstmax`, so the
    // source may sit at arg 2 or 3.
    into_dst("wcstombs", &[1]),
    into_dst("mbstowcs", &[1]),
    into_dst("_wcstombs_l", &[1]),
    into_dst("_mbstowcs_l", &[1]),
    super::ArgPropagation {
        callee: "wcstombs_s",
        from_args: &[2, 3],
        to_args: &[1],
    },
    super::ArgPropagation {
        callee: "_wcstombs_s_l",
        from_args: &[2, 3],
        to_args: &[1],
    },
    super::ArgPropagation {
        callee: "mbstowcs_s",
        from_args: &[2, 3],
        to_args: &[1],
    },
    super::ArgPropagation {
        callee: "_mbstowcs_s_l",
        from_args: &[2, 3],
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

/// Input positions of a bounds-checked builder in [`ARG_PROPAGATIONS`] that
/// hold a buffer size or a character count rather than text, for a call
/// with `arity` arguments whose string literals are `literals`.  The Annex K
/// forms put the destination size after the destination
/// (`strcpy_s(dst, size, src)`, `wcstombs_s(&n, dst, size, src, count)`),
/// and the Microsoft C++ overloads on an array destination drop it
/// (`strcpy_s(dst, src)`, `wcstombs_s(&n, dst, src, count)`), so one slot is
/// a size in one layout and the source in the other.  The arity tells the
/// fixed-argument forms apart; for the format builders the layout is known
/// only when the format is a literal.  Empty when the layout is unclear, so
/// every listed input keeps carrying taint.
pub(super) fn bounded_builder_size_args(
    builder: &str,
    arity: usize,
    literals: &[Option<String>],
) -> smallvec::SmallVec<[usize; 4]> {
    // The `_l` forms take a trailing locale.
    let fixed = arity.checked_sub(usize::from(builder.ends_with("_l")));
    let literal_at = |pos: usize| literals.get(pos).is_some_and(Option::is_some);
    let size = match builder {
        // `strcpy_s(dst, size, src)` or `strcpy_s(dst, src)`.
        "strcpy_s" | "wcscpy_s" | "_mbscpy_s" | "_mbscpy_s_l" | "_tcscpy_s" | "strcat_s"
        | "wcscat_s" | "_mbscat_s" | "_mbscat_s_l" | "_tcscat_s" => (fixed == Some(3)).then_some(1),
        // `strncpy_s(dst, size, src, count)` or `strncpy_s(dst, src, count)`.
        "strncpy_s" | "_strncpy_s_l" | "wcsncpy_s" | "_wcsncpy_s_l" | "_mbsncpy_s"
        | "_mbsncpy_s_l" | "_mbsnbcpy_s" | "_mbsnbcpy_s_l" | "_tcsncpy_s" | "strncat_s"
        | "_strncat_s_l" | "wcsncat_s" | "_wcsncat_s_l" | "_mbsncat_s" | "_mbsncat_s_l"
        | "_mbsnbcat_s" | "_mbsnbcat_s_l" | "_tcsncat_s" => match fixed {
            Some(4) => Some(1),
            Some(3) => Some(2),
            _ => None,
        },
        // `wcstombs_s(&n, dst, size, src, count)` or
        // `wcstombs_s(&n, dst, src, count)`.
        "wcstombs_s" | "_wcstombs_s_l" | "mbstowcs_s" | "_mbstowcs_s_l" => match fixed {
            Some(5) => Some(2),
            Some(4) => Some(3),
            _ => None,
        },
        // `sprintf_s(dst, size, fmt, ...)` or `sprintf_s(dst, fmt, ...)`.
        "sprintf_s" | "swprintf_s" | "_stprintf_s" | "_sprintf_s_l" | "_swprintf_s_l"
        | "_stprintf_s_l" => (literal_at(2) && !literal_at(1)).then_some(1),
        // `_snprintf_s(dst, size, count, fmt, ...)` or
        // `_snprintf_s(dst, count, fmt, ...)`.
        "_snprintf_s" | "_snwprintf_s" | "_sntprintf_s" | "_snprintf_s_l" | "_snwprintf_s_l"
        | "_sntprintf_s_l" => (literal_at(3) && !literal_at(2)).then_some(2),
        _ => None,
    };
    size.into_iter().collect()
}

const FORMAT_AT_0: &[usize] = &[0];
const FORMAT_AT_1: &[usize] = &[1];
const FORMAT_AT_2: &[usize] = &[2];
const FORMAT_AT_3: &[usize] = &[3];

/// A printf-family function whose format string is argument `format`.
const fn format_at(callee: &'static str, format: &'static [usize]) -> SinkGate {
    SinkGate::payload_positions(callee, DataLabel::Sink(Cap::FMT_STRING), false, format)
}

pub(super) static VA_FORMAT_GATES: &[SinkGate] = &[
    // C and POSIX va_list forms take the same format position as their
    // ordinary counterparts. The argument list itself is data.
    format_at("vprintf", FORMAT_AT_0),
    format_at("vwprintf", FORMAT_AT_0),
    format_at("vfprintf", FORMAT_AT_1),
    format_at("vfwprintf", FORMAT_AT_1),
    format_at("vdprintf", FORMAT_AT_1),
    format_at("vsprintf", FORMAT_AT_1),
    format_at("vasprintf", FORMAT_AT_1),
    format_at("syslog", FORMAT_AT_1),
    format_at("vsyslog", FORMAT_AT_1),
    format_at("vsnprintf", FORMAT_AT_2),
    format_at("vswprintf", FORMAT_AT_2),
    format_at("_vsnprintf", FORMAT_AT_2),
    format_at("_vsnwprintf", FORMAT_AT_2),
];

/// The printf family as format-string sinks, shared by C and C++ (see
/// `labels::registry`).  Only the format argument is the payload: a tainted
/// value printed through a literal format, a constant array or a macro that
/// expands to a literal is not a format-string bug, and those formats carry
/// no taint.  A translation lookup of a literal (`printf(_("%s"), x)`) is
/// untainted the same way.  A format that is a literal, or an element of an
/// immutable table of literals whatever index picks it, leaves the call
/// without a format sink.
///
/// Layouts follow C11 7.21.6 and 7.29.2, Annex K, POSIX and the Microsoft
/// CRT reference.  Every narrow, wide (`w`), generic-text (`_t`),
/// bounds-checked (`_s`), locale (`_l`) and positional (`_p`) twin of a form
/// is listed; the locale of the `_l` forms comes after the format.  The
/// builders among them also write their output into a destination through
/// [`ARG_PROPAGATIONS`].  `sprintf` itself is left to its flat sink, which
/// already checks every argument.  The builders with a second layout that
/// drops the size are in [`SIZE_OVERLOADED_PRINTF`].
/// Gates are matched only on a library call (`printf`, `std::printf`), see
/// [`printf_format_arg`].  The `va_list` forms slot in here with the same
/// layouts.
pub(super) static PRINTF_FORMAT_GATES: &[SinkGate] = &[
    // printf(fmt, ...), _printf_l(fmt, locale, ...)
    format_at("printf", FORMAT_AT_0),
    format_at("wprintf", FORMAT_AT_0),
    format_at("_tprintf", FORMAT_AT_0),
    format_at("printf_s", FORMAT_AT_0),
    format_at("wprintf_s", FORMAT_AT_0),
    format_at("_tprintf_s", FORMAT_AT_0),
    format_at("_printf_l", FORMAT_AT_0),
    format_at("_wprintf_l", FORMAT_AT_0),
    format_at("_tprintf_l", FORMAT_AT_0),
    format_at("_printf_s_l", FORMAT_AT_0),
    format_at("_wprintf_s_l", FORMAT_AT_0),
    format_at("_tprintf_s_l", FORMAT_AT_0),
    format_at("_printf_p", FORMAT_AT_0),
    format_at("_wprintf_p", FORMAT_AT_0),
    format_at("_tprintf_p", FORMAT_AT_0),
    format_at("_printf_p_l", FORMAT_AT_0),
    format_at("_wprintf_p_l", FORMAT_AT_0),
    format_at("_tprintf_p_l", FORMAT_AT_0),
    // Console output: _cprintf(fmt, ...)
    format_at("_cprintf", FORMAT_AT_0),
    format_at("_cwprintf", FORMAT_AT_0),
    format_at("_tcprintf", FORMAT_AT_0),
    format_at("_cprintf_s", FORMAT_AT_0),
    format_at("_cwprintf_s", FORMAT_AT_0),
    format_at("_tcprintf_s", FORMAT_AT_0),
    format_at("_cprintf_l", FORMAT_AT_0),
    format_at("_cwprintf_l", FORMAT_AT_0),
    format_at("_tcprintf_l", FORMAT_AT_0),
    format_at("_cprintf_s_l", FORMAT_AT_0),
    format_at("_cwprintf_s_l", FORMAT_AT_0),
    format_at("_tcprintf_s_l", FORMAT_AT_0),
    format_at("_cprintf_p", FORMAT_AT_0),
    format_at("_cwprintf_p", FORMAT_AT_0),
    format_at("_tcprintf_p", FORMAT_AT_0),
    format_at("_cprintf_p_l", FORMAT_AT_0),
    format_at("_cwprintf_p_l", FORMAT_AT_0),
    format_at("_tcprintf_p_l", FORMAT_AT_0),
    // fprintf(stream, fmt, ...), _fprintf_l(stream, fmt, locale, ...)
    format_at("fprintf", FORMAT_AT_1),
    format_at("fwprintf", FORMAT_AT_1),
    format_at("_ftprintf", FORMAT_AT_1),
    format_at("fprintf_s", FORMAT_AT_1),
    format_at("fwprintf_s", FORMAT_AT_1),
    format_at("_ftprintf_s", FORMAT_AT_1),
    format_at("_fprintf_l", FORMAT_AT_1),
    format_at("_fwprintf_l", FORMAT_AT_1),
    format_at("_ftprintf_l", FORMAT_AT_1),
    format_at("_fprintf_s_l", FORMAT_AT_1),
    format_at("_fwprintf_s_l", FORMAT_AT_1),
    format_at("_ftprintf_s_l", FORMAT_AT_1),
    format_at("_fprintf_p", FORMAT_AT_1),
    format_at("_fwprintf_p", FORMAT_AT_1),
    format_at("_ftprintf_p", FORMAT_AT_1),
    format_at("_fprintf_p_l", FORMAT_AT_1),
    format_at("_fwprintf_p_l", FORMAT_AT_1),
    format_at("_ftprintf_p_l", FORMAT_AT_1),
    // dprintf(fd, fmt, ...) and asprintf(&str, fmt, ...)
    format_at("dprintf", FORMAT_AT_1),
    format_at("asprintf", FORMAT_AT_1),
    // `sprintf` layout without a size: _swprintf(dst, fmt, ...),
    // _sprintf_l(dst, fmt, locale, ...)
    format_at("_swprintf", FORMAT_AT_1),
    format_at("__swprintf_l", FORMAT_AT_1),
    format_at("_sprintf_l", FORMAT_AT_1),
    format_at("_stprintf", FORMAT_AT_1),
    format_at("_stprintf_l", FORMAT_AT_1),
    // snprintf(dst, n, fmt, ...), _snprintf_l(dst, count, fmt, locale, ...),
    // snprintf_s(dst, n, fmt, ...), _sprintf_p(dst, size, fmt, ...)
    format_at("snprintf", FORMAT_AT_2),
    format_at("swprintf", FORMAT_AT_2),
    format_at("_snprintf", FORMAT_AT_2),
    format_at("_snwprintf", FORMAT_AT_2),
    format_at("_sntprintf", FORMAT_AT_2),
    format_at("_snprintf_l", FORMAT_AT_2),
    format_at("_snwprintf_l", FORMAT_AT_2),
    format_at("_sntprintf_l", FORMAT_AT_2),
    format_at("_swprintf_l", FORMAT_AT_2),
    format_at("snprintf_s", FORMAT_AT_2),
    format_at("snwprintf_s", FORMAT_AT_2),
    format_at("_sprintf_p", FORMAT_AT_2),
    format_at("_swprintf_p", FORMAT_AT_2),
    format_at("_stprintf_p", FORMAT_AT_2),
    format_at("_sprintf_p_l", FORMAT_AT_2),
    format_at("_swprintf_p_l", FORMAT_AT_2),
    format_at("_stprintf_p_l", FORMAT_AT_2),
    // sprintf_s(dst, size, fmt, ...), _sprintf_s_l(dst, size, fmt, locale, ...)
    format_at("sprintf_s", FORMAT_AT_2),
    format_at("swprintf_s", FORMAT_AT_2),
    format_at("_stprintf_s", FORMAT_AT_2),
    format_at("_sprintf_s_l", FORMAT_AT_2),
    format_at("_swprintf_s_l", FORMAT_AT_2),
    format_at("_stprintf_s_l", FORMAT_AT_2),
    // _snprintf_s(dst, size, count, fmt, ...)
    format_at("_snprintf_s", FORMAT_AT_3),
    format_at("_snwprintf_s", FORMAT_AT_3),
    format_at("_sntprintf_s", FORMAT_AT_3),
    format_at("_snprintf_s_l", FORMAT_AT_3),
    format_at("_snwprintf_s_l", FORMAT_AT_3),
    format_at("_sntprintf_s_l", FORMAT_AT_3),
];

/// Builders in [`PRINTF_FORMAT_GATES`] with a second layout that drops the
/// size argument, so their format sits one position earlier: the Microsoft
/// C++ template overloads on an array destination, `sprintf_s(dst, fmt, ...)`
/// and `_snprintf_s(dst, count, fmt, ...)`, and the pre-standard Microsoft
/// `swprintf(dst, fmt, ...)`.
const SIZE_OVERLOADED_PRINTF: &[&str] = &[
    "swprintf",
    "sprintf_s",
    "swprintf_s",
    "_stprintf_s",
    "_sprintf_s_l",
    "_swprintf_s_l",
    "_stprintf_s_l",
    "_snprintf_s",
    "_snwprintf_s",
    "_sntprintf_s",
    "_snprintf_s_l",
    "_snwprintf_s_l",
    "_sntprintf_s_l",
];

pub(crate) fn va_format_gate(name: &str) -> Option<&'static SinkGate> {
    VA_FORMAT_GATES
        .iter()
        .find(|gate| name.eq_ignore_ascii_case(gate.callee_matcher))
}

pub(crate) fn va_format_position(gate: &SinkGate, arity: usize) -> Option<usize> {
    let format = gate.payload_args[0];
    match gate.callee_matcher {
        "syslog" => (arity > format).then_some(format),
        // The historical Microsoft form omits the size.
        "vswprintf" if arity == 3 => Some(1),
        _ => (arity == format + 2).then_some(format),
    }
}

/// Input roles of a va_list builder depend on the resolved call layout.
pub(crate) fn format_builder_at(
    prop: &'static super::ArgPropagation,
    format: Option<u8>,
) -> Option<&'static super::ArgPropagation> {
    match prop.callee {
        "vswprintf" if format == Some(1) => {
            static LEGACY: super::ArgPropagation = into_dst("vswprintf", &[1, 2]);
            Some(&LEGACY)
        }
        "vsprintf" | "vasprintf" | "vsnprintf" | "vswprintf" | "_vsnprintf" | "_vsnwprintf" => {
            format.map(|_| prop)
        }
        _ => Some(prop),
    }
}

/// The format argument of a call to `callee`, a function a gate in
/// [`PRINTF_FORMAT_GATES`] matched with format position `format`, for a
/// call with `arity` arguments where `string_literal_at(i)` tells whether
/// argument `i` is a string literal and `text_at(i)` whether it is text
/// rather than a number (a literal wrapped in `_T(..)`, a `char *`).
///
/// `None` when the callee is not the library function: a member
/// (`log.printf`) or a name in another namespace (`QString::asprintf`, whose
/// format is its first argument) only shares the name.  A string literal
/// before the format position is the format of a layout without the size
/// or count (the C++ overload `sprintf_s(dst, "%s", s)` or the
/// pre-standard Microsoft `swprintf(dst, L"%s", s)`), so the argument at the
/// usual format position is a value there.  A size-overloaded builder
/// called with nothing at the format position, or with text where the size
/// would be (`_stprintf_s(dst, _T("%s"), s)`, `sprintf_s(dst, fmt, s)`), is
/// that layout too.
pub(crate) fn printf_format_arg(
    callee: &str,
    format: usize,
    arity: usize,
    string_literal_at: impl Fn(usize) -> bool,
    text_at: impl Fn(usize) -> bool,
) -> Option<usize> {
    let name = callee.strip_prefix("::").unwrap_or(callee);
    let name = name.strip_prefix("std::").unwrap_or(name);
    if name.contains(['.', ':']) {
        return None;
    }
    if let Some(gate) = va_format_gate(name) {
        return va_format_position(gate, arity);
    }
    if let Some(earlier) = (0..format).find(|&pos| string_literal_at(pos)) {
        return Some(earlier);
    }
    if let Some(size) = format.checked_sub(1)
        && SIZE_OVERLOADED_PRINTF
            .iter()
            .any(|form| form.eq_ignore_ascii_case(name))
        && (arity == format || text_at(size))
    {
        return Some(size);
    }
    Some(format)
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
        // `wcstombs_s(&len, dst, dstmax, src, n)` or the C++ overload
        // `wcstombs_s(&len, dst, src, n)`; the return-length pointer is not
        // the destination.
        let conv = arg_propagation("c", "wcstombs_s").expect("wcstombs_s");
        assert_eq!((conv.from_args, conv.to_args), (&[2, 3][..], &[1][..]));
        // Microsoft upper-case spellings resolve the same way.
        assert!(arg_propagation("c", "WCSCPY").is_some());
        // The locale and generic-text forms of the bounded builders.
        for callee in ["_strncpy_l", "_wcsncat_l", "_tcsncpy_l", "_stprintf_l"] {
            assert_eq!(
                arg_propagation("c", callee).map(|p| p.to_args),
                Some(&[0][..])
            );
        }
    }

    #[test]
    fn bounded_scanf_size_arguments_are_not_buffers() {
        use crate::labels::output_param_size_args;
        let lits = |format_at: usize, format: &str| {
            let mut v: Vec<Option<String>> = vec![None; format_at];
            v.push(Some(format.to_string()));
            v
        };
        let sizes = |lang: &str, callee: &str, literals: &[Option<String>]| {
            output_param_size_args(lang, callee, literals).to_vec()
        };
        // scanf_s(fmt, name, n, &num, &ch, 1)
        assert_eq!(sizes("c", "scanf_s", &lits(0, "%31s %d %c")), vec![2, 5]);
        // fwscanf_s(stream, fmt, word, n, [&skipped,] set, n)
        assert_eq!(
            sizes("c", "fwscanf_s", &lits(1, "%ls %*d %[^,]")),
            vec![3, 5]
        );
        // _snwscanf_s_l(src, len, fmt, locale, &big, wide, n)
        assert_eq!(sizes("c", "_snwscanf_s_l", &lits(2, "%I64d %S")), vec![6]);
        // A `]` first in the set belongs to it, and `%%` converts nothing.
        assert_eq!(
            sizes("cpp", "std::sscanf_s", &lits(1, "100%% %[]a]%s")),
            vec![3, 5]
        );
        // `wscanf_s(L"%63[^\n]", w, cap)`: the literal text keeps the escape.
        assert_eq!(sizes("c", "wscanf_s", &lits(0, "%63[^\\n]")), vec![2]);
        // No literal format, an unknown conversion, a reader without sizes,
        // a line reader or another language: nothing is held back.
        assert!(sizes("c", "scanf_s", &[None]).is_empty());
        assert!(sizes("c", "scanf_s", &lits(0, "%s %y")).is_empty());
        assert!(sizes("c", "scanf", &lits(0, "%s")).is_empty());
        assert!(sizes("c", "gets_s", &lits(0, "%s")).is_empty());
        assert!(sizes("python", "scanf_s", &lits(0, "%s")).is_empty());
    }

    #[test]
    fn bounded_builder_sizes_follow_the_call_layout() {
        use crate::labels::arg_propagation_size_args;
        let sizes = |callee: &str, literals: &[Option<String>]| {
            let prop = arg_propagation("c", callee).expect(callee);
            arg_propagation_size_args(prop, literals.len(), literals).to_vec()
        };
        let lit = |s: &str| Some(s.to_string());
        // strcpy_s(dst, n, "ls") and the C++ overload strcpy_s(dst, src).
        assert_eq!(sizes("strcpy_s", &[None, None, lit("ls")]), vec![1]);
        assert!(sizes("wcscat_s", &[None, None]).is_empty());
        assert_eq!(sizes("_mbscpy_s_l", &[None, None, None, None]), vec![1]);
        // strncpy_s(dst, size, src, count) and strncpy_s(dst, src, count).
        assert_eq!(sizes("strncpy_s", &[None, None, None, None]), vec![1]);
        assert_eq!(sizes("wcsncat_s", &[None, None, None]), vec![2]);
        // wcstombs_s(&n, dst, size, src, count) and the overload without size.
        assert_eq!(
            sizes("wcstombs_s", &[None, None, None, None, None]),
            vec![2]
        );
        assert_eq!(sizes("mbstowcs_s", &[None, None, None, None]), vec![3]);
        // sprintf_s(dst, size, "%s", s) against sprintf_s(dst, "%s", s), and
        // the same for _snprintf_s with its count.
        assert_eq!(sizes("sprintf_s", &[None, None, lit("%s"), None]), vec![1]);
        assert!(sizes("swprintf_s", &[None, lit("%s"), None]).is_empty());
        assert_eq!(
            sizes("_snprintf_s", &[None, None, None, lit("%s"), None]),
            vec![2]
        );
        assert!(sizes("_snwprintf_s", &[None, None, lit("%s"), None]).is_empty());
        // A format that is not a literal leaves the layout open.
        assert!(sizes("sprintf_s", &[None, None, None, None]).is_empty());
        // Builders without a size slot among their inputs.
        assert!(sizes("strcpy", &[None, None]).is_empty());
        assert!(sizes("snprintf", &[None, None, lit("%s"), None]).is_empty());
    }

    /// The format positions of a printf-family gate, in `lang`.
    fn format_positions(lang: &str, callee: &str) -> Vec<Vec<usize>> {
        crate::labels::classify_gated_sink(lang, callee, |_| None, |_| None, |_| true)
            .iter()
            .filter(|g| g.label == crate::labels::DataLabel::Sink(crate::labels::Cap::FMT_STRING))
            .map(|g| g.payload_args.to_vec())
            .collect()
    }

    #[test]
    fn printf_family_formats_are_sinks_at_the_format_position() {
        for (callee, format) in [
            ("vprintf", 0),
            ("vwprintf", 0),
            ("vfprintf", 1),
            ("vfwprintf", 1),
            ("vdprintf", 1),
            ("vsprintf", 1),
            ("vasprintf", 1),
            ("syslog", 1),
            ("vsyslog", 1),
            ("vsnprintf", 2),
            ("vswprintf", 2),
            ("_vsnprintf", 2),
            ("_vsnwprintf", 2),
            ("printf", 0),
            ("wprintf", 0),
            ("_wprintf_l", 0),
            ("_cwprintf_s", 0),
            ("fprintf", 1),
            ("fwprintf", 1),
            ("_ftprintf_s_l", 1),
            ("dprintf", 1),
            ("asprintf", 1),
            ("_swprintf", 1),
            ("snprintf", 2),
            ("swprintf", 2),
            ("_snprintf", 2),
            ("_snwprintf", 2),
            ("_snwprintf_l", 2),
            ("snprintf_s", 2),
            ("_swprintf_p", 2),
            ("sprintf_s", 2),
            ("_snprintf_s", 3),
            ("_sntprintf_s_l", 3),
        ] {
            for lang in ["c", "cpp"] {
                assert_eq!(
                    format_positions(lang, callee),
                    vec![vec![format]],
                    "{lang} {callee}"
                );
            }
        }
        // Matched like the other C rules: qualified and upper-case spellings.
        assert_eq!(format_positions("cpp", "std::snprintf"), vec![vec![2]]);
        assert_eq!(format_positions("c", "SNPRINTF"), vec![vec![2]]);
        // Look-alike names are other functions; `sprintf` keeps its flat sink.
        for callee in ["my_vsnprintf", "my_printf", "printf_wrapper", "sprintf"] {
            assert!(format_positions("c", callee).is_empty(), "{callee}");
        }
    }

    #[test]
    fn printf_family_builders_also_write_the_destination() {
        // A builder is a format sink at its format and writes the format and
        // the values into its destination.
        for gate in super::PRINTF_FORMAT_GATES
            .iter()
            .chain(super::VA_FORMAT_GATES)
        {
            let format = gate.payload_args[0];
            if let Some(prop) = arg_propagation("c", gate.callee_matcher) {
                assert_eq!(prop.to_args, &[0], "{}", gate.callee_matcher);
                assert!(
                    prop.from_args.contains(&format) && prop.from_args.contains(&(format + 1)),
                    "{} reads its format and values",
                    gate.callee_matcher
                );
            }
        }
        for builder in [
            "snprintf",
            "swprintf",
            "_snwprintf",
            "sprintf_s",
            "_snprintf_s",
            "_swprintf",
            "_sprintf_p",
            "_stprintf_p_l",
        ] {
            assert!(arg_propagation("c", builder).is_some(), "{builder}");
        }
    }

    #[test]
    fn printf_format_follows_the_call_layout() {
        use super::printf_format_arg;
        let at = |at: &'static [usize]| move |pos: usize| at.contains(&pos);
        let layout = |callee: &str,
                      format: usize,
                      arity: usize,
                      literals: &'static [usize],
                      text: &'static [usize]| {
            printf_format_arg(callee, format, arity, at(literals), at(text))
        };
        // The standard layouts keep their format position.
        assert_eq!(layout("snprintf", 2, 3, &[], &[]), Some(2));
        assert_eq!(layout("std::snprintf", 2, 4, &[2], &[2]), Some(2));
        assert_eq!(layout("::fprintf", 1, 2, &[], &[0]), Some(1));
        // sprintf_s(dst, "%s", s) and _snprintf_s(dst, count, "%s", s): the
        // literal is the format, the value is not.
        assert_eq!(layout("sprintf_s", 2, 3, &[1], &[1]), Some(1));
        assert_eq!(layout("_snprintf_s", 3, 4, &[2], &[2]), Some(2));
        // The pre-standard Microsoft swprintf(dst, L"%s", s).
        assert_eq!(layout("swprintf", 2, 3, &[1], &[1]), Some(1));
        // sprintf_s(dst, fmt) and _snwprintf_s(dst, count, fmt): the C++
        // overloads with the format last.
        assert_eq!(layout("sprintf_s", 2, 2, &[], &[]), Some(1));
        assert_eq!(layout("_snwprintf_s", 3, 3, &[], &[]), Some(2));
        // _stprintf_s(dst, _T("%s"), s) and sprintf_s(dst, fmt, s) with a
        // `char *fmt`: text where the size would be is the format.
        assert_eq!(layout("_stprintf_s", 2, 3, &[], &[1]), Some(1));
        assert_eq!(layout("_sntprintf_s", 3, 4, &[], &[2]), Some(2));
        assert_eq!(layout("vswprintf", 2, 3, &[], &[]), Some(1));
        assert_eq!(layout("vswprintf", 2, 4, &[], &[]), Some(2));
        // Without a literal or text the C layout holds: sprintf_s(dst, size,
        // fmt), _snprintf_s(dst, size, _TRUNCATE, fmt).
        assert_eq!(layout("sprintf_s", 2, 3, &[], &[]), Some(2));
        assert_eq!(layout("_snprintf_s", 3, 4, &[], &[]), Some(3));
        // Text before the format of a form with one layout changes nothing:
        // the stream of fprintf is a pointer.
        assert_eq!(layout("fprintf", 1, 2, &[], &[0]), Some(1));
        assert_eq!(layout("snprintf", 2, 3, &[], &[0, 1]), Some(2));
        // A member or a function of another namespace only shares the name.
        assert_eq!(layout("log.printf", 0, 1, &[], &[]), None);
        assert_eq!(layout("QString::asprintf", 1, 2, &[], &[]), None);
    }
}
