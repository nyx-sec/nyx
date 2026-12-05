//! Source provenance, sensitivity, and presentation severity.

use super::Cap;
#[cfg(not(feature = "dynamic"))]
use super::is_status_return_output_source;
use serde::{Deserialize, Serialize};

/// Source caps for a label matched by name alone, where the variable an
/// environment read takes cannot be seen.  The environment rules label
/// reads [`Cap::OPERATOR_CONFIG`]; that holds only once the CFG builder has
/// checked the name (`cfg::env_reads`), so without it the read keeps the
/// attacker caps.  Under the attacker policy every read keeps its caps.
#[inline]
pub fn unproven_source_caps(caps: Cap) -> Cap {
    if caps.contains(Cap::OPERATOR_CONFIG)
        && caps != Cap::all()
        && crate::utils::analysis_options::env_reads_are_operator_input()
    {
        Cap::all()
    } else {
        caps
    }
}

/// True when the environment variable `name` holds input a remote party
/// chose, so a read of it stays an attacker source rather than operator
/// config.  These are variables a server or CI runner fills from what it
/// received before it starts the program:
///
/// * CGI request meta-variables (RFC 3875 section 4.1) and the request
///   variables common servers add (`REQUEST_URI`, `SCRIPT_URL`,
///   `DOCUMENT_URI`, Apache's `REDIRECT_` copies, the `HTTP_` request
///   headers and the `SSL_CLIENT_` certificate fields).
/// * `SSH_ORIGINAL_COMMAND` (the command an OpenSSH client asked a forced
///   command to run), git push options, and the ucspi-tcp remote names.
/// * Change-request metadata CI runners copy from a pull request or commit:
///   branch names, titles and messages.
///
/// Names compare ASCII case-insensitively (the Windows environment ignores
/// case).
pub fn env_var_holds_remote_input(name: &str) -> bool {
    const EXACT: &[&str] = &[
        // RFC 3875 request meta-variables.
        "QUERY_STRING",
        "PATH_INFO",
        "PATH_TRANSLATED",
        "REQUEST_METHOD",
        "CONTENT_TYPE",
        "CONTENT_LENGTH",
        "REMOTE_USER",
        "REMOTE_IDENT",
        "REMOTE_HOST",
        "AUTH_TYPE",
        "SERVER_NAME",
        // Request variables servers add.
        "REQUEST_URI",
        "SCRIPT_URL",
        "SCRIPT_URI",
        "DOCUMENT_URI",
        // OpenSSH forced commands, ucspi-tcp.
        "SSH_ORIGINAL_COMMAND",
        "TCPREMOTEHOST",
        "TCPREMOTEINFO",
        // Change-request metadata set by CI runners.
        "GITHUB_HEAD_REF",
        "CI_MERGE_REQUEST_TITLE",
        "CI_MERGE_REQUEST_DESCRIPTION",
        "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
        "CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
        "CI_COMMIT_MESSAGE",
        "CI_COMMIT_TITLE",
        "CI_COMMIT_DESCRIPTION",
        "CI_COMMIT_TAG_MESSAGE",
        "CI_COMMIT_BRANCH",
        "CI_COMMIT_REF_NAME",
        "CHANGE_TITLE",
        "CHANGE_BRANCH",
        "SYSTEM_PULLREQUEST_SOURCEBRANCH",
        "BUILD_SOURCEVERSIONMESSAGE",
        "CIRCLE_BRANCH",
        "TRAVIS_PULL_REQUEST_BRANCH",
        "TRAVIS_COMMIT_MESSAGE",
        "BITBUCKET_BRANCH",
        "BUILDKITE_BRANCH",
        "BUILDKITE_MESSAGE",
    ];
    const PREFIXES: &[&str] = &["HTTP_", "REDIRECT_", "SSL_CLIENT_", "GIT_PUSH_OPTION_"];
    EXACT.iter().any(|e| e.eq_ignore_ascii_case(name))
        || PREFIXES.iter().any(|p| {
            name.len() > p.len()
                && name.is_char_boundary(p.len())
                && name[..p.len()].eq_ignore_ascii_case(p)
        })
}

/// The kind of taint source, used to refine finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Direct user input (request params, argv, stdin, form data)
    UserInput,
    /// HTTP cookie value (carries session / auth material)
    Cookie,
    /// HTTP request header (may carry auth tokens, user-agent fingerprints)
    Header,
    /// Environment variables and configuration
    EnvironmentConfig,
    /// File system reads
    FileSystem,
    /// Database query results
    Database,
    /// Caught exception, may carry user-controlled data
    CaughtException,
    /// Body of a response an HTTP client fetched (`fetch`, axios, ky).
    /// Whoever wrote the data the server returns chose it, so it is a
    /// source for HTML output only (see [`Cap::REMOTE_CONTENT`]).
    RemoteContent,
    /// Could not determine, treat conservatively
    Unknown,
}

/// Sensitivity classification of a taint source.  Drives detector classes
/// like `DATA_EXFIL` that only fire when the source carries information
/// the operator did not intend to leak.  Plain user input echoed back into
/// an outbound request is not data exfiltration, the user already controls
/// it, surfacing it as a leak is noise.
///
/// The threshold for `DATA_EXFIL` is `>= Sensitive`, plain user input is
/// suppressed.  Projects that legitimately classify a request body as
/// sensitive (e.g. an API gateway forwarding pre-authenticated user tokens
/// out of a request body) can override via custom rules in `nyx.conf`,
/// either by re-classifying the source or by adding a Sanitizer rule for
/// `Cap::DATA_EXFIL` on the legitimate forwarding path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Sensitivity {
    /// Attacker-controlled but not secret in itself, request bodies, query
    /// strings, form fields, argv.  Echoing this to an outbound request is
    /// not data exfiltration.
    Plain,
    /// Carries operator state the user should not see leak out, cookies,
    /// auth headers, env, file system reads, database rows.
    Sensitive,
    /// Reserved for future explicit secret classifications (API keys,
    /// credential stores, key material).  No source currently produces
    /// this, but the threshold check in `effective_sink_caps` already
    /// handles it monotonically.
    Secret,
}

impl Cap {
    /// Capabilities of a value the operator controls: an environment
    /// variable read by a literal name that no server or CI runner fills
    /// from remote input.  Whoever runs the program sets it, so it cannot
    /// inject into a path, query, command, URL or template.  It can still
    /// hold a secret, so sending it out of the process stays live.  The
    /// `ENV_VAR` bit, which no sink checks, marks the label as an
    /// environment read so a user rule's plain `DATA_EXFIL` source is not
    /// mistaken for one.
    pub const OPERATOR_CONFIG: Cap = Cap::DATA_EXFIL.union(Cap::ENV_VAR);

    /// Capabilities a caught exception value can carry.
    ///
    /// An exception's message and stack text can embed attacker input, so
    /// output, log, header, template and command-style reflection stay live.
    /// Sinks that need an attacker-chosen key, URL, path, query or code
    /// (prototype pollution, open redirect, SSRF, file paths, SQL, code
    /// execution, deserialisation, XXE) have no attacker model for an
    /// exception object, and are masked out.
    pub const CAUGHT_EXCEPTION: Cap = Cap::all()
        .difference(Cap::PROTOTYPE_POLLUTION)
        .difference(Cap::NOSQL_QUERY)
        .difference(Cap::OPEN_REDIRECT)
        .difference(Cap::SSRF)
        .difference(Cap::FILE_IO)
        .difference(Cap::SQL_QUERY)
        .difference(Cap::CODE_EXEC)
        .difference(Cap::DESERIALIZE)
        .difference(Cap::XXE);

    /// Capabilities of a response body an HTTP client fetched.  The page
    /// renders markup whoever wrote the served data chose, so the body is
    /// a source for HTML output.  The program picked the request itself, so
    /// the same value used as a URL, query, path or command is not
    /// attacker input. The origin tag distinguishes the label from ordinary
    /// HTML-only sources, including runtime labels.
    pub const REMOTE_CONTENT: Cap = Cap::HTML_ESCAPE.union(Cap::RESPONSE_ORIGIN);
}

impl SourceKind {
    /// Return the sensitivity tier this source kind belongs to.  Drives the
    /// `Cap::DATA_EXFIL` cap-suppression decision in `ast.rs`.
    pub fn sensitivity(self) -> Sensitivity {
        match self {
            // Plain user-controlled input, the user already has the data,
            // surfacing it back to them via an outbound request is not a
            // disclosure.  A fetched response body is served to the page
            // that asked for it, no secret either.
            SourceKind::UserInput | SourceKind::RemoteContent => Sensitivity::Plain,
            // Operator-bound state, leaking these via an outbound request
            // is a real cross-boundary disclosure.
            SourceKind::Cookie
            | SourceKind::Header
            | SourceKind::EnvironmentConfig
            | SourceKind::FileSystem
            | SourceKind::Database => Sensitivity::Sensitive,
            // Caught exceptions can carry stack traces, db errors, internal
            // paths, treat them as sensitive by default.
            SourceKind::CaughtException => Sensitivity::Sensitive,
            // Conservative default for unclassified sources, surface
            // findings rather than silently drop them.
            SourceKind::Unknown => Sensitivity::Sensitive,
        }
    }
}

/// Infer the source kind from capabilities and callee name.
pub fn infer_source_kind(caps: Cap, callee: &str) -> SourceKind {
    let cl = callee.to_ascii_lowercase();

    // The response label carries its own origin tag. The check
    // comes first because client and helper names (`axios.request`,
    // `getQueryResults`) would otherwise read as request input.
    if caps == Cap::REMOTE_CONTENT {
        return SourceKind::RemoteContent;
    }

    // Cookie / Header are checked *before* the generic user-input bucket
    // because they imply higher sensitivity (auth material, session ids).
    // The generic UserInput substrings (`request`, `header`, `cookie`)
    // would otherwise swallow these.
    //
    // Session stores carry auth material (CSRF tokens, signed user ids) of
    // the same sensitivity tier as raw cookies, so route them through the
    // `Cookie` arm.  The substring is checked AFTER excluding the
    // capitalised `Session` constructor (covered by the `request` /
    // `requests` checks below not firing for `Session` builders).
    if cl.contains("cookie") || cl.contains("session") {
        return SourceKind::Cookie;
    }
    #[cfg(not(feature = "dynamic"))]
    // libarchive entry headers are the contents of the archive the program
    // was handed, not an HTTP header.
    if is_status_return_output_source(callee) {
        return SourceKind::UserInput;
    }

    // Go `*http.Request` header accessors (`r.Referer()`, `r.UserAgent()`)
    // read a header without naming it.
    if cl.contains("header") || cl.contains("referer") || cl.contains("useragent") {
        return SourceKind::Header;
    }

    // Rust request accessors whose names carry none of the substrings below
    // (actix `req.match_info()`, poem `req.original_uri()`, tonic
    // `request.into_inner()`).  Only a method call on a receiver counts, so
    // a bare variable of the same name is left alone.
    if let Some((receiver, method)) = cl.rsplit_once('.')
        && !receiver.is_empty()
        && matches!(
            method,
            "uri"
                | "original_uri"
                | "full_url"
                | "match_info"
                | "connection_info"
                | "segments"
                | "raw_http_path"
                | "take_payload"
                | "into_inner"
                | "get_ref"
                | "into_parts"
                | "first_file"
                | "all_files"
        )
    {
        return SourceKind::UserInput;
    }

    // User input patterns
    if cl.contains("argv")
        // Go request binders (`c.ShouldBindJSON(&in)`) and path wildcards
        // (`r.PathValue("id")`).
        || cl.contains("bind")
        || cl.contains("pathvalue")
        // Servlet `req.getReader()` reads the body.  Without this the "read"
        // substring below files it under FileSystem.
        || cl.ends_with("getreader")
        || cl.contains("stdin")
        || cl.contains("fgets")
        || cl.contains("scanf")
        || cl.contains("gets")
        // Wide and generic-text line readers (`fgetws`, `_getws`, `_fgetts`).
        || cl.contains("getws")
        || cl.contains("getts")
        || cl.contains("recv")
        || cl.contains("request")
        || cl.contains("form")
        || cl.contains("query")
        || cl.contains("params")
        || cl.contains("param")
        || cl.contains("input")
        || cl.contains("body")
        || cl.contains("location")
        || cl.contains("document.url")
        || cl.contains("document.referrer")
        // PHP superglobals: the AST text preserves the `$` (member-text
        // extraction reads the `variable_name` node verbatim) so we match
        // both `$_POST` and the `_POST` form some collectors emit.
        // `$_REQUEST` already matches via the `request` substring above;
        // `$_COOKIE` / `$_SESSION` route through the Cookie tier earlier in
        // the function.  `$_SERVER` is operator-state-bearing (auth headers
        // etc.) so it stays Sensitive by falling through to the Unknown
        // bucket.
        || cl == "$_get"
        || cl == "$_post"
        || cl == "$_files"
        || cl == "_get"
        || cl == "_post"
        || cl == "_files"
    {
        return SourceKind::UserInput;
    }

    // Environment / config patterns
    if cl.contains("env")
        || cl.contains("getenv")
        || cl.contains("environ")
        || cl.contains("config")
    {
        return SourceKind::EnvironmentConfig;
    }

    // File system patterns
    if cl.contains("read") || cl.contains("fopen") || cl.contains("open") {
        // Distinguish from db reads, file reads typically have FILE_IO cap
        if caps.contains(Cap::FILE_IO) {
            return SourceKind::FileSystem;
        }
    }

    // Database patterns
    if cl.contains("fetchone")
        || cl.contains("fetchall")
        || cl.contains("fetch_row")
        || cl.contains("query")
        || cl.contains("execute")
    {
        // Queries that read back from db
        return SourceKind::Database;
    }

    SourceKind::Unknown
}

/// Map a source kind to its appropriate severity level.
pub fn severity_for_source_kind(kind: SourceKind) -> crate::patterns::Severity {
    match kind {
        SourceKind::UserInput => crate::patterns::Severity::High,
        SourceKind::Cookie => crate::patterns::Severity::High,
        SourceKind::Header => crate::patterns::Severity::High,
        SourceKind::EnvironmentConfig => crate::patterns::Severity::High,
        SourceKind::FileSystem => crate::patterns::Severity::Medium,
        SourceKind::Database => crate::patterns::Severity::Medium,
        SourceKind::CaughtException => crate::patterns::Severity::Medium,
        SourceKind::RemoteContent => crate::patterns::Severity::Medium,
        SourceKind::Unknown => crate::patterns::Severity::High,
    }
}
