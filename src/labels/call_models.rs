//! Callable shapes and argument roles shared by CFG and taint analysis.

use super::{c, cpp, go, rust};

/// Configuration for extracting parameter names from function AST nodes.
pub struct ParamConfig {
    /// Field name on the function node that holds the parameter list
    /// (e.g. "parameters", "formal_parameters").
    pub params_field: &'static str,
    /// Tree-sitter node kinds that represent individual parameters.
    pub param_node_kinds: &'static [&'static str],
    /// Node kinds representing self/this parameters (e.g. "self_parameter" in Rust).
    pub self_param_kinds: &'static [&'static str],
    /// Field names tried in order to extract the identifier from a parameter node.
    pub ident_fields: &'static [&'static str],
}

pub(super) static DEFAULT_PARAM_CONFIG: ParamConfig = ParamConfig {
    params_field: "parameters",
    param_node_kinds: &["parameter", "identifier"],
    self_param_kinds: &[],
    ident_fields: &["name", "pattern"],
};

/// Describes taint propagation from input arguments to output arguments
/// for known C/C++ functions (e.g., inet_pton copies network address from arg 1 to arg 2).
pub struct ArgPropagation {
    pub callee: &'static str,
    pub from_args: &'static [usize],
    pub to_args: &'static [usize],
}

/// Look up output-parameter positions for Source-labeled functions (C/C++
/// input buffers, Go request binders).  Returns argument indices that
/// receive the source taint.
pub fn output_param_source_positions(lang: &str, callee: &str) -> Option<&'static [usize]> {
    let registry: &[(&str, &[usize])] = match lang {
        "c" => c::OUTPUT_PARAM_SOURCES,
        "cpp" => cpp::OUTPUT_PARAM_SOURCES,
        "go" => go::OUTPUT_PARAM_SOURCES,
        "rust" | "rs" => rust::OUTPUT_PARAM_SOURCES,
        _ => return None,
    };
    #[cfg(not(feature = "dynamic"))]
    // A short-circuit operand node is named by its whole text.  Only the
    // status-return sources, whose input arrives through the output argument
    // alone, are looked up by the operand's call name: the other C readers
    // (`fgets`, `sscanf`, `read`) also return the input or a count, and their
    // operand form keeps its previous return-value-only treatment.
    let callee = if matches!(lang, "c" | "cpp") && is_status_return_output_source(callee) {
        c_condition_operand_callee(callee)
    } else {
        callee
    };

    let callee = if matches!(lang, "rust" | "rs") {
        rust_unwrapped_read_callee(callee)
    } else {
        callee
    };

    let normalized = callee
        .rsplit("::")
        .next()
        .unwrap_or(callee)
        .rsplit('.')
        .next()
        .unwrap_or(callee);
    // C and C++ share the stdio reader layouts (`fgets`, `fgetws`, `scanf_s`).
    let stdio: &[(&str, &[usize])] = match lang {
        "c" | "cpp" => c::STDIO_INPUT_OUTPUT_PARAMS,
        _ => &[],
    };
    registry
        .iter()
        .chain(stdio)
        .find(|(name, _)| name.eq_ignore_ascii_case(normalized))
        .map(|(_, positions)| *positions)
}

/// A Rust read whose `io::Result` is unwrapped in the same expression,
/// `file.read_to_end(&mut buf).unwrap()`, is one call node named by the
/// whole chain.  The read is the call before the `.unwrap` or `.expect`:
/// return its callee (`file.read_to_end`) so the output-argument lookup
/// sees it.  Any other callee is returned unchanged.
fn rust_unwrapped_read_callee(callee: &str) -> &str {
    let Some(inner) = callee
        .strip_suffix(".unwrap")
        .or_else(|| callee.strip_suffix(".expect"))
    else {
        return callee;
    };
    let Some(args) = inner.strip_suffix(')') else {
        return callee;
    };
    let mut depth = 0usize;
    for (i, c) in args.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' if depth == 0 => return &inner[..i],
            '(' => depth -= 1,
            _ => {}
        }
    }
    callee
}

/// Positions among [`output_param_source_positions`] that hold a by-value
/// buffer size rather than a buffer, for a C or C++ call whose argument
/// string literals are `literals`: the `n` of `scanf_s("%s", buf, n)`.
/// Empty for every other call.
pub fn output_param_size_args(
    lang: &str,
    callee: &str,
    literals: &[Option<String>],
) -> smallvec::SmallVec<[usize; 4]> {
    if !matches!(lang, "c" | "cpp") {
        return smallvec::SmallVec::new();
    }
    let normalized = callee.rsplit("::").next().unwrap_or(callee);
    c::bounded_scanf_size_args(normalized, literals)
}

/// Input positions of `prop` that hold a buffer size or a character count in
/// a call with `arity` arguments whose string literals are `literals`: the
/// `size` of `strcpy_s(dst, size, src)`.  A size carries no text into the
/// destination.  Empty when the layout of the call is unclear.
pub fn arg_propagation_size_args(
    prop: &ArgPropagation,
    arity: usize,
    literals: &[Option<String>],
) -> smallvec::SmallVec<[usize; 4]> {
    c::bounded_builder_size_args(prop.callee, arity, literals)
}

#[cfg(not(feature = "dynamic"))]
/// True when an output-parameter source returns only a status code, so its
/// return value stays clean (`archive_read_next_header(a, &entry)`).
pub fn output_param_source_returns_status(lang: &str, callee: &str) -> bool {
    matches!(lang, "c" | "cpp") && is_status_return_output_source(callee)
}

#[cfg(not(feature = "dynamic"))]
/// Callee-only form of [`output_param_source_returns_status`], for code that
/// holds a CFG node of a C or C++ body but not its language.
pub fn is_status_return_output_source(callee: &str) -> bool {
    let callee = c_condition_operand_callee(callee);
    let normalized = callee.rsplit("::").next().unwrap_or(callee);
    c::STATUS_RETURN_OUTPUT_SOURCES.contains(&normalized)
}

#[cfg(not(feature = "dynamic"))]
/// The callee a C / C++ short-circuit condition operand names.  The CFG
/// lowers each operand of `a && f(x, &y) == OK` as a node of its own whose
/// callee is the operand text (`f(x, &y) == OK`), classified, like any call
/// text, by the name before the first `(`.  This returns that name (`f`), so
/// the per-callee tables see the same call they would in statement position.
/// A plain callee comes back unchanged.
fn c_condition_operand_callee(callee: &str) -> &str {
    let Some(open) = callee.find('(') else {
        return callee;
    };
    let head = callee[..open].trim_end();
    let start = head
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .map_or(0, |i| i + 1);
    &head[start..]
}

/// Look up arg-to-arg propagation rules for known C/C++ functions.
pub fn arg_propagation(lang: &str, callee: &str) -> Option<&'static ArgPropagation> {
    // C++ calls the C string and buffer builders by the same names
    // (`snprintf`, `strncat`, `std::memcpy`), so it shares C's table.
    let registry: &[ArgPropagation] = match lang {
        "c" | "cpp" => c::ARG_PROPAGATIONS,
        _ => return None,
    };

    let normalized = callee
        .rsplit("::")
        .next()
        .unwrap_or(callee)
        .rsplit('.')
        .next()
        .unwrap_or(callee);
    let find = |name: &str| {
        registry
            .iter()
            .find(|p| p.callee.eq_ignore_ascii_case(name))
    };
    find(normalized).or_else(|| {
        // Arity-suffixed wrapper macros (`SNPRINTF2(dst, n, fmt, a, b)`) keep
        // the argument layout of the function they wrap.  Tree-sitter does no
        // preprocessing, so the macro name is all that is visible; only
        // all-caps names qualify, which keeps `memcpy2` style functions out.
        let base = normalized.trim_end_matches(|c: char| c.is_ascii_digit());
        let all_caps = !base.is_empty()
            && base != normalized
            && base.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
        if all_caps { find(base) } else { None }
    })
}

/// Lowercase names whose use as a JS/TS function parameter strongly suggests
/// the binding carries attacker-controlled input (handler dispatch functions,
/// controller methods, command wrappers).  When the taint engine enters a
/// function with no known caller whose formal parameter matches one of these
/// names, it auto-seeds the parameter as a `UserInput` source so sinks
/// downstream of the parameter still fire.
const JS_TS_HANDLER_PARAM_NAMES: &[&str] = &["userinput", "userid", "payload", "cmd", "input"];

/// Check whether a JS/TS formal parameter name strongly implies user input.
///
/// Matches the curated exact-name list (case-insensitive) *and* any identifier
/// that begins with a `user` prefix followed by an uppercase letter (camelCase)
/// or underscore (snake_case).  The prefix rule captures common handler
/// parameter names such as `userCmd`, `userPath`, `userData`, and `user_input`
/// without broadening into generic words that just contain "user".
pub fn is_js_ts_handler_param_name(name: &str) -> bool {
    if name.is_empty() || !name.is_ascii() {
        return false;
    }
    if JS_TS_HANDLER_PARAM_NAMES
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(name))
    {
        return true;
    }
    // camelCase / snake_case `user*` prefix: requires at least one
    // distinguishing character after the prefix so `user` alone does not match.
    let bytes = name.as_bytes();
    bytes.len() >= 5
        && bytes[..4].eq_ignore_ascii_case(b"user")
        && (bytes[4].is_ascii_uppercase() || bytes[4] == b'_')
}

/// Bare bindings denoting an Express/Koa request sub-object when the handler
/// param is destructured (`({ query }, res) => …`). Kept out of
/// [`is_js_ts_handler_param_name`] so a plain param named `query`/`body` is
/// never seeded; the SSA seeder additionally requires a sibling response param.
const JS_TS_REQUEST_FIELD_NAMES: &[&str] =
    &["query", "body", "params", "headers", "cookies", "cookie"];

/// True when `name` is a bare destructured request-field binding. Only
/// meaningful behind the destructured-handler-param gate in the SSA seeder.
pub fn is_express_request_field_name(name: &str) -> bool {
    JS_TS_REQUEST_FIELD_NAMES
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(name))
}

/// True for the conventional Express/Koa/Fastify response-object parameter
/// (`res`/`response`/`reply`) — the structural signal that a function is a
/// route handler, so a sibling destructured `{ query }` is a real source.
pub fn is_handler_response_param_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "res" | "response" | "reply"
    )
}

/// Promise-callback methods (`p.then(cb)`, `p.catch(cb)`, `p.finally(cb)`).
///
/// These are not sinks. The taint engine consumes this predicate to recognise
/// the receiver as a Promise whose resolved value will be fed to the callback's
/// first parameter.  See phase 03 of `plan.md` for the recall-gap rationale.
///
/// JS/TS only.  `callee_leaf` is expected to be the post-`callee_leaf_name`
/// short form (e.g. `"then"`, not `"p.then"`).
pub fn is_promise_callback_method(lang: &str, callee_leaf: &str) -> bool {
    if !matches!(lang, "javascript" | "js" | "typescript" | "ts" | "tsx") {
        return false;
    }
    matches!(callee_leaf, "then" | "catch" | "finally")
}

/// Static `Promise.*` combinator a call resolves to, or `None`.
///
/// Combinators wrap arguments into a single Promise:
///   * `Promise.resolve(x)` — identity for `x`.
///   * `Promise.all([a, b])` — array whose elements have per-arg taint.
///   * `Promise.allSettled([...])` — same shape as `all`, conservative union.
///   * `Promise.race([...])` — first-to-settle, conservative union.
///
/// `callee` is the full callee text (e.g. `"Promise.all"`) since the leaf
/// segment alone (`"all"`) is too generic to match safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromiseCombinatorKind {
    Resolve,
    All,
    AllSettled,
    Race,
}

/// Lang-agnostic recognition of any promise combinator callee text. Used by
/// SSA lowering, which doesn't carry a `lang` argument.
pub fn is_any_promise_combinator(callee: &str) -> Option<PromiseCombinatorKind> {
    match callee {
        "Promise.resolve" => Some(PromiseCombinatorKind::Resolve),
        "Promise.all" => Some(PromiseCombinatorKind::All),
        "Promise.allSettled" => Some(PromiseCombinatorKind::AllSettled),
        "Promise.race" => Some(PromiseCombinatorKind::Race),
        "asyncio.gather" | "asyncio.wait" => Some(PromiseCombinatorKind::All),
        "tokio::join" | "tokio::try_join" | "futures::join" | "futures::try_join" => {
            Some(PromiseCombinatorKind::All)
        }
        _ => None,
    }
}

pub fn is_promise_combinator(lang: &str, callee: &str) -> Option<PromiseCombinatorKind> {
    match lang {
        "javascript" | "js" | "typescript" | "ts" | "tsx" => match callee {
            "Promise.resolve" => Some(PromiseCombinatorKind::Resolve),
            "Promise.all" => Some(PromiseCombinatorKind::All),
            "Promise.allSettled" => Some(PromiseCombinatorKind::AllSettled),
            "Promise.race" => Some(PromiseCombinatorKind::Race),
            _ => None,
        },
        // Python: `asyncio.gather(...)` / `asyncio.wait(...)` resolve to a
        // tuple/list whose elements carry the union of argument taints.
        // `asyncio.wait` returns `(done, pending)` sets but the same
        // conservative scalar-union approximation applies, downstream
        // destructuring already taints all bindings.
        "python" | "py" => match callee {
            "asyncio.gather" | "asyncio.wait" => Some(PromiseCombinatorKind::All),
            _ => None,
        },
        // Rust: `tokio::join!` / `futures::join!` (and their `try_*`
        // variants) evaluate every future concurrently and bind the
        // tuple of resolved values.  `cfg::push_node` rewrites the
        // macro_invocation's `arg_uses` so each future's tainted inputs
        // surface as a positional arg; this combinator entry then unions
        // them onto the tuple value.
        "rust" | "rs" => match callee {
            "tokio::join" | "tokio::try_join" | "futures::join" | "futures::try_join" => {
                Some(PromiseCombinatorKind::All)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Final path component of a program name, lower-cased, without a `.exe`
/// suffix: `/bin/Bash` and `C:\\Windows\\cmd.EXE` become `bash` and `cmd`.
fn program_leaf(name: &str) -> String {
    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let lower = leaf.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn is_shell_program(leaf: &str) -> bool {
    matches!(
        leaf,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
            | "fish"
            | "csh"
            | "tcsh"
            | "cmd"
            | "powershell"
            | "pwsh"
    )
}

fn is_interpreter_program(leaf: &str) -> bool {
    [
        "python", "pypy", "ruby", "perl", "php", "lua", "node", "deno", "bun",
    ]
    .iter()
    .any(|p| leaf.starts_with(p))
}

fn is_wrapper_program(leaf: &str) -> bool {
    matches!(
        leaf,
        "env"
            | "sudo"
            | "doas"
            | "nice"
            | "nohup"
            | "timeout"
            | "stdbuf"
            | "setsid"
            | "xargs"
            | "busybox"
            | "command"
            | "exec"
            | "time"
            | "ionice"
            | "chroot"
            | "su"
            | "runuser"
    )
}

/// True when running `name` can evaluate a string or script it is handed as
/// code: a shell, a language interpreter, or a wrapper that runs another
/// program (`env`, `sudo`, `timeout`).  Used to decide that an argv-form
/// `system` / `Popen` is not shell-free: the program is chosen literally, but
/// its arguments are still run as code.
pub fn is_command_runner_program(name: &str) -> bool {
    let leaf = program_leaf(name);
    is_shell_program(&leaf) || is_interpreter_program(&leaf) || is_wrapper_program(&leaf)
}

/// True when `name` is a wrapper such as `env` or `sudo` that runs the
/// program named by one of its later arguments.
pub fn is_wrapper_command(name: &str) -> bool {
    is_wrapper_program(&program_leaf(name))
}

/// True when `name` is a program that is not in the shell, interpreter and
/// wrapper lists but can still be made to run another command, a script or
/// code through one of its arguments: `git` (`--upload-pack=`, `ext::` URLs),
/// `hg` (`--config` shell aliases), `ssh` (`-oProxyCommand=`), `nc` (`-e`),
/// `socat` (`EXEC:` addresses), `wget` (`--use-askpass=`), `tar`
/// (`--to-command=`), `find` (`-exec`), ImageMagick and Ghostscript (`|cmd`
/// and `%pipe%` file names), editors and pagers (`vim -c`, `man -P`), database
/// shells (`psql -c '\!'`), programs that run the command line they are given
/// (`watch`, `strace`, `nsenter`), package and container tools (`npx`,
/// `go -toolexec=`, `docker run`) and interpreters such as `tclsh` or
/// `osascript`.  Passing caller data to such a program as argv is not enough
/// to rule out command execution.
pub fn is_option_runner_program(name: &str) -> bool {
    matches!(
        program_leaf(name).as_str(),
        // Version control and remote copy.
        "git"
            | "hg"
            | "svn"
            | "ssh"
            | "scp"
            | "sftp"
            | "rsync"
            // Network relays and clients.
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "wget"
            | "lftp"
            | "smbclient"
            // Archivers, finders, build tools, capture.
            | "tar"
            | "zip"
            | "find"
            | "make"
            | "gmake"
            | "tcpdump"
            // Text tools whose script is code.
            | "awk"
            | "gawk"
            | "mawk"
            | "nawk"
            | "sed"
            | "dc"
            // Image and document converters.
            | "convert"
            | "magick"
            | "mogrify"
            | "identify"
            | "composite"
            | "montage"
            | "gm"
            | "gs"
            | "gsc"
            | "gswin32c"
            | "gswin64c"
            | "pandoc"
            // Editors, pagers, database shells, debuggers.
            | "vi"
            | "vim"
            | "nvim"
            | "ex"
            | "view"
            | "emacs"
            | "man"
            | "psql"
            | "mysql"
            | "sqlite3"
            | "gdb"
            // Programs that run the command line they are given.
            | "watch"
            | "parallel"
            | "script"
            | "flock"
            | "strace"
            | "ltrace"
            | "valgrind"
            | "nsenter"
            | "unshare"
            | "taskset"
            | "chrt"
            | "systemd-run"
            | "pkexec"
            | "xterm"
            | "tmux"
            | "screen"
            // Package, build and container tools.
            | "npm"
            | "npx"
            | "yarn"
            | "pnpm"
            | "pip"
            | "pip3"
            | "go"
            | "cargo"
            | "apt"
            | "apt-get"
            | "rpm"
            | "docker"
            | "podman"
            | "kubectl"
            // Interpreters and script hosts outside the shared list.
            | "java"
            | "tclsh"
            | "wish"
            | "expect"
            | "rscript"
            | "osascript"
            | "cscript"
            | "wscript"
            | "mshta"
            | "rundll32"
            | "regsvr32"
            | "msiexec"
    )
}

/// True when `flag` makes the shell or interpreter `program` run the next
/// argument as code: `-c` and clustered forms such as `-lc` for POSIX shells,
/// `/c` and `/k` for cmd, `-Command` for PowerShell, and the eval switch of
/// the common interpreters (`python -c`, `ruby -e`, `perl -e`, `node -e`,
/// `php -r`).
pub fn is_code_flag(program: &str, flag: &str) -> bool {
    let leaf = program_leaf(program);
    let lower = flag.to_ascii_lowercase();
    if leaf == "cmd" {
        return matches!(lower.as_str(), "/c" | "/k");
    }
    if leaf == "powershell" || leaf == "pwsh" {
        return matches!(
            lower.as_str(),
            "-c" | "-command" | "-encodedcommand" | "-ec" | "-e"
        );
    }
    let cluster = |chars: &str| {
        flag.len() > 1
            && flag.starts_with('-')
            && !flag.starts_with("--")
            && flag[1..].chars().all(|c| c.is_ascii_alphabetic())
            && flag[1..].chars().any(|c| chars.contains(c))
    };
    if is_shell_program(&leaf) {
        return cluster("c");
    }
    if leaf.starts_with("python") || leaf.starts_with("pypy") {
        return cluster("c");
    }
    if leaf.starts_with("ruby") || leaf.starts_with("perl") || leaf == "lua" {
        return cluster("eE");
    }
    if leaf.starts_with("php") {
        return cluster("r");
    }
    if matches!(leaf.as_str(), "node" | "deno" | "bun") {
        return cluster("ep") || matches!(flag, "--eval" | "--print");
    }
    false
}
