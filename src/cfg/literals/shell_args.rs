use super::constant_values::const_string_value;
use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::{collect_idents_with_paths, text_of};
use tree_sitter::Node;

/// One match from [`extract_shell_array_payload_idents`].
///
/// `arg_position` is the positional argument index of the call where the
/// shell-array literal was found.  `payload_idents` is the union of
/// identifiers (and dotted paths) lifted from the array's payload elements
/// (positions 2+ for POSIX `sh -c <cmd>` form; positions 2+ for `cmd /c <cmd>`
/// likewise).  Empty `payload_idents` means the payload is a constant string,
/// which the caller should treat as benign (no SHELL_ESCAPE finding possible).
#[derive(Debug, Clone)]
pub(in crate::cfg) struct ShellArrayMatch {
    pub arg_position: usize,
    pub payload_idents: Vec<String>,
}

/// Detect inline shell-execution array literals at a call site.
///
/// Recognises the pattern `[<shell>, "-c", <payload>]` (POSIX shells) and
/// `[<cmd-shell>, "/c"|"/C", <payload>]` (Windows `cmd.exe`) appearing as
/// either:
///   * a direct positional argument of `call_node`, or
///   * the value of any field within an object-literal positional argument
///     (covers `container.exec({Cmd: ["bash", "-c", x]})` form).
///
/// Returns one [`ShellArrayMatch`] per detected shell-array.  Empty when the
/// call has no shell-array literals.
///
/// The shell-name list is intentionally narrow (POSIX shells + Windows
/// `cmd.exe`/`powershell`) to avoid false positives on benign array literals
/// like `["ls", "-la"]` or `["git", "rev-parse", "HEAD"]`, where element 0 is
/// not a shell.  Element 1 must be a literal `-c` (POSIX) or `/c`/`/C` (cmd);
/// otherwise the array is not in shell-exec form regardless of element 0.
///
/// The split form `(<shell>, [<flag>, <payload>...])`, where the shell is
/// its own string argument and the next argument is the argv array
/// (`spawn('sh', ['-c', cmd])`, `execFile('/bin/bash', ['-c', cmd])`), is the
/// same shell invocation spelled through an argv-taking API and matches too;
/// its `arg_position` is the argv array's index.
///
/// Identifiers from elements at positions 2+ are lifted via
/// [`collect_idents_with_paths`] so template-literal interpolations
/// (`` `echo ${x}` ``), member-expressions (`obj.field`), and bare idents are
/// all captured.  Dedup is preserved across array elements so a single ident
/// referenced in multiple payload positions appears once.
pub(in crate::cfg) fn extract_shell_array_payload_idents(
    call_node: Node,
    code: &[u8],
) -> Vec<ShellArrayMatch> {
    let mut out = Vec::new();
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return out;
    };
    // `Popen(...)` (Python): the program is the first element of its argv.
    let is_popen = call_node.fkind() == "call"
        && call_node
            .child_by_field_name("function")
            .and_then(|f| text_of(f, code))
            .is_some_and(|t| t == "Popen" || t.ends_with(".Popen"));
    // Shell named by the previous positional argument, for the split form.
    let mut prev_shell: Option<String> = None;
    let mut cursor = args_node.walk();
    for (idx, child) in args_node.named_children(&mut cursor).enumerate() {
        let shell_here = const_string_value(child, code).filter(|s| is_known_shell(s));
        if let Some(shell) = prev_shell.take()
            && let Some(idents) = shell_argv_payload_idents_of(&shell, child, code)
        {
            out.push(ShellArrayMatch {
                arg_position: idx,
                payload_idents: idents,
            });
            continue;
        }
        prev_shell = shell_here;
        let kind = child.fkind();
        // Splats break positional indexing; bail conservatively on the whole call.
        if kind == "spread_element"
            || kind == "list_splat"
            || kind == "splat_argument"
            || kind == "hash_splat_argument"
        {
            return Vec::new();
        }
        // `**opts` adds keywords only; it does not shift positions.
        if kind == "dictionary_splat" {
            continue;
        }
        if kind == "keyword_argument" || kind == "named_argument" {
            // Python `Popen(args=[...])` is the first positional argument
            // spelled by name.
            if kind == "keyword_argument"
                && child
                    .child_by_field_name("name")
                    .and_then(|n| text_of(n, code))
                    .as_deref()
                    == Some("args")
                && let Some(value) = child.child_by_field_name("value")
            {
                push_argv_matches(value, 0, is_popen, code, &mut out);
            }
            continue;
        }

        if is_popen && idx == 0 {
            push_argv_matches(child, idx, true, code, &mut out);
            continue;
        }

        // Direct array-literal arg.
        if let Some(idents) = shell_array_payload_idents_of(child, code) {
            out.push(ShellArrayMatch {
                arg_position: idx,
                payload_idents: idents,
            });
            continue;
        }

        // Object-literal arg whose field value is a shell-array literal.
        // Covers `container.exec({Cmd: [...]})` form.  Field name is not
        // restricted to `Cmd` / `cmd`: the shell-shape itself is the gate,
        // and the payload extraction is per-array.
        if matches!(kind, "object" | "dictionary") {
            let mut cc = child.walk();
            for pair in child.named_children(&mut cc) {
                if pair.fkind() != "pair" {
                    continue;
                }
                let Some(val_node) = pair.child_by_field_name("value") else {
                    continue;
                };
                let val_node = unwrap_parens(val_node);
                if let Some(idents) = shell_array_payload_idents_of(val_node, code) {
                    out.push(ShellArrayMatch {
                        arg_position: idx,
                        payload_idents: idents,
                    });
                }
            }
        }
    }
    out
}

/// Record the shell-exec matches of one `Popen` argv argument: a literal
/// `[<shell>, "-c", payload]` runs `payload` as code, and an argv whose
/// program (element 0) is not a string literal runs whatever that value names.
fn push_argv_matches(
    node: Node,
    position: usize,
    is_popen: bool,
    code: &[u8],
    out: &mut Vec<ShellArrayMatch>,
) {
    if let Some(idents) = shell_array_payload_idents_of(node, code) {
        out.push(ShellArrayMatch {
            arg_position: position,
            payload_idents: idents,
        });
        return;
    }
    if !is_popen {
        return;
    }
    let node = unwrap_parens(node);
    if !matches!(node.fkind(), "list" | "tuple") {
        return;
    }
    let mut cursor = node.walk();
    let Some(program) = node.named_children(&mut cursor).next() else {
        return;
    };
    if const_string_value(program, code).is_some() {
        return;
    }
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    collect_idents_with_paths(program, code, &mut idents, &mut paths);
    paths.extend(idents);
    let mut seen = std::collections::HashSet::new();
    paths.retain(|s| seen.insert(s.clone()));
    if !paths.is_empty() {
        out.push(ShellArrayMatch {
            arg_position: position,
            payload_idents: paths,
        });
    }
}

/// If `node` is an array literal of shape `[<shell>, "-c", *]` (POSIX shells)
/// or `[<cmd-shell>, "/c", *]` (Windows cmd.exe), return the identifiers
/// referenced in the payload elements (positions 2+).  Otherwise return
/// `None`.  Returning `Some(vec![])` means the payload is a constant string
/// — caller should still skip emitting a sink (no taint can reach a literal).
fn shell_array_payload_idents_of(node: Node, code: &[u8]) -> Option<Vec<String>> {
    let node = unwrap_parens(node);
    if !matches!(node.fkind(), "array" | "list" | "tuple") {
        return None;
    }
    // Walk named children to skip commas and other trivia.
    let mut cursor = node.walk();
    let elems: Vec<Node> = node.named_children(&mut cursor).collect();
    if elems.len() < 3 {
        return None;
    }
    // The program: a literal shell or interpreter, reached through any
    // wrapper (`env bash -c x`, `sudo -u root sh -c x`, `timeout 5 sh -c x`).
    let mut prog_idx = 0;
    let mut program = const_string_value(elems[0], code)?;
    if crate::labels::is_wrapper_command(&program) {
        let mut found = None;
        for (j, e) in elems.iter().enumerate().skip(1) {
            let word = const_string_value(*e, code)?;
            if crate::labels::is_command_runner_program(&word)
                && !crate::labels::is_wrapper_command(&word)
            {
                found = Some((j, word));
                break;
            }
        }
        (prog_idx, program) = found?;
    } else if !crate::labels::is_command_runner_program(&program) {
        return None;
    }
    // The switch that runs the next word as code, possibly after other
    // literal options (`bash -x -c`, `cmd /s /c`).
    let mut flag_idx = None;
    for (j, e) in elems.iter().enumerate().skip(prog_idx + 1) {
        let word = const_string_value(*e, code)?;
        if crate::labels::is_code_flag(&program, &word) {
            flag_idx = Some(j);
            break;
        }
        let is_option = word.starts_with("--")
            || ((word.starts_with('-') || word.starts_with('/')) && word.len() <= 3);
        if !is_option {
            return None;
        }
    }
    shell_payload_idents(&elems[flag_idx? + 1..], code)
}

/// Positional args of an argv-taking `child_process` call (`spawn`,
/// `execFile`, ...) that become shell payloads because an inline options
/// object enables `shell`.  Node then joins the binary and the argv array
/// into one `/bin/sh -c` string, so the argv array is injectable the same
/// way `exec`'s command string is.
///
/// Empty when no object-literal argument after arg 0 has a `shell` key, or
/// when its value is a falsy literal (`false`, `null`, `undefined`, `0`,
/// `''`).  A dynamic value counts as enabled.  Arg 0 is not reported (it is
/// already a payload), and neither are the options object itself nor a
/// function argument (the completion callback).
pub(in crate::cfg) fn js_shell_option_argv_positions(call_node: Node, code: &[u8]) -> Vec<usize> {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args.walk();
    let positional: Vec<Node> = args.named_children(&mut cursor).collect();
    let shell_enabled = positional
        .iter()
        .skip(1)
        .any(|a| js_object_enables_shell(unwrap_parens(*a), code));
    if !shell_enabled {
        return Vec::new();
    }
    positional
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, a)| {
            !matches!(
                unwrap_parens(**a).fkind(),
                "object" | "function_expression" | "arrow_function" | "function"
            )
        })
        .map(|(i, _)| i)
        .collect()
}

/// True when `obj` is an object literal whose `shell` property is present
/// and not a falsy literal.
fn js_object_enables_shell(obj: Node, code: &[u8]) -> bool {
    if obj.fkind() != "object" {
        return false;
    }
    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        match child.fkind() {
            // `{ shell }`: value is whatever the local binding holds.
            "shorthand_property_identifier" if text_of(child, code).as_deref() == Some("shell") => {
                return true;
            }
            "pair" => {
                let Some(key) = child.child_by_field_name("key") else {
                    continue;
                };
                let key_text = match key.fkind() {
                    "string" => const_string_value(key, code),
                    "property_identifier" => text_of(key, code),
                    _ => None,
                };
                if key_text.as_deref() != Some("shell") {
                    continue;
                }
                let Some(value) = child.child_by_field_name("value") else {
                    return true;
                };
                let value = unwrap_parens(value);
                return match value.fkind() {
                    "false" | "null" | "undefined" => false,
                    "number" => text_of(value, code).as_deref() != Some("0"),
                    "string" | "template_string" => {
                        const_string_value(value, code).is_none_or(|s| !s.is_empty())
                    }
                    "identifier" => text_of(value, code).as_deref() != Some("undefined"),
                    _ => true,
                };
            }
            _ => {}
        }
    }
    false
}

/// Split-form counterpart of [`shell_array_payload_idents_of`]: `shell` came
/// from the previous positional argument and `node` must be an argv array
/// literal `[<flag>, *]` whose first element is that shell's command flag.
/// Returns the identifiers in the elements after the flag.
fn shell_argv_payload_idents_of(shell: &str, node: Node, code: &[u8]) -> Option<Vec<String>> {
    let node = unwrap_parens(node);
    if !matches!(node.fkind(), "array" | "list") {
        return None;
    }
    let mut cursor = node.walk();
    let elems: Vec<Node> = node.named_children(&mut cursor).collect();
    if elems.len() < 2 {
        return None;
    }
    let flag = const_string_value(elems[0], code)?;
    if !is_shell_command_flag(shell, &flag) {
        return None;
    }
    shell_payload_idents(&elems[1..], code)
}

/// Identifiers and dotted paths referenced by the shell-command elements of
/// a shell-array literal.  `None` when every element is a constant.
fn shell_payload_idents(payload: &[Node], code: &[u8]) -> Option<Vec<String>> {
    // Lift identifiers from the payload elements.  Constants contribute
    // nothing.  An empty result means the entire payload is statically
    // benign.
    let mut idents: Vec<String> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    for elem in payload {
        collect_idents_with_paths(*elem, code, &mut idents, &mut paths);
    }
    let mut combined = paths;
    combined.extend(idents);
    // Dedup (preserve first-seen order).
    let mut seen = std::collections::HashSet::new();
    combined.retain(|s| seen.insert(s.clone()));
    if combined.is_empty() {
        // Static payload — no taint can reach it. Return None so the caller
        // does not emit a useless sink filter.
        return None;
    }
    Some(combined)
}

/// Known shell executable names that activate the shell-array detector.
/// Scoped narrowly to POSIX shells + Windows command interpreters, listing
/// only canonical names so benign arrays like `["ls", ...]`, `["git", ...]`,
/// or `["python", ...]` do not match.
fn is_known_shell(name: &str) -> bool {
    // Strip directory prefix for matching: `/bin/bash` → `bash`.
    let leaf = name.rsplit('/').next().unwrap_or(name);
    matches!(
        leaf,
        "bash"
            | "sh"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "ash"
            | "tcsh"
            | "csh"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
    )
}

/// True when `flag` is the "execute the following string as a shell command"
/// switch for the given `shell`.  POSIX shells use `-c`; cmd.exe accepts
/// `/c` / `/C`; PowerShell uses `-Command` (also `-c` as alias) and
/// `-EncodedCommand`.
fn is_shell_command_flag(shell: &str, flag: &str) -> bool {
    let leaf = shell.rsplit('/').next().unwrap_or(shell);
    let is_cmd = matches!(leaf, "cmd" | "cmd.exe");
    let is_powershell = matches!(leaf, "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe");
    if is_cmd {
        return matches!(flag, "/c" | "/C" | "/k" | "/K");
    }
    if is_powershell {
        return matches!(
            flag,
            "-c" | "-Command" | "-command" | "-EncodedCommand" | "-encodedcommand"
        );
    }
    // POSIX shells, including clustered short options such as `-lc` and `-ic`.
    crate::labels::is_code_flag(shell, flag)
}
