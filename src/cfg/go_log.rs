//! Payload positions in plain-text writes using the Go standard logger.
use crate::cfg::{go_import_binding, node_str};
use tree_sitter::Node;

mod template_error;

fn imported(operand: Node<'_>, code: &[u8], path: &str) -> bool {
    operand.kind() == "identifier"
        && node_str(operand, code)
            .and_then(go_import_binding)
            .is_some_and(|import| import.path == path)
}

fn member<'a>(expr: Node<'a>, code: &'a [u8]) -> Option<(Node<'a>, &'a str)> {
    Some((
        expr.child_by_field_name("operand")?,
        node_str(expr.child_by_field_name("field")?, code)?,
    ))
}

fn request_type(decl: Node<'_>, code: &[u8]) -> bool {
    let Some(ty) = decl
        .child_by_field_name("type")
        .filter(|ty| ty.kind() == "pointer_type")
        .and_then(|ty| ty.named_child(0))
    else {
        return false;
    };
    ty.child_by_field_name("name")
        .and_then(|n| node_str(n, code))
        == Some("Request")
        && ty
            .child_by_field_name("package")
            .and_then(|n| node_str(n, code))
            .and_then(go_import_binding)
            .is_some_and(|i| i.path == "net/http")
}

fn request_value(expr: Node<'_>, code: &[u8]) -> bool {
    expr.kind() == "identifier"
        && node_str(expr, code)
            .and_then(|name| crate::labels::go_local_binding(expr, name, code))
            .and_then(|b| b.parent())
            .is_some_and(|decl| request_type(decl, code))
}

/// A standard process stream in a request handler is a plain-text record
/// destination. An ordinary console write in a CLI may be user-facing output.
fn in_request_handler(mut expr: Node<'_>, code: &[u8]) -> bool {
    while let Some(parent) = expr.parent() {
        if matches!(
            parent.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) && let Some(params) = parent.child_by_field_name("parameters")
        {
            let mut cursor = params.walk();
            if params
                .named_children(&mut cursor)
                .any(|p| request_type(p, code))
            {
                return true;
            }
        }
        expr = parent;
    }
    false
}

fn append_flag(node: Node<'_>, code: &[u8]) -> bool {
    let mut append = false;
    let mut write_only = false;
    let mut read_write = false;
    let mut work = vec![node];
    for _ in 0..24 {
        let Some(flag) = work.pop() else { break };
        if let Some((a, b)) = binary_parts(flag, code, "|") {
            work.extend([a, b]);
            continue;
        }
        let Some((os, name)) = member(flag, code) else {
            return false;
        };
        if !imported(os, code, "os") {
            return false;
        }
        match name {
            "O_APPEND" => append = true,
            "O_WRONLY" => write_only = true,
            "O_RDWR" => read_write = true,
            "O_RDONLY" | "O_CREATE" | "O_EXCL" | "O_SYNC" | "O_TRUNC" => {}
            _ => return false,
        }
    }
    work.is_empty() && append && (write_only != read_write)
}

fn references_name(expr: Node<'_>, name: &str, code: &[u8]) -> bool {
    let mut nodes = vec![expr];
    let mut budget = 96usize;
    while let Some(n) = nodes.pop() {
        let Some(left) = budget.checked_sub(1) else {
            return true;
        };
        budget = left;
        if (n.kind() == "identifier" && node_str(n, code) == Some(name))
            || n.named_child_count() > budget
        {
            return true;
        }
        nodes.extend(n.named_children(&mut n.walk()));
    }
    false
}

/// Prove a fresh local has not escaped or changed before the read. Check
/// siblings along the path, including nested blocks and call arguments.
fn fresh_local(
    read: Node<'_>,
    open: Node<'_>,
    code: &[u8],
    mut harmless: impl FnMut(Node<'_>, &str) -> bool,
) -> bool {
    let Some(name) = node_str(read, code) else {
        return false;
    };
    let Some(block) = open.parent() else {
        return false;
    };
    let mut budget = 128usize;
    let mut point = read;
    loop {
        let Some(parent) = point.parent() else {
            return false;
        };
        // Loop backedges and arbitrary closures can reach a write that follows
        // this read in source order.
        if matches!(
            parent.kind(),
            "for_statement"
                | "func_literal"
                | "function_declaration"
                | "method_declaration"
                | "labeled_statement"
        ) {
            return false;
        }
        let mut sibling = point.prev_named_sibling();
        while let Some(prev) = sibling {
            if parent == block && prev == open {
                return true;
            }
            sibling = prev.prev_named_sibling();
            let Some(left) = budget.checked_sub(1) else {
                return false;
            };
            budget = left;
            if harmless(prev, name) {
                continue;
            }
            let mut nodes = vec![prev];
            while let Some(n) = nodes.pop() {
                let Some(left) = budget.checked_sub(1) else {
                    return false;
                };
                budget = left;
                if n.kind() == "binary_expression"
                    && ["==", "!="].iter().any(|op| {
                        binary_parts(n, code, op).is_some_and(|(a, b)| {
                            (node_str(a, code) == Some(name) && b.kind() == "nil")
                                || (node_str(b, code) == Some(name) && a.kind() == "nil")
                        })
                    })
                {
                    continue;
                }
                if n.kind() == "labeled_statement"
                    || (n.kind() == "identifier" && node_str(n, code) == Some(name))
                    || n.named_child_count() > budget
                {
                    return false;
                }
                nodes.extend(n.named_children(&mut n.walk()));
            }
        }
        if parent == block {
            return false;
        }
        point = parent;
    }
}

/// Check the common open/check/defer/write sequence. Limit the search and
/// decline the proof if an intervening operation can observe the local.
fn append_log_file(value: Node<'_>, code: &[u8]) -> Option<bool> {
    if value.kind() != "identifier" {
        return None;
    }
    let name = node_str(value, code)?;
    let binding = crate::labels::go_local_binding(value, name, code)?;
    let left = binding.parent()?;
    let open = left.parent()?;
    if open.kind() != "short_var_declaration"
        || left.named_child(0) != Some(binding)
        || crate::labels::go_local_binding(open, name, code).is_some()
    {
        return None;
    }
    let call = single_rhs(open)?;
    let (os, "OpenFile") = member(call.child_by_field_name("function")?, code)? else {
        return None;
    };
    if !imported(os, code, "os") {
        return None;
    }
    let args = args_of(call);
    if args.len() != 3 || !single_line_literal(args[0], code) {
        return None;
    }
    let literal = node_str(args[0], code)?;
    let path = literal.get(1..literal.len().checked_sub(1)?)?;
    if !path.ends_with(".log") || !append_flag(args[1], code) {
        return None;
    }
    fresh_local(value, open, code, |previous, name| {
        previous.kind() == "defer_statement"
            && previous
                .named_child(0)
                .and_then(|n| n.child_by_field_name("function"))
                .and_then(|fun| member(fun, code))
                .is_some_and(|(recv, method)| {
                    method == "Close" && node_str(recv, code) == Some(name)
                })
    })
    .then_some(true)
}

fn log_writer(expr: Node<'_>, code: &[u8]) -> bool {
    if expr.kind() == "identifier" {
        return append_log_file(expr, code) == Some(true);
    }
    if let Some((recv, name)) = member(expr, code) {
        return matches!(name, "Stdout" | "Stderr")
            && imported(recv, code, "os")
            && in_request_handler(expr, code);
    }
    let Some((recv, name)) = expr
        .child_by_field_name("function")
        .and_then(|f| member(f, code))
    else {
        return false;
    };
    name == "Writer" && imported(recv, code, "log")
}

fn args_of(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut c = args.walk();
    args.named_children(&mut c)
        .filter(|arg| arg.kind() != "comment")
        .collect()
}

/// Initializer of an inferred short-declaration local. A value with a
/// concrete Go type cannot acquire a different type through reassignment.
fn inferred_initializer<'a>(ident: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    if ident.kind() != "identifier" {
        return None;
    }
    let binding = crate::labels::go_local_binding(ident, node_str(ident, code)?, code)?;
    let left = binding.parent()?;
    let stmt = left
        .parent()
        .filter(|s| s.kind() == "short_var_declaration")?;
    if crate::labels::go_local_binding(stmt, node_str(binding, code)?, code).is_some() {
        // A short declaration can also assign a previously declared interface.
        return None;
    }
    let right = stmt.child_by_field_name("right")?;
    if left.named_child_count() != right.named_child_count() {
        return None;
    }
    let mut c = left.walk();
    let pos = left.named_children(&mut c).position(|n| n == binding)?;
    right.named_child(pos.try_into().ok()?)
}

/// A named Go type can implement fmt.Formatter and emit arbitrary bytes even
/// for %q. Limit quoting proofs to expressions with a known plain string type.
fn plain_string(mut value: Node<'_>, code: &[u8]) -> bool {
    for _ in 0..4 {
        if value.kind() == "identifier"
            && let Some(binding) =
                node_str(value, code).and_then(|n| crate::labels::go_local_binding(value, n, code))
            && let Some(ty) = binding.parent().and_then(|p| p.child_by_field_name("type"))
            && ty.kind() == "type_identifier"
            && super::go_builtins::resolves(ty, "string", code)
        {
            return true;
        }
        if let Some(initial) = inferred_initializer(value, code) {
            value = initial;
        } else {
            break;
        }
    }
    if matches!(
        value.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        return true;
    }
    let Some((recv, name)) = value
        .child_by_field_name("function")
        .and_then(|f| member(f, code))
    else {
        return false;
    };
    if matches!(
        name,
        "FormValue" | "PostFormValue" | "UserAgent" | "Referer"
    ) && request_value(recv, code)
    {
        return true;
    }
    if name == "Get" {
        if let Some((req, "Header" | "Form" | "PostForm")) = member(recv, code) {
            return request_value(req, code);
        }
        if let Some((url, "Query")) = recv
            .child_by_field_name("function")
            .and_then(|f| member(f, code))
            && let Some((req, "URL")) = member(url, code)
        {
            return request_value(req, code);
        }
    }
    name == "Getenv" && imported(recv, code, "os")
}

// strconv's parse functions return a builtin scalar and an error. Only the
// first result has a numeric representation. Its type survives reassignment.
fn parsed_integer(value: Node<'_>, code: &[u8]) -> bool {
    let init = inferred_initializer(value, code).unwrap_or(value);
    if init
        .child_by_field_name("function")
        .is_some_and(|f| f.kind() == "identifier" && super::go_builtins::resolves(f, "len", code))
    {
        return true;
    }
    parsed_result(value, code, 0).is_some()
}

fn parsed_result<'a>(value: Node<'a>, code: &[u8], position: u32) -> Option<Node<'a>> {
    if value.kind() != "identifier" {
        return None;
    }
    let name = node_str(value, code)?;
    let binding = crate::labels::go_local_binding(value, name, code)?;
    let left = binding.parent()?;
    if left.kind() != "expression_list" || left.named_child(position) != Some(binding) {
        return None;
    }
    let decl = left.parent()?;
    if decl.kind() != "short_var_declaration"
        || crate::labels::go_local_binding(decl, name, code).is_some()
    {
        return None;
    }
    let call = single_rhs(decl)?;
    let (pkg, function) = member(call.child_by_field_name("function")?, code)?;
    (matches!(function, "Atoi" | "ParseInt" | "ParseUint") && imported(pkg, code, "strconv"))
        .then_some(decl)
}

/// The standard parse error quotes its input when printed. An error interface
/// can be reassigned, and a borrowed NumError can have its fields changed.
fn quoted_parse_error(value: Node<'_>, code: &[u8]) -> bool {
    parsed_result(value, code, 1).is_some_and(|decl| fresh_local(value, decl, code, |_, _| false))
}

fn digest_array(value: Node<'_>, code: &[u8]) -> bool {
    let call = inferred_initializer(value, code).unwrap_or(value);
    let Some((recv, name)) = call
        .child_by_field_name("function")
        .and_then(|f| member(f, code))
    else {
        return false;
    };
    match name {
        "Sum" => imported(recv, code, "crypto/sha1") || imported(recv, code, "crypto/md5"),
        "Sum224" | "Sum256" => imported(recv, code, "crypto/sha256"),
        "Sum384" | "Sum512" | "Sum512_224" | "Sum512_256" => imported(recv, code, "crypto/sha512"),
        _ => false,
    }
}

fn is_discard(expr: Node<'_>, code: &[u8]) -> bool {
    member(expr, code).is_some_and(|(pkg, field)| field == "Discard" && imported(pkg, code, "io"))
}

fn standard_logger(recv: Node<'_>, code: &[u8]) -> bool {
    if imported(recv, code, "log") {
        return true;
    }
    let value = inferred_initializer(recv, code).unwrap_or(recv);
    let Some((pkg, name)) = value
        .child_by_field_name("function")
        .and_then(|f| member(f, code))
    else {
        return false;
    };
    if !matches!(name, "New" | "Default") || !imported(pkg, code, "log") {
        return false;
    }
    if name == "Default" {
        return true;
    }
    let initially_discarded = args_of(value)
        .first()
        .is_some_and(|arg| is_discard(*arg, code));
    if value == recv {
        return !initially_discarded;
    }
    let Some(decl) = value.parent().and_then(|rhs| rhs.parent()) else {
        return true;
    };
    let mut last_output = None;
    let local = fresh_local(recv, decl, code, |previous, local| {
        if previous.kind() != "expression_statement" {
            return false;
        }
        let Some(call) = previous.named_child(0) else {
            return false;
        };
        let Some((receiver, method)) = call
            .child_by_field_name("function")
            .and_then(|f| member(f, code))
        else {
            return false;
        };
        if node_str(receiver, code) != Some(local) {
            return false;
        }
        let args = args_of(call);
        if args.iter().any(|arg| references_name(*arg, local, code)) {
            return false;
        }
        match method {
            "Print" | "Println" | "Printf" => true,
            "SetOutput" if args.len() == 1 => {
                last_output.get_or_insert_with(|| is_discard(args[0], code));
                true
            }
            _ => false,
        }
    });
    if !local || !last_output.unwrap_or(initially_discarded) {
        return true;
    }
    let Some(call) = recv.parent().and_then(|selector| selector.parent()) else {
        return true;
    };
    let local_name = node_str(recv, code).unwrap_or("");
    args_of(call)
        .iter()
        .any(|arg| references_name(*arg, local_name, code))
}

/// Resolve literal verb positions, including an explicit value index. Width
/// or precision taken from another operand needs separate argument tracking.
fn quoted_positions(format: Node<'_>, code: &[u8], values: &[Node<'_>]) -> Vec<bool> {
    let argument_count = values.len();
    let unproven = || vec![false; argument_count];
    if !matches!(
        format.kind(),
        "raw_string_literal" | "interpreted_string_literal"
    ) {
        return unproven();
    }
    let Some(literal) = node_str(format, code) else {
        return unproven();
    };
    if format.kind() == "interpreted_string_literal"
        && literal
            .as_bytes()
            .windows(2)
            .any(|pair| pair[0] == b'\\' && matches!(pair[1], b'0'..=b'7' | b'x' | b'u' | b'U'))
    {
        return unproven();
    }
    let mut quoted = vec![true; argument_count];
    let mut operand = 0usize;
    let mut indexed = false;
    let mut chars = literal.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            continue;
        }
        if chars.next_if_eq(&'%').is_some() {
            continue;
        }
        while chars
            .next_if(|c| matches!(c, '#' | '0' | '+' | '-' | ' ') || c.is_ascii_digit())
            .is_some()
        {}
        if chars.next_if_eq(&'.').is_some() {
            while chars.next_if(char::is_ascii_digit).is_some() {}
        }
        if chars.next_if_eq(&'[').is_some() {
            let mut index = 0usize;
            while let Some(digit) = chars.next_if(char::is_ascii_digit) {
                let Some(next) = index
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(digit as usize - '0' as usize))
                else {
                    return unproven();
                };
                index = next;
            }
            if chars.next_if_eq(&']').is_none() || !(1..=argument_count).contains(&index) {
                return unproven();
            }
            indexed = true;
            operand = index - 1;
        }
        let Some(verb) = chars.next() else {
            return unproven();
        };
        if !verb.is_ascii_alphabetic() || operand >= argument_count {
            return unproven();
        }
        let safe_hex = matches!(verb, 'x' | 'X')
            && values
                .get(operand)
                .is_some_and(|arg| digest_array(*arg, code) || plain_string(*arg, code));
        let safe_quote = verb == 'q' && values.get(operand).is_some_and(|v| plain_string(*v, code));
        let numeric = matches!(verb, 'd' | 'b' | 'o' | 'O' | 'x' | 'X' | 'v' | 'q' | 'U')
            && values
                .get(operand)
                .is_some_and(|v| parsed_integer(*v, code));
        // fmt handles %T before consulting Formatter or Stringer. The value
        // can still be rendered by a second verb referring to the same slot.
        quoted[operand] &= verb == 'T' || safe_quote || safe_hex || numeric;
        operand += 1;
    }
    if !indexed {
        // fmt appends a diagnostic with the value of each unused operand.
        quoted[operand..].fill(false);
    }
    quoted
}

fn line_break(text: &str) -> u8 {
    match text {
        r#""\r""# | r#""\x0d""# | r#""\x0D""# | r#""\015""# => 1,
        r#""\n""# | r#""\x0a""# | r#""\x0A""# | r#""\012""# => 2,
        _ => 0,
    }
}

/// Literal replacement text must not reintroduce either record delimiter.
fn single_line_literal(node: Node<'_>, code: &[u8]) -> bool {
    let Some(text) = node_str(node, code) else {
        return false;
    };
    match node.kind() {
        "raw_string_literal" => !text.contains(['\r', '\n']),
        "interpreted_string_literal" => {
            let mut chars = text.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\'
                    && !matches!(chars.next(), Some('\\' | '"' | 't' | 'a' | 'b' | 'v' | 'f'))
                {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

/// Return the unreplaced input and the set of delimiters removed from it.
fn removed_breaks<'a>(mut expr: Node<'a>, code: &'a [u8]) -> (Node<'a>, u8) {
    let mut removed = 0;
    for _ in 0..8 {
        let Some((recv, name)) = expr
            .child_by_field_name("function")
            .and_then(|f| member(f, code))
        else {
            break;
        };
        if !matches!(name, "Replace" | "ReplaceAll") || !imported(recv, code, "strings") {
            break;
        }
        let args = args_of(expr);
        if !(name == "ReplaceAll" && args.len() == 3
            || name == "Replace" && args.len() == 4 && node_str(args[3], code) == Some("-1"))
        {
            break;
        }
        if !single_line_literal(args[2], code) {
            break;
        }
        removed |= node_str(args[1], code).map_or(0, line_break);
        expr = args[0];
    }
    (expr, removed)
}

fn single_rhs(stmt: Node<'_>) -> Option<Node<'_>> {
    let rhs = stmt
        .child_by_field_name("right")
        .or_else(|| stmt.child_by_field_name("value"))?;
    (rhs.named_child_count() == 1)
        .then(|| rhs.named_child(0))
        .flatten()
}

/// Consecutive replacements into a newly declared local have no intervening
/// statement that can replace or expose that local.
fn previous_removed(stmt: Node<'_>, ident: Node<'_>, code: &[u8]) -> u8 {
    if ident.kind() != "identifier" {
        return 0;
    }
    let Some(previous) = stmt
        .prev_named_sibling()
        .filter(|p| p.kind() == "short_var_declaration")
    else {
        return 0;
    };
    let Some(left) = previous
        .child_by_field_name("left")
        .filter(|l| l.named_child_count() == 1)
        .and_then(|n| n.named_child(0))
    else {
        return 0;
    };
    if node_str(ident, code) != node_str(left, code)
        || crate::labels::go_local_binding(ident, node_str(left, code).unwrap_or(""), code)
            != Some(left)
    {
        return 0;
    }
    single_rhs(previous).map_or(0, |rhs| removed_breaks(rhs, code).1)
}

/// Attach a sanitizer to a definition only when the whole assigned value is
/// the recognized call. A sibling operand may still carry untrusted bytes.
pub(in crate::cfg) fn clean_definition(stmt: Node<'_>, code: &[u8]) -> bool {
    if !matches!(
        stmt.kind(),
        "assignment_statement" | "short_var_declaration" | "var_spec"
    ) {
        return false;
    }
    if stmt.kind() == "assignment_statement"
        && stmt
            .child_by_field_name("operator")
            .and_then(|op| node_str(op, code))
            != Some("=")
    {
        return false;
    }
    let Some(value) = single_rhs(stmt) else {
        return false;
    };
    if line_safe(value, code) || template_error::independent(value, code) {
        return true;
    }
    let (input, removed) = removed_breaks(value, code);
    removed != 0 && removed | previous_removed(stmt, input, code) == 3
}

/// A clean result can still evaluate a local helper with observable sinks.
/// Give those calls their own CFG nodes before transferring the outer RHS.
pub(in crate::cfg) fn evaluated_local_calls<'a>(stmt: Node<'a>, code: &[u8]) -> Vec<Node<'a>> {
    let Some(value) = single_rhs(stmt) else {
        return Vec::new();
    };
    let mut calls = Vec::new();
    if let Some(args) = value.child_by_field_name("arguments") {
        for arg in args.named_children(&mut args.walk()) {
            if let Some(func) = arg.child_by_field_name("function")
                && crate::labels::go_file_function(func, code).is_some()
            {
                calls.push(arg);
            }
        }
    }
    if !calls.is_empty() && !clean_definition(stmt, code) {
        calls.clear();
    }
    calls
}

fn binary_parts<'a>(node: Node<'a>, code: &[u8], operator: &str) -> Option<(Node<'a>, Node<'a>)> {
    if node.kind() != "binary_expression"
        || node_str(node.child_by_field_name("operator")?, code)? != operator
    {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

fn return_value(statement: Node<'_>) -> Option<Node<'_>> {
    if statement.kind() != "return_statement" {
        return None;
    }
    let values = statement.named_child(0)?;
    (values.named_child_count() == 1)
        .then(|| values.named_child(0))
        .flatten()
}

fn delimiter_test(test: Node<'_>, parameter: &str, code: &[u8]) -> u8 {
    let Some((a, b)) = binary_parts(test, code, "==") else {
        return 0;
    };
    let rune = if node_str(a, code) == Some(parameter) {
        b
    } else if node_str(b, code) == Some(parameter) {
        a
    } else {
        return 0;
    };
    match node_str(rune, code) {
        Some(r"'\r'") => 1,
        Some(r"'\n'") => 2,
        _ => 0,
    }
}

/// A two-branch rune transform can drop or replace the delimiters while
/// returning each other rune unchanged. Reject additional paths or writes.
fn mapped_to_line(mapper: Node<'_>, code: &[u8]) -> Option<bool> {
    if mapper.kind() != "func_literal" {
        return None;
    }
    let params = mapper.child_by_field_name("parameters")?;
    if params.named_child_count() != 1 {
        return None;
    }
    let param = node_str(params.named_child(0)?.child_by_field_name("name")?, code)?;
    let body = mapper.child_by_field_name("body")?.named_child(0)?;
    if body.kind() != "statement_list" || body.named_child_count() != 2 {
        return None;
    }
    let guard = body.named_child(0)?;
    if guard.kind() != "if_statement"
        || guard.child_by_field_name("alternative").is_some()
        || guard.child_by_field_name("initializer").is_some()
    {
        return None;
    }
    let (a, b) = binary_parts(guard.child_by_field_name("condition")?, code, "||")?;
    if delimiter_test(a, param, code) | delimiter_test(b, param, code) != 3 {
        return None;
    }
    if node_str(return_value(body.named_child(1)?)?, code) != Some(param) {
        return None;
    }
    let branch = guard.child_by_field_name("consequence")?.named_child(0)?;
    if branch.named_child_count() != 1 {
        return None;
    }
    let value = return_value(branch.named_child(0)?)?;
    let replacement = node_str(value, code)?;
    let single = value.kind() == "rune_literal"
        && replacement
            .strip_prefix('\'')?
            .strip_suffix('\'')?
            .chars()
            .count()
            == 1;
    Some(single || replacement == "-1")
}

/// A tuple summary can join its return values. Recover the exact selected
/// value of a simple direct-return helper before classifying the log operand.
fn constant_error_result(value: Node<'_>, code: &[u8]) -> Option<()> {
    if value.kind() != "identifier" {
        return None;
    }
    let name = node_str(value, code)?;
    let binding = crate::labels::go_local_binding(value, name, code)?;
    let left = binding.parent()?;
    if left.kind() != "expression_list" || left.named_child_count() < 2 {
        return None;
    }
    let pos = left
        .named_children(&mut left.walk())
        .position(|id| id == binding)?;
    let decl = left.parent()?;
    if decl.kind() != "short_var_declaration"
        || crate::labels::go_local_binding(decl, name, code).is_some()
    {
        return None;
    }
    let call = single_rhs(decl)?;
    let function = crate::labels::go_file_function(call.child_by_field_name("function")?, code)?;
    let body = function.child_by_field_name("body")?.named_child(0)?;
    if body.named_child_count() != 1 {
        return None;
    }
    let ret = body.named_child(0)?;
    if ret.kind() != "return_statement" {
        return None;
    }
    let values = ret.named_child(0)?;
    if values.named_child_count() != left.named_child_count() {
        return None;
    }
    let result = values.named_child(pos.try_into().ok()?)?;
    let callee = result.child_by_field_name("function")?;
    let (pkg, "New") = member(callee, code)? else {
        return None;
    };
    // This expression is in the callee, outside the caller's import view.
    if !super::go_import_at(pkg, code).is_some_and(|i| i.path == "errors") {
        return None;
    }
    let args = args_of(result);
    (args.len() == 1
        && single_line_literal(args[0], code)
        && fresh_local(value, decl, code, |_, _| false))
    .then_some(())
}

/// A known quoted string, numeric value or encoded digest cannot supply CR or LF.
fn line_safe(expr: Node<'_>, code: &[u8]) -> bool {
    if removed_breaks(expr, code).1 == 3 {
        return true;
    }
    if matches!(
        expr.kind(),
        "int_literal" | "float_literal" | "true" | "false"
    ) {
        return true;
    }
    let Some(function) = expr.child_by_field_name("function") else {
        return false;
    };
    if let Some((recv, name)) = member(function, code) {
        if name == "Map" && imported(recv, code, "strings") {
            let args = args_of(expr);
            return args.len() == 2 && mapped_to_line(args[0], code) == Some(true);
        }
        if name == "Sprintf" && imported(recv, code, "fmt") {
            let args = args_of(expr);
            return args.split_first().is_some_and(|(format, values)| {
                !values.is_empty()
                    && quoted_positions(*format, code, values)
                        .into_iter()
                        .all(|safe| safe)
            });
        }
        return (imported(recv, code, "strconv")
            && matches!(
                name,
                "Quote"
                    | "QuoteToASCII"
                    | "QuoteToGraphic"
                    | "Itoa"
                    | "FormatInt"
                    | "FormatUint"
                    | "FormatBool"
            ))
            || (imported(recv, code, "encoding/hex") && name == "EncodeToString");
    }
    false
}

pub(in crate::cfg) fn payload(call: Node<'_>, code: &[u8]) -> Option<Vec<usize>> {
    let (recv, name) = member(call.child_by_field_name("function")?, code)?;
    let first = match name {
        "Printf" | "Print" | "Println" | "Fatalf" | "Fatal" | "Fatalln" | "Panicf" | "Panic"
        | "Panicln"
            if standard_logger(recv, code) =>
        {
            0
        }
        "Fprint" | "Fprintln" | "Fprintf" if imported(recv, code, "fmt") => 1,
        "WriteString" if imported(recv, code, "io") => 1,
        "WriteString" | "Write" if log_writer(recv, code) => 0,
        _ => return None,
    };
    let args = args_of(call);
    if args.len() <= first || (first == 1 && !log_writer(args[0], code)) {
        return None;
    }
    let formatted = name.ends_with('f');
    let mut positions = Vec::new();
    if formatted {
        let fmt = args[first];
        if !matches!(
            fmt.kind(),
            "raw_string_literal" | "interpreted_string_literal"
        ) {
            positions.push(first);
        }
        let quoted = quoted_positions(fmt, code, &args[first + 1..]);
        for (offset, (arg, &is_quoted)) in args[first + 1..].iter().zip(&quoted).enumerate() {
            if !is_quoted && !line_safe(*arg, code) && constant_error_result(*arg, code).is_none() {
                positions.push(first + 1 + offset);
            }
        }
    } else {
        positions.extend(
            args.iter()
                .enumerate()
                .skip(first)
                .filter(|(_, arg)| {
                    !line_safe(**arg, code)
                        && constant_error_result(**arg, code).is_none()
                        && !parsed_integer(**arg, code)
                        && !(args.len() == first + 1 && quoted_parse_error(**arg, code))
                })
                .map(|(pos, _)| pos),
        );
    }
    Some(positions)
}
