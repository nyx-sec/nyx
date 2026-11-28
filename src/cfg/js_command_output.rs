//! Network names read from captured Node child-process stdout. A source needs
//! both a resolved synchronous Node API and a query that returns network names.

use super::BodyCfg;
use super::fast_kind::FastKind;
use super::helpers::{node_str, single_binding_name_value, unwrap_ts_expression_wrappers};
use crate::labels::{Cap, DataLabel};
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Tree};

/// Use the module's exported name to distinguish namespace and renamed imports.
/// A function binding with the same spelling shadows the module binding.
pub(super) fn label_captured_reads(bodies: &mut [BodyCfg], tree: &Tree, code: &[u8]) {
    let imports: HashMap<_, _> = crate::resolve::walk_js_top_level_imports(tree, code)
        .into_iter()
        .filter(|r| {
            matches!(
                r.source_spec.as_str(),
                "child_process" | "node:child_process"
            )
        })
        .map(|r| (r.local, r.exported))
        .collect();
    if imports.is_empty() {
        return;
    }
    let root = tree.root_node();
    // Top-level control statements can establish lexical scopes of their own.
    // Keep their bindings local to the statement, including nested functions.
    let mut cursor = root.walk();
    let scopes: Vec<_> = root
        .named_children(&mut cursor)
        .filter(|n| {
            matches!(
                n.fkind(),
                "statement_block"
                    | "if_statement"
                    | "for_statement"
                    | "for_in_statement"
                    | "while_statement"
                    | "do_statement"
                    | "switch_statement"
                    | "try_statement"
                    | "labeled_statement"
            )
        })
        .filter_map(|n| {
            let mut names = Vec::new();
            super::collect_js_declared_names(n, code, false, &mut names);
            names.retain(|name| imports.contains_key(name));
            (!names.is_empty()).then_some((n.byte_range(), names))
        })
        .collect();
    // Imported function bindings and CommonJS export objects can be replaced.
    // Disqualify the binding when the file writes to it or its properties.
    let mut overridden = HashSet::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        // Passing the namespace itself to another expression lets that code
        // replace its exports. Direct property reads retain the binding.
        if matches!(node.fkind(), "identifier" | "shorthand_property_identifier")
            && let Some(name) = node_str(node, code)
            && imports
                .get(name)
                .is_some_and(|n| matches!(n.as_str(), "default" | "*"))
            && let Some(parent) = node.parent()
            && !matches!(
                parent.fkind(),
                "namespace_import"
                    | "import_clause"
                    | "formal_parameters"
                    | "required_parameter"
                    | "optional_parameter"
            )
            && parent.child_by_field_name("name") != Some(node)
            && !(parent.fkind() == "member_expression"
                && parent.child_by_field_name("object") == Some(node))
        {
            overridden.insert(name);
        }
        let target = match node.fkind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                node.child_by_field_name("left")
            }
            "update_expression" => node.child_by_field_name("argument"),
            "unary_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.fkind() == "delete") =>
            {
                node.child_by_field_name("argument")
            }
            _ => None,
        };
        if let Some(target) = target {
            let base = match target.fkind() {
                "identifier" => Some(target),
                "member_expression" | "subscript_expression" => target
                    .child_by_field_name("object")
                    .filter(|o| o.fkind() == "identifier"),
                _ => None,
            };
            if let Some(name) = base
                .and_then(|n| node_str(n, code))
                .filter(|n| imports.contains_key(*n))
            {
                overridden.insert(name);
            }
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    // Body IDs are in lexical-parent order. Inherit only shadowed import
    // names so an inner function cannot see through its parent's bindings.
    let mut shadowed: Vec<HashSet<&str>> = Vec::with_capacity(bodies.len());
    for body in bodies {
        let mut hidden = body
            .meta
            .parent_body_id
            .map(|parent| shadowed[parent.0 as usize].clone())
            .unwrap_or_default();
        if body.meta.parent_body_id.is_some() {
            hidden.extend(
                imports
                    .keys()
                    .filter(|k| body.meta.declared_names.binary_search(k).is_ok())
                    .map(String::as_str),
            );
        }
        shadowed.push(hidden);
        let hidden = &shadowed[body.meta.id.0 as usize];
        let mut objects = HashMap::new();
        let mut writes = HashMap::<String, usize>::new();
        for info in body.graph.node_weights() {
            for name in info.taint.defines.iter().chain(&info.taint.extra_defines) {
                *writes.entry(name.clone()).or_default() += 1;
            }
        }
        let is_import = |name: &str, at: usize| {
            if overridden.contains(name)
                || hidden.contains(name)
                || scopes
                    .iter()
                    .any(|(span, names)| span.contains(&at) && names.iter().any(|n| n == name))
            {
                None
            } else {
                imports.get(name).map(String::as_str)
            }
        };
        for info in body.graph.node_weights_mut() {
            let Some(name) = info.taint.defines.as_ref() else {
                continue;
            };
            let (start, end) = info.ast.span;
            let Some((target, rhs)) = root
                .descendant_for_byte_range(start, end)
                .and_then(single_binding_name_value)
            else {
                continue;
            };
            if target.fkind() != "identifier" || node_str(target, code) != Some(name) {
                continue;
            }
            let (producer, operations) = output_receiver(rhs, code);
            let initial = match producer.fkind() {
                "call_expression" => {
                    let Some(method) = process_method(producer, code, &is_import) else {
                        continue;
                    };
                    let Some(decoded) = closed_output_query(producer, code, method) else {
                        continue;
                    };
                    if method == "spawnSync" {
                        if operations.is_empty()
                            && writes.get(name) == Some(&1)
                            && !writes.contains_key(&format!("{name}.stdout"))
                            && handle_has_only_reads(target, name, code)
                        {
                            objects.insert(name.clone(), OutputValue::SpawnResult { decoded });
                        }
                        OutputValue::SpawnResult { decoded }
                    } else {
                        OutputValue::captured(decoded)
                    }
                }
                "identifier" => {
                    let Some(&value) = node_str(producer, code).and_then(|n| objects.get(n)) else {
                        continue;
                    };
                    value
                }
                _ => continue,
            };
            let result = operations
                .into_iter()
                .rev()
                .try_fold(initial, OutputValue::read);
            let make_source = matches!(
                result,
                Some(OutputValue::Bytes | OutputValue::Text | OutputValue::TextList)
            );
            let source = DataLabel::Source(Cap::SHELL_ESCAPE);
            if make_source && !info.taint.labels.contains(&source) {
                info.taint.labels.push(source);
            }
        }
    }
}

/// A result object can have its stdout replaced. An alias, a store through
/// any spelling, or an escape to another function invalidates the field fact.
fn handle_has_only_reads(binding: Node<'_>, name: &str, code: &[u8]) -> bool {
    let mut scope = binding;
    while !matches!(scope.fkind(), "statement_block" | "program") {
        let Some(parent) = scope.parent() else {
            return false;
        };
        scope = parent;
    }
    // A block bound is valid only for a block-scoped declaration, not var.
    if !binding
        .parent()
        .and_then(|d| d.parent())
        .is_some_and(|d| d.fkind() == "lexical_declaration")
    {
        return false;
    }
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        if node != binding
            && matches!(node.fkind(), "identifier" | "shorthand_property_identifier")
            && node_str(node, code) == Some(name)
        {
            let Some(member) = node.parent().filter(|m| {
                m.fkind() == "member_expression" && m.child_by_field_name("object") == Some(node)
            }) else {
                return false;
            };
            // Only read data properties of the native spawn result.
            if !member
                .child_by_field_name("property")
                .and_then(|p| node_str(p, code))
                .is_some_and(|p| {
                    matches!(
                        p,
                        "stdout" | "stderr" | "status" | "signal" | "pid" | "output" | "error"
                    )
                })
            {
                return false;
            }
            if member.parent().is_some_and(|p| {
                p.child_by_field_name("left") == Some(member)
                    || matches!(p.fkind(), "unary_expression" | "update_expression")
                    || p.child_by_field_name("function") == Some(member)
            }) {
                return false;
            }
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    true
}

/// Track the representation at every read. Bytes and strings both carry
/// captured output, but numeric bytes and process metadata have no text flow.
#[derive(Clone, Copy)]
enum OutputValue {
    SpawnResult { decoded: bool },
    Bytes,
    Text,
    TextList,
    Numeric,
}

enum OutputRead {
    Stdout,
    Index,
    ToString,
    Split,
    TextMethod,
    Slice,
}

impl OutputValue {
    fn captured(decoded: bool) -> Self {
        if decoded { Self::Text } else { Self::Bytes }
    }

    fn read(self, op: OutputRead) -> Option<Self> {
        use OutputRead as R;
        use OutputValue as V;
        match (self, op) {
            (V::SpawnResult { decoded }, R::Stdout) => Some(V::captured(decoded)),
            (V::Bytes, R::Index) => Some(V::Numeric),
            (V::Text | V::TextList, R::Index) => Some(V::Text),
            (V::Bytes | V::Text | V::TextList, R::ToString) => Some(V::Text),
            (V::Text, R::TextMethod) => Some(V::Text),
            (V::Text, R::Split) => Some(V::TextList),
            (V::Bytes | V::Text | V::TextList, R::Slice) => Some(self),
            _ => None,
        }
    }
}

/// Collect receiver operations from the outside in, so the caller can apply
/// them in evaluation order starting from the producer's known return type.
fn output_receiver<'a>(mut node: Node<'a>, code: &[u8]) -> (Node<'a>, Vec<OutputRead>) {
    let mut operations = Vec::new();
    loop {
        node = unwrap_ts_expression_wrappers(node);
        let (object, op) = match node.fkind() {
            "subscript_expression"
                if node.child_by_field_name("index").is_some_and(|i| {
                    i.fkind() == "number" && code[i.byte_range()].iter().all(u8::is_ascii_digit)
                }) =>
            {
                (node.child_by_field_name("object"), OutputRead::Index)
            }
            "member_expression"
                if node
                    .child_by_field_name("property")
                    .and_then(|n| node_str(n, code))
                    == Some("stdout") =>
            {
                (node.child_by_field_name("object"), OutputRead::Stdout)
            }
            "call_expression" => {
                let f = node.child_by_field_name("function");
                let method = f
                    .and_then(|f| f.child_by_field_name("property"))
                    .and_then(|p| node_str(p, code));
                let op = match method {
                    Some("toString")
                        if node.child_by_field_name("arguments").is_some_and(|a| {
                            a.named_child_count() == 0
                                || a.named_child_count() == 1
                                    && a.named_child(0).is_some_and(|n| utf8_literal(n, code))
                        }) =>
                    {
                        OutputRead::ToString
                    }
                    Some("trim" | "trimEnd" | "trimStart" | "substring") => OutputRead::TextMethod,
                    Some("split") => OutputRead::Split,
                    Some("slice") => OutputRead::Slice,
                    _ => break,
                };
                (f.and_then(|f| f.child_by_field_name("object")), op)
            }
            _ => break,
        };
        let Some(receiver) = object else { break };
        operations.push(op);
        node = receiver;
    }
    (node, operations)
}

fn process_method<'a>(
    call: Node<'_>,
    code: &'a [u8],
    imported: &impl Fn(&str, usize) -> Option<&'a str>,
) -> Option<&'a str> {
    let f = call.child_by_field_name("function")?;
    let name = match f.fkind() {
        "identifier" => imported(node_str(f, code)?, f.start_byte())?,
        "member_expression" => {
            let object = f.child_by_field_name("object")?;
            if object.fkind() != "identifier"
                || !matches!(
                    imported(node_str(object, code)?, f.start_byte()),
                    Some("default" | "*")
                )
            {
                return None;
            }
            node_str(f.child_by_field_name("property")?, code)?
        }
        _ => return None,
    };
    matches!(name, "execFileSync" | "execSync" | "spawnSync").then_some(name)
}

/// Only introduce independent output provenance for a completely known child
/// invocation. Dynamic commands and argv keep their existing input propagation.
fn closed_output_query(call: Node<'_>, code: &[u8], method: &str) -> Option<bool> {
    let args = call
        .child_by_field_name("arguments")
        .filter(|n| !n.has_error())?;
    let mut cur = args.walk();
    let mut args = args
        .named_children(&mut cur)
        .filter(|n| n.fkind() != "comment");
    let first = args.next().and_then(|n| plain_string(n, code))?;
    let mut words = Vec::new();
    let mut opts = args.next();
    if method == "execSync" {
        if !first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" \t_-.:/=@,".contains(&b))
        {
            return None;
        }
        words.extend(first.split_ascii_whitespace());
    } else {
        words.push(first);
        if let Some(array) = opts.filter(|n| n.fkind() == "array") {
            let mut cur = array.walk();
            let mut have_word = false;
            for part in array.children(&mut cur) {
                match part.fkind() {
                    "[" | "]" | "comment" => (),
                    "," if have_word => have_word = false,
                    _ => {
                        words.push(plain_string(part, code)?);
                        have_word = true;
                    }
                }
            }
            opts = args.next();
        }
    }
    if args.next().is_some() || !reads_network_names(&words) {
        return None;
    }
    match opts {
        None => Some(false), // Buffer by default.
        Some(o) => output_encoding(o, code, method != "execSync"),
    }
}

/// Commands below use simple ASCII tokens. Keeping the raw spelling avoids
/// interpreting JS escape sequences or interpolated template strings.
fn plain_string<'s>(node: Node<'_>, code: &'s [u8]) -> Option<&'s str> {
    if !matches!(node.fkind(), "string" | "template_string") {
        return None;
    }
    let raw = node_str(node, code)?;
    let inner = raw.get(1..raw.len().checked_sub(1)?)?;
    (!node.has_error() && !inner.contains(['\\', '`', '$'])).then_some(inner)
}

fn utf8_literal(node: Node<'_>, code: &[u8]) -> bool {
    matches!(plain_string(node, code), Some("utf8" | "utf-8"))
}

/// Encoding only changes the representation of stdout. A custom shell,
/// environment, working directory, or options spread can change its origin.
fn output_encoding(node: Node<'_>, code: &[u8], direct: bool) -> Option<bool> {
    if node.fkind() != "object" {
        return None;
    }
    let mut text = false;
    let mut c = node.walk();
    for p in node
        .named_children(&mut c)
        .filter(|n| n.fkind() != "comment")
    {
        if p.fkind() != "pair" {
            return None;
        }
        let key = p.child_by_field_name("key")?;
        let value = p.child_by_field_name("value")?;
        let key = match key.fkind() {
            "property_identifier" => node_str(key, code),
            "string" => plain_string(key, code),
            _ => None,
        };
        match key {
            Some("encoding") if utf8_literal(value, code) => text = true,
            Some("stdio") if plain_string(value, code) == Some("pipe") => (),
            Some("shell") if direct && value.fkind() == "false" => (),
            _ => return None,
        }
    }
    Some(text)
}

/// These system interfaces expose externally selected network names. An
/// automatically created NetworkManager Wi-Fi profile takes its default name
/// from the access point's SSID (nm-device-wifi.c, complete_connection).
/// Select the query and requested columns, since numeric link properties and
/// other local settings from the same programs have different provenance.
fn reads_network_names(words: &[&str]) -> bool {
    let Some((&program, args)) = words.split_first() else {
        return false;
    };
    let program = ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"]
        .iter()
        .find_map(|prefix| program.strip_prefix(prefix))
        .unwrap_or(program);
    let interface = |s: &str| !s.is_empty() && !s.starts_with('-');
    match (program, args) {
        // Linux Wireless iw(8), link status and scan records include the SSID.
        ("iw", ["dev", dev, "link" | "scan"]) => interface(dev),
        // Wireless Tools iwgetid(8), default and raw results include the ESSID.
        ("iwgetid", [] | ["--raw" | "-r"]) => true,
        ("iwgetid", [dev] | [dev, "--raw" | "-r"] | ["--raw" | "-r", dev]) => interface(dev),
        ("nmcli", args) => nmcli_network_names(args),
        _ => false,
    }
}

fn nmcli_network_names(mut args: &[&str]) -> bool {
    let mut fields = None;
    loop {
        match args {
            ["-t" | "--terse" | "-p" | "--pretty", rest @ ..] => args = rest,
            [
                "-f" | "--fields" | "-g" | "--get-values",
                selection,
                rest @ ..,
            ] if fields.is_none() => {
                fields = Some(*selection);
                args = rest;
            }
            _ => break,
        }
    }
    // nmcli(1): NAME in the profile list, GENERAL.CONNECTION or CONNECTION
    // for a device, and SSID for an access point can contain a network name.
    let exposes = |field: &str| {
        fields.is_none_or(|s| {
            s.split(',')
                .any(|f| f.eq_ignore_ascii_case(field) || f.eq_ignore_ascii_case("all"))
        })
    };
    match args {
        ["connection" | "con", "show"] | ["connection" | "con", "show", "--active"] => {
            exposes("NAME")
        }
        ["device" | "dev", "show"] | ["device" | "dev", "show", _] => exposes("GENERAL.CONNECTION"),
        ["device" | "dev", "status"] => exposes("CONNECTION"),
        ["device" | "dev", "wifi"] | ["device" | "dev", "wifi", "list"] => exposes("SSID"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::build_cfg;

    fn labelled_names(code: &str) -> HashSet<String> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(code, None).unwrap();
        let cfg = build_cfg(&tree, code.as_bytes(), "javascript", "report.js", None);
        cfg.bodies
            .iter()
            .flat_map(|b| b.graph.node_weights())
            .filter(|n| {
                n.taint
                    .labels
                    .contains(&DataLabel::Source(Cap::SHELL_ESCAPE))
            })
            .filter_map(|n| n.taint.defines.clone())
            .collect()
    }

    #[test]
    fn network_name_queries_only_label_observed_output() {
        let code = r#"
            import { execFileSync as read, spawnSync as spawn } from 'node:child_process';
            import * as tools from 'node:child_process';
            function report() {
                const handle = spawn('iw', ['dev', 'radio0', 'link']);
                const network = handle.stdout.toString().trim();
                const status = handle.status;
                const pid = handle.pid;
                const byte = handle.stdout[0];
                const directByte = read('iwgetid', ['--raw'])[0];
                const character = read('iwgetid', ['--raw'], {encoding: 'utf8'})[0];
                const decoded = read('iwgetid', ['--raw']).toString()[0];
                const directText = spawn('iwgetid', [], {encoding: 'utf8'}).stdout;
                const fromString = read('iwgetid', [], {encoding: 'utf8'}).stdout;
                const fromBuffer = read('iwgetid', []).stdout;
                const twice = spawn('iwgetid', []).stdout.stdout;
                const afterTrim = directText.trim().stdout;
                const trimStdout = spawn('iwgetid', [], {encoding: 'utf8'}).stdout.trim().stdout;
                const numberText = read('iwgetid', [])[0].toString();
                const listText = read('iwgetid', [], {encoding: 'utf8'}).split(' ')[0].trim();
                const listTrim = read('iwgetid', [], {encoding: 'utf8'}).split(' ').trim();
                const noRawTrim = read('iwgetid', []).trim();
                const essid = read('/usr/sbin/iwgetid', ['--raw']);
                const column = tools.execSync('nmcli --get-values SSID device wifi list');
                const length = read('iwgetid', ['--raw'])['length'];
                const numeric = tools.execSync('nmcli --get-values SIGNAL device wifi list');
                const constant = read('node', ['-p', '42']);
                const helper = read('./iwgetid', ['--raw']);
                const ignored = read('iwgetid', [], {stdio: 'ignore'});
                return [network, status, pid, essid, column, numeric, constant, helper, ignored];
            }
            { const tools = {}; const block = tools.execSync("iwgetid --raw"); }
            function overwritten() {
                const child = spawn('iwgetid', ['--raw']);
                const alias = child;
                alias.stdout = 'fixed';
                const replaced = child.stdout;
                return replaced;
            }
            function shadow(read) {
                const local = read('iwgetid', []);
                function nested() { const deeper = read('iwgetid', []); return deeper; }
                return local;
            }
        "#;
        let expected = [
            "network",
            "essid",
            "column",
            "character",
            "decoded",
            "directText",
            "listText",
        ]
        .map(str::to_owned)
        .into_iter()
        .collect();
        assert_eq!(labelled_names(code), expected);
    }

    #[test]
    fn a_replaced_child_process_api_has_no_network_source() {
        for replacement in [
            "tool.execFileSync = () => 'fixed';",
            "const alias = tool; alias.execFileSync = () => 'fixed';",
            "Object.assign(tool, {execFileSync() {return 'fixed';}});",
        ] {
            let code = format!(
                "const tool = require('node:child_process'); {replacement}
                const value = tool.execFileSync('iwgetid', ['--raw']);"
            );
            assert!(labelled_names(&code).is_empty());
        }
    }

    #[test]
    fn network_queries_distinguish_name_and_numeric_fields() {
        for query in [
            "nmcli -f NAME con show --active",
            "nmcli --terse -f CONNECTION dev status",
            "nmcli -g GENERAL.CONNECTION dev show radio0",
            "iw dev net0 link",
            "/usr/sbin/iwgetid adapter0 --raw",
        ] {
            assert!(
                reads_network_names(&query.split_ascii_whitespace().collect::<Vec<_>>()),
                "{query}"
            );
        }
        for query in [
            "nmcli -f UUID connection show",
            "nmcli -g RATE,CHAN device wifi list",
            "nmcli -f GENERAL.STATE device show radio0",
            "iw dev net0 info",
            "iwgetid --channel",
            "git describe --tags",
            "/usr/local/project/iw dev radio0 link",
        ] {
            assert!(
                !reads_network_names(&query.split_ascii_whitespace().collect::<Vec<_>>()),
                "{query}"
            );
        }
    }
}
