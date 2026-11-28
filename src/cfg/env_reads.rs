//! Trust decision for environment reads.
//!
//! The label tables mark an environment read (`getenv`, `os.Getenv`,
//! `os.environ`, `process.env`, `System.getenv`, `ENV`, `$_ENV`,
//! `env::var`) as `Source(Cap::OPERATOR_CONFIG)`: whoever runs the program
//! sets it.  That holds only for a read the builder can see the name of.  A
//! read keeps the label only when every environment read in the labelled
//! expression names its variable with a string literal (a JavaScript
//! property name counts), and that name is not one a server or CI runner
//! fills from remote input ([`crate::labels::env_var_holds_remote_input`]).
//! Any other read gets the full attacker caps back: a name passed in through
//! a parameter or a macro (`getenv(name)`, `getenv(QS_VAR)`), a read of the
//! whole environment (`os.environ` bound to a variable, `System.getenv()`,
//! `{...process.env}`, `os.Environ()`), a computed key, a labelled node in
//! which no environment read can be located, and a read of a variable the
//! same file writes (`os.environ["X"] = v`, `os.Setenv("X", v)`,
//! `process.env.X = v`): the program set that value itself, from data this
//! pass does not follow.

use super::{BodyCfg, FuncSummaries};
use crate::labels::{Cap, DataLabel, RuntimeLabelRule};
use tree_sitter::Node;

/// Upper bound on the AST nodes inspected for one labelled CFG node.  A
/// larger expression keeps the attacker caps.
const MAX_WALK: usize = 4096;

/// Re-decide every `Source(OPERATOR_CONFIG)` label in the file's bodies, on
/// CFG nodes and on the calls recorded in their nested-call trees.  A body
/// whose labels changed has its local summary's source caps widened too,
/// since those were computed from the labels before this pass.
pub(super) fn decide_env_read_sources(
    bodies: &mut [BodyCfg],
    summaries: &mut FuncSummaries,
    root: Node,
    lang: &str,
    code: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
) {
    let ctx = Ctx {
        root,
        lang,
        code,
        extra,
        written: std::cell::OnceCell::new(),
    };
    for body in bodies.iter_mut() {
        let mut widened = false;
        for info in body.graph.node_weights_mut() {
            let has_operator_label = info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Source(c) if c.contains(Cap::OPERATOR_CONFIG) && *c != Cap::all()));
            let has_operator_nested = info.call.nested_calls.as_deref().is_some_and(|t| {
                t.calls.iter().any(|c| {
                    c.label_source.contains(Cap::OPERATOR_CONFIG) && c.label_source != Cap::all()
                })
            });
            if !has_operator_label && !has_operator_nested {
                continue;
            }
            if has_operator_label {
                let (start, end) = info.ast.span;
                let verdict = root
                    .descendant_for_byte_range(start, end)
                    .map_or(Verdict::NotFound, |n| {
                        ctx.scan(n, info.call.callee.as_deref())
                    });
                for l in info.taint.labels.iter_mut() {
                    let DataLabel::Source(c) = l else { continue };
                    if !c.contains(Cap::OPERATOR_CONFIG) || *c == Cap::all() {
                        continue;
                    }
                    // A label that is exactly operator config stands for the
                    // environment read alone, so it needs the proof.  One that
                    // also carries other caps (a union with a partial source)
                    // is widened only when an unproven read is present.
                    let widen = match verdict {
                        Verdict::Proven => false,
                        Verdict::Unproven => true,
                        Verdict::NotFound => *c == Cap::OPERATOR_CONFIG,
                    };
                    if widen {
                        *c = Cap::all();
                        widened = true;
                    }
                }
            }
            if let Some(tree) = info.call.nested_calls.as_deref_mut() {
                for call in tree.calls.iter_mut() {
                    if !call.label_source.contains(Cap::OPERATOR_CONFIG)
                        || call.label_source == Cap::all()
                    {
                        continue;
                    }
                    let verdict = root
                        .descendant_for_byte_range(call.span.0, call.span.1)
                        .map_or(Verdict::NotFound, |n| ctx.scan(n, Some(&call.callee)));
                    if verdict != Verdict::Proven {
                        call.label_source = Cap::all();
                        widened = true;
                    }
                }
            }
        }
        if widened
            && let Some(key) = body.meta.func_key.as_ref()
            && let Some(summary) = summaries.get_mut(key)
            && summary.source_caps.contains(Cap::OPERATOR_CONFIG)
        {
            summary.source_caps = Cap::all();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// At least one environment read, and every one names operator config.
    Proven,
    /// Some environment read is not proven to name operator config.
    Unproven,
    /// No environment read under the node.
    NotFound,
}

/// Per-file inputs of the decision.
struct Ctx<'t, 'c, 'e> {
    root: Node<'t>,
    lang: &'c str,
    code: &'c [u8],
    extra: Option<&'e [RuntimeLabelRule]>,
    /// Environment variables the file itself writes, computed on the first
    /// read that needs it.
    written: std::cell::OnceCell<Written>,
}

/// Environment variables a file writes.
#[derive(Default)]
struct Written {
    /// A write whose variable name cannot be read (`os.environ.update(d)`,
    /// `os.Setenv(k, v)`): every name counts as written.
    any: bool,
    /// Upper-cased names written by a literal.
    names: Vec<String>,
}

impl Written {
    fn covers(&self, name: &str) -> bool {
        self.any || self.names.iter().any(|n| n.eq_ignore_ascii_case(name))
    }
}

/// Upper bound on the AST nodes visited when collecting a file's
/// environment writes.  A larger file counts every name as written.
const MAX_FILE_WALK: usize = 1 << 20;

impl Ctx<'_, '_, '_> {
    /// Find the environment reads under `node` and decide them.  `callee`
    /// is the CFG node's callee text.
    fn scan(&self, node: Node, callee: Option<&str>) -> Verdict {
        let mut stack = vec![node];
        let mut seen = 0usize;
        let mut objects: Vec<Node> = Vec::new();
        let mut attacker_source = false;
        // When the statement's callee is the environment read itself, the
        // SSA proof of an operator-only sink skips operands named like its
        // path segments.
        let mut segments: Vec<&str> = callee
            .filter(|c| {
                let mut candidate = *c;
                loop {
                    if classifies_operator(candidate, self.lang, self.extra) {
                        return true;
                    }
                    match candidate.rsplit_once('.') {
                        Some((prefix, _)) => candidate = prefix,
                        None => return false,
                    }
                }
            })
            .into_iter()
            .flat_map(|c| c.split(['.', ':']))
            .filter(|s| !s.is_empty())
            .collect();
        while let Some(n) = stack.pop() {
            seen += 1;
            if seen > MAX_WALK {
                return Verdict::Unproven;
            }
            if is_env_object(n, self.lang, self.code, self.extra) {
                let Some(names) = read_names(n, self.lang, self.code) else {
                    return Verdict::Unproven;
                };
                if !names
                    .iter()
                    .all(|name| name_is_operator(name) && !self.written().covers(name))
                {
                    return Verdict::Unproven;
                }
                if let Some(path) = path_text(n, self.code) {
                    let path = match path {
                        std::borrow::Cow::Borrowed(p) => p,
                        // A Java call head; its segments are in the callee.
                        std::borrow::Cow::Owned(_) => "",
                    };
                    segments.extend(path.split(['.', ':']).filter(|s| !s.is_empty()));
                }
                segments.extend(names);
                objects.push(n);
                continue;
            }
            // An attacker source in the same expression
            // (`os.getenv("TOOL") + " " + request.args.get("t")`): the
            // statement's one Source label would stand for both, so the
            // statement keeps the attacker caps.
            attacker_source |= !attacker_source && self.is_attacker_source(n);
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        if objects.is_empty() {
            return Verdict::NotFound;
        }
        if attacker_source {
            return Verdict::Unproven;
        }
        // A variable outside the reads spelled like a segment of their paths
        // (`process.env.HOME + env`) is indistinguishable from the read's own
        // path in the SSA operands, so the statement is left unproven.
        if self.shadows_read_path(node, &objects, &segments) {
            return Verdict::Unproven;
        }
        Verdict::Proven
    }

    /// True when `n`, a call or a name outside any environment read,
    /// classifies as a source an attacker can steer (`request.args.get(..)`,
    /// `params`, `$_GET`).
    fn is_attacker_source(&self, n: Node) -> bool {
        const MAX_TEXT: usize = 256;
        let text = match n.kind() {
            "call"
            | "call_expression"
            | "method_invocation"
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression" => super::literals::call_ident_of(n, self.lang, self.code),
            "attribute" | "member_expression" | "field_expression" | "field_access"
            | "scoped_identifier" | "variable_name" => {
                n.utf8_text(self.code).ok().map(str::to_string)
            }
            "identifier" | "constant" if !is_member_name(n) && !is_binding_target(n) => {
                n.utf8_text(self.code).ok().map(str::to_string)
            }
            _ => None,
        };
        text.filter(|t| !t.is_empty() && t.len() <= MAX_TEXT)
            .is_some_and(|t| {
                crate::labels::classify_all(self.lang, &t, self.extra)
                    .iter()
                    .any(DataLabel::is_attacker_source)
            })
    }

    /// True when `node` holds a variable read, outside the environment
    /// objects `objects`, whose name is one of `segments`.
    fn shadows_read_path(&self, node: Node, objects: &[Node], segments: &[&str]) -> bool {
        let mut stack = vec![node];
        let mut seen = 0usize;
        while let Some(n) = stack.pop() {
            seen += 1;
            if seen > MAX_WALK {
                return true;
            }
            if objects.iter().any(|o| o.id() == n.id()) {
                continue;
            }
            if matches!(n.kind(), "identifier" | "constant" | "variable_name")
                && !is_member_name(n)
                && !is_binding_target(n)
                && n.utf8_text(self.code).is_ok_and(|t| segments.contains(&t))
            {
                return true;
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        false
    }

    fn written(&self) -> &Written {
        self.written.get_or_init(|| self.collect_writes())
    }

    /// The environment variables the file assigns or sets.
    fn collect_writes(&self) -> Written {
        let mut out = Written::default();
        let mut stack = vec![self.root];
        let mut seen = 0usize;
        while let Some(n) = stack.pop() {
            seen += 1;
            if seen > MAX_FILE_WALK {
                out.any = true;
                return out;
            }
            match n.kind() {
                "assignment"
                | "assignment_expression"
                | "augmented_assignment"
                | "augmented_assignment_expression"
                | "operator_assignment" => {
                    if let Some(left) = n.child_by_field_name("left") {
                        self.note_assigned(left, &mut out);
                    }
                }
                "call_expression" | "call" | "function_call_expression" => {
                    self.note_setter_call(n, &mut out)
                }
                _ => {}
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        out
    }

    /// An assignment target that reads through the environment object
    /// (`os.environ["X"]`, `process.env.X`, `ENV["X"]`, `$_ENV["X"]`).
    fn note_assigned(&self, left: Node, out: &mut Written) {
        let mut stack = vec![left];
        let mut seen = 0usize;
        while let Some(n) = stack.pop() {
            seen += 1;
            if seen > MAX_WALK {
                out.any = true;
                return;
            }
            if is_env_object(n, self.lang, self.code, self.extra) {
                match read_names(n, self.lang, self.code) {
                    Some(names) => out
                        .names
                        .extend(names.iter().map(|s| s.to_ascii_uppercase())),
                    None => out.any = true,
                }
                continue;
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
    }

    /// A call that sets environment variables: `setenv`, `putenv`,
    /// `os.Setenv`, `env::set_var`, or a mutating method on the environment
    /// object (`os.environ.update`, `os.environ.setdefault`, `ENV.store`,
    /// `Object.assign(process.env, ..)`).
    fn note_setter_call(&self, call: Node, out: &mut Written) {
        let Some(func) = call
            .child_by_field_name("function")
            .or_else(|| call.child_by_field_name("method"))
        else {
            return;
        };
        let Ok(text) = func.utf8_text(self.code) else {
            return;
        };
        let leaf = text.rsplit(['.', ':']).next().unwrap_or(text);
        let receiver_is_env = || {
            call.child_by_field_name("receiver")
                .or_else(|| func.child_by_field_name("object"))
                .or_else(|| func.child_by_field_name("operand"))
                .is_some_and(|r| is_env_object(r, self.lang, self.code, self.extra))
        };
        let first = first_argument(call);
        match leaf {
            "setenv"
            | "Setenv"
            | "set_var"
            | "SetEnvironmentVariable"
            | "SetEnvironmentVariableA"
            | "SetEnvironmentVariableW" => match first.and_then(|k| literal_name(k, self.code)) {
                Some(name) => out.names.push(name.to_ascii_uppercase()),
                None => out.any = true,
            },
            "putenv" | "_putenv" => match first.and_then(|k| literal_name(k, self.code)) {
                Some(assign) if assign.contains('=') => {
                    let name = assign.split('=').next().unwrap_or("");
                    out.names.push(name.to_ascii_uppercase());
                }
                _ => out.any = true,
            },
            "setdefault" | "store" if receiver_is_env() => {
                match first.and_then(|k| literal_name(k, self.code)) {
                    Some(name) => out.names.push(name.to_ascii_uppercase()),
                    None => out.any = true,
                }
            }
            "update" | "replace" | "merge!" | "update!" | "clear" if receiver_is_env() => {
                out.any = true;
            }
            "assign"
                if first.is_some_and(|a| is_env_object(a, self.lang, self.code, self.extra)) =>
            {
                out.any = true;
            }
            _ => {}
        }
    }
}

/// The dotted path a node spells when it is an identifier, a member chain or
/// a Java static call head (`System.getenv` of `System.getenv("X")`).
fn path_text<'a>(n: Node, code: &'a [u8]) -> Option<std::borrow::Cow<'a, str>> {
    const MAX_LEN: usize = 96;
    if n.end_byte() - n.start_byte() > MAX_LEN {
        return None;
    }
    let text = |m: Node| std::str::from_utf8(&code[m.start_byte()..m.end_byte()]).ok();
    match n.kind() {
        "method_invocation" => {
            let name = text(n.child_by_field_name("name")?)?;
            match n.child_by_field_name("object") {
                Some(o) => {
                    let o = text(o)?;
                    if !o
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
                    {
                        return None;
                    }
                    Some(std::borrow::Cow::Owned(format!("{o}.{name}")))
                }
                None => Some(std::borrow::Cow::Borrowed(name)),
            }
        }
        "identifier"
        | "constant"
        | "variable_name"
        | "scoped_identifier"
        | "qualified_identifier"
        | "member_expression"
        | "attribute"
        | "selector_expression" => {
            let t = text(n)?;
            if t.bytes()
                .any(|b| b.is_ascii_whitespace() || matches!(b, b'(' | b'[' | b'?'))
            {
                return None;
            }
            Some(std::borrow::Cow::Borrowed(t))
        }
        _ => None,
    }
}

fn classifies_operator(text: &str, lang: &str, extra: Option<&[RuntimeLabelRule]>) -> bool {
    // Every environment read rule spells `env` in some case; skip the
    // classifier for every other name.
    text.as_bytes()
        .windows(3)
        .any(|w| w.eq_ignore_ascii_case(b"env"))
        && matches!(
            crate::labels::classify(lang, text, extra),
            Some(DataLabel::Source(c)) if c == Cap::OPERATOR_CONFIG
        )
}

/// The child a member read or call is made on.
fn object_child(n: Node) -> Option<Node> {
    ["object", "operand", "value", "receiver", "path", "scope"]
        .iter()
        .find_map(|f| n.child_by_field_name(f))
}

/// True when `n` is the environment object itself: its path classifies as
/// an operator-config source and the path it is read through does not.
/// `process.env` in `process.env.HOME`, `getenv` in `getenv("X")`,
/// `os.environ` in `os.environ.get("X")`, `System.getenv("X")` (Java).
fn is_env_object(n: Node, lang: &str, code: &[u8], extra: Option<&[RuntimeLabelRule]>) -> bool {
    let Some(text) = path_text(n, code) else {
        return false;
    };
    if !classifies_operator(&text, lang, extra) {
        return false;
    }
    if n.kind() == "method_invocation" {
        return true;
    }
    !object_child(n)
        .and_then(|o| path_text(o, code))
        .is_some_and(|t| classifies_operator(&t, lang, extra))
}

fn skip_parens_up(mut n: Node) -> (Node, Option<Node>) {
    let mut parent = n.parent();
    while let Some(p) = parent {
        if p.kind() != "parenthesized_expression" {
            break;
        }
        n = p;
        parent = p.parent();
    }
    (n, parent)
}

fn same(a: Option<Node>, b: Node) -> bool {
    a.is_some_and(|a| a.id() == b.id())
}

/// True when the identifier `n` names a member (`get` in `os.environ.get`,
/// a Ruby method name, a Java method name) rather than a variable.
fn is_member_name(n: Node) -> bool {
    n.parent().is_some_and(|p| {
        ["attribute", "method", "name", "field", "property"]
            .iter()
            .any(|f| same(p.child_by_field_name(f), n))
            && !matches!(p.kind(), "variable_declarator" | "assignment")
    })
}

/// True when the identifier `n` is the variable a declaration or an
/// assignment binds (`a` in `a := os.Getenv("A")`, `const A = ...`): a
/// write, not a read.
fn is_binding_target(n: Node) -> bool {
    let mut child = n;
    let mut parent = n.parent();
    while let Some(p) = parent {
        if !matches!(
            p.kind(),
            "expression_list" | "pattern_list" | "tuple_pattern"
        ) {
            break;
        }
        child = p;
        parent = p.parent();
    }
    parent.is_some_and(|p| {
        let kind = p.kind();
        (kind.contains("declar") || kind.contains("assignment"))
            && ["left", "name", "declarator", "pattern"]
                .iter()
                .any(|f| same(p.child_by_field_name(f), child))
    })
}

/// First positional argument of a call's argument list.
fn first_argument(call: Node) -> Option<Node> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let first = args
        .named_children(&mut cursor)
        .find(|c| !matches!(c.kind(), "comment"));
    first.filter(|c| {
        !matches!(
            c.kind(),
            "keyword_argument"
                | "named_argument"
                | "spread_element"
                | "list_splat"
                | "splat_argument"
        )
    })
}

/// The variable names one environment read takes, from the expression
/// around the environment object `env`: `HOME` for `getenv("HOME")`,
/// `os.environ["HOME"]`, `process.env.HOME` or `const { HOME } =
/// process.env`.  `None` when a name is not a literal (a parameter, a macro,
/// a computed key) or the object is used whole (bound to a variable, spread,
/// passed as an argument, iterated).
fn read_names<'a>(env: Node, lang: &str, code: &'a [u8]) -> Option<Vec<&'a str>> {
    let one = |k: Option<Node>| k.and_then(|k| key_name(k, code)).map(|n| vec![n]);
    // Java `System.getenv(K)`: the node is the call.
    if env.kind() == "method_invocation" {
        return one(first_argument(env));
    }
    let (env, parent) = skip_parens_up(env);
    let p = parent?;
    match p.kind() {
        // `getenv(K)`, `os.Getenv(K)`, `os.getenv(K)`, `env::var(K)`.
        "call_expression" | "call" if same(p.child_by_field_name("function"), env) => {
            one(first_argument(p))
        }
        // Ruby `ENV.fetch(K)`.
        "call" if same(p.child_by_field_name("receiver"), env) => {
            let method = p
                .child_by_field_name("method")
                .and_then(|m| m.utf8_text(code).ok());
            if matches!(
                method,
                Some("fetch" | "[]" | "key?" | "has_key?" | "include?" | "member?")
            ) {
                one(first_argument(p))
            } else {
                None
            }
        }
        // `os.environ[K]`, `process.env[K]`, `$_ENV[K]`, `ENV[K]`.
        "subscript" | "subscript_expression" | "element_reference" | "index_expression" => {
            let mut cursor = p.walk();
            let mut named = p
                .named_children(&mut cursor)
                .filter(|c| c.kind() != "comment");
            if !same(named.next(), env) {
                return None;
            }
            let key = named.next();
            if named.next().is_some() {
                return None;
            }
            one(key)
        }
        // `process.env.K` (JS / TS property read).
        "member_expression" if same(p.child_by_field_name("object"), env) => p
            .child_by_field_name("property")
            .filter(|prop| prop.kind() == "property_identifier")
            .and_then(|prop| prop.utf8_text(code).ok())
            .map(|n| vec![n]),
        // Python `os.environ.get(K)`.
        "attribute" if same(p.child_by_field_name("object"), env) => {
            let method = p
                .child_by_field_name("attribute")
                .and_then(|m| m.utf8_text(code).ok());
            let (p, call) = skip_parens_up(p);
            let call =
                call.filter(|c| c.kind() == "call" && same(c.child_by_field_name("function"), p))?;
            if matches!(method, Some("get" | "setdefault" | "pop")) {
                one(first_argument(call))
            } else {
                None
            }
        }
        // `K in os.environ` (Python).
        "comparison_operator" => {
            let mut cursor = p.walk();
            let named: Vec<Node> = p.named_children(&mut cursor).collect();
            let mut c2 = p.walk();
            let op_is_in = p
                .children(&mut c2)
                .any(|c| !c.is_named() && matches!(c.kind(), "in" | "not in"));
            if op_is_in && named.len() == 2 && named[1].id() == env.id() {
                one(Some(named[0]))
            } else {
                None
            }
        }
        // `K in process.env` (JS / TS).
        "binary_expression"
            if lang != "c" && lang != "cpp" && same(p.child_by_field_name("right"), env) =>
        {
            let op_is_in = p
                .child_by_field_name("operator")
                .and_then(|o| o.utf8_text(code).ok())
                == Some("in");
            if op_is_in {
                one(p.child_by_field_name("left"))
            } else {
                None
            }
        }
        // `const { A, B } = process.env` (JS / TS).
        "variable_declarator" if same(p.child_by_field_name("value"), env) => p
            .child_by_field_name("name")
            .and_then(|pat| destructured_names(pat, code)),
        _ => None,
    }
}

/// The keys an object pattern reads.  A rest element or a computed key
/// gives `None`.
fn destructured_names<'a>(pat: Node, code: &'a [u8]) -> Option<Vec<&'a str>> {
    if pat.kind() != "object_pattern" {
        return None;
    }
    let mut cursor = pat.walk();
    let mut names = Vec::new();
    for c in pat.named_children(&mut cursor) {
        let name = match c.kind() {
            "shorthand_property_identifier_pattern" => c.utf8_text(code).ok(),
            "pair_pattern" => c.child_by_field_name("key").and_then(|k| key_name(k, code)),
            "object_assignment_pattern" => c
                .child_by_field_name("left")
                .filter(|l| l.kind() == "shorthand_property_identifier_pattern")
                .and_then(|l| l.utf8_text(code).ok()),
            "comment" => continue,
            _ => None,
        };
        names.push(name?);
    }
    (!names.is_empty()).then_some(names)
}

/// The variable name a key expression spells when it is a string literal
/// (or a JS property name).
fn key_name<'a>(k: Node, code: &'a [u8]) -> Option<&'a str> {
    let mut k = k;
    while k.kind() == "parenthesized_expression" {
        k = k.named_child(0)?;
    }
    literal_name(k, code)
}

/// True when `name` spells an environment variable name that is operator
/// config: identifier characters only, and not remote input.
fn name_is_operator(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !crate::labels::env_var_holds_remote_input(name)
}

/// The text of a plain string literal (no interpolation, no concatenation),
/// or of a property name.  `None` for anything else.
fn literal_name<'a>(k: Node, code: &'a [u8]) -> Option<&'a str> {
    let kind = k.kind();
    if matches!(kind, "property_identifier" | "string_fragment") {
        return k.utf8_text(code).ok();
    }
    let is_string = matches!(
        kind,
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "encapsed_string"
            | "template_string"
    );
    if !is_string {
        return None;
    }
    // Only quote delimiters and plain content may appear: an interpolation,
    // an escape or a substitution makes the name computed.
    let mut cursor = k.walk();
    for c in k.named_children(&mut cursor) {
        if !matches!(
            c.kind(),
            "string_content"
                | "string_fragment"
                | "interpreted_string_literal_content"
                | "raw_string_literal_content"
                | "string_start"
                | "string_end"
                | "string_value"
        ) {
            return None;
        }
    }
    let text = k.utf8_text(code).ok()?;
    let inner = text
        .trim_start_matches(|c: char| c.is_ascii_alphabetic())
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    Some(inner)
}
