//! Object-like C macros whose replacement is one unambiguous variable name.
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use tree_sitter::{Node, TreeCursor};

type Operands = HashMap<usize, Rc<str>>;

thread_local! {
    static CURRENT: RefCell<Option<Operands>> = const { RefCell::new(None) };
}

pub(super) struct FileScope(Option<Operands>);

impl FileScope {
    pub(super) fn enter(root: Node<'_>, code: &[u8]) -> Self {
        Self(CURRENT.with_borrow_mut(|cell| cell.replace(collect(root, code))))
    }
}

impl Drop for FileScope {
    fn drop(&mut self) {
        CURRENT.with_borrow_mut(|cell| *cell = self.0.take());
    }
}

fn field<'a>(n: Node<'_>, key: &str, code: &'a [u8]) -> Option<&'a str> {
    n.child_by_field_name(key)?
        .utf8_text(code)
        .ok()
        .map(str::trim)
}

fn identifier(s: &str) -> bool {
    let mut chars = s.bytes();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Visit descendants in source order. Returning false skips a subtree. Moving
/// the cursor up reuses its path even for files with very wide declarations.
fn walk(root: Node<'_>, mut visit: impl FnMut(&TreeCursor<'_>) -> bool) {
    let mut cursor = root.walk();
    if !cursor.goto_first_child() {
        return;
    }
    loop {
        if visit(&cursor) && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() || cursor.node() == root {
                return;
            }
        }
    }
}

fn declared_name<'a>(mut d: Node<'_>, code: &'a [u8], names: &mut HashSet<&'a str>) {
    loop {
        match d.kind() {
            "identifier" => {
                if let Ok(name) = d.utf8_text(code) {
                    names.insert(name);
                }
                return;
            }
            "structured_binding_declarator" => {
                let mut cursor = d.walk();
                names.extend(
                    d.named_children(&mut cursor)
                        .filter(|n| n.kind() == "identifier")
                        .filter_map(|n| n.utf8_text(code).ok()),
                );
                return;
            }
            "init_declarator"
            | "pointer_declarator"
            | "reference_declarator"
            | "array_declarator"
            | "function_declarator"
            | "attributed_declarator"
            | "parenthesized_declarator" => {
                let Some(inner) = d.child_by_field_name("declarator").or_else(|| {
                    let mut cursor = d.walk();
                    d.named_children(&mut cursor).find(|c| !c.is_extra())
                }) else {
                    return;
                };
                d = inner;
            }
            _ => return,
        }
    }
}

fn condition(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef"
    )
}

#[derive(Default)]
struct Alias<'a> {
    target: Option<&'a str>,
    ranges: Vec<(usize, usize)>,
    operands: Vec<(usize, usize)>,
}

#[derive(Default)]
struct Directives<'a> {
    aliases: HashMap<&'a str, Alias<'a>>,
    function_macros: HashSet<&'a str>,
    barriers: Vec<usize>,
    next_barrier: usize,
}

fn collect(root: Node<'_>, code: &[u8]) -> Operands {
    let mut operands = Operands::new();
    if !code.windows(6).any(|s| s == b"define") {
        return operands;
    }
    // These spellings need translation phases which the grammar does not perform.
    if code
        .windows(2)
        .any(|s| matches!(s, b"##" | b"??" | b"%:" | b"\\\n"))
        || code.windows(3).any(|s| s == b"\\\r\n")
        || code.split(|&b| b == b'#').skip(1).any(|tail| {
            let tail = tail.trim_ascii_start();
            tail.starts_with(b"/*") || tail.starts_with(b"//")
        })
    {
        return operands;
    }

    let mut info = Directives::default();
    let mut declared = HashSet::new();
    walk(root, |cursor| {
        let n = cursor.node();
        match n.kind() {
            "preproc_def" | "preproc_function_def" => {
                if let Some(name) = field(n, "name", code) {
                    let target = if n.kind() == "preproc_function_def" {
                        info.function_macros.insert(name);
                        None
                    } else {
                        field(n, "value", code).filter(|s| identifier(s) && *s != name)
                    };
                    let entry = info.aliases.entry(name).or_insert_with(|| Alias {
                        target,
                        ..Alias::default()
                    });
                    if entry.target != target {
                        entry.target = None;
                    }
                }
                return false;
            }
            "declaration"
            | "function_definition"
            | "parameter_declaration"
            | "optional_parameter_declaration"
            | "variadic_parameter_declaration"
            | "for_range_loop" => {
                let mut c = n.walk();
                for d in n.children_by_field_name("declarator", &mut c) {
                    declared_name(d, code, &mut declared);
                }
            }
            "ERROR" | "preproc_include" | "preproc_call" | "import_declaration" => {
                info.barriers.push(n.start_byte());
                return false;
            }
            "identifier" if matches!(n.utf8_text(code), Ok("_Pragma" | "__pragma")) => {
                info.barriers.push(n.start_byte());
            }
            _ => {}
        }
        true
    });
    let macro_names: HashSet<_> = info.aliases.keys().copied().collect();
    info.aliases.retain(|name, alias| {
        !declared.contains(name) && alias.target.is_some_and(|t| !macro_names.contains(t))
    });
    if info.aliases.is_empty() {
        return operands;
    }
    info.region(root, root.end_byte(), code, 0);
    for alias in info.aliases.into_values() {
        // Ranges are emitted in increasing start order. Sweep their union once
        // alongside the source-ordered operands, including overlapping branches.
        let Some(target) = alias.target else { continue };
        let target: Rc<str> = target.into();
        let mut ranges = alias.ranges.into_iter().peekable();
        let mut end = 0;
        for (at, id) in alias.operands {
            while let Some((_, next_end)) = ranges.next_if(|r| r.0 <= at) {
                end = end.max(next_end);
            }
            if at < end {
                operands.insert(id, Rc::clone(&target));
            }
        }
    }
    operands
}

type Definitions<'a> = HashSet<&'a str>;

impl<'a> Directives<'a> {
    fn record(&mut self, name: &'a str, start: usize, end: usize) -> usize {
        // Source-order traversal visits each barrier once. Headers and unmodelled
        // directives terminate a proof until an explicit definition re-establishes it.
        while self
            .barriers
            .get(self.next_barrier)
            .is_some_and(|p| *p < start)
        {
            self.next_barrier += 1;
        }
        let end = self
            .barriers
            .get(self.next_barrier)
            .map_or(end, |p| end.min(*p));
        if start < end
            && let Some(alias) = self.aliases.get_mut(name)
        {
            alias.ranges.push((start, end));
        }
        end
    }

    fn region(
        &mut self,
        parent: Node<'_>,
        end: usize,
        code: &'a [u8],
        depth: usize,
    ) -> Definitions<'a> {
        let mut established = HashMap::new();
        let mut callees = HashSet::new();
        let alternative = parent.child_by_field_name("alternative");
        let condition_expr = parent.child_by_field_name("condition");
        let condition_name = parent.child_by_field_name("name");
        walk(parent, |cursor| {
            let n = cursor.node();
            if Some(n) == alternative || Some(n) == condition_expr || Some(n) == condition_name {
                return false;
            }
            match n.kind() {
                "preproc_def" => {
                    if let Some(name) = field(n, "name", code)
                        && self.aliases.contains_key(name)
                    {
                        let until = self.record(name, n.end_byte(), end);
                        established.insert(name, until);
                    }
                }
                _ if condition(n) => {
                    let agreed = self.branch(n, code, depth + 1);
                    for name in agreed {
                        let until = self.record(name, n.end_byte(), end);
                        established.insert(name, until);
                    }
                }
                k if k.starts_with("preproc_") => {}
                // A local function-like macro can discard or stringify its
                // arguments. Neither the callee nor a qualified name denotes a
                // bare local operand.
                "call_expression" => {
                    if let Some(mut f) = n.child_by_field_name("function") {
                        if f.kind() == "identifier"
                            && f.utf8_text(code)
                                .ok()
                                .is_some_and(|name| self.function_macros.contains(name))
                        {
                            return false;
                        }
                        while f.kind() == "parenthesized_expression" {
                            let mut cursor = f.walk();
                            let mut values =
                                f.named_children(&mut cursor).filter(|n| !n.is_extra());
                            let Some(inner) = values.next() else { break };
                            if values.next().is_some() {
                                break;
                            }
                            f = inner;
                        }
                        if f.kind() == "identifier"
                            && f.utf8_text(code)
                                .ok()
                                .is_some_and(|s| self.aliases.contains_key(s))
                        {
                            callees.insert(f.id());
                        }
                    }
                    return true;
                }
                "ERROR"
                | "qualified_identifier"
                | "type_descriptor"
                | "sizeof_expression"
                | "alignof_expression"
                | "noexcept_expression"
                | "decltype" => {}
                "identifier" => {
                    if let Ok(name) = n.utf8_text(code)
                        && let Some(alias) = self.aliases.get_mut(name)
                        && !callees.contains(&n.id())
                    {
                        alias.operands.push((n.start_byte(), n.id()));
                    }
                }
                _ => return true,
            }
            false
        });
        established
            .into_iter()
            .filter_map(|(name, until)| (until == end).then_some(name))
            .collect()
    }

    fn branch(&mut self, n: Node<'_>, code: &'a [u8], depth: usize) -> Definitions<'a> {
        if depth >= 64 || n.is_missing() {
            return Definitions::new();
        }
        let alt = n.child_by_field_name("alternative");
        let selected = match field(n, "condition", code) {
            Some("0") => Some(false),
            Some("1") => Some(true),
            _ => None,
        };
        let mut lhs = if selected == Some(false) {
            Definitions::new()
        } else {
            self.region(
                n,
                alt.map_or(n.end_byte(), |other| other.start_byte()),
                code,
                depth,
            )
        };
        if selected == Some(true) {
            return lhs;
        }
        let Some(alt) = alt else {
            return Definitions::new();
        };
        let rhs = if condition(alt) {
            self.branch(alt, code, depth + 1)
        } else {
            self.region(alt, alt.end_byte(), code, depth)
        };
        if selected == Some(false) {
            return rhs;
        }
        lhs.retain(|name| rhs.contains(name));
        lhs
    }
}

/// Only AST positions identified as variable operands have a replacement.
pub(super) fn operand(node: Node<'_>) -> Option<String> {
    CURRENT.with_borrow(|i| i.as_ref()?.get(&node.id()).map(ToString::to_string))
}
