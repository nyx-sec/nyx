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

// Comments become whitespace in a macro's replacement list. Never join the
// surrounding tokens: "a/**/b" still contains two identifiers.
fn replacement(mut text: &str) -> Option<&str> {
    let mut found = None;
    loop {
        text = text.trim_start();
        if text.is_empty() || text.starts_with("//") {
            return found;
        }
        if let Some(comment) = text.strip_prefix("/*") {
            text = comment.split_once("*/")?.1;
            continue;
        }
        let end = text
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(text.len());
        let name = &text[..end];
        if found.is_some() || !identifier(name) {
            return None;
        }
        found = Some(name);
        text = &text[end..];
    }
}

fn selected_branch(node: Node<'_>, code: &[u8]) -> Option<bool> {
    let mut expr = node.child_by_field_name("condition")?;
    let mut negate = false;
    loop {
        match expr.kind() {
            "number_literal" => {
                return crate::cfg_analysis::buffers::parse_c_int(expr.utf8_text(code).ok()?)
                    .map(|n| (n != 0) != negate);
            }
            "parenthesized_expression" => {
                expr = expr
                    .named_children(&mut expr.walk())
                    .find(|n| !n.is_extra())?;
            }
            "unary_expression" if field(expr, "operator", code) == Some("!") => {
                negate = !negate;
                expr = expr.child_by_field_name("argument")?;
            }
            _ => return None,
        }
    }
}

fn dormant_branches(root: Node<'_>, code: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    walk(root, |cursor| {
        let node = cursor.node();
        if condition(node) {
            let alt = node.child_by_field_name("alternative");
            match selected_branch(node, code) {
                Some(false) => {
                    if let Some(cond) = node.child_by_field_name("condition") {
                        spans.push((
                            cond.end_byte(),
                            alt.map_or(node.end_byte(), |a| a.start_byte()),
                        ));
                    }
                }
                Some(true) => {
                    if let Some(alt) = alt {
                        spans.push((alt.start_byte(), alt.end_byte()));
                    }
                }
                None => {}
            }
        }
        true
    });
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && last.1 >= start
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn unsupported_translation(root: Node<'_>, code: &[u8], dormant: &[(usize, usize)]) -> bool {
    let mut inactive = dormant.iter().peekable();
    for (pos, pair) in code.windows(2).enumerate() {
        // Line splicing and trigraphs can alter token boundaries even in comments.
        if pair == b"\\\n"
            || (pair == b"\\\r" && code.get(pos + 2) == Some(&b'\n'))
            || pair == b"??"
        {
            return true;
        }
        if !matches!(pair, b"##" | b"%:")
            && !(pair[0] == b'#' && {
                let tail = code[pos + 1..].trim_ascii_start();
                tail.starts_with(b"/*") || tail.starts_with(b"//")
            })
        {
            continue;
        }
        while inactive.next_if(|(_, end)| *end <= pos).is_some() {}
        if inactive
            .peek()
            .is_some_and(|(begin, end)| *begin <= pos && pos < *end)
        {
            continue;
        }
        if !root
            .descendant_for_byte_range(pos, pos + 1)
            .is_some_and(|node| {
                std::iter::successors(Some(node), |n| n.parent()).any(|n| {
                    matches!(
                        n.kind(),
                        "comment" | "string_literal" | "raw_string_literal" | "char_literal"
                    )
                })
            })
        {
            return true;
        }
    }
    false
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
    changes: Vec<(usize, Option<&'a str>)>,
    targets: HashMap<&'a str, Rc<str>>,
    ranges: Vec<(usize, usize, &'a str)>,
    operands: Vec<(usize, usize)>,
}

#[derive(Default)]
struct Directives<'a> {
    aliases: HashMap<&'a str, Alias<'a>>,
    function_macros: HashSet<&'a str>,
    barriers: Vec<usize>,
    undefs: HashMap<&'a str, Vec<usize>>,
    next_barrier: usize,
}

fn collect(root: Node<'_>, code: &[u8]) -> Operands {
    let mut operands = Operands::new();
    if !code.windows(6).any(|s| s == b"define") {
        return operands;
    }
    // These spellings need translation phases which the grammar does not perform.
    let dormant = dormant_branches(root, code);
    if unsupported_translation(root, code, &dormant) {
        return operands;
    }
    let mut inactive = dormant.iter().peekable();
    let mut macro_sources: HashMap<&str, Vec<&str>> = HashMap::new();

    let mut info = Directives::default();
    let mut declared = HashSet::new();
    walk(root, |cursor| {
        let n = cursor.node();
        while inactive
            .next_if(|(_, end)| *end <= n.start_byte())
            .is_some()
        {}
        if inactive
            .peek()
            .is_some_and(|(start, end)| *start <= n.start_byte() && n.end_byte() <= *end)
        {
            return false;
        }
        match n.kind() {
            "preproc_def" | "preproc_function_def" => {
                if let Some(name) = field(n, "name", code) {
                    let target = if n.kind() == "preproc_function_def" {
                        info.function_macros.insert(name);
                        None
                    } else {
                        let target = field(n, "value", code)
                            .and_then(replacement)
                            .filter(|s| *s != name);
                        if let Some(t) = target {
                            macro_sources.entry(t).or_default().push(name);
                        }
                        target
                    };
                    let alias = info.aliases.entry(name).or_default();
                    // Consecutive definitions with the same replacement cannot invalidate each other.
                    if alias.changes.last().is_none_or(|(_, prev)| *prev != target) {
                        alias.changes.push((n.start_byte(), target));
                    }
                    if let Some(target) = target {
                        alias
                            .targets
                            .entry(target)
                            .or_insert_with(|| Rc::from(target));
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
            "preproc_call" => {
                let directive =
                    field(n, "directive", code).map(|s| s.trim_start_matches('#').trim());
                match (directive, field(n, "argument", code).and_then(replacement)) {
                    (Some("undef"), Some(name)) => {
                        info.undefs.entry(name).or_default().push(n.start_byte())
                    }
                    (Some("line"), _) => {}
                    _ => info.barriers.push(n.start_byte()),
                }
                return false;
            }
            "ERROR" | "preproc_include" | "import_declaration" => {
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
    let mut pending: Vec<_> = info.function_macros.iter().copied().collect();
    while let Some(target) = pending.pop() {
        for &alias in macro_sources.get(target).into_iter().flatten() {
            if info.function_macros.insert(alias) {
                pending.push(alias);
            }
        }
    }
    let macro_names: HashSet<_> = info.aliases.keys().copied().collect();
    info.aliases.retain(|name, alias| {
        alias
            .targets
            .retain(|target, _| !macro_names.contains(target));
        !declared.contains(name) && !alias.targets.is_empty()
    });
    if info.aliases.is_empty() {
        return operands;
    }
    info.region(root, root.end_byte(), code, 0);
    for alias in info.aliases.into_values() {
        // Ranges are emitted in increasing start order. Sweep their union once
        // alongside the source-ordered operands, including overlapping branches.
        let mut ranges = alias.ranges.into_iter().peekable();
        let mut current = None;
        for (at, id) in alias.operands {
            while let Some((_, end, target)) = ranges.next_if(|r| r.0 <= at) {
                if current.is_none_or(|(previous, _)| previous <= end) {
                    current = Some((end, target));
                }
            }
            if let Some((end, name)) = current
                && at < end
            {
                operands.insert(id, Rc::clone(&alias.targets[name]));
            }
        }
    }
    operands
}

type Definitions<'a> = HashMap<&'a str, &'a str>;

impl<'a> Directives<'a> {
    fn record(&mut self, name: &'a str, target: &'a str, start: usize, end: usize) -> usize {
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
        let end = self
            .undefs
            .get(name)
            .and_then(|sites| sites.get(sites.partition_point(|p| *p < start)))
            .map_or(end, |p| end.min(*p));
        let Some(alias) = self.aliases.get_mut(name) else {
            return start;
        };
        let mut next = alias.changes[alias.changes.partition_point(|(at, _)| *at < start)..].iter();
        let end = next
            .find(|(_, value)| *value != Some(target))
            .map_or(end, |(at, _)| end.min(*at));
        if start < end {
            alias.ranges.push((start, end, target));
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
                        && let Some(target) = field(n, "value", code).and_then(replacement)
                        && self
                            .aliases
                            .get(name)
                            .is_some_and(|a| a.targets.contains_key(target))
                    {
                        let until = self.record(name, target, n.end_byte(), end);
                        established.insert(name, (until, target));
                    }
                }
                _ if condition(n) => {
                    let agreed = self.branch(n, code, depth + 1);
                    for (name, target) in agreed {
                        let until = self.record(name, target, n.end_byte(), end);
                        established.insert(name, (until, target));
                    }
                }
                k if k.starts_with("preproc_") => {}
                // A local function-like macro can discard or stringify its
                // arguments. Neither the callee nor a qualified name denotes a
                // bare local operand.
                "call_expression" => {
                    if let Some(f) = n.child_by_field_name("function") {
                        if f.kind() == "identifier"
                            && f.utf8_text(code)
                                .ok()
                                .is_some_and(|name| self.function_macros.contains(name))
                        {
                            return false;
                        }
                        if f.kind() != "identifier"
                            || f.utf8_text(code)
                                .ok()
                                .is_some_and(|s| self.aliases.contains_key(s))
                        {
                            mark_callee_values(f, &mut callees);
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
                | "decltype"
                | "requires_expression" => {}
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
            .filter_map(|(name, (until, target))| (until == end).then_some((name, target)))
            .collect()
    }

    fn branch(&mut self, n: Node<'_>, code: &'a [u8], depth: usize) -> Definitions<'a> {
        if depth >= 64 || n.is_missing() {
            return Definitions::new();
        }
        let alt = n.child_by_field_name("alternative");
        let selected = selected_branch(n, code);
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
        lhs.retain(|name, target| rhs.get(name) == Some(target));
        lhs
    }
}

// In a computed call target, exclude only the operands supplying the
// callable itself. Arguments of an inner call, subscripts and the condition
// of a selection are still ordinary values.
fn mark_callee_values(node: Node<'_>, ids: &mut HashSet<usize>) {
    let mut pending = vec![node];
    while let Some(n) = pending.pop() {
        match n.kind() {
            "identifier" => {
                ids.insert(n.id());
            }
            "parenthesized_expression" => {
                pending.extend(n.named_children(&mut n.walk()).filter(|c| !c.is_extra()));
            }
            "pointer_expression" => {
                pending.extend(n.child_by_field_name("argument"));
            }
            "conditional_expression" => {
                pending.extend(n.child_by_field_name("consequence"));
                pending.extend(n.child_by_field_name("alternative"));
            }
            "comma_expression" => {
                pending.extend(n.child_by_field_name("right"));
            }
            _ => {}
        }
    }
}

/// Only AST positions identified as variable operands have a replacement.
pub(super) fn operand(node: Node<'_>) -> Option<String> {
    CURRENT.with_borrow(|i| i.as_ref()?.get(&node.id()).map(ToString::to_string))
}
