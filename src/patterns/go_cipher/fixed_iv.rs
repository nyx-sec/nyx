//! Fixed byte slices passed to crypto/cipher encryption modes.

use super::{Confidence, Pattern, PatternCategory, PatternTier, Severity};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub(crate) const STATIC_IV: Pattern = Pattern {
    id: "go.crypto.static_iv",
    description: "A fixed initialization vector is used for CBC or CFB encryption",
    query: r#"(selector_expression operand: (identifier) field: (field_identifier) @f
                    (#any-of? @f "NewCBCEncrypter" "NewCFBEncrypter")) @vuln"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::High,
};

#[derive(Default)]
pub(crate) struct FixedIvs(HashSet<usize>);

impl FixedIvs {
    pub(crate) fn reports(&self, selector: Node) -> bool {
        self.0.contains(&selector.id())
    }

    pub(crate) fn build(root: Node, code: &[u8]) -> Self {
        let imports = crate::cfg::go_imports(root, code)
            .into_iter()
            .map(|i| (i.name, i.path))
            .collect::<HashMap<_, _>>();
        if !imports.values().any(|path| path == "crypto/cipher") {
            return Self::default();
        }
        let mut facts = Facts {
            code,
            imports,
            declarations: HashMap::new(),
            initializers: HashMap::new(),
        };
        let mut identifiers = Vec::new();
        let mut selectors = Vec::new();
        let mut gotos = Vec::new();
        let mut cursor = root.walk();
        loop {
            let n = cursor.node();
            match n.kind() {
                "short_var_declaration"
                | "var_spec"
                | "const_spec"
                | "type_spec"
                | "type_alias" => facts.record_declaration(n),
                "identifier" => identifiers.push(n),
                "goto_statement" => gotos.push(n.start_byte()),
                "selector_expression"
                    if n.child_by_field_name("field").is_some_and(|f| {
                        matches!(f.utf8_text(code), Ok("NewCBCEncrypter" | "NewCFBEncrypter"))
                    }) =>
                {
                    selectors.push(n)
                }
                _ => {}
            }
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    break;
                }
            }
            if cursor.node() == root {
                break;
            }
        }

        let mut calls = Vec::new();
        let mut candidate_names = HashSet::new();
        let mut modes = HashMap::new();
        for selector in selectors {
            let Some((pkg, mode)) = facts.selector(selector) else {
                continue;
            };
            if pkg != "crypto/cipher" {
                continue;
            }
            let function = enclosing_parens(selector);
            let Some(call) = function.parent().filter(|p| {
                p.kind() == "call_expression" && p.child_by_field_name("function") == Some(function)
            }) else {
                continue;
            };
            let Some(args) = call.child_by_field_name("arguments") else {
                continue;
            };
            let mut w = args.walk();
            let mut args = args
                .named_children(&mut w)
                .filter(|n| n.kind() != "comment");
            let (Some(block), Some(iv), None) = (args.next(), args.next(), args.next()) else {
                continue;
            };
            let (Some(block), Some(iv)) = (unparen(block), unparen(iv)) else {
                continue;
            };
            for v in [block, iv] {
                if v.kind() == "identifier"
                    && let Ok(name) = v.utf8_text(code)
                {
                    candidate_names.insert(name);
                }
            }
            modes.insert(iv.id(), (mode == "NewCFBEncrypter", block));
            calls.push((selector, block, iv));
        }

        // Resolve each relevant identifier once, including uses inside closures.
        let mut uses: HashMap<usize, Vec<Node>> = HashMap::new();
        for n in identifiers {
            if n.utf8_text(code)
                .is_ok_and(|name| candidate_names.contains(name))
                && let Some(binding) = facts.binding(n)
            {
                uses.entry(binding.id()).or_default().push(n);
            }
        }
        let mut sizes = HashMap::new();
        let mut block_size = |block: Node| {
            let decl = facts.binding(block)?;
            *sizes.entry(decl.id()).or_insert_with(|| {
                let (call, Some(0)) = *facts.initializers.get(&decl.id())? else {
                    return None;
                };
                if uses
                    .get(&decl.id())?
                    .iter()
                    .copied()
                    .any(possible_assignment)
                {
                    return None;
                }
                let (pkg, f) = facts.selector(unparen(call.child_by_field_name("function")?)?)?;
                match (pkg, f) {
                    ("crypto/aes", "NewCipher") => Some(16),
                    ("crypto/des", "NewCipher" | "NewTripleDESCipher") => Some(8),
                    _ => None,
                }
            })
        };
        // CFB copies the IV. CBC may pass it to a custom Block implementation.
        let read_only: HashSet<_> = modes
            .into_iter()
            .filter_map(|(id, (cfb, block))| (cfb || block_size(block).is_some()).then_some(id))
            .collect();
        let mut locals = HashMap::new();
        let mut result = Self::default();
        for (selector, block, iv) in calls {
            let size = if iv.kind() == "identifier" {
                let Some(decl) = facts.binding(iv) else {
                    continue;
                };
                let Some((size, first_escape, next_escape)) =
                    *locals.entry(decl.id()).or_insert_with(|| {
                        let (initial, None) = *facts.initializers.get(&decl.id())? else {
                            return None;
                        };
                        let size = facts.iv_size(initial)?;
                        let mut escapes = uses
                            .get(&decl.id())?
                            .iter()
                            .filter(|n| !read_only.contains(&n.id()));
                        Some((size, escapes.next().copied(), escapes.next().copied()))
                    })
                else {
                    continue;
                };
                let escape = if first_escape == Some(iv) {
                    next_escape
                } else {
                    first_escape
                };
                if let Some(other) = escape
                    && !before_later_use(decl, selector, other, &gotos)
                {
                    continue;
                }
                size
            } else {
                let Some(size) = facts.iv_size(iv) else {
                    continue;
                };
                size
            };
            let required = block_size(block);
            let fits = match size {
                IvSize::Bytes(n) => n > 0 && required.is_none_or(|size| size == n),
                IvSize::Block(receiver) => {
                    facts
                        .binding(receiver)
                        .is_some_and(|id| Some(id) == facts.binding(block))
                        || block_size(receiver)
                            .is_some_and(|n| required.is_none_or(|size| size == n))
                }
            };
            if fits {
                result.0.insert(selector.id());
            }
        }
        result
    }
}

#[derive(Clone, Copy)]
enum IvSize<'t> {
    Bytes(usize),
    Block(Node<'t>),
}

struct Facts<'t, 'c> {
    code: &'c [u8],
    imports: HashMap<String, String>,
    initializers: HashMap<usize, (Node<'t>, Option<usize>)>,
    // First declaration in each Go statement list. A later := can reassign it.
    declarations: HashMap<(usize, &'c str), (usize, Node<'t>)>,
}

impl<'t, 'c> Facts<'t, 'c> {
    fn record_declaration(&mut self, decl: Node<'t>) {
        let mut w = decl.walk();
        let names: Vec<_> = if let Some(left) = decl.child_by_field_name("left") {
            left.named_children(&mut left.walk())
                .filter(|n| n.kind() == "identifier")
                .collect()
        } else {
            decl.children_by_field_name("name", &mut w).collect()
        };
        let value = match decl.kind() {
            "short_var_declaration" => decl.child_by_field_name("right"),
            "var_spec" => decl.child_by_field_name("value"),
            _ => None,
        };
        if let Some(list) = value {
            let values: Vec<_> = list
                .named_children(&mut list.walk())
                .filter(|n| n.kind() != "comment")
                .collect();
            if values.len() == names.len() {
                self.initializers
                    .extend(names.iter().zip(values).map(|(n, v)| (n.id(), (v, None))));
            } else if let [call] = values.as_slice()
                && call.kind() == "call_expression"
            {
                self.initializers.extend(
                    names
                        .iter()
                        .enumerate()
                        .map(|(i, n)| (n.id(), (*call, Some(i)))),
                );
            }
        }
        for scope in std::iter::successors(decl.parent(), |n| n.parent()) {
            match scope.kind() {
                "var_declaration" | "const_declaration" | "type_declaration"
                | "labeled_statement" => continue,
                "var_spec_list" | "const_spec_list" | "statement_list" => {
                    for &name in &names {
                        if let Ok(text) = name.utf8_text(self.code) {
                            self.declarations
                                .entry((scope.id(), text))
                                .or_insert((decl.end_byte(), name));
                        }
                    }
                    if scope.kind() == "statement_list" {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    fn binding(&self, n: Node<'t>) -> Option<Node<'t>> {
        if n.kind() != "identifier" {
            return None;
        }
        let name = n.utf8_text(self.code).ok()?;
        crate::labels::go_local_binding_with(n, name, self.code, |list, before| {
            self.declarations
                .get(&(list.id(), name))
                .and_then(|(end, id)| (*end <= before).then_some(*id))
        })
    }

    fn selector(&self, selector: Node<'t>) -> Option<(&str, &'c str)> {
        let operand = selector.child_by_field_name("operand")?;
        if selector.kind() != "selector_expression"
            || operand.kind() != "identifier"
            || self.binding(operand).is_some()
        {
            return None;
        }
        let path = self.imports.get(operand.utf8_text(self.code).ok()?)?;
        Some((
            path,
            selector
                .child_by_field_name("field")?
                .utf8_text(self.code)
                .ok()?,
        ))
    }

    fn iv_size(&self, value: Node<'t>) -> Option<IvSize<'t>> {
        let value = unparen(value)?;
        let is_bytes = |ty: Node| {
            ty.kind() == "slice_type"
                && ty
                    .child_by_field_name("element")
                    .is_some_and(|e| matches!(e.utf8_text(self.code), Ok("byte" | "uint8")))
        };
        match value.kind() {
            "type_conversion_expression" if is_bytes(value.child_by_field_name("type")?) => {
                let literal = unparen(value.child_by_field_name("operand")?)?;
                Some(IvSize::Bytes(string_size(literal, self.code)?))
            }
            "composite_literal" if is_bytes(value.child_by_field_name("type")?) => {
                let body = value.child_by_field_name("body")?;
                let mut size = 0;
                for el in body
                    .named_children(&mut body.walk())
                    .filter(|n| n.kind() != "comment")
                {
                    if el.kind() != "literal_element"
                        || !matches!(el.named_child(0)?.kind(), "int_literal" | "rune_literal")
                    {
                        return None;
                    }
                    size += 1;
                }
                Some(IvSize::Bytes(size))
            }
            "call_expression" => {
                let fun = unparen(value.child_by_field_name("function")?)?;
                if fun.kind() != "identifier"
                    || fun.utf8_text(self.code) != Ok("make")
                    || self.binding(fun).is_some()
                {
                    return None;
                }
                let args = value.child_by_field_name("arguments")?;
                let mut w = args.walk();
                let mut args = args
                    .named_children(&mut w)
                    .filter(|n| n.kind() != "comment");
                if !is_bytes(args.next()?) {
                    return None;
                }
                let len = unparen(args.next()?)?;
                let capacity = args.next();
                if args.next().is_some() {
                    return None;
                }
                if let Some(size) = self.length(len) {
                    if capacity
                        .and_then(|n| self.length(n))
                        .is_some_and(|c| c < size)
                    {
                        return None;
                    }
                    return Some(IvSize::Bytes(size));
                }
                let callee = unparen(len.child_by_field_name("function")?)?;
                let receiver = unparen(callee.child_by_field_name("operand")?)?;
                let args = len.child_by_field_name("arguments")?;
                (len.kind() == "call_expression"
                    && callee.kind() == "selector_expression"
                    && receiver.kind() == "identifier"
                    && callee.child_by_field_name("field")?.utf8_text(self.code) == Ok("BlockSize")
                    && args
                        .named_children(&mut args.walk())
                        .all(|n| n.kind() == "comment"))
                .then_some(IvSize::Block(receiver))
            }
            _ => None,
        }
    }

    fn length(&self, n: Node<'t>) -> Option<usize> {
        match n.kind() {
            "int_literal" => {
                let text = n.utf8_text(self.code).ok()?.replace('_', "");
                let (digits, radix) = match text.as_bytes() {
                    [b'0', b'x' | b'X', ..] => (&text[2..], 16),
                    [b'0', b'o' | b'O', ..] => (&text[2..], 8),
                    [b'0', b'b' | b'B', ..] => (&text[2..], 2),
                    [b'0', _, ..] => (&text[1..], 8),
                    _ => (text.as_str(), 10),
                };
                usize::from_str_radix(digits, radix).ok()
            }
            "selector_expression" => match self.selector(n)? {
                ("crypto/aes", "BlockSize") => Some(16),
                ("crypto/des", "BlockSize") => Some(8),
                _ => None,
            },
            _ => None,
        }
    }
}

fn string_size(literal: Node, code: &[u8]) -> Option<usize> {
    match literal.kind() {
        "raw_string_literal" => literal
            .utf8_text(code)
            .ok()?
            .bytes()
            .filter(|b| *b != b'\r')
            .count()
            .checked_sub(2),
        "interpreted_string_literal" => {
            let mut size = 0;
            for n in literal.named_children(&mut literal.walk()) {
                size += match n.kind() {
                    "interpreted_string_literal_content" => n.end_byte() - n.start_byte(),
                    "escape_sequence" => {
                        let escape = n.utf8_text(code).ok()?;
                        if escape.starts_with("\\u") || escape.starts_with("\\U") {
                            char::from_u32(u32::from_str_radix(&escape[2..], 16).ok()?)?.len_utf8()
                        } else {
                            1
                        }
                    }
                    _ => return None,
                };
            }
            Some(size)
        }
        _ => None,
    }
}

fn unparen(mut n: Node) -> Option<Node> {
    while n.kind() == "parenthesized_expression" {
        n = n
            .named_children(&mut n.walk())
            .find(|c| c.kind() != "comment")?;
    }
    Some(n)
}

fn enclosing_parens(mut n: Node) -> Node {
    while let Some(p) = n
        .parent()
        .filter(|p| p.kind() == "parenthesized_expression")
    {
        n = p;
    }
    n
}

fn possible_assignment(ident: Node) -> bool {
    let n = enclosing_parens(ident);
    let Some(parent) = n.parent() else {
        return false;
    };
    if parent.kind() == "unary_expression" {
        return parent
            .child_by_field_name("operator")
            .is_some_and(|op| op.kind() == "&");
    }
    parent.kind() == "expression_list"
        && parent
            .parent()
            .is_some_and(|s| s.child_by_field_name("left") == Some(parent))
}

// Only a synchronous statement directly in the declaration's list is guaranteed to run
// before a later access. An enclosing loop, closure, defer or goto can reorder uses.
fn before_later_use(decl: Node, selector: Node, later: Node, gotos: &[usize]) -> bool {
    let Some(scope) =
        std::iter::successors(decl.parent(), |n| n.parent()).find(|n| n.kind() == "statement_list")
    else {
        return false;
    };
    if gotos
        .get(gotos.partition_point(|&p| p < scope.start_byte()))
        .is_some_and(|&p| p < scope.end_byte())
    {
        return false;
    }
    let mut n = selector;
    while let Some(p) = n.parent() {
        if p == scope {
            return matches!(
                n.kind(),
                "expression_statement"
                    | "short_var_declaration"
                    | "var_declaration"
                    | "assignment_statement"
                    | "return_statement"
            ) && n.end_byte() <= later.start_byte();
        }
        if matches!(
            p.kind(),
            "func_literal" | "block" | "defer_statement" | "go_statement"
        ) {
            return false;
        }
        n = p;
    }
    false
}
