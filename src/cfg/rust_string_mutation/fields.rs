//! Track projections of a local struct constructed from known string values.
//! Drop the model if the aggregate or a mutable borrow escapes, or if an
//! operation could change the struct without defining its individual fields.
use super::*;

#[derive(Default)]
pub(super) struct Fields {
    slots: HashMap<usize, String>,
    initializers: HashMap<usize, Vec<Definition>>,
    values: HashMap<usize, String>,
}

struct Record<'a> {
    decl: Node<'a>,
    slots: HashMap<&'a str, String>,
    values: Vec<(usize, String)>,
    initializers: Vec<(usize, Vec<Definition>)>,
    accesses: Vec<(usize, String)>,
}

fn initializer<'a>(
    locals: &Locals<'a>,
    record: &Record<'a>,
    value: Node<'a>,
    code: &'a [u8],
) -> Option<Vec<Definition>> {
    let body = value.child_by_field_name("body")?;
    let mut out = Vec::new();
    let mut c = body.walk();
    for f in body.named_children(&mut c).filter(|n| !n.is_extra()) {
        let field = spelling(f.child_by_field_name("field")?, code)?;
        let key = record.slots.get(field)?;
        let v = peel(f.child_by_field_name("value")?)?;
        let uses = match v.fkind() {
            "identifier" if string_value(locals, v, code, 16) => {
                let name = spelling(v, code)?;
                vec![
                    resolve(locals, v, name)
                        .map_or_else(|| name.to_owned(), |d| local_key(locals, d, name)),
                ]
            }
            "string_literal" | "raw_string_literal" => vec![],
            "call_expression" if string_value(locals, v, code, 16) => {
                let f = v.child_by_field_name("function")?;
                let m = f
                    .child_by_field_name("name")
                    .and_then(|n| spelling(n, code));
                match m {
                    Some("new" | "with_capacity") => vec![],
                    Some("from") => {
                        let arg = peel(one_child(v.child_by_field_name("arguments")?)?)?;
                        match arg.fkind() {
                            "string_literal" | "raw_string_literal" => vec![],
                            "identifier" if string_value(locals, arg, code, 16) => {
                                let name = spelling(arg, code)?;
                                vec![resolve(locals, arg, name).map_or_else(
                                    || name.to_owned(),
                                    |d| local_key(locals, d, name),
                                )]
                            }
                            _ => return None,
                        }
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        out.push(Definition {
            target: key.clone(),
            inputs: uses,
            aliases: vec![],
            append: false,
            clear: false,
        });
    }
    (out.len() == record.slots.len()).then_some(out)
}

impl Fields {
    pub(super) fn collect<'a>(
        locals: &Locals<'a>,
        root: Node<'a>,
        candidates: &[Node<'a>],
        code: &'a [u8],
    ) -> Self {
        let mut records = HashMap::new();
        let mut names = HashSet::new();
        let mut visited = HashSet::new();
        for &expr in candidates {
            let Some(base) = expr
                .child_by_field_name("value")
                .filter(|n| n.fkind() == "identifier")
            else {
                continue;
            };
            let Some(name) = spelling(base, code) else {
                continue;
            };
            let Some(decl) = resolve(locals, base, name) else {
                continue;
            };
            if !visited.insert(decl.id()) {
                continue;
            }
            let Some(value) = decl
                .child_by_field_name("value")
                .filter(|v| v.fkind() == "struct_expression")
            else {
                continue;
            };
            let Some(fields) = value.child_by_field_name("body") else {
                continue;
            };
            let mut cursor = fields.walk();
            let slots = fields
                .named_children(&mut cursor)
                .filter_map(|f| {
                    let field = spelling(f.child_by_field_name("field")?, code)?;
                    Some((field, format!("@field:{}:{field}", decl.start_byte())))
                })
                .collect();
            let mut record = Record {
                decl,
                slots,
                values: vec![],
                initializers: vec![],
                accesses: vec![],
            };
            if let Some(defs) = initializer(locals, &record, value, code) {
                record.initializers.push((decl.id(), defs));
                records.insert(decl.id(), record);
                names.insert(name);
            }
        }
        let mut out = Fields::default();
        if records.is_empty() {
            return out;
        }
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.fkind() == "identifier"
                && let Some(name) = spelling(n, code).filter(|n| names.contains(n))
                && let Some(decl) = visible(locals, n, name, true)
                && let Some(r) = records.get_mut(&decl.id())
                && (resolve(locals, n, name) != Some(decl)
                    || record_use(locals, r, n, code).is_none())
            {
                records.remove(&decl.id());
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        for record in records.into_values() {
            out.slots.extend(record.accesses);
            out.initializers.extend(record.initializers);
            out.values.extend(record.values);
        }
        out
    }
    pub(super) fn slot(&self, expr: Node) -> Option<&String> {
        self.slots.get(&expr.id())
    }
    pub(super) fn initializers(&self, stmt: Node) -> Option<&Vec<Definition>> {
        if self.initializers.is_empty() {
            return None;
        }
        self.initializers
            .get(&stmt.id())
            .or_else(|| one_child(stmt).and_then(|n| self.initializers.get(&n.id())))
    }
    pub(super) fn resolve_reads(&self, node: &mut NodeInfo, ast: Node) {
        if self.values.is_empty() {
            return;
        }
        let value = match ast.fkind() {
            "expression_statement" => one_child(ast),
            "let_declaration" => ast.child_by_field_name("value"),
            _ => Some(ast),
        };
        let Some(value) = value else {
            return;
        };
        if let Some(slot) = self.values.get(&value.id()) {
            node.taint.uses = vec![slot.clone()];
        }
        let Some(args) = value.child_by_field_name("arguments") else {
            return;
        };
        let mut c = args.walk();
        let groups: Vec<_> = args
            .named_children(&mut c)
            .filter(|n| !n.is_extra())
            .collect();
        if groups.len() != node.call.arg_uses.len() {
            return;
        }
        for (arg, uses) in groups.into_iter().zip(&mut node.call.arg_uses) {
            if let Some(slot) = self.values.get(&arg.id()) {
                for previous in uses.iter() {
                    node.taint.uses.retain(|n| n != previous);
                }
                *uses = vec![slot.clone()];
                node.taint.uses.push(slot.clone());
            }
        }
    }
}

fn record_use<'a>(
    locals: &Locals<'a>,
    rec: &mut Record<'a>,
    n: Node<'a>,
    code: &'a [u8],
) -> Option<()> {
    let parent = n.parent()?;
    if parent.fkind() == "let_declaration" && parent.child_by_field_name("pattern") == Some(n) {
        return Some(());
    }
    if parent.fkind() == "assignment_expression" && parent.child_by_field_name("left") == Some(n) {
        let v = parent.child_by_field_name("right")?;
        if v.fkind() != "struct_expression"
            || v.child_by_field_name("name")
                .and_then(|n| spelling(n, code))
                != rec
                    .decl
                    .child_by_field_name("value")?
                    .child_by_field_name("name")
                    .and_then(|n| spelling(n, code))
        {
            return None;
        }
        rec.initializers
            .push((parent.id(), initializer(locals, rec, v, code)?));
        return Some(());
    }
    if parent.fkind() != "field_expression" || parent.child_by_field_name("value") != Some(n) {
        return None;
    }
    let field = spelling(parent.child_by_field_name("field")?, code)?;
    let slot = rec.slots.get(field)?;
    rec.accesses.push((parent.id(), slot.clone()));
    let mut value = parent;
    let mut outer = value.parent()?;
    while outer.fkind() == "parenthesized_expression"
        || outer.fkind() == "reference_expression" && !has_mut(outer)
    {
        value = outer;
        outer = value.parent()?;
    }
    match outer.fkind() {
        "field_expression" if outer.child_by_field_name("value") == Some(value) => {
            let call = outer.parent()?;
            let (_, m, _) = method(call, code)?;
            if !matches!(m, "push" | "push_str" | "clear") {
                return None;
            }
            // Only retain mutations that occupy their CFG statement.
            let stmt = call.parent()?;
            if !matches!(
                stmt.fkind(),
                "block" | "expression_statement" | "let_declaration"
            ) {
                return None;
            }
        }
        "arguments" | "let_declaration" => {
            rec.values.push((value.id(), slot.clone()));
        }
        _ => return None,
    }
    Some(())
}
