//! Source values of own data fields in straight-line local record factories.
use super::fast_kind::FastKind;
use super::helpers::node_str;
use super::{BodyCfg, JsRecordInput, JsRecordRead, StmtKind};
use petgraph::graph::NodeIndex;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

type Span = (usize, usize);

fn span(n: Node) -> Span {
    (n.start_byte(), n.end_byte())
}

fn children(n: Node) -> impl Iterator<Item = Node> {
    n.named_children(&mut n.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}

fn const_binding(n: Node) -> Option<(Node, Node)> {
    if n.fkind() != "lexical_declaration" || n.child_by_field_name("kind")?.fkind() != "const" {
        return None;
    }
    let mut decls = children(n);
    let d = decls.next()?;
    if decls.next().is_some() {
        return None;
    }
    let binding = d.child_by_field_name("name")?;
    (binding.fkind() == "identifier").then_some((binding, d.child_by_field_name("value")?))
}

fn literal(n: Node) -> bool {
    matches!(n.fkind(), "number" | "string" | "true" | "false" | "null")
}

fn plain_keys(n: Node) -> bool {
    n.fkind() == "object"
        && children(n).all(|pair| {
            pair.fkind() == "pair"
                && pair
                    .child_by_field_name("key")
                    .is_some_and(|k| k.fkind() == "property_identifier")
        })
}

fn static_data(value: Node) -> bool {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        if literal(value) {
            continue;
        }
        if !plain_keys(value) {
            return false;
        }
        pending.extend(children(value).filter_map(|p| p.child_by_field_name("value")));
    }
    true
}

struct Factory<'t> {
    name_node: Node<'t>,
    body: usize,
    entry: usize,
    fields: HashMap<String, Option<JsRecordInput>>,
    possible: PossibleInputs<'t>,
}

fn field_path<'c>(mut target: Node, code: &'c [u8]) -> Option<(&'c str, Vec<&'c str>)> {
    let mut path = Vec::new();
    while target.fkind() == "member_expression" {
        path.push(node_str(target.child_by_field_name("property")?, code)?);
        target = target.child_by_field_name("object")?;
    }
    if target.fkind() != "identifier" || path.is_empty() {
        return None;
    }
    path.reverse();
    Some((node_str(target, code)?, path))
}

// The initializer has one aggregate SSA value. Only use it for a field
// when every other field is literal data and the field is its only input.
fn initial_fields<'c>(
    object: Node,
    code: &'c [u8],
    initial: NodeIndex,
    fields: &mut HashMap<String, Option<JsRecordInput>>,
    objects: &mut HashSet<&'c str>,
) -> bool {
    if !plain_keys(object) {
        return false;
    }
    let mut dynamic = Vec::new();
    for pair in children(object) {
        let (Some(key), Some(value)) = (
            pair.child_by_field_name("key")
                .and_then(|k| node_str(k, code)),
            pair.child_by_field_name("value"),
        ) else {
            return false;
        };
        fields.remove(key);
        objects.remove(key);
        if literal(value) {
            fields.insert(key.to_owned(), None);
        } else if static_data(value) {
            objects.insert(key);
        } else if value.fkind() == "identifier" || field_path(value, code).is_some() {
            dynamic.push((key, value));
        } else {
            // A callback in the initializer could publish a closure over the
            // new record and mutate its fields after construction.
            return false;
        }
    }
    if let [(key, value)] = dynamic.as_slice()
        && matches!(value.fkind(), "identifier" | "member_expression")
        && !fields.contains_key(*key)
        && !objects.contains(key)
    {
        let operand = if value.fkind() == "identifier" {
            let Some(name) = node_str(*value, code) else {
                return false;
            };
            JsRecordInput::Binding(initial, name.into())
        } else {
            JsRecordInput::Value(initial)
        };
        fields.insert((*key).to_owned(), Some(operand));
    }
    true
}

fn factory<'t>(body: &BodyCfg, idx: usize, root: Node<'t>, code: &[u8]) -> Option<Factory<'t>> {
    let (start, end) = body.meta.span;
    let fun = root.descendant_for_byte_range(start, end)?;
    if fun.fkind() != "function_declaration"
        || fun.parent()? != root
        || fun.children(&mut fun.walk()).any(|n| n.fkind() == "async")
    {
        return None;
    }
    let statements: Vec<_> = children(fun.child_by_field_name("body")?).collect();
    let [init, middle @ .., ret] = statements.as_slice() else {
        return None;
    };
    if middle.is_empty() || ret.fkind() != "return_statement" {
        return None;
    }
    let (binding, object) = const_binding(*init)?;
    let record = node_str(binding, code)?;
    let returned = children(*ret).next()?;
    if returned.fkind() != "identifier"
        || node_str(returned, code)? != record
        || !matches!(object.fkind(), "object" | "call_expression")
    {
        return None;
    }

    let nodes: HashMap<_, _> = body
        .graph
        .node_indices()
        .map(|i| (body.graph[i].ast.span, i))
        .collect();
    let initial = *nodes.get(&span(*init))?;
    if body.graph[initial].taint.defines.as_deref() != Some(record) {
        return None;
    }
    let mut fields = HashMap::new();
    let mut objects = HashSet::new();
    let mut known = initial_fields(object, code, initial, &mut fields, &mut objects);
    let mut possible = PossibleInputs {
        initial: object,
        escaped: false,
        inputs: vec![JsRecordInput::Value(initial)],
        written: HashSet::new(),
        callbacks: Vec::new(),
    };
    let mut aliases = HashSet::from([record]);
    for &statement in middle {
        if let Some((binding, value)) = const_binding(statement) {
            if value.fkind() != "identifier" || !aliases.contains(node_str(value, code)?) {
                return None;
            }
            aliases.insert(node_str(binding, code)?);
            continue;
        }
        if statement.fkind() != "expression_statement" {
            return None;
        }
        let expr = children(statement).next()?;
        let node = *nodes.get(&span(statement))?;
        if expr.fkind() == "call_expression"
            && children(expr.child_by_field_name("arguments")?).any(|arg| {
                arg.fkind() == "identifier"
                    && node_str(arg, code).is_some_and(|name| aliases.contains(name))
            })
        {
            known = false;
            possible.escaped = true;
            possible
                .callbacks
                .push(expr.child_by_field_name("function")?);
            possible.inputs.push(JsRecordInput::Arguments(node));
            continue;
        }
        if expr.fkind() != "assignment_expression" {
            return None;
        }
        let left = expr.child_by_field_name("left")?;
        let (owner, path) = field_path(left, code)?;
        if !aliases.contains(owner)
            || body.graph[node].taint.defines.as_deref()
                != super::helpers::member_expr_text(left, code).as_deref()
        {
            return None;
        }
        possible.written.insert(path[0].to_owned());
        possible.inputs.push(JsRecordInput::Value(node));
        let value = expr.child_by_field_name("right")?;
        let simple_value = literal(value)
            || match value.fkind() {
                "identifier" => !aliases.contains(node_str(value, code)?),
                "member_expression" => {
                    field_path(value, code).is_some_and(|(base, _)| !aliases.contains(base))
                }
                _ => false,
            };
        known &= simple_value;
        match path.as_slice() {
            [field] if known => {
                objects.remove(field);
                fields.insert(
                    (*field).to_owned(),
                    (!literal(value)).then_some(JsRecordInput::Value(node)),
                );
            }
            [field, _] if objects.contains(field) => {}
            _ => known = false,
        }
    }
    if !known {
        fields.clear();
    }
    if fields.is_empty() && plain_keys(object) && !possible.escaped {
        return None;
    }
    Some(Factory {
        name_node: fun.child_by_field_name("name")?,
        body: idx,
        entry: start,
        fields,
        possible,
    })
}

struct PossibleInputs<'t> {
    initial: Node<'t>,
    escaped: bool,
    inputs: Vec<JsRecordInput>,
    written: HashSet<String>,
    callbacks: Vec<Node<'t>>,
}

impl PossibleInputs<'_> {
    fn for_field(
        &self,
        field: &str,
        code: &[u8],
        refs: &HashMap<&str, Vec<Node>>,
    ) -> Option<Vec<JsRecordInput>> {
        // A known local implementation has its own summary. Only an opaque
        // callback justifies treating all of its arguments as possible writes.
        if !self.callbacks.iter().all(|callback| {
            callback.fkind() == "identifier"
                && node_str(*callback, code).is_some_and(|name| {
                    !matches!(
                        name,
                        "Object" | "String" | "Number" | "Boolean" | "parseInt" | "parseFloat"
                    ) && refs.get(name).is_some_and(|uses| {
                        uses.iter().all(|reference| {
                            reference.parent().is_some_and(|p| match p.fkind() {
                                "call_expression" => {
                                    p.child_by_field_name("function") == Some(*reference)
                                }
                                "formal_parameters" | "required_parameter"
                                | "optional_parameter" | "import_specifier" | "import_clause" => {
                                    true
                                }
                                _ => false,
                            })
                        })
                    })
                })
        }) {
            return None;
        }

        if self.escaped || self.initial.fkind() == "call_expression" {
            return Some(self.inputs.clone());
        }
        // Only the selected accessor or spread can supply input from this
        // initializer. Another dynamic property would share the same SSA value.
        if self.written.contains(field) {
            return None;
        }
        let mut open = false;
        for property in children(self.initial) {
            match property.fkind() {
                "spread_element" => {
                    if open {
                        return None;
                    }
                    open = true;
                }
                "method_definition"
                    if property
                        .child_by_field_name("name")
                        .and_then(|n| node_str(n, code))
                        == Some(field)
                        && property
                            .children(&mut property.walk())
                            .any(|n| n.fkind() == "get") =>
                {
                    if open {
                        return None;
                    }
                    open = true;
                }
                "pair"
                    if property
                        .child_by_field_name("key")
                        .is_some_and(|k| k.fkind() == "property_identifier")
                        && property
                            .child_by_field_name("value")
                            .is_some_and(static_data) =>
                {
                    if property
                        .child_by_field_name("key")
                        .and_then(|k| node_str(k, code))
                        == Some(field)
                    {
                        open = false;
                    }
                }
                _ => return None,
            }
        }
        open.then(|| vec![self.inputs[0].clone()])
    }
}

pub(super) fn mark(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    if root.has_error() {
        return;
    }
    let candidates: HashMap<_, _> = bodies
        .iter()
        .enumerate()
        .filter_map(|(i, body)| {
            let f = factory(body, i, root, code)?;
            Some((node_str(f.name_node, code)?, f))
        })
        .collect();
    if candidates.is_empty() || !super::js_host_guard::stable_builtins_except(root, code, |_| false)
    {
        return;
    }
    let mut refs: HashMap<&str, Vec<Node>> = HashMap::new();
    let mut pending = vec![root];
    while let Some(n) = pending.pop() {
        if matches!(
            n.fkind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) && let Some(name) = node_str(n, code)
        {
            refs.entry(name).or_default().push(n);
        }
        pending.extend(n.named_children(&mut n.walk()));
    }
    // Top-level function declarations in ordinary browser scripts are writable
    // through the global object. Only resolve a module-local declaration.
    let module = children(root)
        .any(|n| matches!(n.fkind(), "import_statement" | "export_statement"))
        || refs.get("require").is_some_and(|uses| {
            uses.iter().all(|n| {
                n.parent().is_some_and(|call| {
                    call.fkind() == "call_expression"
                        && call.child_by_field_name("function") == Some(*n)
                })
            })
        });
    if !module {
        return;
    }
    let mut projected = HashMap::new();
    for (name, f) in candidates {
        let Some(sites) = refs.get(name) else {
            continue;
        };
        if sites.iter().any(|&n| {
            n != f.name_node
                && !n.parent().is_some_and(|p| {
                    p.fkind() == "call_expression" && p.child_by_field_name("function") == Some(n)
                })
        }) {
            continue;
        }
        for &n in sites.iter().filter(|&&n| n != f.name_node) {
            let Some((stmt, field)) = caller_read(n, &refs, code) else {
                continue;
            };
            let (exact, inputs) = if let Some(operand) = f.fields.get(field) {
                (true, operand.iter().cloned().collect())
            } else if let Some(inputs) = f.possible.for_field(field, code, &refs) {
                (false, inputs)
            } else {
                continue;
            };
            for input in &inputs {
                if let JsRecordInput::Value(node) | JsRecordInput::Binding(node, _) = *input {
                    bodies[f.body].graph[node].js_record_operand = true;
                }
            }
            projected.insert(
                span(stmt),
                JsRecordRead {
                    factory_start: f.entry,
                    exact,
                    inputs,
                },
            );
        }
    }
    for body in bodies {
        for n in body.graph.node_weights_mut() {
            if n.kind == StmtKind::Call
                && n.taint.defines.is_some()
                && let Some(projection) = projected.get(&n.ast.span)
            {
                n.js_record_read = Some(Box::new(projection.clone()));
            }
        }
    }
}

// Only specialize a call whose result is observed as one direct field value.
fn caller_read<'t, 'c>(
    function: Node<'t>,
    refs: &HashMap<&str, Vec<Node<'t>>>,
    code: &'c [u8],
) -> Option<(Node<'t>, &'c str)> {
    let call = function.parent()?;
    let decl = call.parent()?;
    let statement = decl.parent()?;
    let (name, value) = const_binding(statement)?;
    if value != call || statement.parent()?.fkind() != "statement_block" {
        return None;
    }
    let scope = statement.parent()?;
    let mut bindings = vec![name];
    let mut visited = HashSet::new();
    let mut field = None;
    while let Some(binding) = bindings.pop() {
        if !visited.insert(binding) {
            return None;
        }
        for &use_site in refs.get(node_str(binding, code)?)? {
            if use_site == binding
                || use_site.start_byte() < scope.start_byte()
                || use_site.end_byte() > scope.end_byte()
            {
                continue;
            }
            if use_site.start_byte() <= binding.end_byte() {
                return None;
            }
            let parent = use_site.parent()?;
            if parent.fkind() == "variable_declarator"
                && parent.child_by_field_name("value") == Some(use_site)
            {
                let declaration = parent.parent()?;
                if declaration.parent() != Some(scope) {
                    return None;
                }
                bindings.push(const_binding(declaration)?.0);
            } else {
                if parent.fkind() != "member_expression"
                    || parent.child_by_field_name("object") != Some(use_site)
                    || parent.parent()?.fkind() != "arguments"
                {
                    return None;
                }
                let key = node_str(parent.child_by_field_name("property")?, code)?;
                if field.replace(key).is_some_and(|previous| previous != key) {
                    return None;
                }
            }
        }
    }
    Some((statement, field?))
}
