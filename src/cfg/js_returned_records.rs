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

fn children(n: Node) -> impl DoubleEndedIterator<Item = Node> {
    n.named_children(&mut n.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}

pub(super) fn const_binding(n: Node) -> Option<(Node, Node)> {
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

pub(super) fn property_name<'c>(key: Node, code: &'c [u8]) -> Option<&'c str> {
    let name = if key.fkind() == "computed_property_name" {
        children(key).next()?
    } else {
        key
    };
    match name.fkind() {
        "property_identifier" => node_str(name, code).filter(|s| !s.contains('\\')),
        "string" => super::js_host_guard::string_literal(name, code),
        _ => None,
    }
}

pub(super) fn simple_getter<'t, 'c>(node: Node<'t>, code: &'c [u8]) -> Option<(&'c str, Node<'t>)> {
    if node.fkind() != "method_definition" || node.child(0)?.fkind() != "get" {
        return None;
    }
    let mut statements = children(node.child_by_field_name("body")?);
    let ret = statements.next()?;
    if statements.next().is_some() || ret.fkind() != "return_statement" {
        return None;
    }
    let value = children(ret).next()?;
    if !literal(value)
        && value.fkind() != "identifier"
        && field_path(value, code).is_none()
        && !value
            .child_by_field_name("object")
            .is_some_and(|n| value.fkind() == "member_expression" && n.fkind() == "this")
    {
        return None;
    }
    let name = node.child_by_field_name("name")?;
    Some((property_name(name, code)?, value))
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
        path.push(property_name(
            target.child_by_field_name("property")?,
            code,
        )?);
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
fn initial_fields<'t, 'c>(
    object: Node<'t>,
    code: &'c [u8],
    initial: NodeIndex,
    fields: &mut HashMap<String, Option<JsRecordInput>>,
    objects: &mut HashSet<&'c str>,
    getters: &mut HashMap<&'c str, Node<'t>>,
    params: &FactoryParameters<'c>,
) -> bool {
    if object.fkind() != "object" {
        return false;
    }
    let mut dynamic = Vec::new();
    let mut aggregate_has_other_inputs = false;
    for pair in children(object) {
        if pair.fkind() == "spread_element" {
            let Some(value) = children(pair).next() else {
                return false;
            };
            if value.fkind() != "identifier" && field_path(value, code).is_none() {
                return false;
            }
            // Later own data properties override copied properties. Earlier
            // values and reads from the aggregate have lost their identity.
            fields.clear();
            dynamic.clear();
            // A nested write through an earlier own property still cannot
            // change a distinct top-level field of this newly created object.
            // Its value may be replaced by the spread. Calls which could
            // publish the new object disable this projection in `factory`.
            aggregate_has_other_inputs = true;
            continue;
        }
        if let Some((name, value)) = simple_getter(pair, code) {
            aggregate_has_other_inputs = true;
            fields.remove(name);
            objects.remove(name);
            getters.insert(name, value);
            if literal(value) {
                fields.insert(name.into(), None);
            } else if value.fkind() == "identifier"
                && let Some(binding) = node_str(value, code).filter(|s| params.names.contains(s))
            {
                fields.insert(
                    name.into(),
                    Some(JsRecordInput::Binding(initial, binding.into())),
                );
            }
            continue;
        }
        let (Some(key), Some(value)) = (
            pair.child_by_field_name("key").and_then(|key| {
                property_name(key, code).or_else(|| {
                    let param = computed_parameter(key, code)?;
                    params.keys.get(param).copied()
                })
            }),
            pair.child_by_field_name("value"),
        ) else {
            return false;
        };
        if pair.fkind() != "pair" || key == "__proto__" {
            return false;
        }
        fields.remove(key);
        objects.remove(key);
        getters.remove(key);
        if literal(value) {
            fields.insert(key.to_owned(), None);
        } else if static_data(value) {
            objects.insert(key);
        } else if value.fkind() == "identifier" {
            let Some(name) = node_str(value, code) else {
                return false;
            };
            fields.insert(
                key.to_owned(),
                Some(JsRecordInput::Binding(initial, name.into())),
            );
            dynamic.push((key, value));
        } else if field_path(value, code).is_some() {
            dynamic.push((key, value));
        } else {
            // A callback in the initializer could publish a closure over the
            // new record and mutate its fields after construction.
            return false;
        }
    }
    if !aggregate_has_other_inputs
        && let [(key, value)] = dynamic.as_slice()
        && value.fkind() == "member_expression"
        && !fields.contains_key(*key)
        && !objects.contains(key)
    {
        fields.insert((*key).to_owned(), Some(JsRecordInput::Value(initial)));
    }
    true
}

struct FactoryParameters<'c> {
    names: Vec<&'c str>,
    keys: HashMap<&'c str, &'c str>,
}

fn computed_parameter<'c>(key: Node, code: &'c [u8]) -> Option<&'c str> {
    if key.fkind() != "computed_property_name" {
        return None;
    }
    let key = children(key).next()?;
    (key.fkind() == "identifier").then(|| node_str(key, code))?
}

/// Resolve computed parameter keys only when every call supplies the same string.
fn constant_keys<'c>(f: &Factory, sites: &[Node], code: &'c [u8]) -> HashMap<&'c str, &'c str> {
    let computed: HashSet<_> = children(f.possible.initial)
        .filter_map(|p| computed_parameter(p.child_by_field_name("key")?, code))
        .collect();
    let mut keys = HashMap::new();
    if computed.is_empty() {
        return keys;
    }
    let Some(params) = f
        .name_node
        .parent()
        .and_then(|fun| simple_params(fun, code))
    else {
        return keys;
    };
    let mut calls = sites
        .iter()
        .filter(|&&site| site != f.name_node)
        .map(|site| {
            let args = site.parent()?.child_by_field_name("arguments")?;
            Some(
                params
                    .iter()
                    .zip(children(args).take_while(|arg| arg.fkind() != "spread_element"))
                    .filter_map(|(&name, arg)| {
                        if !computed.contains(name) {
                            return None;
                        }
                        Some((name, super::js_host_guard::string_literal(arg, code)?))
                    })
                    .collect::<HashMap<_, _>>(),
            )
        });
    if let Some(Some(first)) = calls.next() {
        keys = first;
        for call in calls {
            let Some(values) = call else {
                return HashMap::new();
            };
            keys.retain(|name, value| values.get(name) == Some(value));
            if keys.is_empty() {
                break;
            }
        }
    }
    keys
}

fn factory<'t, 'c>(
    body: &BodyCfg,
    idx: usize,
    root: Node<'t>,
    code: &'c [u8],
    keys: HashMap<&'c str, &'c str>,
) -> Option<Factory<'t>> {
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
    let mut getters = HashMap::new();
    let mut known = initial_fields(
        object,
        code,
        initial,
        &mut fields,
        &mut objects,
        &mut getters,
        &FactoryParameters {
            names: simple_params(fun, code).unwrap_or_default(),
            keys,
        },
    );
    let mut possible = PossibleInputs {
        initial: object,
        inputs: vec![JsRecordInput::Value(initial)],
        written: HashMap::new(),
        callbacks: Vec::new(),
    };
    let last_spread = children(object)
        .filter(|pair| pair.fkind() == "spread_element")
        .map(|pair| pair.end_byte())
        .next_back();
    let mut nested_through_spread = false;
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
        if expr.fkind() == "call_expression" {
            if nested_through_spread || !getters.is_empty() {
                known = false;
            }
            let mut record_args = Vec::new();
            for (index, arg) in children(expr.child_by_field_name("arguments")?).enumerate() {
                if arg.fkind() == "spread_element" {
                    return None;
                }
                if arg.fkind() == "identifier" && aliases.contains(node_str(arg, code)?) {
                    record_args.push(index);
                }
            }
            if record_args.is_empty() {
                return None;
            }
            possible.callbacks.push(Callback {
                callee: expr.child_by_field_name("function")?,
                node,
                record_args,
            });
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
        if getters.contains_key(path[0]) {
            known = false;
        }
        possible
            .written
            .insert(path[0].to_owned(), statement.start_byte());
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
            [field, _] if objects.contains(field) => {
                nested_through_spread |= last_spread.is_some();
                known &= !nested_through_spread || possible.callbacks.is_empty();
            }
            _ => known = false,
        }
    }
    if known {
        // Read the final value of an own data field at getter invocation.
        for (&name, &value) in &getters {
            if value.start_byte() >= last_spread.unwrap_or_default()
                && value.fkind() == "member_expression"
                && let Some(owner) = value.child_by_field_name("object")
                && (owner.fkind() == "this" || node_str(owner, code) == Some(record))
                && let Some(field) = value
                    .child_by_field_name("property")
                    .and_then(|key| property_name(key, code))
                && !getters.contains_key(field)
                && let Some(input) = fields.get(field).cloned()
            {
                fields.insert(name.into(), input);
            }
        }
    } else {
        fields.clear();
    }
    if fields.is_empty() && plain_keys(object) && possible.callbacks.is_empty() {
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
    inputs: Vec<JsRecordInput>,
    written: HashMap<String, usize>,
    callbacks: Vec<Callback<'t>>,
}

struct Callback<'t> {
    callee: Node<'t>,
    node: NodeIndex,
    record_args: Vec<usize>,
}

fn simple_params<'c>(function: Node, code: &'c [u8]) -> Option<Vec<&'c str>> {
    let mut seen = HashSet::new();
    children(function.child_by_field_name("parameters")?)
        .map(|param| {
            let ident = match param.fkind() {
                "identifier" => param,
                "required_parameter" | "optional_parameter"
                    if param.child_by_field_name("value").is_none() =>
                {
                    param.child_by_field_name("pattern")?
                }
                _ => return None,
            };
            let name = node_str(ident, code)?;
            (ident.fkind() == "identifier" && seen.insert(name)).then_some(name)
        })
        .collect()
}

enum CallbackEffect {
    Observe,
    Store(Option<JsRecordInput>),
    Opaque(JsRecordInput),
}

fn ambient_builtin(name: &str) -> bool {
    // ECMAScript globals and common host functions. An import or parameter
    // with the same spelling is resolved before consulting this list.
    matches!(
        name,
        "AggregateError"
            | "Array"
            | "ArrayBuffer"
            | "Atomics"
            | "BigInt"
            | "BigInt64Array"
            | "BigUint64Array"
            | "Boolean"
            | "DataView"
            | "Date"
            | "Error"
            | "EvalError"
            | "FinalizationRegistry"
            | "Float16Array"
            | "Float32Array"
            | "Float64Array"
            | "Function"
            | "Infinity"
            | "Int16Array"
            | "Int32Array"
            | "Int8Array"
            | "Intl"
            | "Iterator"
            | "JSON"
            | "Map"
            | "Math"
            | "NaN"
            | "Number"
            | "Object"
            | "Promise"
            | "Proxy"
            | "RangeError"
            | "ReferenceError"
            | "Reflect"
            | "RegExp"
            | "Set"
            | "SharedArrayBuffer"
            | "String"
            | "Symbol"
            | "SyntaxError"
            | "TypeError"
            | "URIError"
            | "URL"
            | "URLSearchParams"
            | "Uint16Array"
            | "Uint32Array"
            | "Uint8Array"
            | "Uint8ClampedArray"
            | "WeakMap"
            | "WeakRef"
            | "WeakSet"
            | "atob"
            | "btoa"
            | "clearImmediate"
            | "clearInterval"
            | "clearTimeout"
            | "decodeURI"
            | "decodeURIComponent"
            | "encodeURI"
            | "encodeURIComponent"
            | "escape"
            | "eval"
            | "globalThis"
            | "isFinite"
            | "isNaN"
            | "parseFloat"
            | "parseInt"
            | "undefined"
            | "unescape"
    )
}

impl Callback<'_> {
    fn inputs(
        &self,
        field: &str,
        factory: Node,
        site: Node,
        refs: &HashMap<&str, Vec<Node>>,
        code: &[u8],
    ) -> Option<CallbackEffect> {
        let mut callee = self.callee;
        let receiver = callee.fkind() == "member_expression";
        if receiver {
            callee = callee.child_by_field_name("object")?;
        }
        if callee.fkind() != "identifier" {
            return None;
        }
        let mut name = node_str(callee, code)?;
        let params = simple_params(factory, code)?;
        if let Some(index) = params.iter().position(|&param| param == name) {
            let arguments = children(site.child_by_field_name("arguments")?).collect::<Vec<_>>();
            if arguments.iter().any(|a| a.fkind() == "spread_element") {
                return None;
            }
            let argument = arguments.get(index);
            if argument.is_none_or(|arg| arg.fkind() == "null") {
                let optional = if receiver {
                    self.callee
                } else {
                    self.callee.parent()?
                };
                return optional
                    .children(&mut optional.walk())
                    .any(|token| matches!(token.fkind(), "?." | "optional_chain"))
                    .then_some(CallbackEffect::Observe);
            }
            callee = *argument?;
            if callee.fkind() != "identifier" {
                return None;
            }
            name = node_str(callee, code)?;
        }
        let uses = refs.get(name)?;
        let mut definition = None;
        let mut externally_bound = false;
        for &usage in uses {
            let parent = usage.parent()?;
            match parent.fkind() {
                "function_declaration"
                    if parent.child_by_field_name("name") == Some(usage)
                        && definition.is_none() =>
                {
                    definition = Some(parent)
                }
                "call_expression" if parent.child_by_field_name("function") == Some(usage) => {}
                "member_expression"
                    if receiver && parent.child_by_field_name("object") == Some(usage) => {}
                "arguments" => {}
                "formal_parameters" | "required_parameter" | "optional_parameter" => {
                    let scope = if parent.fkind() == "formal_parameters" {
                        parent.parent()?
                    } else {
                        parent.parent()?.parent()?
                    };
                    externally_bound |= scope.start_byte() <= callee.start_byte()
                        && callee.end_byte() <= scope.end_byte();
                }
                "import_specifier" => {
                    externally_bound |= parent
                        .child_by_field_name("alias")
                        .is_none_or(|alias| alias == usage);
                }
                "import_clause" | "namespace_import" => externally_bound = true,
                _ => return None,
            }
        }
        if receiver {
            // A method on an injected or imported receiver has no local body.
            return (externally_bound && definition.is_none()).then_some(CallbackEffect::Opaque(
                JsRecordInput::Arguments(self.node, None),
            ));
        }
        let Some(function) = definition else {
            // Standard globals have their own semantics. An unused argument
            // to a constructor or a timer cancellation is not a record write.
            if !externally_bound && ambient_builtin(name) {
                return None;
            }
            return Some(CallbackEffect::Opaque(JsRecordInput::Arguments(
                self.node, None,
            )));
        };
        // Only a unique module-local function can explain the effects of an
        // indirect call. A shadowing parameter may designate another target.
        if function.parent()?.fkind() != "program" || externally_bound {
            return None;
        }
        let params = simple_params(function, code)?;
        let mut effect = CallbackEffect::Observe;
        for stmt in children(function.child_by_field_name("body")?) {
            if stmt.fkind() == "return_statement"
                && children(stmt).all(|n| {
                    literal(n)
                        || (n.fkind() == "identifier"
                            && node_str(n, code).is_some_and(|name| params.contains(&name)))
                })
            {
                break;
            }
            let assignment = children(stmt).next()?;
            if stmt.fkind() != "expression_statement"
                || assignment.fkind() != "assignment_expression"
            {
                return None;
            }
            let (base, path) = field_path(assignment.child_by_field_name("left")?, code)?;
            let [key] = path.as_slice() else { return None };
            let base_index = params.iter().position(|&param| param == base)?;
            // Other receivers may have accessors with arbitrary side effects.
            if !self.record_args.contains(&base_index) {
                return None;
            }
            let rhs = assignment.child_by_field_name("right")?;
            let input = if literal(rhs) {
                None
            } else {
                if rhs.fkind() != "identifier" {
                    return None;
                }
                let source = params
                    .iter()
                    .position(|&param| Some(param) == node_str(rhs, code))?;
                let args = self.callee.parent()?.child_by_field_name("arguments")?;
                children(args)
                    .nth(source)
                    .filter(|arg| !literal(*arg))
                    .map(|_| JsRecordInput::Arguments(self.node, Some(source)))
            };
            if *key == field {
                effect = CallbackEffect::Store(input);
            }
        }
        Some(effect)
    }
}

impl PossibleInputs<'_> {
    fn for_field(
        &self,
        field: &str,
        code: &[u8],
        effects: Vec<JsRecordInput>,
        source: &impl Fn(Node) -> Option<crate::labels::DataLabel>,
    ) -> Option<Vec<JsRecordInput>> {
        if !effects.is_empty() || self.initial.fkind() == "call_expression" {
            let mut inputs = self.inputs.clone();
            inputs.extend(effects);
            return Some(inputs);
        }
        // Only the selected accessor or spread can supply input from this
        // initializer. Another dynamic property would share the same SSA value.
        if self.written.contains_key(field) {
            return None;
        }
        let mut open = false;
        let mut spread_path = None;
        for property in children(self.initial) {
            match property.fkind() {
                "spread_element" => {
                    let value = children(property).next()?;
                    if open
                        && (spread_path.is_some()
                            || field_path(value, code).is_none()
                            || source(value).is_none())
                    {
                        return None;
                    }
                    open = true;
                    spread_path = Some(value);
                }
                "method_definition"
                    if property
                        .child_by_field_name("name")
                        .and_then(|n| property_name(n, code))
                        == Some(field)
                        && property
                            .children(&mut property.walk())
                            .any(|n| n.fkind() == "get") =>
                {
                    if open {
                        // A getter replaces the copied field. The aggregate can
                        // represent this read if the spread reads its receiver.
                        let (_, value) = simple_getter(property, code)?;
                        let (base, path) = field_path(value, code)?;
                        let spread = spread_path.take()?;
                        let (owner, prefix) = field_path(spread, code)?;
                        let label = source(spread)?;
                        if owner != base
                            || !path.starts_with(&prefix)
                            || source(value) != Some(label)
                        {
                            return None;
                        }
                    }
                    open = true;
                    spread_path = None;
                }
                "pair"
                    if property
                        .child_by_field_name("key")
                        .is_some_and(|k| property_name(k, code).is_some())
                        && property
                            .child_by_field_name("value")
                            .is_some_and(static_data) =>
                {
                    if property
                        .child_by_field_name("key")
                        .and_then(|k| property_name(k, code))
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

struct FreshRead<'c> {
    statement: Span,
    base: &'c str,
    field: String,
    receiver: Option<&'c str>,
}

/// If the very next expression reads a fresh object's own literal field, no
/// call or alias could have replaced it with the value of a different field.
fn fresh_literal_read<'c>(init: Node, code: &'c [u8]) -> Option<FreshRead<'c>> {
    let (record, object) = const_binding(init)?;
    let base = node_str(record, code)?;
    let next = std::iter::successors(init.next_named_sibling(), |n| n.next_named_sibling())
        .find(|n| !n.is_extra())?;
    let (read, receiver) = match next.fkind() {
        "lexical_declaration" => (const_binding(next)?.1, None),
        "expression_statement" => {
            let expr = children(next).next()?;
            if expr.fkind() != "assignment_expression" {
                return None;
            }
            let left = expr.child_by_field_name("left")?;
            let owner = match left.fkind() {
                "identifier" => left,
                "member_expression" => left.child_by_field_name("object")?,
                _ => return None,
            };
            let owner_name = node_str(owner, code)?;
            if owner.fkind() != "identifier" || owner_name == base {
                return None;
            }
            (expr.child_by_field_name("right")?, Some(owner_name))
        }
        _ => return None,
    };
    let (object_name, path) = field_path(read, code)?;
    let [field] = path.as_slice() else {
        return None;
    };
    if object_name != base || *field == "__proto__" || object.fkind() != "object" {
        return None;
    }
    let mut fixed = false;
    for property in children(object) {
        let key = match property.fkind() {
            "pair" => property
                .child_by_field_name("key")
                .filter(|k| k.fkind() == "property_identifier")?,
            "shorthand_property_identifier" => property,
            _ => return None,
        };
        let name = node_str(key, code)?;
        if name.contains('\\') {
            return None;
        }
        if name == *field {
            fixed = property.child_by_field_name("value").is_some_and(literal);
        }
    }
    fixed.then(|| FreshRead {
        statement: span(next),
        base,
        field: format!("{base}.{field}"),
        receiver,
    })
}

fn clear_fresh_literal_reads(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let mut reads: HashMap<_, _> = bodies
        .iter()
        .flat_map(|body| body.graph.node_weights())
        .filter(|info| {
            info.taint
                .rhs_object_literal
                .as_ref()
                .is_some_and(|obj| !obj.open)
        })
        .filter_map(|info| {
            let (start, end) = info.ast.span;
            let init = root.descendant_for_byte_range(start, end)?;
            Some((init.id(), fresh_literal_read(init, code)?))
        })
        .collect();
    if reads.is_empty() {
        return;
    }

    // In source order, a binding can prove a receiver local until the end of
    // its scope. Shadowing by another local cannot turn it into a global getter.
    let mut local_until: HashMap<_, _> = reads
        .values()
        .filter_map(|read| Some((read.receiver?, 0)))
        .collect();
    let mut clean = HashMap::new();
    let mut pending = vec![root];
    let mut function_end = 0;
    while let Some(node) = pending.pop() {
        if node.fkind() == "with_statement" {
            continue;
        }
        let mut bind = |name: Node, scope: Node| {
            if name.fkind() == "identifier"
                && let Some(end) = node_str(name, code).and_then(|name| local_until.get_mut(name))
            {
                *end = (*end).max(scope.end_byte());
            }
        };
        if node.fkind() == "statement_block"
            && let Some(func) = node.parent()
            && super::lookup_node("typescript", func) == super::Kind::Function
            && func.child_by_field_name("body") == Some(node)
            && let Some(params) = func
                .child_by_field_name("parameters")
                .or_else(|| func.child_by_field_name("parameter"))
        {
            function_end = function_end.max(node.end_byte());
            if params.fkind() == "identifier" {
                bind(params, node);
            } else {
                for param in children(params) {
                    let pattern = param.child_by_field_name("pattern").unwrap_or(param);
                    bind(pattern.child_by_field_name("left").unwrap_or(pattern), node);
                }
            }
        }
        if matches!(node.fkind(), "lexical_declaration" | "variable_declaration")
            && let Some(scope) = node.parent()
            && matches!(scope.fkind(), "statement_block" | "program")
            && (node.fkind() == "lexical_declaration" || function_end >= node.end_byte())
        {
            for declaration in children(node) {
                if let Some(name) = declaration.child_by_field_name("name") {
                    bind(name, scope);
                }
            }
        }
        if let Some(read) = reads.remove(&node.id())
            && read.receiver.is_none_or(|name| {
                local_until
                    .get(name)
                    .is_some_and(|&end| end >= read.statement.1)
            })
        {
            clean.insert(read.statement, (read.base, read.field));
        }
        if reads.is_empty() {
            break;
        }
        pending.extend(children(node).rev());
    }
    if clean.is_empty() {
        return;
    }
    for body in bodies {
        for info in body.graph.node_weights_mut() {
            if let Some((base, field)) = clean.get(&info.ast.span) {
                info.taint
                    .uses
                    .retain(|name| name.as_str() != *base && name != field);
                for arg in &mut info.call.arg_uses {
                    arg.retain(|name| name.as_str() != *base && name != field);
                }
            }
        }
    }
}

pub(super) fn mark(
    bodies: &mut [BodyCfg],
    root: Node,
    code: &[u8],
    source: impl Fn(Node) -> Option<crate::labels::DataLabel>,
) {
    if root.has_error() {
        return;
    }
    clear_fresh_literal_reads(bodies, root, code);
    let candidates: HashMap<_, _> = bodies
        .iter()
        .enumerate()
        .filter_map(|(i, body)| {
            let f = factory(body, i, root, code, HashMap::new())?;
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
    // The stack visits sibling subtrees in reverse source order. The indexed
    // identifier nodes are leaves, so reversing gives a source-ordered list.
    for uses in refs.values_mut() {
        uses.reverse();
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
    let mut member_reads = HashMap::<Span, Vec<(Option<usize>, &str)>>::new();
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
        let keys = constant_keys(&f, sites, code);
        let f = if keys.is_empty() {
            f
        } else {
            factory(&bodies[f.body], f.body, root, code, keys).unwrap_or(f)
        };
        for &n in sites.iter().filter(|&&n| n != f.name_node) {
            let Some((stmt, field, reads)) = caller_read(n, &refs, code) else {
                continue;
            };
            let mut selected = f.fields.get(field).cloned();
            let mut effects = Vec::new();
            let last_write = f.possible.written.get(field).copied().unwrap_or_default();
            if !f.possible.callbacks.iter().all(|cb| {
                let effect = n
                    .parent()
                    .and_then(|site| cb.inputs(field, f.name_node.parent()?, site, &refs, code));
                match effect {
                    Some(CallbackEffect::Observe) => {}
                    Some(CallbackEffect::Opaque(input)) => effects.push(input),
                    Some(CallbackEffect::Store(input)) => {
                        // Only a proven own data field can be replaced exactly.
                        // An accessor or escaped record keeps its ordinary inputs.
                        if selected.is_some() && effects.is_empty() {
                            if cb.callee.start_byte() > last_write {
                                selected = Some(input);
                            }
                        } else {
                            effects.extend(input);
                        }
                    }
                    None => return false,
                }
                true
            }) {
                continue;
            }
            let (exact, inputs) = if effects.is_empty()
                && let Some(operand) = selected
            {
                (true, operand.into_iter().collect())
            } else if let Some(inputs) = f.possible.for_field(field, code, effects, &source) {
                (false, inputs)
            } else {
                continue;
            };
            for input in &inputs {
                if let JsRecordInput::Value(node) | JsRecordInput::Binding(node, _) = *input {
                    bodies[f.body].graph[node].cross_body_operand =
                        crate::cfg::CrossBodyOperand::Export;
                }
            }
            for read in reads {
                let Some(object) = read.child_by_field_name("object") else {
                    continue;
                };
                if node_str(object, code) == Some(field) {
                    continue;
                }
                let Some(consumer) = read.parent() else {
                    continue;
                };
                let index = (consumer.fkind() == "arguments")
                    .then(|| children(consumer).position(|arg| arg == read))
                    .flatten();
                let Some(statement) = std::iter::successors(Some(consumer), |n| n.parent())
                    .find(|n| n.parent().is_some_and(|p| p.fkind() == "statement_block"))
                else {
                    continue;
                };
                // A static property name is not a read of a same-named local.
                // Keep real uses elsewhere in the statement, e.g. f(o.x, x).
                let uses = refs.get(field).map(Vec::as_slice).unwrap_or_default();
                let first = uses.partition_point(|n| n.start_byte() < statement.start_byte());
                if uses
                    .get(first)
                    .is_none_or(|n| n.end_byte() > statement.end_byte())
                {
                    member_reads
                        .entry(span(statement))
                        .or_default()
                        .push((index, field));
                    if let Some(call) = consumer.parent()
                        && consumer.fkind() == "arguments"
                        && call != statement
                    {
                        member_reads
                            .entry(span(call))
                            .or_default()
                            .push((index, field));
                    }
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
            if let Some(reads) = member_reads
                .get(&n.call.callee_span.unwrap_or(n.ast.span))
                .or_else(|| member_reads.get(&n.ast.span))
            {
                for &(arg, field) in reads {
                    n.taint.uses.retain(|name| name != field);
                    if let Some(uses) = arg.and_then(|i| n.call.arg_uses.get_mut(i)) {
                        uses.retain(|name| name != field);
                    }
                }
            }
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
) -> Option<(Node<'t>, &'c str, Vec<Node<'t>>)> {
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
    let mut reads = Vec::new();
    while let Some(binding) = bindings.pop() {
        if !visited.insert(binding) {
            return None;
        }
        let uses = refs.get(node_str(binding, code)?)?;
        let start = uses.partition_point(|n| n.start_byte() < scope.start_byte());
        let end = uses.partition_point(|n| n.end_byte() <= scope.end_byte());
        for &use_site in &uses[start..end] {
            if use_site == binding {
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
                    || !parent.parent().is_some_and(|consumer| {
                        consumer.fkind() == "arguments"
                            || (consumer.fkind() == "variable_declarator"
                                && consumer.child_by_field_name("value") == Some(parent))
                    })
                {
                    return None;
                }
                reads.push(parent);
                let key = property_name(parent.child_by_field_name("property")?, code)?;
                if field.replace(key).is_some_and(|previous| previous != key) {
                    return None;
                }
            }
        }
    }
    Some((statement, field?, reads))
}
