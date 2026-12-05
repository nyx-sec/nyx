//! Literal string fields of Go records returned by a concrete method.
//!
//! Keep return positions separate while following local value construction.
//! Unknown values, including interface dispatch, never establish a fixed field.

use super::*;

#[path = "go_returned_records.rs"]
mod returned_records;

#[derive(Default, Clone)]
enum Value {
    #[default]
    Unknown,
    Nil,
    String,
    Record(RecordFields),
}

struct Functions<'a, 't> {
    model: Model<'a, 't>,
    functions: HashMap<(String, String), Option<Node<'t>>>,
    package: &'a str,
    records: &'a BTreeMap<String, Shape>,
    active: std::cell::RefCell<Vec<usize>>,
}

impl<'a, 't> Functions<'a, 't> {
    fn new(
        root: Node<'t>,
        code: &'a [u8],
        package: &'a str,
        records: &'a BTreeMap<String, Shape>,
    ) -> Self {
        let mut functions = HashMap::new();
        for function in root
            .named_children(&mut root.walk())
            .filter(|n| matches!(n.kind(), "method_declaration" | "function_declaration"))
        {
            let Some(name) = function
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code))
            else {
                continue;
            };
            let receiver = if let Some(list) = function.child_by_field_name("receiver") {
                let Some(mut ty) = list
                    .named_child(0)
                    .and_then(|p| p.child_by_field_name("type"))
                else {
                    continue;
                };
                if ty.kind() == "pointer_type" {
                    let Some(t) = ty.named_child(0) else { continue };
                    ty = t;
                }
                if ty.kind() != "type_identifier" {
                    continue;
                }
                format!("{package}::{}", node_str(ty, code).unwrap_or_default())
            } else {
                String::new()
            };
            functions
                .entry((receiver, name.to_owned()))
                .and_modify(|f| *f = None)
                .or_insert(Some(function));
        }
        Self {
            model: Model::new(
                root,
                code,
                import_bindings(go_imports(root, code), None),
                None,
            ),
            functions,
            package,
            records,
            active: Default::default(),
        }
    }

    fn items(&self, node: Node<'t>) -> Vec<Node<'t>> {
        node.named_children(&mut node.walk())
            .filter(|n| !n.is_extra())
            .collect()
    }

    fn shape(&self, ty: Node<'t>) -> Option<Shape> {
        if ty.kind() != "type_identifier" {
            return None;
        }
        if self.model.binding(ty).is_some() {
            return record_shape(self.model.resolved_type(ty), self.model.code);
        }
        let name = node_str(ty, self.model.code)?;
        if crate::labels::go_local_binding(ty, name, self.model.code).is_some() {
            return None;
        }
        self.records.get(name).cloned()
    }

    fn returns(&self, f: Node<'t>, budget: &mut usize) -> Option<Vec<Value>> {
        {
            let mut active = self.active.borrow_mut();
            if active.len() >= 12 || active.contains(&f.id()) {
                return None;
            }
            active.push(f.id());
        }
        let result = self
            .return_values(f, budget)
            .or_else(|| self.returned_records(f, budget));
        self.active.borrow_mut().pop();
        result
    }

    fn return_values(&self, f: Node<'t>, budget: &mut usize) -> Option<Vec<Value>> {
        let result = f.child_by_field_name("result")?;
        if result.kind() == "parameter_list"
            && self
                .items(result)
                .iter()
                .any(|p| p.child_by_field_name("name").is_some())
        {
            return None;
        }
        let body = f.child_by_field_name("body")?;
        if body.end_byte() - body.start_byte() > 8192 {
            return None;
        }
        let mut pending = vec![body];
        while let Some(node) = pending.pop() {
            *budget = budget.checked_sub(1)?;
            if matches!(
                node.kind(),
                "func_literal" | "defer_statement" | "go_statement" | "goto_statement"
            ) || (node.kind() == "unary_expression"
                && node
                    .child_by_field_name("operator")
                    .and_then(|n| node_str(n, self.model.code))
                    == Some("&"))
            {
                return None;
            }
            // Selecting a method can take an implicit pointer to a local record.
            // A saved method value can mutate that record at a later call.
            if node.kind() == "selector_expression" {
                let mut base = node.child_by_field_name("operand")?;
                while matches!(
                    base.kind(),
                    "selector_expression" | "parenthesized_expression"
                ) {
                    base = base.named_child(0)?;
                }
                let own_field_write = node.parent().is_some_and(|p| {
                    p.parent().is_some_and(|s| {
                        s.kind() == "assignment_statement"
                            && s.child_by_field_name("left") == Some(p)
                    })
                });
                if !own_field_write
                    && base.kind() == "identifier"
                    && self.model.binding(base).is_some_and(|b| b.start != 0)
                {
                    return None;
                }
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        let mut vars = HashMap::new();
        let list = body.named_child(0)?;
        for stmt in self.items(list) {
            match stmt.kind() {
                "return_statement" => {
                    let mut values = self.values(stmt.named_child(0)?, &vars, budget)?;
                    let results = if result.kind() == "parameter_list" {
                        self.items(result)
                            .into_iter()
                            .map(|decl| decl.child_by_field_name("type"))
                            .collect::<Option<Vec<_>>>()?
                    } else {
                        vec![result]
                    };
                    if results.len() != values.len() {
                        return None;
                    }
                    for (value, ty) in values.iter_mut().zip(results) {
                        if matches!(value, Value::Nil)
                            && !(ty.kind() == "type_identifier"
                                && node_str(ty, self.model.code) == Some("error")
                                && self.model.binding(ty).is_none())
                        {
                            *value = Value::Unknown;
                        }
                    }
                    return Some(values);
                }
                "if_statement" => {
                    // An explicit nil returned by a callee makes this error arm unreachable.
                    if stmt.child_by_field_name("initializer").is_some()
                        || stmt.child_by_field_name("alternative").is_some()
                    {
                        return None;
                    }
                    let condition = stmt.child_by_field_name("condition")?;
                    let left = condition.child_by_field_name("left")?;
                    let right = condition.child_by_field_name("right")?;
                    if left.kind() != "identifier"
                        || right.kind() != "nil"
                        || self.model.binding(right).is_some()
                        || condition
                            .child_by_field_name("operator")
                            .and_then(|n| node_str(n, self.model.code))
                            != Some("!=")
                        || !matches!(vars.get(node_str(left, self.model.code)?), Some(Value::Nil))
                    {
                        return None;
                    }
                }
                "short_var_declaration" | "assignment_statement" => {
                    let lhs = self.items(stmt.child_by_field_name("left")?);
                    let rhs = self.values(stmt.child_by_field_name("right")?, &vars, budget)?;
                    if rhs.len() != lhs.len() {
                        return None;
                    }
                    for (target, value) in lhs.into_iter().zip(rhs) {
                        let name = node_str(target, self.model.code)?;
                        if target.kind() == "identifier" {
                            if stmt.kind() != "short_var_declaration" || vars.contains_key(name) {
                                return None;
                            }
                            if name != "_" {
                                vars.insert(name, value);
                            }
                        } else if target.kind() == "selector_expression"
                            && stmt
                                .child_by_field_name("operator")
                                .and_then(|n| node_str(n, self.model.code))
                                == Some("=")
                        {
                            let owner = target.child_by_field_name("operand")?;
                            let field =
                                node_str(target.child_by_field_name("field")?, self.model.code)?;
                            let Some(Value::Record(fields)) =
                                vars.get_mut(node_str(owner, self.model.code)?)
                            else {
                                return None;
                            };
                            *fields.get_mut(field)? = matches!(value, Value::String);
                        } else {
                            return None;
                        }
                    }
                }
                _ => return None,
            }
        }
        None
    }

    fn values(
        &self,
        list: Node<'t>,
        vars: &HashMap<&'a str, Value>,
        budget: &mut usize,
    ) -> Option<Vec<Value>> {
        let nodes = self.items(list);
        if nodes.len() == 1 && nodes[0].kind() == "call_expression" {
            return self.call(nodes[0], vars, budget);
        }
        nodes
            .into_iter()
            .map(|v| self.value(v, vars, budget))
            .collect()
    }

    fn call(
        &self,
        call: Node<'t>,
        vars: &HashMap<&'a str, Value>,
        budget: &mut usize,
    ) -> Option<Vec<Value>> {
        let func = call.child_by_field_name("function")?;
        let (receiver, name) = if func.kind() == "identifier" {
            let name = node_str(func, self.model.code)?;
            if self.model.binding(func).is_some() {
                return Some(vec![Value::Unknown]);
            }
            (String::new(), name)
        } else {
            let operand = func.child_by_field_name("operand")?;
            // Methods may update a local through an implicit address.
            if vars.contains_key(node_str(operand, self.model.code)?) {
                return None;
            }
            let receiver = self
                .model
                .concrete_method_receiver(call, self.package, true, None)?;
            (
                receiver,
                node_str(func.child_by_field_name("field")?, self.model.code)?,
            )
        };
        let Some(Some(f)) = self.functions.get(&(receiver, name.to_owned())) else {
            return Some(vec![Value::Unknown]);
        };
        self.returns(*f, budget)
    }

    fn value(
        &self,
        node: Node<'t>,
        vars: &HashMap<&'a str, Value>,
        budget: &mut usize,
    ) -> Option<Value> {
        *budget = budget.checked_sub(1)?;
        let n = unwrap(node);
        match n.kind() {
            "interpreted_string_literal" | "raw_string_literal" => Some(Value::String),
            "nil" if self.model.binding(n).is_none() => Some(Value::Nil),
            "identifier" => Some(
                vars.get(node_str(n, self.model.code)?)
                    .cloned()
                    .unwrap_or_default(),
            ),
            "composite_literal" => {
                let ty = n.child_by_field_name("type")?;
                if ty.kind() != "type_identifier" {
                    return Some(Value::Unknown);
                }
                let Some(shape) = self.shape(ty) else {
                    return Some(Value::Unknown);
                };
                let mut fields: RecordFields = shape.iter().cloned().collect();
                for (index, el) in self
                    .items(n.child_by_field_name("body")?)
                    .into_iter()
                    .enumerate()
                {
                    let (key, v) = if el.kind() == "keyed_element" {
                        (
                            node_str(unwrap(el.child_by_field_name("key")?), self.model.code)?,
                            el.child_by_field_name("value")?,
                        )
                    } else {
                        (shape.get(index)?.0.as_str(), el)
                    };
                    if !matches!(self.value(v, vars, budget)?, Value::String) {
                        *fields.get_mut(key)? = false;
                    }
                }
                Some(Value::Record(fields))
            }
            "call_expression" => {
                let values = self.call(n, vars, budget)?;
                (values.len() == 1)
                    .then(|| values.into_iter().next())
                    .flatten()
            }
            "selector_expression" => Some(Value::Unknown),
            "type_conversion_expression" => Some(Value::Unknown),
            _ => None,
        }
    }
}

// Field order matters for positional composite literals. Package-level
// shadowing of the predeclared string type is excluded in package_results.
type Shape = Vec<(String, bool)>;

fn record_shape(ty: Node, code: &[u8]) -> Option<Shape> {
    if ty.kind() != "struct_type" {
        return None;
    }
    let mut shape = Vec::new();
    let list = ty.named_child(0)?;
    for field in list
        .named_children(&mut list.walk())
        .filter(|c| !c.is_extra())
    {
        let fields = field
            .children_by_field_name("name", &mut field.walk())
            .collect::<Vec<_>>();
        if fields.is_empty() {
            return None;
        }
        let plain_string = node_str(field.child_by_field_name("type")?, code) == Some("string");
        for name in fields {
            shape.push((node_str(name, code)?.to_owned(), plain_string));
        }
    }
    Some(shape)
}

type Method = (String, String);
// Each declared field records whether its value is fixed. Other selectors
// can be method values that capture the address of the returned record.
type RecordFields = BTreeMap<String, bool>;
pub(super) type Results = BTreeMap<Method, RecordFields>;

pub(super) type Projects = BTreeMap<PathBuf, Results>;

/// Bind a method only to a selected, unconditional definition in the caller's
/// own module. A partial package cannot prove a predeclared name is unshadowed.
pub(super) fn packages(
    root: &Path,
    files: &[PathBuf],
    project: &MongoPackages,
    requested: BTreeMap<PathBuf, BTreeSet<String>>,
) -> Projects {
    let mut results = Projects::new();
    if requested.is_empty() {
        return results;
    }
    // Index the same physical provider that the caller's receiver selects.
    let mut wanted = BTreeMap::new();
    for (owner, imports) in requested {
        let vendored = project.vendored.get(&owner);
        let providers: BTreeMap<_, _> = imports
            .into_iter()
            .map(|path| match vendored.and_then(|v| v.get(&path)) {
                Some(p) => (p.identity.clone(), p.name.as_deref()),
                None => (path, None),
            })
            .collect();
        wanted.insert(owner, providers);
    }
    let mut by_dir: BTreeMap<&Path, Vec<&Path>> = BTreeMap::new();
    for path in files
        .iter()
        .filter(|p| p.extension().is_some_and(|ext| ext == "go"))
    {
        if let Some(dir) = path.parent() {
            by_dir.entry(dir).or_default().push(path);
        }
    }
    for (dir, paths) in by_dir {
        let Ok(absolute) = dir.canonicalize() else {
            continue;
        };
        let Some(package) = project.import_paths.get(&absolute) else {
            continue;
        };
        let Some(owner) = project.module_root_for_dir(&absolute) else {
            continue;
        };
        let Some(name) = wanted
            .get(owner)
            .and_then(|providers| providers.get(package))
        else {
            continue;
        };
        if paths.len() <= 96
            && let Some(facts) = package_results(root, dir, &paths, package, *name)
        {
            results.entry(owner.clone()).or_default().extend(facts);
        }
    }
    results.retain(|_, r| !r.is_empty());
    results
}

fn package_results(
    root: &Path,
    dir: &Path,
    paths: &[&Path],
    package: &str,
    declared_name: Option<&str>,
) -> Option<Results> {
    let inferred = super::super::imports::go_package_names(package);
    let name = declared_name.or(match inferred.as_slice() {
        [name] => Some(name.as_str()),
        _ => None,
    })?;
    let selected: BTreeSet<_> = paths.iter().filter_map(|p| p.file_name()).collect();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "go")
            && !path.file_name()?.to_str()?.ends_with("_test.go")
            && (!selected.contains(path.file_name()?) || !entry.file_type().ok()?.is_file())
        {
            return None;
        }
    }
    let mut sources = Vec::new();
    let mut records = BTreeMap::new();
    let mut size = 0;
    for &path in paths {
        if path.file_name()?.to_str()?.ends_with("_test.go") {
            continue;
        }
        let metadata = path.symlink_metadata().ok()?;
        size += metadata.len();
        if !metadata.is_file() || metadata.len() > 256 * 1024 || size > 2 * 1024 * 1024 {
            return None;
        }
        let bytes = std::fs::read(path).ok()?;
        let tree = crate::ast::go_declaration_tree(&bytes, path, root)?;
        let node = tree.root_node();
        if node.has_error() {
            return None;
        }
        let mut stack = vec![node];
        let mut cgo = false;
        while let Some(n) = stack.pop() {
            if n.kind() == "import_spec"
                && let Some(path) = n.child_by_field_name("path")
            {
                let literal = node_str(path, &bytes)?;
                let raw = literal.starts_with('`');
                let value = literal.get(1..literal.len().checked_sub(1)?)?;
                cgo |= crate::abstract_interp::string_domain::go_literal_value(value, raw)? == "C";
            }
            if matches!(
                n.kind(),
                "var_spec"
                    | "const_spec"
                    | "type_spec"
                    | "type_alias"
                    | "import_spec"
                    | "function_declaration"
                    | "parameter_declaration"
                    | "variadic_parameter_declaration"
                    | "type_parameter_declaration"
            ) && n
                .children_by_field_name("name", &mut n.walk())
                .any(|name| matches!(node_str(name, &bytes), Some("nil" | "error" | "string")))
            {
                return None;
            }
            stack.extend(n.named_children(&mut n.walk()));
        }
        // Import paths can suggest a name also used by another package. Only
        // publish under an inferred qualifier that matches this declaration.
        if !cgo
            && pkg(node, &bytes) == Some(name)
            && unconditional_go_filename(path)
            && !has_build_constraint(std::str::from_utf8(&bytes).ok()?)
        {
            for decl in node
                .named_children(&mut node.walk())
                .filter(|d| d.kind() == "type_declaration")
            {
                for spec in decl
                    .named_children(&mut decl.walk())
                    .filter(|s| matches!(s.kind(), "type_spec" | "type_alias"))
                {
                    if spec.child_by_field_name("type_parameters").is_some() {
                        continue;
                    }
                    let name = node_str(spec.child_by_field_name("name")?, &bytes)?;
                    if let Some(shape) = record_shape(spec.child_by_field_name("type")?, &bytes)
                        && records.insert(name.to_owned(), shape).is_some()
                    {
                        return None;
                    }
                }
            }
            if node
                .named_children(&mut node.walk())
                .any(|n| n.kind() == "method_declaration")
            {
                sources.push((bytes, tree));
            }
        }
    }
    let mut results = Results::new();
    for (bytes, tree) in &sources {
        if !records.is_empty() || bytes.windows(6).any(|w| w == b"struct") {
            collect(tree.root_node(), bytes, package, &records, &mut results);
        }
    }
    Some(results)
}

fn collect(
    root: Node,
    code: &[u8],
    package: &str,
    records: &BTreeMap<String, Shape>,
    results: &mut Results,
) {
    let funcs = Functions::new(root, code, package, records);
    for (key, f) in &funcs.functions {
        let Some(f) = f else { continue };
        if key.0.is_empty() || !key.1.starts_with(char::is_uppercase) {
            continue;
        }
        let Some(res) = f.child_by_field_name("result") else {
            continue;
        };
        let first = if res.kind() == "parameter_list" {
            res.named_child(0)
                .and_then(|p| p.child_by_field_name("type"))
        } else {
            Some(res)
        };
        if first.and_then(|ty| funcs.shape(ty)).is_none() {
            continue;
        }
        let Some(Value::Record(fields)) = funcs
            .returns(*f, &mut 12288)
            .and_then(|v| v.into_iter().next())
        else {
            continue;
        };
        if fields.values().any(|fixed| *fixed) {
            results.insert(key.clone(), fields);
        }
    }
}

/// Only refine a by-value result that is read directly and has never escaped.
pub(super) fn collect_reads<'t>(
    root: Node<'t>,
    model: &Model<'_, 't>,
    package: &str,
    vendored: Option<&vendor_imports::Packages>,
    facts: &Results,
    fields: &mut decode_fields::Fields,
) {
    let mut pending = vec![root];
    while let Some(n) = pending.pop() {
        pending.extend(n.named_children(&mut n.walk()));
        if n.kind() != "short_var_declaration" {
            continue;
        }
        let Some(call) = n
            .child_by_field_name("right")
            .filter(|r| r.named_child_count() == 1)
            .and_then(|r| r.named_child(0))
        else {
            continue;
        };
        let Some(method) = call
            .child_by_field_name("function")
            .and_then(|f| f.child_by_field_name("field"))
            .and_then(|v| node_str(v, model.code))
        else {
            continue;
        };
        let Some(receiver) = model.concrete_method_receiver(call, package, true, vendored) else {
            continue;
        };
        let Some(record) = facts.get(&(receiver, method.to_owned())) else {
            continue;
        };
        let Some(name) = n
            .child_by_field_name("left")
            .and_then(|l| l.named_child(0))
            .filter(|v| v.kind() == "identifier")
        else {
            continue;
        };
        let Some(local) = node_str(name, model.code) else {
            continue;
        };
        if local == "_" {
            continue;
        }
        let Some(body) = std::iter::successors(n.parent(), |p| p.parent()).find(|p| {
            matches!(
                p.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            )
        }) else {
            continue;
        };
        if body.end_byte() - body.start_byte() > 32768 {
            continue;
        }
        let mut reads = Vec::new();
        let mut uses = vec![body];
        let mut budget = 4096usize;
        let mut stable = true;
        while let Some(u) = uses.pop() {
            if budget == 0 {
                stable = false;
                break;
            }
            budget -= 1;
            uses.extend(u.named_children(&mut u.walk()));
            if u == name || u.kind() != "identifier" || node_str(u, model.code) != Some(local) {
                continue;
            }
            let Some(sel) = u.parent().filter(|p| {
                p.kind() == "selector_expression" && p.child_by_field_name("operand") == Some(u)
            }) else {
                stable = false;
                break;
            };
            if sel.parent().is_none_or(|p| p.kind() != "argument_list")
                || !model.binding(u).is_some_and(|b| b.value == Some(call))
            {
                stable = false;
                break;
            }
            let Some(field) = sel
                .child_by_field_name("field")
                .and_then(|v| node_str(v, model.code))
            else {
                stable = false;
                break;
            };
            let Some(&fixed) = record.get(field) else {
                stable = false;
                break;
            };
            if fixed {
                reads.push((sel, field));
            }
        }
        if stable {
            for (sel, field) in reads {
                fields.fixed_read(sel, local, field, name.start_byte());
            }
        }
    }
}
