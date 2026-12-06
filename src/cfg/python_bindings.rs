//! Conservative Python bindings for rules that need library or receiver identity.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

thread_local! {
    pub(super) static BINDINGS: RefCell<Option<PythonBindings>> = const { RefCell::new(None) };
}

pub(super) fn with_bindings<R>(root: Node, code: &[u8], f: impl FnOnce() -> R) -> R {
    let mentions = |word: &[u8]| code.windows(word.len()).any(|chunk| chunk == word);
    let track_ldap_values = mentions(b"ldap") || mentions(b"search");
    let bindings = (track_ldap_values
        || [
            b"flask".as_slice(),
            b"make_response",
            b"django",
            b"pathlib",
            b"elementpath",
            b"configparser",
            b"lxml",
        ]
        .into_iter()
        .any(mentions))
    .then(|| {
        let mut bindings = PythonBindings::build(root, code);
        bindings.track_ldap_values = track_ldap_values;
        bindings
    });
    struct Restore(Option<PythonBindings>);
    impl Drop for Restore {
        fn drop(&mut self) {
            BINDINGS.with(|active| active.replace(self.0.take()));
        }
    }
    let _restore = Restore(BINDINGS.with(|active| active.replace(bindings)));
    #[cfg(not(feature = "dynamic"))]
    {
        super::python_predicate::with_file(f)
    }
    #[cfg(feature = "dynamic")]
    f()
}

type Span = (usize, usize);

#[derive(Default)]
pub(crate) struct PythonBindings {
    scopes: HashMap<usize, HashMap<String, Vec<Binding>>>,
    imports: HashSet<String>,
    external_writes: HashSet<String>,
    written_attributes: HashSet<String>,
    written_attribute_receivers: Vec<Span>,
    written_subscript_receivers: Vec<Span>,
    uses_attribute_setter: bool,
    has_non_ascii_identifiers: bool,
    pub(super) track_ldap_values: bool,
    #[cfg(not(feature = "dynamic"))]
    pub(super) flask_parser_hooks: std::cell::OnceCell<super::python_flask_fields::ParserHooks>,
}

struct Binding {
    position: usize,
    suite: Span,
    kind: BindingKind,
}

enum BindingKind {
    ModuleImport(String),
    Import(String),
    RelativeImport(String),
    Value(Span),
    Iteration(Span),
    Parameter(Span),
    ModuleFunction(Span),
    Shadow,
}

pub(super) enum LocalValue<'tree> {
    Assignment(Node<'tree>),
    Iteration(Node<'tree>),
}

impl PythonBindings {
    pub(crate) fn build(root: Node, code: &[u8]) -> Self {
        let mut index = Self::default();
        let ascii_source = code.is_ascii();
        let mut work = vec![root];
        while let Some(node) = work.pop() {
            let Some(parent) = node.parent() else {
                work.extend(node.named_children(&mut node.walk()));
                continue;
            };
            let record = |index: &mut Self, target, kind| {
                index.record(parent, target, node.end_byte(), kind, code);
            };
            match node.kind() {
                "identifier" => {
                    if let Some(name) = code.get(node.byte_range()) {
                        index.has_non_ascii_identifiers |= !ascii_source && !name.is_ascii();
                        // A setter can be assigned or imported under another name.
                        index.uses_attribute_setter |= matches!(name, b"setattr" | b"delattr");
                    }
                }
                "import_statement" | "import_from_statement" => {
                    index.record_imports(node, parent, code);
                }
                "call" => {
                    index.uses_attribute_setter |= node
                        .child_by_field_name("function")
                        .map(unparen)
                        .is_some_and(|function| {
                            let name = function
                                .child_by_field_name("attribute")
                                .unwrap_or(function);
                            matches!(name.utf8_text(code), Ok("setattr" | "delattr"))
                        });
                }
                "assignment" => {
                    if let Some(left) = node.child_by_field_name("left") {
                        index.record_subscript_write(left, code);
                        let value = node.child_by_field_name("right");
                        if left.kind() == "identifier" {
                            let kind = value.map_or(BindingKind::Shadow, |value| {
                                BindingKind::Value(span(value))
                            });
                            record(&mut index, left, kind);
                        } else {
                            visit_assignment_targets(left, &mut |name| {
                                record(&mut index, name, BindingKind::Shadow);
                            });
                        }
                    }
                }
                "augmented_assignment" | "for_statement" | "for_in_clause" => {
                    if let Some(left) = node.child_by_field_name("left") {
                        index.record_subscript_write(left, code);
                        // A for statement evaluates its iterable before binding its target.
                        let iterable = (node.kind() == "for_statement")
                            .then(|| node.child_by_field_name("right"))
                            .flatten();
                        let position = iterable.map_or(left.end_byte(), |right| right.end_byte());
                        visit_assignment_targets(left, &mut |name| {
                            let kind = if left.kind() == "identifier" {
                                iterable.map_or(BindingKind::Shadow, |right| {
                                    BindingKind::Iteration(span(right))
                                })
                            } else {
                                BindingKind::Shadow
                            };
                            index.record(parent, name, position, kind, code);
                        });
                    }
                }
                "named_expression" | "as_pattern" => {
                    let (field, context) = if node.kind() == "named_expression" {
                        // Comprehension walrus targets and definitions'
                        // default expressions belong to the enclosing scope.
                        let mut context = parent;
                        for scope in std::iter::successors(Some(parent), |n| n.parent())
                            .filter(|n| is_scope(*n))
                        {
                            if !is_comprehension(scope)
                                && scope
                                    .child_by_field_name("body")
                                    .is_none_or(|body| node.end_byte() > body.start_byte())
                            {
                                break;
                            }
                            context = scope.parent().unwrap_or(scope);
                        }
                        ("name", context)
                    } else {
                        ("alias", parent)
                    };
                    if let Some(target) = node.child_by_field_name(field) {
                        visit_assignment_targets(target, &mut |name| {
                            index.record(context, name, node.end_byte(), BindingKind::Shadow, code);
                        });
                    }
                }
                "case_clause" => {
                    let mut names = Vec::new();
                    let mut cursor = node.walk();
                    for pattern in node
                        .named_children(&mut cursor)
                        .filter(|n| n.kind() == "case_pattern")
                    {
                        super::blocks::collect_python_pattern_bindings(pattern, code, &mut names);
                    }
                    for name in names {
                        index.record_name(parent, name, node.start_byte(), BindingKind::Shadow);
                    }
                }
                "function_definition" | "class_definition" | "lambda" => {
                    if let Some(name) = node.child_by_field_name("name") {
                        let kind =
                            if node.kind() == "function_definition" && parent.kind() == "module" {
                                BindingKind::ModuleFunction(span(node))
                            } else {
                                BindingKind::Shadow
                            };
                        record(&mut index, name, kind);
                    }
                    if let Some(params) = node.child_by_field_name("parameters") {
                        let mut cursor = params.walk();
                        for param in params.named_children(&mut cursor) {
                            let target = match param.kind() {
                                "default_parameter" | "typed_default_parameter" => {
                                    param.child_by_field_name("name")
                                }
                                "typed_parameter" => param.named_child(0),
                                _ => Some(param),
                            };
                            if let Some(target) = target {
                                visit_assignment_targets(target, &mut |name| {
                                    index.record(
                                        node,
                                        name,
                                        params.end_byte(),
                                        BindingKind::Parameter(span(param)),
                                        code,
                                    );
                                });
                            }
                        }
                    }
                }
                "global_statement" | "nonlocal_statement" => {
                    let mut cursor = node.walk();
                    index.external_writes.extend(
                        node.named_children(&mut cursor)
                            .filter_map(|name| name.utf8_text(code).ok().map(str::to_owned)),
                    );
                }
                "delete_statement" => {
                    let mut cursor = node.walk();
                    for target in node.named_children(&mut cursor) {
                        index.record_subscript_write(target, code);
                        visit_assignment_targets(target, &mut |name| {
                            record(&mut index, name, BindingKind::Shadow);
                        });
                    }
                }
                _ => {}
            }
            work.extend(node.named_children(&mut node.walk()));
        }
        index
    }

    pub(crate) fn imports_module(&self, module: &str) -> bool {
        self.imports.contains(module)
    }

    /// A proof that depends on native methods can rule out visible
    /// attribute writes, including writes through aliases.
    pub(super) fn attributes_may_be_written(&self, names: &[&str]) -> bool {
        self.uses_attribute_setter
            || names
                .iter()
                .any(|name| self.written_attributes.contains(*name))
    }

    pub(super) fn instance_attributes_may_be_written(
        &self,
        constructor: Node,
        code: &[u8],
    ) -> bool {
        self.instance_receivers_match(&self.written_attribute_receivers, constructor, code)
    }

    pub(super) fn instance_items_may_be_written(&self, constructor: Node, code: &[u8]) -> bool {
        self.instance_receivers_match(&self.written_subscript_receivers, constructor, code)
    }

    fn instance_receivers_match(&self, receivers: &[Span], constructor: Node, code: &[u8]) -> bool {
        receivers.iter().any(|&span| {
            let Some(mut receiver) = node_at_span(constructor, span).map(unparen) else {
                return false;
            };
            for _ in 0..8 {
                if receiver == constructor {
                    return true;
                }
                let Some(value) = self.constant_candidate(receiver, code) else {
                    break;
                };
                receiver = unparen(value);
            }
            false
        })
    }

    fn record_subscript_write(&mut self, target: Node, code: &[u8]) {
        let target = unparen(target);
        if target.kind() != "subscript" {
            return;
        }
        if let Some(base) = target.child_by_field_name("value").map(unparen) {
            let receiver = base
                .child_by_field_name("attribute")
                .filter(|name| name.utf8_text(code) == Ok("headers"))
                .and_then(|_| base.child_by_field_name("object"))
                .unwrap_or(base);
            self.written_subscript_receivers.push(span(receiver));
        }
    }

    /// Check every possible origin of a local value, including writes from
    /// different branches and prior loop iterations. Unsupported origins
    /// (parameters, captures, imports, destructuring) fail the proof.
    pub(super) fn all_local_values<'tree>(
        &self,
        identifier: Node<'tree>,
        code: &[u8],
        mut predicate: impl FnMut(LocalValue<'tree>) -> bool,
    ) -> bool {
        self.local_bindings(identifier, code)
            .is_some_and(|bindings| {
                bindings.iter().all(|binding| match binding.kind {
                    BindingKind::Value(span) => node_at_span(identifier, span)
                        .is_some_and(|value| predicate(LocalValue::Assignment(value))),
                    BindingKind::Iteration(span) => node_at_span(identifier, span)
                        .is_some_and(|value| predicate(LocalValue::Iteration(value))),
                    _ => false,
                })
            })
    }

    pub(super) fn local_unchanged_since(
        &self,
        identifier: Node,
        start: usize,
        code: &[u8],
    ) -> bool {
        self.local_bindings(identifier, code)
            .is_some_and(|bindings| {
                bindings.iter().all(|binding| {
                    binding.position < start || binding.position > identifier.start_byte()
                })
            })
    }

    fn local_bindings(&self, identifier: Node, code: &[u8]) -> Option<&[Binding]> {
        if identifier.kind() != "identifier" || self.has_non_ascii_identifiers {
            return None;
        }
        let name = identifier.utf8_text(code).ok()?;
        if self.external_writes.contains(name) {
            return None;
        }
        let scope = std::iter::successors(identifier.parent(), |node| node.parent())
            .find(|&node| is_scope(node));
        scope
            .filter(|node| node.kind() == "function_definition")
            .and_then(|node| self.scopes.get(&node.id()))
            .and_then(|scope| scope.get(name))
            .map(Vec::as_slice)
    }

    /// Resolve a name or attribute rooted in a visible absolute import.
    pub(crate) fn qualify_imported(&self, expression: Node, code: &[u8]) -> Option<String> {
        let expression = unparen(expression);
        match expression.kind() {
            "identifier" => match &self.resolve(expression, code)?.kind {
                BindingKind::Import(path) | BindingKind::ModuleImport(path) => Some(path.clone()),
                _ => None,
            },
            "attribute" => {
                let object = expression.child_by_field_name("object")?;
                let attr = expression
                    .child_by_field_name("attribute")?
                    .utf8_text(code)
                    .ok()?;
                let mut qualified = self.qualify_imported(object, code)?;
                qualified.push('.');
                qualified.push_str(attr);
                Some(qualified)
            }
            _ => None,
        }
    }

    /// Resolve an imported callable through a bounded chain of simple aliases.
    /// Package-relative targets retain their leading dots.
    pub(super) fn qualify_imported_alias(&self, expression: Node, code: &[u8]) -> Option<String> {
        fn resolve(
            bindings: &PythonBindings,
            expression: Node,
            code: &[u8],
            remaining: u8,
        ) -> Option<String> {
            if remaining == 0 {
                return None;
            }
            let expression = unparen(expression);
            if expression.kind() == "attribute" {
                let object = expression.child_by_field_name("object")?;
                let attr = expression
                    .child_by_field_name("attribute")?
                    .utf8_text(code)
                    .ok()?;
                let mut path = resolve(bindings, object, code, remaining - 1)?;
                path.push('.');
                path.push_str(attr);
                return Some(path);
            }
            if expression.kind() != "identifier" {
                return None;
            }
            match &bindings.resolve(expression, code)?.kind {
                BindingKind::ModuleImport(path)
                | BindingKind::Import(path)
                | BindingKind::RelativeImport(path) => Some(path.clone()),
                BindingKind::Value(span) => {
                    let value = node_at_span(expression, *span)?;
                    resolve(bindings, value, code, remaining - 1)
                }
                _ => None,
            }
        }

        if self.has_non_ascii_identifiers {
            return None;
        }
        resolve(self, expression, code, 8)
    }

    #[cfg(not(feature = "dynamic"))]
    pub(super) fn imported_callable(&self, mut expression: Node, code: &[u8]) -> Option<String> {
        for _ in 0..8 {
            expression = unparen(expression);
            if expression.kind() == "attribute" {
                let attr = expression
                    .child_by_field_name("attribute")?
                    .utf8_text(code)
                    .ok()?;
                if self.attributes_may_be_written(&[attr]) {
                    return None;
                }
                return self.qualify_imported_alias(expression, code);
            }
            match &self.resolve(expression, code)?.kind {
                BindingKind::Import(_) | BindingKind::RelativeImport(_) => {
                    return self.qualify_imported_alias(expression, code);
                }
                BindingKind::Value(span) => expression = node_at_span(expression, *span)?,
                _ => return None,
            }
        }
        None
    }

    #[cfg(not(feature = "dynamic"))]
    pub(crate) fn exported_function<'t>(&self, root: Node<'t>, name: &str) -> Option<Node<'t>> {
        if self.has_non_ascii_identifiers || self.external_writes.contains(name) {
            return None;
        }
        let bindings = self.scopes.get(&root.id())?;
        if bindings.contains_key("*") {
            return None;
        }
        let [binding] = bindings.get(name)?.as_slice() else {
            return None;
        };
        let BindingKind::ModuleFunction(span) = binding.kind else {
            return None;
        };
        node_at_span(root, span)
    }

    /// A statically visible module-level function, with its original name.
    pub(super) fn qualify_module_function<'a>(
        &self,
        expression: Node,
        code: &'a [u8],
    ) -> Option<&'a str> {
        self.module_function(expression, code)?
            .child_by_field_name("name")?
            .utf8_text(code)
            .ok()
    }

    pub(super) fn module_function<'tree>(
        &self,
        expression: Node<'tree>,
        code: &[u8],
    ) -> Option<Node<'tree>> {
        let mut expression = unparen(expression);
        if self.has_non_ascii_identifiers {
            return None;
        }
        for _ in 0..8 {
            if expression.kind() != "identifier" {
                return None;
            }
            if let BindingKind::ModuleFunction(span) = self.resolve(expression, code)?.kind {
                return node_at_span(expression, span);
            }
            expression = unparen(self.assigned_value(expression, code)?);
        }
        None
    }

    pub(super) fn may_write_nonlocal(&self, name: &str) -> bool {
        self.external_writes.contains(name)
    }

    /// Recover a simple value assignment that dominates the identifier use.
    pub(crate) fn assigned_value<'t>(&self, expression: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
        let expression = unparen(expression);
        if expression.kind() != "identifier" {
            return None;
        }
        let BindingKind::Value((start, end)) = self.resolve(expression, code)?.kind else {
            return None;
        };
        node_at_span(expression, (start, end))
    }

    /// Python normalizes identifiers before binding. A source-spelling
    /// lookup cannot prove a unique value when normalization can alias names.
    pub(crate) fn constant_candidate<'t>(
        &self,
        expression: Node<'t>,
        code: &[u8],
    ) -> Option<Node<'t>> {
        if self.has_non_ascii_identifiers {
            return None;
        }
        self.assigned_value(expression, code)
    }

    pub(super) fn same_binding(&self, left: Node, right: Node, code: &[u8]) -> bool {
        !self.has_non_ascii_identifiers
            && left.kind() == "identifier"
            && right.kind() == "identifier"
            && self
                .resolve(left, code)
                .zip(self.resolve(right, code))
                .is_some_and(|(left, right)| std::ptr::eq(left, right))
    }

    pub(super) fn unshadowed_builtin(&self, identifier: Node, name: &str, code: &[u8]) -> bool {
        !self.has_non_ascii_identifiers
            && identifier.kind() == "identifier"
            && identifier.utf8_text(code) == Ok(name)
            && !self.external_writes.contains(name)
            && std::iter::successors(identifier.parent(), |node| node.parent()).all(|scope| {
                self.scopes.get(&scope.id()).is_none_or(|bindings| {
                    !bindings.contains_key(name) && !bindings.contains_key("*")
                })
            })
    }

    /// Recover the RHS of an exact, flat unpacking with the expected arity.
    pub(super) fn unpacked_value<'t>(
        &self,
        identifier: Node<'t>,
        arity: usize,
        code: &[u8],
    ) -> Option<Node<'t>> {
        let binding = self.resolve(identifier, code)?;
        let end = binding.position;
        let token = node_at_span(identifier, (end.checked_sub(1)?, end))?;
        let assignment = std::iter::successors(Some(token), |node| node.parent())
            .find(|node| node.kind() == "assignment" && node.end_byte() == end)?;
        let target = assignment.child_by_field_name("left")?;
        if !matches!(target.kind(), "pattern_list" | "tuple_pattern") {
            return None;
        }
        let items: Vec<_> = target
            .named_children(&mut target.walk())
            .filter(|node| !node.is_extra())
            .collect();
        (items.len() == arity
            && items.iter().all(|node| node.kind() == "identifier")
            && items
                .iter()
                .filter(|node| node.utf8_text(code) == identifier.utf8_text(code))
                .count()
                == 1)
            .then(|| assignment.child_by_field_name("right"))
            .flatten()
    }

    /// The formal declaration when this use still resolves to a parameter.
    pub(crate) fn parameter<'t>(&self, expression: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
        let expression = unparen(expression);
        if expression.kind() != "identifier" {
            return None;
        }
        let BindingKind::Parameter(span) = self.resolve(expression, code)?.kind else {
            return None;
        };
        node_at_span(expression, span)
    }

    fn record_imports(&mut self, declaration: Node, context: Node, code: &[u8]) {
        let module = declaration.child_by_field_name("module_name");
        let mut cursor = declaration.walk();
        if declaration
            .named_children(&mut cursor)
            .any(|node| node.kind() == "wildcard_import")
        {
            self.record_name(
                context,
                "*".to_owned(),
                declaration.end_byte(),
                BindingKind::Shadow,
            );
        }
        for item in declaration.children_by_field_name("name", &mut cursor) {
            let (name, alias) = if item.kind() == "aliased_import" {
                let Some(name) = item.child_by_field_name("name") else {
                    continue;
                };
                (name, item.child_by_field_name("alias"))
            } else {
                (item, None)
            };
            let Some(first) = name
                .named_child(0)
                .or_else(|| (name.kind() == "identifier").then_some(name))
            else {
                continue;
            };
            let Ok(path) = name.utf8_text(code) else {
                continue;
            };
            let kind = match module {
                Some(module) if module.kind() == "relative_import" => {
                    let Ok(module) = module.utf8_text(code) else {
                        continue;
                    };
                    let mut qualified: String = module
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    if !qualified.ends_with('.') {
                        qualified.push('.');
                    }
                    qualified.push_str(path);
                    BindingKind::RelativeImport(qualified)
                }
                Some(module) if module.kind() != "dotted_name" => BindingKind::Shadow,
                Some(module) => {
                    let Ok(module) = module.utf8_text(code) else {
                        continue;
                    };
                    let qualified = format!("{module}.{path}");
                    self.imports
                        .insert(module.split('.').next().unwrap_or(module).to_owned());
                    BindingKind::Import(qualified)
                }
                None => {
                    let module = path.split('.').next().unwrap_or(path);
                    self.imports.insert(module.to_owned());
                    let bound = if alias.is_some() { path } else { module };
                    BindingKind::ModuleImport(bound.to_owned())
                }
            };
            self.record(
                context,
                alias.unwrap_or(first),
                declaration.end_byte(),
                kind,
                code,
            );
        }
    }

    fn record(
        &mut self,
        context: Node,
        target: Node,
        position: usize,
        kind: BindingKind,
        code: &[u8],
    ) {
        if target.kind() == "attribute" {
            if let Some(name) = target
                .child_by_field_name("attribute")
                .and_then(|node| node.utf8_text(code).ok())
            {
                self.written_attributes.insert(name.to_owned());
            }
            if let Some(receiver) = target.child_by_field_name("object") {
                self.written_attribute_receivers.push(span(receiver));
            }
            return;
        }
        let Ok(name) = target.utf8_text(code) else {
            return;
        };
        self.record_name(context, name.to_owned(), position, kind);
    }

    fn record_name(&mut self, context: Node, name: String, position: usize, kind: BindingKind) {
        let mut current = Some(context);
        let mut suite = None;
        while let Some(node) = current {
            if node.kind() == "block" {
                suite.get_or_insert_with(|| span(node));
            }
            if is_scope(node) {
                self.scopes
                    .entry(node.id())
                    .or_default()
                    .entry(name)
                    .or_default()
                    .push(Binding {
                        position,
                        suite: suite.unwrap_or_else(|| span(node)),
                        kind,
                    });
                return;
            }
            current = node.parent();
        }
    }

    fn resolve(&self, identifier: Node, code: &[u8]) -> Option<&Binding> {
        let name = identifier.utf8_text(code).ok()?;
        if self.external_writes.contains(name) {
            return None;
        }
        let position = identifier.start_byte();
        let mut current = identifier.parent();
        let mut nested_scope = false;
        let mut loop_end = position;
        while let Some(scope) = current {
            current = scope.parent();
            let evaluates_once = scope.kind() == "for_statement"
                && scope.child_by_field_name("right").is_some_and(|right| {
                    right.start_byte() <= position && position < right.end_byte()
                });
            if matches!(scope.kind(), "for_statement" | "while_statement") && !evaluates_once {
                loop_end = loop_end.max(scope.end_byte());
            }
            if !is_scope(scope) || (nested_scope && scope.kind() == "class_definition") {
                continue;
            }
            if let Some(body) = scope.child_by_field_name("body")
                && position < body.start_byte()
            {
                // Defaults, annotations and bases belong to the outer scope.
                continue;
            }
            let scope_bindings = self.scopes.get(&scope.id());
            let wildcard = scope_bindings
                .and_then(|scope| scope.get("*"))
                .and_then(|imports| {
                    imports
                        .iter()
                        .filter(|import| nested_scope || import.position <= position)
                        .map(|import| import.position)
                        .max()
                });
            if let Some(bindings) = scope_bindings.and_then(|scope| scope.get(name)) {
                // A nested function can run after a textual rebind in its outer scope.
                if bindings.iter().any(|binding| {
                    binding.position > position && (nested_scope || binding.position <= loop_end)
                }) {
                    return None;
                }
                let binding = bindings
                    .iter()
                    .filter(|binding| binding.position <= position)
                    .max_by_key(|binding| binding.position)?;
                // A preceding binding in a different branch may reach this use,
                // but its value cannot be relied on.
                return (wildcard.is_none_or(|star| star < binding.position)
                    && binding.suite.0 <= position
                    && position < binding.suite.1)
                    .then_some(binding);
            }
            if wildcard.is_some() {
                return None;
            }
            nested_scope = true;
        }
        None
    }
}

fn node_at_span(mut root: Node, (start, end): Span) -> Option<Node> {
    while let Some(parent) = root.parent() {
        root = parent;
    }
    root.named_descendant_for_byte_range(start, end)
}

fn span(node: Node) -> Span {
    (node.start_byte(), node.end_byte())
}

fn is_scope(node: Node) -> bool {
    matches!(
        node.kind(),
        "module" | "function_definition" | "class_definition" | "lambda"
    ) || is_comprehension(node)
}

fn is_comprehension(node: Node) -> bool {
    matches!(
        node.kind(),
        "list_comprehension"
            | "dictionary_comprehension"
            | "set_comprehension"
            | "generator_expression"
    )
}

pub(crate) fn unparen(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        let Some(inner) = node
            .named_children(&mut cursor)
            .find(|child| !child.is_extra())
        else {
            break;
        };
        node = inner;
    }
    node
}

pub(super) fn visit_assignment_targets<'t>(node: Node<'t>, visit: &mut impl FnMut(Node<'t>)) {
    match node.kind() {
        "identifier" | "attribute" => visit(node),
        "pattern_list"
        | "tuple_pattern"
        | "list_pattern"
        | "tuple"
        | "list"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "as_pattern_target"
        | "expression_list"
        | "parenthesized_expression" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                visit_assignment_targets(child, visit);
            }
        }
        _ => {}
    }
}
