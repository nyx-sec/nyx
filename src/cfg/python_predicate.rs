use super::python_bindings::{BINDINGS, PythonBindings, unparen};
use serde::{Deserialize, Serialize};
use tree_sitter::Node;

thread_local! {
    static PREDICATE_BINDINGS: std::cell::RefCell<Option<PythonBindings>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn with_file<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(Option<PythonBindings>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PREDICATE_BINDINGS.with(|active| active.replace(self.0.take()));
        }
    }
    let _scope = Restore(PREDICATE_BINDINGS.with(|active| active.take()));
    f()
}

fn with_bindings<R>(node: Node, code: &[u8], f: impl FnOnce(&PythonBindings) -> R) -> R {
    BINDINGS.with_borrow(|active| {
        if let Some(bindings) = active {
            return f(bindings);
        }
        PREDICATE_BINDINGS.with_borrow_mut(|slot| {
            let bindings = slot.get_or_insert_with(|| {
                let root = std::iter::successors(Some(node), |n| n.parent())
                    .last()
                    .unwrap_or(node);
                PythonBindings::build(root, code)
            });
            f(bindings)
        })
    })
}

/// The inner call executes before a boolean conversion consumes its result.
pub(super) fn boolean_operand_sink<'t>(ast: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let value = if ast.kind() == "return_statement" {
        ast.named_child(0)?
    } else {
        return None;
    };
    let call = unparen(value);
    if call.kind() != "call" {
        return None;
    }
    let target = call.child_by_field_name("function")?;
    if target.utf8_text(code).ok()? != "bool" {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut args = arguments
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra());
    let operand = unparen(args.next()?);
    if args.next().is_some() || operand.kind() != "call" {
        return None;
    }
    let function = operand.child_by_field_name("function")?;
    with_bindings(target, code, |bindings| {
        if !bindings.unshadowed_builtin(target, "bool", code) {
            return None;
        }
        let name = match function.kind() {
            "identifier" => {
                let name = function.utf8_text(code).ok()?;
                if !matches!(name, "open" | "compile" | "eval" | "exec")
                    || !bindings.unshadowed_builtin(function, name, code)
                {
                    return None;
                }
                std::borrow::Cow::Borrowed(name)
            }
            "attribute" => {
                let name = function
                    .child_by_field_name("attribute")?
                    .utf8_text(code)
                    .ok()?;
                if bindings.attributes_may_be_written(&[name]) {
                    return None;
                }
                std::borrow::Cow::Owned(bindings.qualify_imported(function, code)?)
            }
            _ => return None,
        };
        matches!(
            crate::labels::classify("python", &name, None),
            Some(crate::labels::DataLabel::Sink(_))
        )
        .then_some(operand)
    })
}

pub(super) fn exported_signature(def: Node, code: &[u8]) -> Option<Box<Signature>> {
    let root = def.parent()?;
    if root.kind() != "module" {
        return None;
    }
    let name = def.child_by_field_name("name")?.utf8_text(code).ok()?;
    with_bindings(def, code, |bindings| {
        if bindings.exported_function(root, name) != Some(def) {
            return None;
        }
        Signature::from_definition(def, code, bindings).map(Box::new)
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    Local(Box<str>, u32),
    Import(Box<str>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Call {
    pub target: Target,
    pub awaited: bool,
    pub keywords: Vec<(usize, String)>,
    truths: Vec<(usize, bool)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct Guard {
    start_line: u32,
    end_line: u32,
    formal: usize,
    expected: bool,
}

fn truth(node: Node) -> Option<bool> {
    match unparen(node).kind() {
        "true" => Some(true),
        "false" | "none" => Some(false),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signature {
    names: Vec<String>,
    required: Vec<bool>,
    positional_only: usize,
    positional: usize,
    asynchronous: bool,
    guards: Vec<Guard>,
    defaults: Vec<(usize, bool)>,
}

impl Signature {
    fn from_definition(def: Node, code: &[u8], bindings: &PythonBindings) -> Option<Self> {
        if def.kind() != "function_definition"
            || def.parent()?.kind() != "module"
            || def.has_error()
        {
            return None;
        }
        let body = def.child_by_field_name("body")?;
        let mut names = Vec::new();
        let mut required = Vec::new();
        let mut defaults = Vec::new();
        let mut positional_only = 0;
        let mut positional = None;
        let parameters = def.child_by_field_name("parameters")?;
        for param in parameters
            .named_children(&mut parameters.walk())
            .filter(|n| !n.is_extra())
        {
            let name = match param.kind() {
                "positional_separator" => {
                    positional_only = names.len();
                    continue;
                }
                "keyword_separator" => {
                    positional = Some(names.len());
                    continue;
                }
                "identifier" => param,
                "typed_parameter" => param.named_child(0)?,
                "default_parameter" | "typed_default_parameter" => {
                    param.child_by_field_name("name")?
                }
                _ => return None,
            };
            if name.kind() != "identifier" {
                return None;
            }
            if let Some(value) = param.child_by_field_name("value").and_then(truth) {
                defaults.push((names.len(), value));
            }
            names.push(name.utf8_text(code).ok()?.to_owned());
            required.push(param.child_by_field_name("value").is_none());
        }
        let mut guards = Vec::new();
        let body_text = code.get(body.byte_range())?;
        if body_text.windows(5).any(|w| w == b"yield")
            || body_text.windows(2).any(|w| w == b"if")
            || body_text.windows(5).any(|w| w == b"while")
        {
            let mut nodes = vec![body];
            while let Some(node) = nodes.pop() {
                match node.kind() {
                    "yield" => return None,
                    "function_definition" | "lambda" | "class_definition" => continue,
                    "if_statement" | "elif_clause" | "while_statement" => {
                        if let Some(test) = node.child_by_field_name("condition") {
                            let mut test = unparen(test);
                            let mut expected = true;
                            while test.kind() == "not_operator" {
                                test = unparen(test.child_by_field_name("argument")?);
                                expected = !expected;
                            }
                            if bindings.parameter(test, code).is_some()
                                && let Some(formal) = names
                                    .iter()
                                    .position(|n| test.utf8_text(code) == Ok(n.as_str()))
                            {
                                let mut record = |block: Node, expected| {
                                    guards.push(Guard {
                                        start_line: block.start_position().row as u32 + 1,
                                        end_line: block.end_position().row as u32 + 1,
                                        formal,
                                        expected,
                                    })
                                };
                                if let Some(branch) = node
                                    .child_by_field_name("consequence")
                                    .or_else(|| node.child_by_field_name("body"))
                                {
                                    record(branch, expected);
                                }
                                if node.kind() == "if_statement" {
                                    for branch in
                                        node.children_by_field_name("alternative", &mut node.walk())
                                    {
                                        record(branch, !expected);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
                nodes.extend(node.named_children(&mut node.walk()));
            }
        }
        Some(Self {
            positional_only,
            positional: positional.unwrap_or(names.len()),
            names,
            required,
            asynchronous: def.child(0)?.kind() == "async",
            guards,
            defaults,
        })
    }

    pub(crate) fn can_reach(&self, call: &Call, actuals: &[Option<usize>], line: u32) -> bool {
        self.guards
            .iter()
            .filter(|guard| guard.start_line <= line && line <= guard.end_line)
            .all(|guard| {
                let known = match actuals[guard.formal] {
                    Some(actual) => call.truths.iter().find(|(i, _)| *i == actual),
                    None => self.defaults.iter().find(|(i, _)| *i == guard.formal),
                };
                known.is_none_or(|(_, value)| *value == guard.expected)
            })
    }

    /// Map each formal supplied by the caller back to its source argument.
    pub(crate) fn arguments(&self, call: &Call, count: usize) -> Option<Vec<Option<usize>>> {
        if self.asynchronous != call.awaited {
            return None;
        }
        let positional = count.checked_sub(call.keywords.len())?;
        if positional > self.positional {
            return None;
        }
        let mut args = vec![None; self.names.len()];
        for (index, slot) in args.iter_mut().take(positional).enumerate() {
            *slot = Some(index);
        }
        for (index, keyword) in &call.keywords {
            let formal = self.names.iter().position(|n| n == keyword)?;
            if *index < positional
                || *index >= count
                || formal < self.positional_only
                || args[formal].replace(*index).is_some()
            {
                return None;
            }
        }
        self.required
            .iter()
            .zip(&args)
            .all(|(required, arg)| !required || arg.is_some())
            .then_some(args)
    }
}

pub(super) struct Bound<'tree> {
    pub node: Node<'tree>,
    pub call: Call,
    pub arg_uses: Vec<Vec<String>>,
}

pub(super) fn bound<'tree>(node: Node<'tree>, code: &[u8]) -> Option<Bound<'tree>> {
    let mut node = unparen(node);
    while node.kind() == "not_operator" {
        node = unparen(node.child_by_field_name("argument")?);
    }
    let awaited = node.kind() == "await";
    if awaited {
        node = unparen(node.named_child(0)?);
    }
    if node.kind() != "call" || node.has_error() {
        return None;
    }
    let name = unparen(node.child_by_field_name("function")?);
    if !matches!(name.kind(), "identifier" | "attribute") {
        return None;
    }
    let mut arg_uses = Vec::new();
    let mut keywords = Vec::new();
    let mut truths = Vec::new();
    let arguments = node.child_by_field_name("arguments")?;
    if arguments.kind() != "argument_list" {
        return None;
    }
    for arg in arguments
        .named_children(&mut arguments.walk())
        .filter(|n| !n.is_extra())
    {
        let value = if arg.kind() == "keyword_argument" {
            keywords.push((
                arg_uses.len(),
                arg.child_by_field_name("name")?
                    .utf8_text(code)
                    .ok()?
                    .to_owned(),
            ));
            arg.child_by_field_name("value")?
        } else {
            arg
        };
        let value = unparen(value);
        let names = match value.kind() {
            "identifier" => vec![value.utf8_text(code).ok()?.to_owned()],
            "string"
                if !value
                    .named_children(&mut value.walk())
                    .any(|n| n.kind() == "interpolation") =>
            {
                Vec::new()
            }
            "integer" | "float" | "true" | "false" | "none" => Vec::new(),
            _ => return None,
        };
        if let Some(value) = truth(value) {
            truths.push((arg_uses.len(), value));
        }
        arg_uses.push(names);
    }
    if arg_uses.iter().all(Vec::is_empty) {
        return None;
    }
    let target = with_bindings(name, code, |bindings| {
        if let Some(def) = bindings.module_function(name, code) {
            let name = def.child_by_field_name("name")?.utf8_text(code).ok()?;
            let id =
                super::context::fn_dfs_index(def.start_byte()).unwrap_or(def.start_byte() as u32);
            Some(Target::Local(name.into(), id))
        } else {
            Some(Target::Import(
                bindings.imported_callable(name, code)?.into(),
            ))
        }
    })?;
    let call = Call {
        target,
        awaited,
        keywords,
        truths,
    };
    Some(Bound {
        node,
        call,
        arg_uses,
    })
}
