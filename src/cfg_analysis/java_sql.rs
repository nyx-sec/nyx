//! Proofs for request-independent Java SQL text and helper returns.

use crate::cfg::{NodeInfo, java_type_refers_to};
use crate::labels::{Cap, DataLabel};
use crate::summary::GlobalSummaries;
use crate::symbol::Lang;
use std::cell::OnceCell;
use std::collections::HashMap;
use tree_sitter::{Node, Tree};

// Bound work per method and per sink. An incomplete proof keeps the finding.
const MAX_STEPS: usize = 512;
const MAX_DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value<'a> {
    Text,
    Int(i32),
    Bool(bool),
    Instance { written: &'a str, owner: String },
}

#[derive(Clone)]
struct Binding<'a> {
    declared_type: &'a str,
    written_scalar_type: Option<&'a str>,
    value: Option<Value<'a>>,
}

type Locals<'a> = HashMap<&'a str, Binding<'a>>;

struct Proof<'a> {
    code: &'a [u8],
    globals: Option<&'a GlobalSummaries>,
    steps: usize,
}

pub(crate) fn suppresses_finding(
    ctx: &super::AnalysisContext,
    tree: &Tree,
    finding: &super::CfgFinding,
    raw_lexing: &OnceCell<bool>,
) -> bool {
    ctx.lang == Lang::Java
        && finding.rule_id == "cfg-unguarded-sink"
        && finding
            .evidence
            .first()
            .and_then(|&sink| ctx.cfg.node_weight(sink))
            .is_some_and(|info| {
                constant_query(
                    tree,
                    ctx.source_bytes,
                    info,
                    ctx.global_summaries,
                    raw_lexing,
                )
            })
}

/// Whether Java and the raw parser agree on source boundaries used by proofs.
pub(crate) fn source_can_use_raw_lexing(code: &[u8]) -> bool {
    // Java translates Unicode escapes before lexing and ends line comments
    // at bare CR. The raw parser also stops scanning line comments at NUL.
    !code.contains(&0)
        && code.last() != Some(&b'\r')
        && !code
            .windows(2)
            .any(|pair| pair == b"\\u" || (pair[0] == b'\r' && pair[1] != b'\n'))
}

fn constant_query(
    tree: &Tree,
    code: &[u8],
    info: &NodeInfo,
    globals: Option<&GlobalSummaries>,
    raw_lexing: &OnceCell<bool>,
) -> bool {
    if raw_lexing.get() == Some(&false)
        || info.call.sink_payload_args.as_deref() != Some(&[0])
        || info
            .taint
            .labels
            .iter()
            .filter_map(|label| match label {
                DataLabel::Sink(caps) => Some(*caps),
                _ => None,
            })
            .reduce(|a, b| a | b)
            != Some(Cap::SQL_QUERY)
    {
        return false;
    }
    let mut proof = Proof {
        code,
        globals,
        steps: MAX_STEPS,
    };
    let result = (|| {
        let (start, end) = info.classification_span();
        let site = tree.root_node().descendant_for_byte_range(start, end)?;
        let (call, stmt) = query_call_and_statement(site)?;
        // Receiver evaluation happens before the SQL argument.
        if let Some(receiver) = call.child_by_field_name("object")
            && proof.has_local_write(receiver)?
        {
            return None;
        }
        let sql = call.child_by_field_name("arguments")?.named_child(0)?;
        let locals = proof.locals_at(stmt, 0)?;
        proof.expression(sql, &locals, 0)
    })();
    result == Some(Value::Text) && *raw_lexing.get_or_init(|| source_can_use_raw_lexing(code))
}

fn query_call_and_statement(site: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let call = match site.kind() {
        "expression_statement" => site.named_child(0)?,
        "local_variable_declaration" => site
            .child_by_field_name("declarator")?
            .child_by_field_name("value")?,
        "variable_declarator" => site.child_by_field_name("value")?,
        "method_invocation" => site,
        _ => return None,
    };
    if call.kind() != "method_invocation" {
        return None;
    }
    let parent = call.parent()?;
    let stmt = match parent.kind() {
        "expression_statement" => parent,
        "variable_declarator" if parent.child_by_field_name("value") == Some(call) => {
            let stmt = parent
                .parent()
                .filter(|node| node.kind() == "local_variable_declaration")?;
            // The locals at the statement are valid before this initializer
            // only if no earlier declarator can write to them.
            let mut cursor = stmt.walk();
            let mut declarators = stmt.children_by_field_name("declarator", &mut cursor);
            if declarators.next() != Some(parent) || declarators.next().is_some() {
                return None;
            }
            stmt
        }
        _ => return None,
    };
    Some((call, stmt))
}

/// Return the qualified class name only for methods whose explicit returns
/// all produce fixed text. A superclass or interface can add overloads.
pub(crate) fn constant_return_owner(method: Node, code: &[u8]) -> Option<String> {
    let class_body = method.parent()?;
    let owner = class_body.parent()?;
    if class_body.kind() != "class_body" || !plain_class(owner) {
        return None;
    }
    constant_text_returns(method, code)?;
    qualified_class(owner, code)
}

fn constant_text_returns(method: Node, code: &[u8]) -> Option<()> {
    if method.kind() != "method_declaration" || method.has_error() {
        return None;
    }
    let mut proof = Proof {
        code,
        globals: None,
        steps: MAX_STEPS,
    };
    if !matches!(
        proof.text(method.child_by_field_name("type")?)?,
        "String" | "java.lang.String"
    ) {
        return None;
    }
    if method
        .child_by_field_name("parameters")?
        .named_children(&mut method.walk())
        .any(|p| p.kind() == "spread_parameter")
    {
        return None;
    }
    let mut pending = vec![method.child_by_field_name("body")?];
    let mut saw_return = false;
    while let Some(node) = pending.pop() {
        proof.step()?;
        match node.kind() {
            "return_statement" => {
                saw_return = true;
                let locals = proof.locals_at(node, 0)?;
                if proof.expression(node.named_child(0)?, &locals, 0)? != Value::Text {
                    return None;
                }
            }
            "class_body" | "lambda_expression" => {}
            _ => pending.extend(node.named_children(&mut node.walk())),
        }
    }
    saw_return.then_some(())
}

fn plain_class(class: Node) -> bool {
    class.kind() == "class_declaration"
        && class.child_by_field_name("superclass").is_none()
        && class.child_by_field_name("interfaces").is_none()
}

fn qualified_class(class: Node, code: &[u8]) -> Option<String> {
    let mut parts = vec![class.child_by_field_name("name")?.utf8_text(code).ok()?];
    let mut parent = class.parent()?;
    while parent.kind() == "class_body" {
        let outer = parent
            .parent()
            .filter(|n| n.kind() == "class_declaration")?;
        parts.push(outer.child_by_field_name("name")?.utf8_text(code).ok()?);
        parent = outer.parent()?;
    }
    if parent.kind() != "program" {
        return None;
    }
    if let Some(package) = parent
        .named_children(&mut parent.walk())
        .find(|n| n.kind() == "package_declaration")
    {
        let name = package
            .named_children(&mut package.walk())
            .find(|n| matches!(n.kind(), "identifier" | "scoped_identifier"))?;
        parts.push(name.utf8_text(code).ok()?);
    }
    parts.reverse();
    Some(parts.join("."))
}

impl<'a> Proof<'a> {
    fn step(&mut self) -> Option<()> {
        self.steps = self.steps.checked_sub(1)?;
        Some(())
    }

    fn text(&self, node: Node) -> Option<&'a str> {
        node.utf8_text(self.code).ok()
    }

    fn has_local_write(&mut self, root: Node) -> Option<bool> {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            self.step()?;
            if matches!(node.kind(), "assignment_expression" | "update_expression") {
                return Some(true);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        Some(false)
    }

    fn locals_at(&mut self, node: Node, depth: usize) -> Option<Locals<'a>> {
        self.step()?;
        if depth >= MAX_DEPTH {
            return None;
        }
        let parent = node.parent()?;
        match parent.kind() {
            "method_declaration" => (!parent.has_error()).then(HashMap::new),
            "block" => {
                let mut locals = self.locals_at(parent, depth + 1)?;
                for stmt in parent
                    .named_children(&mut parent.walk())
                    .take_while(|s| *s != node)
                {
                    self.execute(stmt, &mut locals, 0)?;
                }
                Some(locals)
            }
            "if_statement" => {
                let cond = parent.child_by_field_name("condition")?;
                if node == cond || self.has_local_write(cond)? {
                    return None;
                }
                self.locals_at(parent, depth + 1)
            }
            "try_statement" if parent.child_by_field_name("body") == Some(node) => {
                self.locals_at(parent, depth + 1)
            }
            _ => None,
        }
    }

    fn execute(&mut self, stmt: Node, locals: &mut Locals<'a>, depth: usize) -> Option<()> {
        self.step()?;
        if depth >= MAX_DEPTH {
            return None;
        }
        match stmt.kind() {
            "local_variable_declaration" => {
                let written_type = self.text(stmt.child_by_field_name("type")?)?;
                for declaration in stmt.children_by_field_name("declarator", &mut stmt.walk()) {
                    let name = self.text(declaration.child_by_field_name("name")?)?;
                    let rhs = declaration.child_by_field_name("value");
                    let value = self.read_rhs(rhs, locals, depth)?;
                    let ty = if written_type == "var" {
                        match &value {
                            Some(Value::Text) => "String",
                            Some(Value::Int(_)) => "int",
                            Some(Value::Bool(_)) => "boolean",
                            Some(Value::Instance { written, .. }) => written,
                            None => "",
                        }
                    } else {
                        written_type
                    };
                    locals.insert(
                        name,
                        Binding {
                            declared_type: ty,
                            written_scalar_type: (written_type != "var"
                                && declaration.child_by_field_name("dimensions").is_none())
                            .then_some(written_type),
                            value: matching_type(ty, value),
                        },
                    );
                }
            }
            "expression_statement"
                if stmt
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "assignment_expression") =>
            {
                let assignment = stmt.named_child(0)?;
                let lhs = assignment.child_by_field_name("left")?;
                let rhs = assignment.child_by_field_name("right")?;
                if lhs.kind() != "identifier" {
                    self.invalidate_if_written(stmt, locals)?;
                    return Some(());
                }
                let name = self.text(lhs)?;
                let op = self.text(assignment.child_by_field_name("operator")?)?;
                let value = self.read_rhs(Some(rhs), locals, depth)?;
                if let Some(binding) = locals.get_mut(name) {
                    binding.value = if op == "=" {
                        matching_type(binding.declared_type, value)
                    } else {
                        None
                    };
                }
            }
            "block" => {
                let mut inner = locals.clone();
                for child in stmt.named_children(&mut stmt.walk()) {
                    self.execute(child, &mut inner, depth + 1)?;
                }
                for (name, original) in locals.iter_mut() {
                    original.value = inner.remove(name)?.value;
                }
            }
            "if_statement" => {
                let cond = stmt.child_by_field_name("condition")?;
                let consequence = stmt.child_by_field_name("consequence")?;
                let alternative = stmt.child_by_field_name("alternative");
                let known = self.read_rhs(Some(cond), locals, depth)?;
                match known {
                    Some(Value::Bool(true)) => self.execute(consequence, locals, depth + 1)?,
                    Some(Value::Bool(false)) => {
                        if let Some(alternative) = alternative {
                            self.execute(alternative, locals, depth + 1)?;
                        }
                    }
                    _ => {
                        let mut other = locals.clone();
                        self.execute(consequence, locals, depth + 1)?;
                        if let Some(alternative) = alternative {
                            self.execute(alternative, &mut other, depth + 1)?;
                        }
                        for (name, binding) in locals.iter_mut() {
                            if other.get(name).is_none_or(|b| b.value != binding.value) {
                                binding.value = None;
                            }
                        }
                    }
                }
            }
            _ => self.invalidate_if_written(stmt, locals)?,
        }
        Some(())
    }

    fn invalidate_if_written(&mut self, node: Node, locals: &mut Locals<'a>) -> Option<()> {
        if self.has_local_write(node)? {
            for binding in locals.values_mut() {
                binding.value = None;
            }
        }
        Some(())
    }

    fn read_rhs(
        &mut self,
        rhs: Option<Node>,
        locals: &mut Locals<'a>,
        depth: usize,
    ) -> Option<Option<Value<'a>>> {
        let Some(rhs) = rhs else {
            return Some(None);
        };
        if self.has_local_write(rhs)? {
            self.invalidate_if_written(rhs, locals)?;
            return Some(None);
        }
        Some(self.eval(rhs, locals, depth + 1))
    }

    fn expression(&mut self, expr: Node, locals: &Locals<'a>, depth: usize) -> Option<Value<'a>> {
        if self.has_local_write(expr)? {
            return None;
        }
        self.eval(expr, locals, depth)
    }

    fn eval(&mut self, expr: Node, locals: &Locals<'a>, depth: usize) -> Option<Value<'a>> {
        self.step()?;
        if depth >= MAX_DEPTH {
            return None;
        }
        let mut child = |field| self.eval(expr.child_by_field_name(field)?, locals, depth + 1);
        match expr.kind() {
            "string_literal" => Some(Value::Text),
            "decimal_integer_literal" => self
                .text(expr)?
                .replace('_', "")
                .parse()
                .ok()
                .map(Value::Int),
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            "identifier" => locals.get(self.text(expr)?)?.value.clone(),
            "parenthesized_expression" => self.eval(expr.named_child(0)?, locals, depth + 1),
            "ternary_expression" => {
                let (selected, other) = match child("condition") {
                    Some(Value::Bool(true)) => ("consequence", "alternative"),
                    Some(Value::Bool(false)) => ("alternative", "consequence"),
                    _ => {
                        let yes = child("consequence")?;
                        let equal = yes == child("alternative")?;
                        return (equal && !matches!(yes, Value::Instance { .. })).then_some(yes);
                    }
                };
                match child(selected)? {
                    v @ (Value::Text | Value::Bool(_)) => Some(v),
                    // The other operand may change Java's promoted type.
                    v @ Value::Int(_) if matches!(child(other), Some(Value::Int(_))) => Some(v),
                    _ => None,
                }
            }
            "binary_expression" => {
                let left = child("left")?;
                let right = child("right")?;
                binary(
                    self.text(expr.child_by_field_name("operator")?)?,
                    left,
                    right,
                )
            }
            "object_creation_expression" => {
                if expr.child(0)?.kind() != "new"
                    || expr
                        .named_children(&mut expr.walk())
                        .any(|c| c.kind() == "class_body")
                {
                    return None;
                }
                let ty = expr.child_by_field_name("type")?;
                if !matches!(ty.kind(), "type_identifier" | "scoped_type_identifier") {
                    return None;
                }
                let written = self.text(ty)?;
                let owner = self.allocation_type(expr, written)?;
                Some(Value::Instance { written, owner })
            }
            "method_invocation" => {
                let Some(receiver) = expr.child_by_field_name("object") else {
                    self.known_private_static_helper(expr, locals)?;
                    return Some(Value::Text);
                };
                let Value::Instance { owner, .. } = self.eval(receiver, locals, depth + 1)? else {
                    return None;
                };
                self.known_helper(expr, &owner)?;
                Some(Value::Text)
            }
            _ => None,
        }
    }

    fn known_private_static_helper(&self, call: Node, locals: &Locals<'a>) -> Option<()> {
        self.globals?;
        if call.has_error() || call.child_by_field_name("type_arguments").is_some() {
            return None;
        }
        let name = self.text(call.child_by_field_name("name")?)?;
        let arguments = call.child_by_field_name("arguments")?;
        let mut cursor = arguments.walk();
        let mut arguments = arguments
            .named_children(&mut cursor)
            .filter(|n| !n.is_extra());
        let arg = arguments.next().filter(|n| n.kind() == "identifier")?;
        let arg_type = locals.get(self.text(arg)?)?.written_scalar_type?;
        if arguments.next().is_some()
            || !java_type_refers_to(arg, arg_type, "java.lang.String", self.code)
        {
            return None;
        }

        let caller = std::iter::successors(call.parent(), |node| node.parent())
            .find(|node| node.kind() == "method_declaration")?;
        let body = caller.parent().filter(|node| node.kind() == "class_body")?;
        let owner = body
            .parent()
            .filter(|node| node.kind() == "class_declaration")?;
        qualified_class(owner, self.code)?;
        if caller.child_by_field_name("type_parameters").is_some()
            || owner.child_by_field_name("type_parameters").is_some()
        {
            return None;
        }

        let mut cursor = body.walk();
        let mut methods = body.named_children(&mut cursor).filter(|method| {
            method.kind() == "method_declaration"
                && method
                    .child_by_field_name("name")
                    .and_then(|n| self.text(n))
                    == Some(name)
        });
        let method = methods.next()?;
        if methods.next().is_some() || method.child_by_field_name("type_parameters").is_some() {
            return None;
        }
        let modifiers = method
            .named_child(0)
            .filter(|node| node.kind() == "modifiers")?;
        let has_modifier = |name| {
            modifiers
                .children(&mut modifiers.walk())
                .any(|n| n.kind() == name)
        };
        if !has_modifier("private") || !has_modifier("static") {
            return None;
        }
        let parameters = method.child_by_field_name("parameters")?;
        let mut cursor = parameters.walk();
        let mut parameters = parameters
            .named_children(&mut cursor)
            .filter(|n| !n.is_extra());
        let param = parameters
            .next()
            .filter(|n| n.kind() == "formal_parameter")?;
        let param_type = param.child_by_field_name("type")?;
        // Match the explicit String signature in this class. Inherited
        // overloads taking a supertype cannot win over the exact argument type.
        if parameters.next().is_some()
            || param.child_by_field_name("dimensions").is_some()
            || self.text(param_type)? != arg_type
            || !java_type_refers_to(param_type, arg_type, "java.lang.String", self.code)
        {
            return None;
        }
        constant_text_returns(method, self.code)
    }

    fn known_helper(&self, call: Node, owner: &str) -> Option<()> {
        // Without a caller resolver this is the bounded method-return proof.
        // Its callees stay unknown, so recursive helpers cannot prove themselves.
        let globals = self.globals?;
        let name = self.text(call.child_by_field_name("name")?)?;
        let arguments = call.child_by_field_name("arguments")?;
        let arity = arguments
            .named_children(&mut arguments.walk())
            .filter(|arg| !arg.is_extra())
            .count();
        let leaf = owner.rsplit('.').next()?;
        let mut root = call;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        if let Some(class) = self.declaring_class(root, owner, leaf, 0) {
            let body = class.child_by_field_name("body")?;
            let mut cursor = body.walk();
            let mut methods = body.named_children(&mut cursor).filter(|method| {
                method.kind() == "method_declaration"
                    && method
                        .child_by_field_name("name")
                        .and_then(|n| self.text(n))
                        == Some(name)
            });
            let target = methods.next()?;
            let parameters = target.child_by_field_name("parameters")?;
            if methods.next().is_some()
                || parameters
                    .named_children(&mut parameters.walk())
                    .filter(|parameter| parameter.kind() == "formal_parameter")
                    .count()
                    != arity
            {
                return None;
            }
            return constant_return_owner(target, self.code).map(|_| ());
        }
        // Refuse overloads even when arity differs: another declaration may
        // be variadic, and Java overload selection depends on static types.
        let mut methods = globals
            .keys_same_lang(Lang::Java, name)
            .iter()
            .filter(|key| key.container.rsplit("::").next() == Some(leaf));
        let key = methods.next()?;
        if methods.next().is_some() || key.arity != Some(arity) {
            return None;
        }
        let summary = globals.get_ssa(key)?;
        (summary.java_constant_return_owner.as_deref() == Some(owner)).then_some(())
    }

    fn declaring_class<'n>(
        &self,
        scope: Node<'n>,
        owner: &str,
        leaf: &str,
        depth: usize,
    ) -> Option<Node<'n>> {
        if depth >= MAX_DEPTH {
            return None;
        }
        for class in scope
            .named_children(&mut scope.walk())
            .filter(|n| n.kind() == "class_declaration")
        {
            let name = self.text(class.child_by_field_name("name")?)?;
            if name == leaf && qualified_class(class, self.code)?.as_str() == owner {
                return Some(class);
            }
            if let Some(inner) =
                self.declaring_class(class.child_by_field_name("body")?, owner, leaf, depth + 1)
            {
                return Some(inner);
            }
        }
        None
    }

    fn allocation_type(&self, allocation: Node, written: &str) -> Option<String> {
        let head = written.split('.').next()?;
        // A local type can shadow a member class or a leading package name.
        let mut scope = allocation.parent();
        while let Some(node) = scope {
            if node.kind() == "block" && self.type_declaration(node, head).is_some() {
                return None;
            }
            if node.kind() == "method_declaration" {
                break;
            }
            scope = node.parent();
        }
        let mut ancestor = allocation.parent();
        while let Some(node) = ancestor {
            if node.kind() == "class_declaration" {
                let this = self.text(node.child_by_field_name("name")?)?;
                if this == head {
                    return (head == written)
                        .then(|| qualified_class(node, self.code))
                        .flatten();
                }
                if let Some(member) = self.type_declaration(node.child_by_field_name("body")?, head)
                {
                    return (head == written && member.kind() == "class_declaration")
                        .then(|| qualified_class(member, self.code))
                        .flatten();
                }
                if head == written && !plain_class(node) {
                    // Inherited member classes could shadow any outer type.
                    return None;
                }
            }
            if node.kind() == "program"
                && let Some(decl) = self.type_declaration(node, head)
            {
                return (head == written && decl.kind() == "class_declaration")
                    .then(|| qualified_class(decl, self.code))
                    .flatten();
            }
            ancestor = node.parent();
        }
        // For cross-file lookup require the actual written package, then
        // match it against the qualified declaration carried by the summary.
        (head != written).then(|| written.to_string())
    }

    fn type_declaration<'n>(&self, scope: Node<'n>, name: &str) -> Option<Node<'n>> {
        scope.named_children(&mut scope.walk()).find(|n| {
            is_type_declaration(*n)
                && n.child_by_field_name("name").and_then(|n| self.text(n)) == Some(name)
        })
    }
}

fn is_type_declaration(node: Node) -> bool {
    matches!(
        node.kind(),
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

fn matching_type<'a>(declared: &str, value: Option<Value<'a>>) -> Option<Value<'a>> {
    match value? {
        v @ Value::Text if matches!(declared, "String" | "java.lang.String") => Some(v),
        v @ Value::Int(_) if declared == "int" => Some(v),
        v @ Value::Bool(_) if declared == "boolean" => Some(v),
        v @ Value::Instance { written, .. }
            if declared == written || Some(declared) == written.rsplit('.').next() =>
        {
            Some(v)
        }
        _ => None,
    }
}

fn binary<'a>(operator: &str, left: Value<'a>, right: Value<'a>) -> Option<Value<'a>> {
    if operator == "+"
        && matches!(
            (&left, &right),
            (Value::Text, Value::Text | Value::Int(_) | Value::Bool(_))
                | (Value::Int(_) | Value::Bool(_), Value::Text)
        )
    {
        return Some(Value::Text);
    }
    let (Value::Int(left), Value::Int(right)) = (left, right) else {
        return None;
    };
    let result = match operator {
        "+" => left.checked_add(right),
        "-" => left.checked_sub(right),
        "*" => left.checked_mul(right),
        "/" => left.checked_div(right),
        "%" => left.checked_rem(right),
        ">" => return Some(Value::Bool(left > right)),
        ">=" => return Some(Value::Bool(left >= right)),
        "<" => return Some(Value::Bool(left < right)),
        "<=" => return Some(Value::Bool(left <= right)),
        "==" => return Some(Value::Bool(left == right)),
        "!=" => return Some(Value::Bool(left != right)),
        _ => None,
    };
    result.map(Value::Int)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::{AstMeta, CallMeta, TaintMeta};

    #[test]
    fn java_sql_proof_requires_raw_lexing() {
        assert!(source_can_use_raw_lexing(b"// regular comment\r\n"));
        assert!(!source_can_use_raw_lexing(br"// Unicode: \u0041"));
        assert!(!source_can_use_raw_lexing(b"// bare CR\r "));
        assert!(!source_can_use_raw_lexing(b"// final CR\r"));
        assert!(!source_can_use_raw_lexing(b"// NUL \0"));
    }

    #[test]
    fn proves_fixed_sql_only_at_direct_single_initializers() {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        for (before_call, statement, call, expected) in [
            (
                "int bound = 86; String sql = (7 * 42) - bound > 200 ? \"fixed\" : input;",
                "Object result = jdbc.queryForObject(sql, Object.class);",
                "jdbc.queryForObject(sql, Object.class)",
                true,
            ),
            (
                "String sql = input;",
                "Object result = jdbc.queryForObject(sql, Object.class);",
                "jdbc.queryForObject(sql, Object.class)",
                false,
            ),
            (
                "String sql = \"fixed\"; // Unicode: \\u0041\n",
                "Object result = jdbc.queryForObject(sql, Object.class);",
                "jdbc.queryForObject(sql, Object.class)",
                false,
            ),
            (
                "String sql = \"fixed\";",
                "Object first = (sql = input), result = jdbc.queryForObject(sql, Object.class);",
                "jdbc.queryForObject(sql, Object.class)",
                false,
            ),
            (
                "String sql = \"fixed\";",
                "Object result = wrap(sql = input, jdbc.queryForObject(sql, Object.class));",
                "jdbc.queryForObject(sql, Object.class)",
                false,
            ),
            (
                "String sql = \"fixed\"; sql = input;",
                "Object result = jdbc.queryForObject(sql, Object.class);",
                "jdbc.queryForObject(sql, Object.class)",
                false,
            ),
            (
                "String sql = \"fixed\";",
                "Object result = ((sql = input) == null ? jdbc : jdbc).queryForObject(sql, Object.class);",
                "((sql = input) == null ? jdbc : jdbc).queryForObject(sql, Object.class)",
                false,
            ),
        ] {
            let source = format!(
                "class Queries {{ void query(String input) {{ {before_call} {statement} }} }}"
            );
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error(), "{source}");
            let span = |text: &str| {
                let start = source.find(text).unwrap();
                (start, start + text.len())
            };
            for callee_span in [None, Some(span(call))] {
                let info = NodeInfo {
                    ast: AstMeta {
                        span: span(statement),
                        ..Default::default()
                    },
                    call: CallMeta {
                        callee_span,
                        sink_payload_args: Some(vec![0]),
                        ..Default::default()
                    },
                    taint: TaintMeta {
                        labels: smallvec::smallvec![DataLabel::Sink(Cap::SQL_QUERY)],
                        ..Default::default()
                    },
                    ..Default::default()
                };
                assert_eq!(
                    constant_query(&tree, source.as_bytes(), &info, None, &OnceCell::new()),
                    expected,
                    "{source} {callee_span:?}"
                );
            }
        }
    }
}
