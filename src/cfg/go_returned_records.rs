use super::*;

type Literals = BTreeMap<String, Option<String>>;

// Walk each explicit return separately. When the method has unrelated work,
// a field can still be proved if every returned record sets it independently.
impl<'a, 't> Functions<'a, 't> {
    pub(super) fn returned_records(&self, f: Node<'t>, budget: &mut usize) -> Option<Vec<Value>> {
        let (fixed, arity) = self.literal_paths(f, budget, 0)?;
        let mut values = vec![Value::Unknown; arity];
        values[0] = Value::Record(fixed.into_iter().map(|(k, v)| (k, v.is_some())).collect());
        Some(values)
    }

    fn literal_paths(
        &self,
        f: Node<'t>,
        budget: &mut usize,
        depth: usize,
    ) -> Option<(Literals, usize)> {
        if depth > 12 {
            return None;
        }
        let r = f.child_by_field_name("result")?;
        let results = if r.kind() == "parameter_list" {
            let params = self.items(r);
            if params
                .iter()
                .any(|p| p.child_by_field_name("name").is_some())
            {
                return None;
            }
            params
                .into_iter()
                .map(|p| p.child_by_field_name("type"))
                .collect::<Option<Vec<_>>>()?
        } else {
            vec![r]
        };
        self.shape(*results.first()?)?;
        let body = f.child_by_field_name("body")?;
        if body.end_byte() - body.start_byte() > 32768 {
            return None;
        }
        let mut fixed: Option<Literals> = None;
        let mut may_recover = false;
        let mut pending = vec![body];
        while let Some(n) = pending.pop() {
            *budget = budget.checked_sub(1)?;
            if n.kind() == "func_literal" {
                continue;
            }
            may_recover |= n.kind() == "defer_statement";
            if n.kind() == "return_statement" {
                let values = self.items(n.named_child(0)?);
                let value = *values.first()?;
                let fields = if values.len() == 1 && value.kind() == "call_expression" {
                    let callee = self.local_method(f, value)?;
                    let (fields, arity) = self.literal_paths(callee, budget, depth + 1)?;
                    if arity != results.len() {
                        return None;
                    }
                    fields
                } else {
                    if values.len() != results.len() {
                        return None;
                    }
                    self.returned_literal(body, value, budget)?
                };
                if let Some(common) = &mut fixed {
                    for (field, literal) in common.iter_mut() {
                        if fields.get(field) != Some(literal) {
                            *literal = None;
                        }
                    }
                    if !common.values().any(Option::is_some) {
                        return None;
                    }
                } else {
                    fixed = Some(fields);
                }
            } else {
                pending.extend(n.named_children(&mut n.walk()).filter(|c| !c.is_extra()));
            }
        }
        let mut fixed = fixed?;
        if may_recover {
            // A deferred call can recover a panic before a return sets the
            // unnamed results. Only an empty string agrees with the zero record.
            for literal in fixed.values_mut() {
                if literal.as_deref() != Some("") {
                    *literal = None;
                }
            }
        }
        Some((fixed, results.len()))
    }

    fn local_method(&self, caller: Node<'t>, call: Node<'t>) -> Option<Node<'t>> {
        let fun = call.child_by_field_name("function")?;
        let name = node_str(fun.child_by_field_name("field")?, self.model.code)?;
        let receiver = self
            .model
            .concrete_method_receiver(call, self.package, true, None)
            .or_else(|| {
                // The receiver's concrete type may be declared in a sibling source.
                // Only use the declared receiver of this very method for that case.
                let own = caller.child_by_field_name("receiver")?.named_child(0)?;
                let operand = fun.child_by_field_name("operand")?;
                let ty = own.child_by_field_name("type")?;
                if operand.kind() != "identifier"
                    || self.model.binding(operand)?.ty != Some(ty)
                    || node_str(operand, self.model.code)
                        != node_str(own.child_by_field_name("name")?, self.model.code)
                {
                    return None;
                }
                let ty = if ty.kind() == "pointer_type" {
                    ty.named_child(0)?
                } else {
                    ty
                };
                let n = node_str(ty, self.model.code)?;
                (ty.kind() == "type_identifier" && self.records.contains_key(n))
                    .then(|| format!("{}::{n}", self.package))
            })?;
        self.functions
            .get(&(receiver, name.to_owned()))
            .copied()
            .flatten()
    }

    fn returned_literal(
        &self,
        body: Node<'t>,
        value: Node<'t>,
        budget: &mut usize,
    ) -> Option<Literals> {
        let (literal, local) = match value.kind() {
            "composite_literal" => (value, None),
            "identifier" => {
                let binding = self.model.binding(value)?;
                let literal = binding.value?;
                (literal, Some((node_str(value, self.model.code)?, literal)))
            }
            _ => return None,
        };
        if literal.kind() != "composite_literal" {
            return None;
        }
        let shape = self.shape(literal.child_by_field_name("type")?)?;
        let mut fields: Literals = shape
            .iter()
            .map(|(k, string)| (k.clone(), string.then(String::new)))
            .collect();
        for (i, el) in self
            .items(literal.child_by_field_name("body")?)
            .into_iter()
            .enumerate()
        {
            let (name, v) = if el.kind() == "keyed_element" {
                (
                    node_str(unwrap(el.child_by_field_name("key")?), self.model.code)?,
                    el.child_by_field_name("value")?,
                )
            } else {
                (shape.get(i)?.0.as_str(), el)
            };
            let field = fields.get_mut(name)?;
            if field.is_some() {
                let node = unwrap(v);
                *field = if matches!(
                    node.kind(),
                    "interpreted_string_literal" | "raw_string_literal"
                ) {
                    let literal = node_str(node, self.model.code)?;
                    crate::abstract_interp::string_domain::go_literal_value(
                        literal.get(1..literal.len().checked_sub(1)?)?,
                        node.kind() == "raw_string_literal",
                    )
                } else {
                    None
                };
            }
        }
        if let Some((name, init)) = local {
            let declaration = init.parent()?.parent()?;
            let lhs = declaration.child_by_field_name("left")?;
            if declaration.kind() != "short_var_declaration"
                || lhs.named_child_count() != 1
                || lhs
                    .named_child(0)
                    .and_then(|n| node_str(n, self.model.code))
                    != Some(name)
            {
                return None;
            }
            let mut pending = vec![body];
            while let Some(n) = pending.pop() {
                *budget = budget.checked_sub(1)?;
                pending.extend(n.named_children(&mut n.walk()));
                if n.kind() != "identifier"
                    || node_str(n, self.model.code) != Some(name)
                    || Some(n) == lhs.named_child(0)
                {
                    continue;
                }
                let p = n.parent()?;
                if p.kind() == "expression_list"
                    && p.named_child(0) == Some(n)
                    && p.parent()?.kind() == "return_statement"
                {
                    continue;
                }
                if p.kind() != "selector_expression" || p.child_by_field_name("operand") != Some(n)
                {
                    return None;
                }
                let list = p.parent()?;
                let stmt = list.parent()?;
                if list.kind() != "expression_list"
                    || stmt.kind() != "assignment_statement"
                    || stmt.child_by_field_name("left") != Some(list)
                {
                    return None;
                }
                let key = node_str(p.child_by_field_name("field")?, self.model.code)?;
                *fields.get_mut(key)? = None;
            }
        }
        Some(fields)
    }
}
