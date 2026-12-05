//! Offsets of indexed stores from the beginning of a local array.
use super::*;

/// The index stored in the counter on entry, when the first comparison is
/// certainly true. A narrowing cast or implicit conversion can change either
/// operand before the loop runs.
pub(super) fn first_index<'t>(facts: &BodyFacts<'_, 't, '_>, cl: &CountedLoop<'t>) -> Option<i64> {
    let syn = &facts.syn;
    let counter = syn.lookup(&cl.var, cl.counter)?;
    let mut budget = 24;
    let start = converted(
        facts,
        integer_type(syn, counter)?,
        constant(facts, cl.initial, &mut budget)?,
    )?;
    let end = constant(facts, cl.bound, &mut budget)?;
    (start < end || (cl.inclusive && start == end)).then_some(start)
}

pub(super) fn integer_type<'t>(syn: &FnSyntax, counter: LocalDecl<'t>) -> Option<Node<'t>> {
    let id = if counter.declarator.kind() == "init_declarator" {
        counter.declarator.child_by_field_name("declarator")?
    } else {
        counter.declarator
    };
    if id.kind() != "identifier"
        || counter
            .decl
            .named_children(&mut counter.decl.walk())
            .any(|child| {
                child.kind() == "type_qualifier"
                    && matches!(syn.text(child), "volatile" | "_Atomic")
            })
    {
        return None;
    }
    counter.decl.child_by_field_name("type")
}

/// Nonnegative integer constant in its expression type. Keep arithmetic in
/// the range shared by all promoted integer types.
pub(super) fn constant<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    expr: Node<'t>,
    budget: &mut usize,
) -> Option<i64> {
    let syn = &facts.syn;
    *budget = budget.checked_sub(1)?;
    let expr = strip_parens(expr);
    match expr.kind() {
        "number_literal" => parse_c_int(syn.text(expr)),
        "cast_expression" => {
            let target = expr.child_by_field_name("type")?;
            if target.child_by_field_name("declarator").is_some() {
                return None;
            }
            let value = constant(facts, expr.child_by_field_name("value")?, budget)?;
            converted(facts, target.child_by_field_name("type")?, value)
        }
        "call_expression" => {
            let func = expr.child_by_field_name("function")?;
            if facts.hidden.lang == Lang::Cpp
                && let Some(ty) = cpp_conversion_type(syn, func)
            {
                let [arg] = call_args(expr)[..] else {
                    return None;
                };
                return converted(facts, ty, constant(facts, arg, budget)?);
            }
            let name = callee_name(expr, syn.code)?;
            if !matches!(name, "strlen" | "wcslen")
                || !facts.lengths.library_call(facts.root, expr, name)
            {
                return None;
            }
            facts
                .eval_leaf(expr, facts.node_covering(expr)?, 0)?
                .exact()
        }
        "identifier" => facts
            .fold_int(expr, facts.node_covering(expr)?, |rhs, _, decl| {
                let value = constant(facts, rhs, budget)?;
                converted(facts, integer_type(syn, decl)?, value).map(Quantity::number)
            })?
            .exact(),
        "binary_expression" => {
            let lhs = strip_parens(expr.child_by_field_name("left")?);
            let rhs = strip_parens(expr.child_by_field_name("right")?);
            let op = syn.text(expr.child_by_field_name("operator")?);
            if op == "/" && lhs.kind() == "sizeof_expression" && rhs.kind() == "sizeof_expression" {
                return array_count(facts, lhs, rhs, budget);
            }
            let left = constant(facts, lhs, budget)?;
            let right = constant(facts, rhs, budget)?;
            if left > i64::from(i16::MAX) || right > i64::from(i16::MAX) {
                return None;
            }
            let result = match op {
                "+" => left + right,
                "-" => left - right,
                "*" => left * right,
                "/" => left.checked_div(right)?,
                _ => return None,
            };
            (0..=i64::from(i16::MAX))
                .contains(&result)
                .then_some(result)
        }
        _ => None,
    }
}

/// The scalar target of an explicit C++ conversion; exclude reference and pointer casts.
fn cpp_conversion_type<'t>(syn: &FnSyntax, func: Node<'t>) -> Option<Node<'t>> {
    if func.kind() == "primitive_type" {
        return Some(func);
    }
    if func.kind() != "template_function"
        || syn.text(func.child_by_field_name("name")?) != "static_cast"
    {
        return None;
    }
    let args = func.child_by_field_name("arguments")?;
    let target = args.named_child(0)?;
    if args.named_child_count() != 1
        || target.kind() != "type_descriptor"
        || target.child_by_field_name("declarator").is_some()
    {
        return None;
    }
    target.child_by_field_name("type")
}

/// `sizeof a / sizeof a[0]` (or `sizeof *a`) counts elements of the same array.
fn array_count<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    lhs: Node<'t>,
    rhs: Node<'t>,
    budget: &mut usize,
) -> Option<i64> {
    let array = lhs
        .child_by_field_name("value")
        .map(strip_parens)
        .or_else(|| lhs.child_by_field_name("type")?.child_by_field_name("type"))?;
    if !matches!(array.kind(), "identifier" | "type_identifier") {
        return None;
    }
    let element = strip_parens(rhs.child_by_field_name("value")?);
    let base = match element.kind() {
        "subscript_expression" => element.child_by_field_name("argument")?,
        "pointer_expression" if element.child_by_field_name("operator")?.kind() == "*" => {
            element.child_by_field_name("argument")?
        }
        _ => return None,
    };
    let base = strip_parens(base);
    if base.kind() != "identifier" || facts.syn.text(base) != facts.syn.text(array) {
        return None;
    }
    let decl = facts.syn.lookup(facts.syn.text(array), array)?;
    if facts.syn.has_storage_class(decl.decl, &["extern"]) {
        return None;
    }
    let declarator = if decl.declarator.kind() == "init_declarator" {
        decl.declarator.child_by_field_name("declarator")?
    } else {
        decl.declarator
    };
    if declarator.kind() != "array_declarator"
        || declarator.child_by_field_name("declarator")?.kind() != "identifier"
    {
        return None;
    }
    constant(facts, declarator.child_by_field_name("size")?, budget)
}

/// Fixed-width unsigned types wrap at their stated width. For native types
/// require a value representable on every supported data model.
pub(super) fn converted(facts: &BodyFacts, ty: Node, value: i64) -> Option<i64> {
    let ty = facts.syn.text(ty);
    if ty.ends_with("_t") && facts.lengths.declares_type(facts.root, ty) {
        return None;
    }
    let max = match ty {
        "bool" | "_Bool" => return Some(i64::from(value != 0)),
        "uint8_t" => return Some(value & 0xff),
        "uint16_t" => return Some(value & 0xffff),
        "uint32_t" => return Some(value & 0xffff_ffff),
        "char" | "signed char" | "int8_t" => i64::from(i8::MAX),
        "unsigned char" => i64::from(u8::MAX),
        "short" | "short int" | "signed short" | "signed short int" | "int" | "signed"
        | "signed int" | "int16_t" => i64::from(i16::MAX),
        "unsigned short" | "unsigned short int" | "unsigned" | "unsigned int" | "size_t" => {
            i64::from(u16::MAX)
        }
        "long" | "long int" | "signed long" | "signed long int" | "int32_t" => i64::from(i32::MAX),
        "unsigned long" | "unsigned long int" => i64::from(u32::MAX),
        "long long"
        | "long long int"
        | "signed long long"
        | "signed long long int"
        | "unsigned long long"
        | "unsigned long long int"
        | "int64_t"
        | "uint64_t" => i64::MAX,
        _ => return None,
    };
    (0..=max).contains(&value).then_some(value)
}

/// Largest element offset on any incoming path. Each input must lead back to
/// a local array with the same element unit. An unknown pointer may already
/// point inside a larger allocation.
pub(super) fn upper_offset<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    at: NodeIndex,
    base: Node<'t>,
    unit: &Unit,
) -> Option<i64> {
    let mut budget = MAX_DEF_WALK;
    expression(facts, at, base, unit, &mut budget, 0)
}

fn expression<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    at: NodeIndex,
    expr: Node<'t>,
    unit: &Unit,
    budget: &mut usize,
    depth: usize,
) -> Option<i64> {
    *budget = budget.checked_sub(1)?;
    if depth > 24 {
        return None;
    }
    let expr = strip_parens(expr);
    if expr.kind() == "cast_expression" {
        let target = expr.child_by_field_name("type")?;
        let ptr = target.child_by_field_name("declarator")?;
        if ptr.kind() != "abstract_pointer_declarator"
            || ptr.child_by_field_name("declarator").is_some()
        {
            return None;
        }
        let ty = target.child_by_field_name("type")?;
        if !matches!(ty.kind(), "primitive_type" | "sized_type_specifier")
            || (facts.syn.text(ty).ends_with("_t")
                && facts.lengths.declares_type(facts.root, facts.syn.text(ty)))
        {
            return None;
        }
        let rhs = strip_parens(expr.child_by_field_name("value")?);
        // A cast may only preserve the unit of the pointer expression on its
        // right. Its declared element type must be the same built-in type.
        let mut origin = rhs;
        while origin.kind() == "binary_expression" {
            *budget = budget.checked_sub(1)?;
            origin = strip_parens(origin.child_by_field_name("left")?);
        }
        if origin.kind() != "identifier" {
            return None;
        }
        let source = facts
            .syn
            .lookup(facts.syn.text(origin), origin)?
            .decl
            .child_by_field_name("type")?;
        if source.kind() != ty.kind() || facts.syn.text(source) != facts.syn.text(ty) {
            return None;
        }
        return expression(facts, at, rhs, unit, budget, depth + 1);
    }
    if expr.kind() == "binary_expression" {
        let right = strip_parens(expr.child_by_field_name("right")?);
        if right.kind() != "number_literal" {
            return None;
        }
        let step = parse_c_int(facts.syn.text(right))?;
        let base = expression(
            facts,
            at,
            expr.child_by_field_name("left")?,
            unit,
            budget,
            depth + 1,
        )?;
        return match facts.syn.text(expr.child_by_field_name("operator")?) {
            "+" => base.checked_add(step),
            "-" => base.checked_sub(step),
            _ => None,
        };
    }
    if expr.kind() != "identifier" || facts.syn.element_unit(expr).as_ref() != Some(unit) {
        return None;
    }
    let name = facts.syn.text(expr);
    let decl = facts.syn.lookup(name, expr)?;
    if matches!(facts.syn.shape(decl), LocalShape::Array { .. }) {
        return Some(0);
    }
    if !facts.follows_ssa(name, decl, expr) || facts.node_rebinds(at, name) {
        return None;
    }
    let value = facts
        .value_read_at(at, name)
        .or_else(|| facts.value_reaching(at, name))?;
    let mut inputs = vec![value];
    let mut seen = HashSet::new();
    let mut upper: Option<i64> = None;
    while let Some(input) = inputs.pop() {
        if !seen.insert(input) {
            continue;
        }
        *budget = budget.checked_sub(1)?;
        let inst = facts.defs.get(input)?;
        if let SsaOp::Phi(arms) = &inst.op {
            if arms.len() > budget.saturating_sub(inputs.len()) {
                return None;
            }
            inputs.extend(arms.iter().map(|(_, value)| *value));
            continue;
        }
        let (definition, target) = facts.def_decl(inst, name)?;
        if target.decl.id() != decl.decl.id() {
            return None;
        }
        let rhs = match definition.kind() {
            "init_declarator" => definition.child_by_field_name("value")?,
            "assignment_expression"
                if definition.child_by_field_name("operator")?.kind() == "=" =>
            {
                let left = strip_parens(definition.child_by_field_name("left")?);
                if left.kind() != "identifier" {
                    // An indexed store can lower as a definition of its base.
                    let ExtentTransfer::Copy(previous) = facts.copy_of(inst, name) else {
                        return None;
                    };
                    inputs.push(previous);
                    continue;
                }
                definition.child_by_field_name("right")?
            }
            _ => return None,
        };
        let next = expression(facts, inst.cfg_node, rhs, unit, budget, depth + 1)?;
        upper = Some(upper.map_or(next, |old| old.max(next)));
    }
    upper
}
