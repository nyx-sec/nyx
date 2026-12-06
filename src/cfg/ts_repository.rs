//! Resolve calls through constructor properties on registered Nest providers.
use super::BodyCfg;
use super::helpers::node_str;
use super::language::nest::named_imports;
use super::literals::find_call_node;
use crate::resolve::ImportBinding;
use crate::ssa::type_facts::TypeKind;
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Tree};

#[derive(Clone, Copy)]
enum Field<'a> {
    Repository,
    Provider(&'a str),
}

fn declared_field<'a>(
    param: Node,
    code: &'a [u8],
    types: &HashSet<&str>,
    injectors: &HashSet<&str>,
    class: usize,
) -> Option<(&'a str, Field<'a>)> {
    if param.kind() != "required_parameter"
        || !param
            .children(&mut param.walk())
            .any(|n| matches!(n.kind(), "accessibility_modifier" | "readonly"))
        || param.child_by_field_name("value").is_some()
    {
        return None;
    }
    let binding = param
        .child_by_field_name("pattern")
        .or_else(|| param.child_by_field_name("name"))?;
    if binding.kind() != "identifier" {
        return None;
    }
    let name = node_str(binding, code)?;
    let ty = param.child_by_field_name("type")?.named_child(0)?;
    let mut cursor = param.walk();
    let mut decorators = param.children_by_field_name("decorator", &mut cursor);
    match decorators.next() {
        None if ty.kind() == "type_identifier" => {
            let local = node_str(ty, code)?;
            super::js_http_context::nest_provides(class, local)
                .then_some((name, Field::Provider(local)))
        }
        Some(decorator)
            if decorators.next().is_none()
                && ty.kind() == "generic_type"
                && types.contains(node_str(ty.child_by_field_name("name")?, code)?) =>
        {
            let call = decorator.named_child(0)?;
            let callee = call.child_by_field_name("function")?;
            (call.kind() == "call_expression"
                && callee.kind() == "identifier"
                && injectors.contains(node_str(callee, code)?)
                && call.child_by_field_name("arguments")?.named_child_count() > 0)
                .then_some((name, Field::Repository))
        }
        _ => None,
    }
}
fn this_field<'a>(member: Node, code: &'a [u8]) -> Option<&'a str> {
    if member.kind() != "member_expression"
        || member.child_by_field_name("object")?.kind() != "this"
    {
        return None;
    }
    let field = member.child_by_field_name("property")?;
    (field.kind() == "property_identifier")
        .then(|| node_str(field, code))
        .flatten()
}

fn class_fields<'a>(
    class: Node,
    code: &'a [u8],
    types: &HashSet<&str>,
    injectors: &HashSet<&str>,
) -> Option<(usize, HashMap<&'a str, Field<'a>>)> {
    if class.kind() != "class_declaration" || class.child_by_field_name("type_parameters").is_some()
    {
        return None;
    }
    let body = class.child_by_field_name("body")?;
    let mut members = body.walk();
    let mut constructors = body.named_children(&mut members).filter(|m| {
        m.kind() == "method_definition"
            && m.child_by_field_name("name")
                .and_then(|n| node_str(n, code))
                == Some("constructor")
    });
    let params = constructors.next()?.child_by_field_name("parameters")?;
    if constructors.next().is_some() {
        return None;
    }
    let mut fields: HashMap<_, _> = params
        .named_children(&mut params.walk())
        .filter_map(|p| declared_field(p, code, types, injectors, class.start_byte()))
        .collect();
    if fields.is_empty() {
        return None;
    }
    let mut nodes = vec![body];
    while let Some(n) = nodes.pop() {
        let target = match n.kind() {
            "assignment_expression" | "augmented_assignment_expression" => {
                n.child_by_field_name("left")
            }
            "update_expression" => n.child_by_field_name("argument"),
            "public_field_definition" | "method_definition" => {
                if let Some(name) = n
                    .child_by_field_name("name")
                    .and_then(|k| node_str(k, code))
                {
                    fields.remove(name);
                }
                None
            }
            _ => None,
        };
        if let Some(target) = target {
            if let Some(field) = this_field(target, code) {
                fields.remove(field);
            }
            if target.kind() == "subscript_expression"
                && target
                    .child_by_field_name("object")
                    .is_some_and(|o| o.kind() == "this")
            {
                return None;
            }
        }
        nodes.extend(n.named_children(&mut n.walk()));
    }
    Some((body.start_byte(), fields))
}

fn member_field<'a>(call: Node, code: &'a [u8]) -> Option<(usize, &'a str, &'a str)> {
    let method = call.child_by_field_name("function")?;
    if method.kind() != "member_expression" {
        return None;
    }
    let name = node_str(method.child_by_field_name("property")?, code)?;
    let field = this_field(method.child_by_field_name("object")?, code)?;
    let mut owner = call.parent()?;
    loop {
        match owner.kind() {
            "method_definition" => {
                let class_body = owner.parent()?;
                if class_body.kind() != "class_body"
                    || owner
                        .children(&mut owner.walk())
                        .any(|n| n.kind() == "static")
                {
                    return None;
                }
                return Some((class_body.start_byte(), field, name));
            }
            "function_declaration"
            | "function_expression"
            | "generator_function"
            | "generator_function_declaration"
            | "class_body" => return None,
            _ => owner = owner.parent()?,
        }
    }
}

pub(crate) fn mark(
    bodies: &mut [BodyCfg],
    tree: &Tree,
    lang: &str,
    code: &[u8],
    imports: &[ImportBinding],
) {
    let root = tree.root_node();
    if root.has_error() {
        return;
    }
    let _kind_table = super::fast_kind::install(&tree.language(), lang);
    let runtime = named_imports(root, code, "@nestjs/typeorm");
    let mut injectors = HashSet::new();
    let mut types = HashSet::new();
    for import in imports {
        if import.resolved_file.is_some() {
            continue;
        }
        let local = import.local_name.as_str();
        match (
            import.source_module.as_str(),
            import.exported_name.as_deref(),
        ) {
            ("typeorm", Some("Repository")) => {
                types.insert(local);
            }
            ("@nestjs/typeorm", Some("InjectRepository"))
                if runtime.get(local) == Some(&"InjectRepository") =>
            {
                injectors.insert(local);
            }
            _ => {}
        }
    }
    let fields: HashMap<_, _> = root
        .named_children(&mut root.walk())
        .filter_map(|item| {
            let class = if item.kind() == "export_statement" {
                item.child_by_field_name("declaration")?
            } else {
                item
            };
            class_fields(class, code, &types, &injectors)
        })
        .collect();
    if fields.is_empty() {
        return;
    }
    for body in bodies {
        for info in body.graph.node_weights_mut() {
            if info.call.callee.is_none() {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some((class, field, name)) = root
                .descendant_for_byte_range(start, end)
                .and_then(|node| find_call_node(node, lang))
                .and_then(|call| member_field(call, code))
            else {
                continue;
            };
            match fields.get(&class).and_then(|vars| vars.get(field)) {
                Some(Field::Repository)
                    if name == "query" && info.call.receiver_decl_type.is_none() =>
                {
                    info.call.receiver_decl_type = Some(TypeKind::TypeOrmRepo);
                }
                Some(Field::Provider(local)) => {
                    info.call.receiver_decl_class = Some((*local).to_owned());
                }
                _ => {}
            }
        }
    }
}
