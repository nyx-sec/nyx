//! Resolve calls through constructor properties on registered Nest providers.
use super::BodyCfg;
use super::helpers::{node_str, unwrap_ts_expression_wrappers};
use super::language::nest::named_imports;
use super::literals::{find_call_node, js_local_initializer};
use crate::resolve::ImportBinding;
use crate::ssa::type_facts::TypeKind;
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Tree};

#[derive(Clone, Copy)]
enum Field<'a> {
    Repository,
    Provider(&'a str),
}

struct Injection<'a> {
    repositories: HashSet<&'a str>,
    repository_decorators: HashSet<&'a str>,
    common: HashMap<&'a str, &'a str>,
    metadata: bool,
}

fn declared_field<'a>(
    param: Node,
    code: &'a [u8],
    injection: &Injection,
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
    let ty = param
        .child_by_field_name("type")
        .and_then(|n| n.named_child(0));
    let mut cursor = param.walk();
    let mut decorators = param.children_by_field_name("decorator", &mut cursor);
    let token = if let Some(decorator) = decorators.next() {
        if decorators.next().is_some() {
            return None;
        }
        let call = decorator
            .named_child(0)
            .filter(|n| n.kind() == "call_expression")?;
        let callee = node_str(
            call.child_by_field_name("function")
                .filter(|n| n.kind() == "identifier")?,
            code,
        )?;
        let arguments = call.child_by_field_name("arguments")?;
        let mut arg_cursor = arguments.walk();
        let mut args = arguments
            .named_children(&mut arg_cursor)
            .filter(|n| !n.is_extra());
        let first = args.next()?;
        if injection.repository_decorators.contains(callee)
            && ty.is_some_and(|ty| {
                ty.kind() == "generic_type"
                    && ty
                        .child_by_field_name("name")
                        .and_then(|name| node_str(name, code))
                        .is_some_and(|name| injection.repositories.contains(name))
            })
        {
            return Some((name, Field::Repository));
        }
        if injection.common.get(callee) != Some(&"Inject")
            || first.kind() != "identifier"
            || args.next().is_some()
        {
            return None;
        }
        first
    } else {
        ty.filter(|ty| injection.metadata && ty.kind() == "type_identifier")?
    };
    let local = node_str(token, code)?;
    super::js_http_context::nest_provides(class, local).then_some((name, Field::Provider(local)))
}

fn receiver_value<'t>(mut value: Node<'t>, code: &[u8]) -> Node<'t> {
    loop {
        value = unwrap_ts_expression_wrappers(value);
        if value.kind() != "identifier" {
            return value;
        }
        let Some(init) = node_str(value, code)
            .and_then(|name| js_local_initializer(value, name, code))
            .filter(|init| init.end_byte() <= value.start_byte())
            .filter(|init| {
                init.parent().and_then(|p| p.parent()).is_some_and(|decl| {
                    decl.children(&mut decl.walk()).any(|n| n.kind() == "const")
                })
            })
        else {
            return value;
        };
        value = init;
    }
}

fn this_member<'t, 'c>(
    member: Node<'t>,
    code: &'c [u8],
    follow_alias: bool,
) -> Option<(Node<'t>, Option<&'c str>)> {
    let member = unwrap_ts_expression_wrappers(member);
    let field = match member.kind() {
        "member_expression" => node_str(member.child_by_field_name("property")?, code),
        "subscript_expression" => {
            super::js_host_guard::string_literal(member.child_by_field_name("index")?, code)
        }
        _ => return None,
    };
    let object = member.child_by_field_name("object")?;
    let object = if follow_alias {
        receiver_value(object, code)
    } else {
        unwrap_ts_expression_wrappers(object)
    };
    if object.kind() != "this" {
        return None;
    }
    Some((instance_body(object)?, field))
}

fn class_fields<'a>(
    class: Node,
    code: &'a [u8],
    injection: &Injection,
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
        .filter_map(|p| declared_field(p, code, injection, class.start_byte()))
        .collect();
    if fields.is_empty() {
        return None;
    }
    let mut nodes = vec![body];
    while let Some(n) = nodes.pop() {
        let target = match n.kind() {
            "assignment_expression" | "augmented_assignment_expression" | "for_in_statement" => {
                n.child_by_field_name("left")
            }
            "update_expression" => n.child_by_field_name("argument"),
            "public_field_definition" | "method_definition"
                if n.parent() == Some(body)
                    && !n.children(&mut n.walk()).any(|n| n.kind() == "static") =>
            {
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
        if let Some((owner, field)) = target.and_then(|t| this_member(t, code, true))
            && owner == body
        {
            match field {
                Some(field) => {
                    fields.remove(field);
                }
                None => return None,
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
    let (body, field) = this_member(method.child_by_field_name("object")?, code, false)?;
    Some((body.start_byte(), field?, name))
}

fn instance_body(receiver: Node) -> Option<Node> {
    let mut owner = receiver.parent()?;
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
                return Some(class_body);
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
    metadata: bool,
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
    let injection = Injection {
        repositories: types,
        repository_decorators: injectors,
        common: named_imports(root, code, "@nestjs/common"),
        metadata,
    };
    let fields: HashMap<_, _> = root
        .named_children(&mut root.walk())
        .filter_map(|item| {
            let class = if item.kind() == "export_statement" {
                item.child_by_field_name("declaration")?
            } else {
                item
            };
            class_fields(class, code, &injection)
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
