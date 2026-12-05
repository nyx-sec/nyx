//! Classify a factory's algorithm argument, including locally loaded properties.

use crate::cfg::{
    java_call_uses_static_type, java_declared_type_refers_to, java_same_file_member_type_may_shadow,
};
use crate::patterns::Severity;
use crate::utils::java_resources::JavaResources;
use std::path::Path;
use tree_sitter::Node;

pub(super) enum Algorithm {
    Cipher(Severity),
    PurposeChecked,
}

fn weak_digest(name: &str) -> bool {
    ["MD2", "MD4", "MD5", "SHA1", "SHA-1"]
        .iter()
        .any(|digest| digest.eq_ignore_ascii_case(name))
}

pub(super) fn resolve(
    call: Node,
    code: &[u8],
    source: &Path,
    resources: Option<&JavaResources>,
) -> Option<Algorithm> {
    let mut first = argument(call, 0)?;
    while first.kind() == "parenthesized_expression" {
        first = first
            .named_children(&mut first.walk())
            .find(|n| !n.is_extra())?;
    }
    let literal = first.kind() == "string_literal";
    let algorithm = if literal {
        first
            .utf8_text(code)
            .ok()?
            .strip_prefix('"')?
            .strip_suffix('"')?
    } else {
        resource_algorithm(call, first, code, source, resources?)?
    };
    if weak_digest(algorithm) {
        return (literal || is_jdk_factory(call, "java.security.MessageDigest", code))
            .then_some(Algorithm::PurposeChecked);
    }
    let (name, mode) = algorithm
        .split_once('/')
        .map_or((algorithm, None), |(n, m)| (n, Some(m)));
    if name.eq_ignore_ascii_case("DESede") {
        return is_jdk_factory(call, "javax.crypto.Cipher", code)
            .then_some(Algorithm::Cipher(Severity::Low));
    }
    // The existing literal rule also includes RC2/RC4/Blowfish variants and
    // runs its purpose check even when the factory owner is unresolved.
    let weak = (mode.is_some() && name.eq_ignore_ascii_case("DES"))
        || ["RC2", "RC4", "Blowfish"].iter().any(|weak| {
            if literal {
                name.get(..weak.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(weak))
            } else {
                name.eq_ignore_ascii_case(weak)
            }
        });
    if !weak {
        return None;
    }
    if literal {
        Some(Algorithm::PurposeChecked)
    } else {
        is_jdk_factory(call, "javax.crypto.Cipher", code)
            .then_some(Algorithm::Cipher(Severity::Medium))
    }
}

fn resource_algorithm<'a>(
    call: Node,
    algorithm: Node,
    code: &'a [u8],
    source: &Path,
    resources: &'a JavaResources,
) -> Option<&'a str> {
    if algorithm.kind() != "identifier" {
        return None;
    }
    let statement = containing_statement(call)?;

    // Consecutive statements in the same block prove that this construction
    // and load reach the lookup. Neither local has escaped or been mutated.
    let lookup = previous_statement(statement)?;
    let load = previous_statement(lookup)?;
    let declaration = previous_statement(load)?;
    if [statement, lookup, load, declaration]
        .iter()
        .any(Node::has_error)
    {
        return None;
    }
    let (local, getter) = local_initializer(lookup)?;
    if local.utf8_text(code).ok()? != algorithm.utf8_text(code).ok()?
        || !is_method(getter, "getProperty", code)
        || argument(getter, 2).is_some()
    {
        return None;
    }

    let (receiver, constructor) = local_initializer(declaration)?;
    let name = receiver.utf8_text(code).ok()?;
    let ty = constructor.child_by_field_name("type")?;
    if constructor.kind() != "object_creation_expression"
        || !has_explicit_type(ty, "java.util.Properties", code)
        || !java_declared_type_refers_to(ty, "java.util.Properties", code)
        || argument(constructor, 0).is_some()
        || constructor
            .named_children(&mut constructor.walk())
            .any(|child| child.kind() == "class_body")
        || !has_receiver(getter, name, code)
    {
        return None;
    }

    let load = load
        .named_child(0)
        .filter(|_| load.kind() == "expression_statement")?;
    if !is_method(load, "load", code)
        || !has_receiver(load, name, code)
        || argument(load, 1).is_some()
    {
        return None;
    }
    let name = classpath_name(argument(load, 0)?, code)?;
    let key = plain_literal(argument(getter, 0)?, code)?;
    // Java evaluates the default expression even when the key exists.
    let default = match argument(getter, 1) {
        Some(value) => Some(plain_literal(value, code)?),
        None => None,
    };
    resources.lookup(source, name, key)?.or(default)
}

fn is_jdk_factory(call: Node, qualified: &str, code: &[u8]) -> bool {
    call.child_by_field_name("object")
        .is_some_and(|owner| has_explicit_type(owner, qualified, code))
        && java_call_uses_static_type(call, qualified, code)
}

fn has_explicit_type(node: Node, qualified: &str, code: &[u8]) -> bool {
    if node.kind() != "identifier" && node.kind() != "type_identifier" {
        return node.utf8_text(code).is_ok_and(|text| {
            text.chars()
                .filter(|c| !c.is_whitespace())
                .eq(qualified.chars())
        });
    }
    let Some((_, simple)) = qualified.rsplit_once('.') else {
        return false;
    };
    if node.utf8_text(code).ok() != Some(simple)
        || java_same_file_member_type_may_shadow(node, simple, code)
    {
        return false;
    }
    // A wildcard import alone does not rule out a same-package type.
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut cursor = root.walk();
    root.named_children(&mut cursor).any(|child| {
        child.kind() == "import_declaration"
            && child.utf8_text(code).is_ok_and(|text| {
                text.strip_prefix("import")
                    .and_then(|tail| tail.strip_suffix(';'))
                    .is_some_and(|path| path.trim() == qualified)
            })
    })
}

fn containing_statement(call: Node) -> Option<Node> {
    let parent = call.parent()?;
    let statement = match parent.kind() {
        "return_statement" if parent.named_child(0) == Some(call) => parent,
        "variable_declarator" => {
            let statement = parent.parent()?;
            let (_, initializer) = local_initializer(statement)?;
            if initializer != call {
                return None;
            }
            statement
        }
        _ => return None,
    };
    (statement.parent()?.kind() == "block").then_some(statement)
}

fn previous_statement(node: Node) -> Option<Node> {
    let mut previous = node.prev_named_sibling()?;
    while previous.is_extra() {
        previous = previous.prev_named_sibling()?;
    }
    Some(previous)
}

fn local_initializer(statement: Node) -> Option<(Node, Node)> {
    if statement.kind() != "local_variable_declaration" {
        return None;
    }
    let mut cursor = statement.walk();
    let mut declarations = statement.children_by_field_name("declarator", &mut cursor);
    let decl = declarations.next()?;
    if declarations.next().is_some() {
        return None;
    }
    Some((
        decl.child_by_field_name("name")?,
        decl.child_by_field_name("value")?,
    ))
}

fn classpath_name<'a>(stream: Node, code: &'a [u8]) -> Option<&'a str> {
    if !is_method(stream, "getResourceAsStream", code) || argument(stream, 1).is_some() {
        return None;
    }
    let loader = stream.child_by_field_name("object")?;
    let class = loader.child_by_field_name("object")?;
    if !is_method(loader, "getClassLoader", code)
        || !is_method(class, "getClass", code)
        || argument(loader, 0).is_some()
        || argument(class, 0).is_some()
        || class.child_by_field_name("object")?.kind() != "this"
    {
        return None;
    }
    let name = plain_literal(argument(stream, 0)?, code)?;
    if !name.ends_with(".properties")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    {
        return None;
    }
    Some(name)
}

fn argument(call: Node, index: usize) -> Option<Node> {
    let list = call.child_by_field_name("arguments")?;
    let mut cursor = list.walk();
    list.named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .nth(index)
}

fn is_method(call: Node, name: &str, code: &[u8]) -> bool {
    call.kind() == "method_invocation"
        && call
            .child_by_field_name("name")
            .and_then(|node| node.utf8_text(code).ok())
            == Some(name)
}

fn has_receiver(call: Node, name: &str, code: &[u8]) -> bool {
    call.child_by_field_name("object")
        .is_some_and(|node| node.kind() == "identifier" && node.utf8_text(code).ok() == Some(name))
}

fn plain_literal<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    if node.kind() != "string_literal" {
        return None;
    }
    let text = node
        .utf8_text(code)
        .ok()?
        .strip_prefix('"')?
        .strip_suffix('"')?;
    (!text.contains(['\\', '"', '\r', '\n'])).then_some(text)
}
