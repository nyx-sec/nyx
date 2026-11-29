//! Accessor methods: setters that store a parameter into a receiver field
//! and getters that return one.
//!
//! The SSA form of a method body keeps the field a setter writes
//! (`this.email`) but reads `$this->email` as the receiver as a whole, so the
//! accessor shape is read from the declaration here, together with the
//! declared parameter and return types the summary needs to leave scalar
//! fields out.  The result is copied into the method's SSA summary
//! ([`crate::summary::field_flow::FieldFlowSummary`]).

use super::text_of;
use crate::cfg::fast_kind::FastKind;
use smallvec::SmallVec;
use tree_sitter::Node;

/// Accessor shape of one method declaration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldAccessor {
    /// `(param_index, field)` for each `$this->field = $param;` statement.
    pub stores: SmallVec<[(u32, String); 1]>,
    /// `field` of a body that is exactly `return $this->field;`.
    pub returns_field: Option<String>,
    /// The body ends in `return $this;`.
    pub returns_self: bool,
}

impl FieldAccessor {
    pub fn is_empty(&self) -> bool {
        self.stores.is_empty() && self.returns_field.is_none() && !self.returns_self
    }
}

/// Accessor shape of the PHP method `func`, or `None` when its body does
/// anything besides storing parameters into receiver fields and returning
/// the receiver, or returning one receiver field.
///
/// * A setter body holds only `$this->f = $p;` statements, each storing a
///   formal unchanged, optionally followed by `return $this;` (or a bare
///   `return;`).  A formal declared with a scalar type (`int`, `?int`,
///   `float`, `bool`) is converted or rejected by PHP on the call, so it is
///   left out of `stores`.
/// * A getter takes no parameter and its body is `return $this->f;`.  A
///   declared scalar return type leaves it out the same way.
pub(super) fn php_accessor(func: Node, code: &[u8], params: &[String]) -> Option<FieldAccessor> {
    if func.fkind() != "method_declaration" {
        return None;
    }
    let body = func.child_by_field_name("body")?;
    let mut stmts: SmallVec<[Node; 4]> = SmallVec::new();
    let mut cursor = body.walk();
    for ch in body.named_children(&mut cursor) {
        if ch.fkind() == "comment" {
            continue;
        }
        stmts.push(ch);
        if stmts.len() > 8 {
            return None;
        }
    }
    let (last, init) = stmts.split_last()?;

    // Getter: `return $this->f;` and nothing else.
    if init.is_empty()
        && params.is_empty()
        && let Some(field) = return_value(*last).and_then(|v| this_member(v, code))
    {
        if declared_scalar(func.child_by_field_name("return_type"), code) {
            return None;
        }
        return Some(FieldAccessor {
            returns_field: Some(field),
            ..Default::default()
        });
    }

    // Setter: stores, then an optional `return $this;` / `return;`.
    let (store_stmts, returns_self) = if last.fkind() == "return_statement" {
        match return_value(*last) {
            None => (init, false),
            Some(v) if is_this(v, code) => (init, true),
            Some(_) => return None,
        }
    } else {
        (&stmts[..], false)
    };
    if store_stmts.is_empty() {
        return None;
    }
    let scalar_params = scalar_formals(func, code);
    let mut acc = FieldAccessor {
        returns_self,
        ..Default::default()
    };
    for stmt in store_stmts {
        let (field, param) = this_field_store(*stmt, code)?;
        let idx = params.iter().position(|p| *p == param)?;
        if scalar_params.get(idx).copied().unwrap_or(false) {
            continue;
        }
        let entry = (idx as u32, field);
        if !acc.stores.contains(&entry) {
            acc.stores.push(entry);
        }
    }
    (!acc.is_empty()).then_some(acc)
}

/// The expression a `return_statement` returns, `None` for a bare `return;`
/// or any other statement.
fn return_value(stmt: Node) -> Option<Node> {
    if stmt.fkind() != "return_statement" {
        return None;
    }
    let mut cursor = stmt.walk();
    stmt.named_children(&mut cursor)
        .find(|c| c.fkind() != "comment")
}

/// True for the expression `$this`.
fn is_this(n: Node, code: &[u8]) -> bool {
    n.fkind() == "variable_name" && text_of(n, code).as_deref() == Some("$this")
}

/// `f` for the expression `$this->f` (a plain property name).
fn this_member(n: Node, code: &[u8]) -> Option<String> {
    if n.fkind() != "member_access_expression" {
        return None;
    }
    let object = n.child_by_field_name("object")?;
    if !is_this(object, code) {
        return None;
    }
    let name = n.child_by_field_name("name")?;
    if name.fkind() != "name" {
        return None;
    }
    text_of(name, code)
}

/// `(f, p)` for the statement `$this->f = $p;`.
fn this_field_store(stmt: Node, code: &[u8]) -> Option<(String, String)> {
    if stmt.fkind() != "expression_statement" {
        return None;
    }
    let expr = stmt.named_child(0)?;
    if expr.fkind() != "assignment_expression" {
        return None;
    }
    let field = this_member(expr.child_by_field_name("left")?, code)?;
    let right = expr.child_by_field_name("right")?;
    if right.fkind() != "variable_name" {
        return None;
    }
    let param = text_of(right, code)?.trim_start_matches('$').to_string();
    Some((field, param))
}

/// Per formal of `func`, whether its declared type is a scalar.
fn scalar_formals(func: Node, code: &[u8]) -> Vec<bool> {
    let Some(params) = func.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut cursor = params.walk();
    params
        .named_children(&mut cursor)
        .filter(|p| {
            matches!(
                p.fkind(),
                "simple_parameter" | "variadic_parameter" | "property_promotion_parameter"
            )
        })
        .map(|p| declared_scalar(p.child_by_field_name("type"), code))
        .collect()
}

/// Declared class of each formal of the PHP function `func` (last name
/// segment, `User` for `\App\Entity\User $user`), `None`
/// for an untyped formal, a scalar or builtin type, or a union.
pub(super) fn php_param_classes(func: Node, code: &[u8]) -> Vec<Option<String>> {
    let Some(params) = func.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut cursor = params.walk();
    params
        .named_children(&mut cursor)
        .filter(|p| {
            matches!(
                p.fkind(),
                "simple_parameter" | "variadic_parameter" | "property_promotion_parameter"
            )
        })
        .map(|p| {
            let text = text_of(p.child_by_field_name("type")?, code)?;
            let text = text.trim().trim_start_matches('?');
            if text.contains(['|', '&']) {
                return None;
            }
            let leaf = text.rsplit('\\').next().unwrap_or(text);
            let builtin = matches!(
                leaf.to_ascii_lowercase().as_str(),
                "int"
                    | "float"
                    | "bool"
                    | "string"
                    | "array"
                    | "mixed"
                    | "object"
                    | "callable"
                    | "iterable"
                    | "self"
                    | "static"
                    | "null"
                    | "true"
                    | "false"
            );
            (!builtin && !leaf.is_empty()).then(|| leaf.to_string())
        })
        .collect()
}

/// True when the declared type `ty` admits only numbers and booleans
/// (`int`, `?float`, `int|bool`, `bool|null`).
fn declared_scalar(ty: Option<Node>, code: &[u8]) -> bool {
    let Some(text) = ty.and_then(|t| text_of(t, code)) else {
        return false;
    };
    let text = text.trim().trim_start_matches('?');
    let mut any_scalar = false;
    for part in text.split('|') {
        match part.trim().to_ascii_lowercase().as_str() {
            "int" | "float" | "bool" | "true" | "false" => any_scalar = true,
            "null" => {}
            _ => return false,
        }
    }
    any_scalar
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accessor(src: &str, method: &str) -> Option<FieldAccessor> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP))
            .unwrap();
        let tree = parser.parse(src.as_bytes(), None).unwrap();
        let _kinds = crate::cfg::fast_kind::install(&tree.language(), "php");
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "method_declaration"
                && n.child_by_field_name("name")
                    .and_then(|x| x.utf8_text(src.as_bytes()).ok())
                    == Some(method)
            {
                let params: Vec<String> = n
                    .child_by_field_name("parameters")
                    .map(|ps| {
                        let mut c = ps.walk();
                        ps.named_children(&mut c)
                            .filter_map(|p| p.child_by_field_name("name"))
                            .filter_map(|x| x.utf8_text(src.as_bytes()).ok())
                            .map(|t| t.trim_start_matches('$').to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                return php_accessor(n, src.as_bytes(), &params);
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        panic!("no method {method}");
    }

    const SRC: &str = r#"<?php
class E {
    public function getEmail(): string { return $this->email; }
    public function getId(): ?int { return $this->id; }
    public function setEmail(string $email): E { $this->email = $email; return $this; }
    public function setId(int $id): E { $this->id = $id; return $this; }
    public function setBoth($a, $b) { $this->a = $a; $this->b = $b; }
    public function setTrimmed($v) { $this->v = trim($v); return $this; }
    public function getUpper() { return strtoupper($this->v); }
    public function save($v) { $this->v = $v; $this->db->query($v); }
}
"#;

    #[test]
    fn getter_and_fluent_setter() {
        let g = accessor(SRC, "getEmail").unwrap();
        assert_eq!(g.returns_field.as_deref(), Some("email"));
        let s = accessor(SRC, "setEmail").unwrap();
        assert_eq!(s.stores.as_slice(), &[(0, "email".to_string())]);
        assert!(s.returns_self);
        let b = accessor(SRC, "setBoth").unwrap();
        assert_eq!(b.stores.len(), 2);
        assert!(!b.returns_self);
    }

    #[test]
    fn scalar_types_and_other_bodies_are_not_accessors() {
        assert_eq!(accessor(SRC, "getId"), None);
        // `setId(int $id)` stores nothing that can carry text, but still
        // returns its receiver for the chain.
        let s = accessor(SRC, "setId").unwrap();
        assert!(s.stores.is_empty());
        assert!(s.returns_self);
        assert_eq!(accessor(SRC, "setTrimmed"), None);
        assert_eq!(accessor(SRC, "getUpper"), None);
        assert_eq!(accessor(SRC, "save"), None);
    }
}
