use crate::cfg::language::go::{first_go_expr, go_constructor_type_text};
use crate::cfg::*;

pub(in crate::cfg) fn assignment_rhs<'a>(ast: Node<'a>) -> Option<Node<'a>> {
    match ast.fkind() {
        // Go `x = ...` is an `assignment_statement` whose value sits on the
        // `right` expression list.
        "variable_declarator" | "assignment_expression" | "assignment" | "assignment_statement" => {
            ast.child_by_field_name("value")
                .or_else(|| ast.child_by_field_name("right"))
        }
        // Phase 14 — Java `local_variable_declaration`, Go
        // `short_var_declaration` / `var_spec`, Rust `let_declaration`,
        // Python `assignment` (already covered above), and PHP
        // `assignment_expression` (covered above).  Added here so the
        // `string_prefix` extractor can walk the RHS of a plain
        // declaration in any supported language.
        "variable_declaration"
        | "lexical_declaration"
        | "local_variable_declaration"
        | "short_var_declaration"
        | "var_spec"
        | "var_declaration"
        | "const_declaration"
        | "let_declaration" => {
            // Walk direct children for the first variable_declarator with a value.
            let mut w = ast.walk();
            ast.named_children(&mut w)
                .find(|c| c.fkind() == "variable_declarator")
                .and_then(|d| {
                    d.child_by_field_name("value")
                        .or_else(|| d.child_by_field_name("right"))
                })
                .or_else(|| {
                    // Go `var x = ...` / `const x = ...`: the value sits on
                    // the `var_spec` / `const_spec` child.
                    let mut w = ast.walk();
                    ast.named_children(&mut w)
                        .find(|c| matches!(c.fkind(), "var_spec" | "const_spec"))
                        .and_then(|spec| spec.child_by_field_name("value"))
                })
                .or_else(|| {
                    // Go: short_var_declaration's value is on a
                    // `expression_list` field "right".
                    ast.child_by_field_name("right")
                        .or_else(|| ast.child_by_field_name("value"))
                })
                .or_else(|| {
                    // Rust let_declaration: value field directly on the
                    // node (no wrapping declarator).
                    ast.child_by_field_name("value")
                })
        }
        "expression_statement" => {
            // expression_statement wraps an assignment_expression
            let mut w = ast.walk();
            ast.named_children(&mut w).find_map(|c| match c.fkind() {
                "assignment_expression" | "assignment" => c
                    .child_by_field_name("right")
                    .or_else(|| c.child_by_field_name("value")),
                _ => None,
            })
        }
        _ => None,
    }
}

/// Property names whose value is provably an integer across the supported
/// languages: JS/TS `arr.length` (Array/String/TypedArray), `map.size`
/// (Map/Set), `buffer.byteLength` (ArrayBuffer/TypedArray); Python `.count`
/// (`str.count`, `list.count`, `tuple.count`, all return int); Ruby `.length`
/// / `.size` / `.count`; Java `.size()` / `.length()`; Rust `.len()`.  This
/// list is intentionally narrow, only properties whose semantics across every
/// host we scan return an integer, so the `TypeKind::Int` fact is sound.
///
/// Shared with [`crate::ssa::type_facts::is_int_producing_callee`] so the
/// value-level grain (`int n = s.length();`) and the callee-text grain
/// (`String.valueOf(s.length())`) agree on the same narrow list.
pub(crate) fn is_numeric_length_property(name: &str) -> bool {
    matches!(name, "length" | "size" | "byteLength" | "count" | "len")
}

/// Detect whether this CFG node is a read of a numeric-length property on a
/// container.  Covers both pure property access (`arr.length` as the RHS of
/// an assignment or declaration) and zero-argument method calls
/// (`list.size()`, `vec.len()`).  Returns `true` when the relevant value
/// expression is a `member_expression` / `attribute` / `selector_expression`
/// / `field_expression` whose property leaf matches
/// [`is_numeric_length_property`], or a zero-arg call around such an
/// expression.
///
/// Consumed by the type-fact analysis (`ssa::type_facts::analyze_types`) to
/// infer `TypeKind::Int` on the defined value so sink-cap suppression can
/// treat `"row " + arr.length` as a non-injectable payload.
/// when the RHS of an assignment / declaration is a single
/// member-access expression (`let x = dto.email`, `x = obj.field`,
/// `let x = obj["field"]`), return the property name.  The CFG type-fact
/// analysis uses the recovered name to look up the field's declared
/// [`crate::ssa::type_facts::TypeKind`] when the receiver is a
/// [`crate::ssa::type_facts::TypeKind::Dto`].
///
/// Returns `None` for any other shape (function calls, complex
/// expressions, computed-key subscripts, optional-chaining, etc.) so
/// the legacy copy-prop / Unknown propagation continues to apply.
pub(in crate::cfg) fn detect_member_field_assignment(ast: Node, code: &[u8]) -> Option<String> {
    extract_member_field_name(assignment_rhs_or_self(ast), code)
}

/// The value expression of a declaration / assignment statement, or `ast`
/// itself when it has none.  Pulled the same way by every detector that reads
/// the RHS so they look at the same node grain.
#[inline]
pub(in crate::cfg) fn assignment_rhs_or_self(ast: Node) -> Node {
    ast.child_by_field_name("value")
        .or_else(|| ast.child_by_field_name("right"))
        .or_else(|| {
            let mut cursor = ast.walk();
            ast.named_children(&mut cursor)
                .find(|c| matches!(c.fkind(), "variable_declarator" | "init_declarator"))
                .and_then(|d| {
                    d.child_by_field_name("value")
                        .or_else(|| d.child_by_field_name("initializer"))
                })
        })
        .or_else(|| {
            // Python wraps assignment in `expression_statement`; drill into
            // the inner `assignment` node to reach its `right` field.  Ruby
            // wraps simple `x = rhs` in `assignment` directly so this arm is
            // a no-op for Ruby, but the Python case is load-bearing for the
            // `qs = User.objects` shape where `member_field` drives the
            // Django ORM type-fact tagging.
            let mut cursor = ast.walk();
            ast.named_children(&mut cursor)
                .find(|c| matches!(c.fkind(), "assignment"))
                .and_then(|a| a.child_by_field_name("right"))
        })
        .unwrap_or(ast)
}

/// See [`RhsShape`].
pub(in crate::cfg) fn rhs_shape_of(ast: Node) -> RhsShape {
    let mut rhs = assignment_rhs_or_self(ast);
    if rhs.id() == ast.id() {
        // `expression_statement > assignment_expression`
        let mut cursor = ast.walk();
        let Some(inner) = ast
            .named_children(&mut cursor)
            .find(|c| c.fkind() == "assignment_expression")
            .and_then(|a| a.child_by_field_name("right"))
        else {
            return RhsShape::Whole;
        };
        rhs = inner;
    }
    let v = strip_parens_and_casts(rhs);
    if v.fkind() == "identifier" && unwrap_parens(rhs).fkind() == "cast_expression" {
        return RhsShape::CastView;
    }
    match v.fkind() {
        "initializer_list" | "compound_literal_expression" => RhsShape::Aggregate,
        "binary_expression" | "unary_expression" | "sizeof_expression" | "update_expression" => {
            RhsShape::SubObject
        }
        "pointer_expression" => {
            if v.child_by_field_name("operator")
                .is_some_and(|op| op.fkind() == "&")
            {
                RhsShape::SubObject
            } else {
                RhsShape::Projection
            }
        }
        "field_expression" | "subscript_expression" => RhsShape::Projection,
        // `c ? a : b` copies a handle only when a branch is one itself.
        "conditional_expression" => {
            let copies = ["consequence", "alternative"].iter().any(|f| {
                v.child_by_field_name(f).is_some_and(|n| {
                    matches!(
                        strip_parens_and_casts(n).fkind(),
                        "identifier" | "this" | "conditional_expression"
                    )
                })
            });
            if copies {
                RhsShape::Whole
            } else {
                RhsShape::SubObject
            }
        }
        _ => RhsShape::Whole,
    }
}

/// `v` without enclosing parentheses and C-style casts (`(char *)p`), which
/// still copy the handle.
pub(in crate::cfg) fn strip_parens_and_casts(mut v: Node) -> Node {
    v = unwrap_parens(v);
    while v.fkind() == "cast_expression" {
        let Some(inner) = v.child_by_field_name("value") else {
            break;
        };
        v = unwrap_parens(inner);
    }
    v
}

fn extract_member_field_name(node: Node, code: &[u8]) -> Option<String> {
    match node.fkind() {
        // JS / TS / Java / C / C++ / Go (selector) / Rust (field).
        "member_expression"
        | "member_access_expression"
        | "field_expression"
        | "selector_expression"
        | "attribute" => {
            let prop = node
                .child_by_field_name("property")
                .or_else(|| node.child_by_field_name("attribute"))
                .or_else(|| node.child_by_field_name("field"))
                .or_else(|| node.child_by_field_name("name"))?;
            let text = text_of(prop, code)?;
            // Defensive: reject anything that doesn't look like an
            // identifier (e.g. numeric subscripts).  Allows ASCII
            // letters / digits / underscore.
            if text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !text.is_empty() {
                Some(text)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// PHP `$x = (int) $y;`, `$x = ($a - 1) * $b;`: the assigned value is a
/// number. `+` is left out (array union), as is `.` (concatenation).
pub(in crate::cfg) fn php_assigns_number(ast: Node, code: &[u8]) -> bool {
    let assign = match ast.fkind() {
        "assignment_expression" => ast,
        "expression_statement" => match ast.named_child(0) {
            Some(c) if c.fkind() == "assignment_expression" => c,
            _ => return false,
        },
        _ => return false,
    };
    // Only a plain variable target: a field or element write is a weak
    // update of its base, so it must keep the taint flowing as before.
    if assign
        .child_by_field_name("left")
        .is_none_or(|l| l.fkind() != "variable_name")
    {
        return false;
    }
    let Some(mut rhs) = assign.child_by_field_name("right") else {
        return false;
    };
    while rhs.fkind() == "parenthesized_expression" {
        match rhs.named_child(0) {
            Some(inner) => rhs = inner,
            None => return false,
        }
    }
    match rhs.fkind() {
        "cast_expression" => rhs
            .child_by_field_name("type")
            .and_then(|t| text_of(t, code))
            .is_some_and(|t| {
                matches!(
                    t.trim().to_ascii_lowercase().as_str(),
                    "int" | "integer" | "float" | "double" | "real" | "bool" | "boolean"
                )
            }),
        "binary_expression" => rhs
            .child_by_field_name("operator")
            .is_some_and(|op| matches!(op.fkind(), "-" | "*" | "/" | "%" | "**")),
        _ => false,
    }
}

pub(in crate::cfg) fn detect_numeric_length_access(ast: Node, _lang: &str, code: &[u8]) -> bool {
    // Pull the value expression for variable declarations / assignments.
    // Other node shapes (e.g. plain member-expression reads) are checked
    // as-is.
    let target = ast
        .child_by_field_name("value")
        .or_else(|| ast.child_by_field_name("right"))
        .or_else(|| {
            let mut cursor = ast.walk();
            ast.named_children(&mut cursor)
                .find(|c| matches!(c.fkind(), "variable_declarator" | "init_declarator"))
                .and_then(|d| {
                    d.child_by_field_name("value")
                        .or_else(|| d.child_by_field_name("initializer"))
                })
        })
        .unwrap_or(ast);
    is_numeric_length_access_expr(target, code)
}

fn is_numeric_length_access_expr(node: Node, code: &[u8]) -> bool {
    match node.fkind() {
        "member_expression"
        | "attribute"
        | "selector_expression"
        | "field_expression"
        | "member_access_expression" => {
            let prop = node
                .child_by_field_name("property")
                .or_else(|| node.child_by_field_name("attribute"))
                .or_else(|| node.child_by_field_name("field"))
                .or_else(|| node.child_by_field_name("name"));
            prop.and_then(|p| text_of(p, code))
                .is_some_and(|t| is_numeric_length_property(&t))
        }
        // Zero-arg method call: `list.size()` / `vec.len()` / `str.length()`.
        "call_expression" | "method_invocation" | "method_call_expression" | "call" => {
            let args = node
                .child_by_field_name("arguments")
                .or_else(|| node.child_by_field_name("argument_list"));
            let arity = args
                .map(|a| {
                    let mut c = a.walk();
                    a.named_children(&mut c).count()
                })
                .unwrap_or(0);
            if arity != 0 {
                return false;
            }
            let callee = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("name"))
                .or_else(|| node.child_by_field_name("method"));
            match callee {
                Some(c) => is_numeric_length_access_expr(c, code),
                None => false,
            }
        }
        _ => false,
    }
}

/// Whether `ast` is (or holds) a `let` with a trait-object type annotation
/// whose initialiser starts with the decode call itself, so the annotation is
/// the decode target (`let v: Box<dyn P> = toml::from_str(s)?`, not a tuple or
/// a wrapper call that merely contains it).
pub(in crate::cfg) fn rust_let_decodes_into_dyn(ast: Node, code: &[u8]) -> bool {
    let decl = if ast.fkind() == "let_declaration" {
        ast
    } else {
        let mut cursor = ast.walk();
        match ast
            .children(&mut cursor)
            .find(|c| c.fkind() == "let_declaration")
        {
            Some(d) => d,
            None => return false,
        }
    };
    let (Some(ty), Some(value)) = (
        decl.child_by_field_name("type"),
        decl.child_by_field_name("value"),
    ) else {
        return false;
    };
    let (Some(ty_text), Some(value_text)) = (text_of(ty, code), text_of(value, code)) else {
        return false;
    };
    crate::labels::rust_decode_target_is_dyn(&ty_text)
        && crate::labels::is_polymorphic_decode_head(
            value_text.split('(').next().unwrap_or("").trim(),
        )
}

/// Pre-emit dedicated Source CFG nodes for call arguments that contain source
/// member expressions.
///
/// **Two-step API**, Source nodes must be created *before* the Call node so
/// they receive lower graph indices.  This is critical because the If handler
/// uses `NodeIndex::new(g.node_count())` to capture the first node built in a
/// branch and wires a True/False edge to it.  If the Source node has a lower
/// index than the Call node, the True edge lands on the Source node, and the
/// engine's redundant-Seq-edge skip logic correctly drops the parallel Seq
/// edge from the condition.  Without this ordering, the Seq edge would bypass
/// the auth-elevation transfer on the True edge and send Unauthed state into
/// the branch body.
///
/// True when `ast` is an assignment / declaration whose RHS is a
/// function or lambda literal, i.e. shapes like
///   * Go     `run := func() { ... }`
///   * JS/TS  `var run = function() { ... }` / `const run = () => ...`
///   * Python `run = lambda x: ...`
///   * Ruby   `run = ->() { ... }` / `run = proc { ... }`
///
/// Detected by walking the assignment's `right` / `value` field (or the
/// `init` field for declarators) and checking whether the resolved RHS
/// node classifies as `Kind::Function`.  Conservative: when the assignment
/// shape isn't recognised the function returns `false`.
///
/// Used by `push_node`'s RHS member-text fallback to suppress source/sink
/// label propagation from inside the literal's body up onto the outer
/// wrapper assignment.  The literal is processed as its own scope by
/// `collect_nested_function_nodes`.
/// Extract the declared type annotation of a Rust `let x: T = <rhs>` binding
/// and lower it to the lattice [`crate::ssa::type_facts::TypeKind`] for the
/// bound value.  Returns `None` for any non-Rust language, any node that is
/// not (or does not directly wrap) a `let_declaration` carrying a `type`
/// field, and any annotation the lattice does not recognise (see
/// [`crate::ssa::type_facts::rust_annotation_type_kind`]).
///
/// `ast` may be the `let_declaration` itself or a statement wrapper whose
/// direct child is the declaration (mirrors the RHS-locating walk in
/// [`rhs_is_function_literal`]).  Rust is the only language wired here: its
/// idiomatic binding RHS `str::parse` is the one verb whose return type is
/// ambiguous between numeric and non-numeric `FromStr` targets, so the
/// annotation is the only ground truth.
pub(in crate::cfg) fn extract_decl_type(
    ast: Node,
    lang: &str,
    code: &[u8],
) -> Option<crate::ssa::type_facts::TypeKind> {
    if lang == "go" {
        return extract_decl_type_go(ast, code);
    }
    if lang != "rust" {
        return None;
    }
    let decl = if ast.fkind() == "let_declaration" {
        ast
    } else {
        let mut cursor = ast.walk();
        ast.children(&mut cursor)
            .find(|c| c.fkind() == "let_declaration")?
    };
    // `let c = n as char`: without an annotation the binding has the cast's
    // target type.
    let type_node = decl.child_by_field_name("type").or_else(|| {
        let mut value = decl.child_by_field_name("value")?;
        while value.fkind() == "parenthesized_expression" {
            value = value.named_child(0)?;
        }
        (value.fkind() == "type_cast_expression")
            .then(|| value.child_by_field_name("type"))
            .flatten()
    })?;
    let type_text = text_of(type_node, code)?;
    let ty = crate::ssa::type_facts::rust_annotation_type_kind(&type_text)?;
    if matches!(
        ty,
        crate::ssa::type_facts::TypeKind::Int | crate::ssa::type_facts::TypeKind::Bool
    ) && crate::cfg::rust_std_names::scalar_names_rebound()
    {
        return Some(crate::ssa::type_facts::TypeKind::Object);
    }
    Some(ty)
}

/// Go local-binding type inference.
///
/// A local bound to a constructor, `buf := &bytes.Buffer{}`,
/// `stdIn := new(bytes.Buffer)`, `c := &http.Client{Timeout: t}`, or
/// declared with a type and no initialiser, `var sb strings.Builder`,
/// `var c http.Client`, has that type.  The type node is not a value use, so
/// without this the binding's `TypeFact` stays `Unknown`: the Go
/// `fmt.Fprint*` XSS gate cannot see that `fmt.Fprintf(&sb, ...)` writes to
/// a buffer (gitea `temp_repo.go` `fmt.Fprintf(stdIn, ...)`), and
/// `c.Get(u)` never reaches the `HttpClient.Get` SSRF gate.  The type text
/// goes through the shared [`params::go_decl_type_to_kind`] table, so only
/// byte writers, `http.ResponseWriter` and `http.Client` resolve.
///
/// A declared type with an initialiser (`var out io.Writer = w`) is not
/// used: the interface type says nothing about the value it holds.
fn extract_decl_type_go(ast: Node, code: &[u8]) -> Option<crate::ssa::type_facts::TypeKind> {
    let ty_text = match ast.fkind() {
        // `x := <rhs>` / `x = <rhs>`
        "short_var_declaration" | "assignment_statement" => {
            let right = ast.child_by_field_name("right")?;
            go_constructor_type_text(first_go_expr(right)?, code)?
        }
        // `var x T` / `var x = <rhs>`, possibly under a single-spec
        // `var_declaration`.
        "var_declaration" => {
            let mut cursor = ast.walk();
            let specs: Vec<Node> = ast
                .named_children(&mut cursor)
                .filter(|c| c.fkind() == "var_spec")
                .collect();
            if specs.len() != 1 {
                return None;
            }
            return go_var_spec_type(specs[0], code);
        }
        "var_spec" => return go_var_spec_type(ast, code),
        _ => return None,
    };
    params::go_decl_type_to_kind(&ty_text)
}

/// Type text for one `var_spec`: the constructor type of its value when it
/// has one, otherwise the declared type of a zero-value declaration.
fn go_var_spec_type(spec: Node, code: &[u8]) -> Option<crate::ssa::type_facts::TypeKind> {
    if let Some(handle) = spec
        .child_by_field_name("type")
        .and_then(|ty| params::go_database_handle_type(ty, code))
    {
        return Some(handle);
    }
    let type_text = match spec.child_by_field_name("value") {
        Some(value) => go_constructor_type_text(first_go_expr(value)?, code)?,
        None => text_of(spec.child_by_field_name("type")?, code)?,
    };
    params::go_decl_type_to_kind(&type_text)
}

pub(in crate::cfg) fn rhs_is_function_literal(ast: Node, lang: &str) -> bool {
    use conditions::unwrap_parens;

    // Find the RHS node across the languages we support.  Most grammars
    // expose `right` (assignment_statement, assignment_expression,
    // short_var_declaration); JS / Java use `value` on
    // `variable_declarator` / `init_declarator`; Rust uses `value` on
    // `let_declaration`.
    let mut candidate = ast.child_by_field_name("right");

    if candidate.is_none() {
        // Walk one level into declarations whose direct child is the
        // declarator (variable_declaration → variable_declarator →
        // value), or expression-statement wrappers whose direct child is
        // an assignment_expression / assignment with a `right` field
        // (JS `expression_statement > assignment_expression`, Python
        // `expression_statement > assignment`).
        let mut cursor = ast.walk();
        for c in ast.children(&mut cursor) {
            if matches!(
                c.fkind(),
                "variable_declarator" | "init_declarator" | "let_declaration"
            ) {
                candidate = c
                    .child_by_field_name("value")
                    .or_else(|| c.child_by_field_name("init"));
                if candidate.is_some() {
                    break;
                }
            } else if matches!(lookup_node(lang, c), Kind::Assignment) {
                candidate = c.child_by_field_name("right");
                if candidate.is_some() {
                    break;
                }
            }
        }
    }

    if candidate.is_none() {
        // Some grammars wrap the RHS in `expression_list` or similar.
        // Search recursively for a Kind::Function descendant of the
        // direct RHS-bearing fields.
        candidate = ast
            .child_by_field_name("value")
            .or_else(|| ast.child_by_field_name("init"));
    }

    let Some(rhs) = candidate else { return false };
    let rhs = unwrap_parens(rhs);
    if matches!(lookup_node(lang, rhs), Kind::Function) && rhs.child_count() > 0 {
        return true;
    }
    // Go's `expression_list` wrapping for short_var_declaration's RHS.
    if rhs.fkind() == "expression_list" {
        let mut cursor = rhs.walk();
        for c in rhs.named_children(&mut cursor) {
            let c = unwrap_parens(c);
            if matches!(lookup_node(lang, c), Kind::Function) && c.child_count() > 0 {
                return true;
            }
        }
    }
    false
}

/// True when `ast` is a C++ declaration of an owning smart pointer
/// (`std::unique_ptr<T> p(...)`, `shared_ptr`, `boost::scoped_ptr`,
/// `QScopedPointer`, ...).
pub(in crate::cfg) fn cpp_decl_is_smart_pointer(ast: Node, code: &[u8]) -> bool {
    if ast.fkind() != "declaration" {
        return false;
    }
    let Some(ty) = ast
        .child_by_field_name("type")
        .and_then(|t| text_of(t, code))
    else {
        return false;
    };
    let base = ty.split('<').next().unwrap_or(&ty);
    let leaf = base
        .rsplit("::")
        .next()
        .unwrap_or(base)
        .trim()
        .to_ascii_lowercase();
    matches!(
        leaf.as_str(),
        "unique_ptr"
            | "shared_ptr"
            | "auto_ptr"
            | "scoped_ptr"
            | "scoped_array"
            | "shared_array"
            | "qscopedpointer"
            | "qsharedpointer"
    )
}

/// See [`CallMeta::ctor_owned_args`].
pub(in crate::cfg) fn collect_ctor_owned_args(
    ast: Node,
    call_ast: Option<Node>,
    lang: &str,
    code: &[u8],
    is_constructor: bool,
) -> Vec<String> {
    fn java_ctor_args(ctor: Node, code: &[u8], out: &mut Vec<String>, depth: u32) {
        if depth > 8 {
            return;
        }
        let Some(args) = ctor.child_by_field_name("arguments") else {
            return;
        };
        let mut cursor = args.walk();
        for arg in args.named_children(&mut cursor) {
            let mut arg = unwrap_parens(arg);
            if arg.fkind() == "cast_expression"
                && let Some(v) = arg.child_by_field_name("value")
            {
                arg = unwrap_parens(v);
            }
            match arg.fkind() {
                "identifier" => {
                    if let Some(t) = text_of(arg, code) {
                        out.push(t);
                    }
                }
                "object_creation_expression" => java_ctor_args(arg, code, out, depth + 1),
                _ => {}
            }
        }
    }

    let mut out = Vec::new();
    match lang {
        "java" if is_constructor => {
            let ctor = [Some(ast), call_ast]
                .into_iter()
                .flatten()
                .find(|n| n.fkind() == "object_creation_expression");
            if let Some(ctor) = ctor {
                java_ctor_args(ctor, code, &mut out, 0);
            }
        }
        "cpp" if cpp_decl_is_smart_pointer(ast, code) => {
            let mut cursor = ast.walk();
            for d in ast.children_by_field_name("declarator", &mut cursor) {
                match d.fkind() {
                    // `std::unique_ptr<T> p(raw)` / `p{raw}`
                    "init_declarator" => {
                        if let Some(v) = d.child_by_field_name("value")
                            && matches!(v.fkind(), "argument_list" | "initializer_list")
                        {
                            let mut c = v.walk();
                            for a in v.named_children(&mut c) {
                                let a = unwrap_parens(a);
                                if a.fkind() == "identifier"
                                    && let Some(t) = text_of(a, code)
                                {
                                    out.push(t);
                                }
                            }
                        }
                    }
                    // `std::unique_ptr<T> p(raw);` read as a function
                    // declaration whose single "parameter type" is `raw`.
                    "function_declarator" => {
                        if let Some(params) = d.child_by_field_name("parameters") {
                            let mut c = params.walk();
                            let ps: Vec<Node> = params.named_children(&mut c).collect();
                            if let [p] = ps.as_slice()
                                && p.fkind() == "parameter_declaration"
                                && p.child_by_field_name("declarator").is_none()
                                && let Some(ty) = p.child_by_field_name("type")
                                && ty.fkind() == "type_identifier"
                                && let Some(t) = text_of(ty, code)
                            {
                                out.push(t);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}
