use super::constant_values::const_string_value;
use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use tree_sitter::Node;

/// Extract the string-literal content at argument position `index` (0-based).
/// Returns `None` if the argument is not a string literal or the index is out of range.
/// True when `call_node` is `Object.create(null)` (or its parenthesised /
/// awaited / type-cast wrappers).  Strict literal-`null` first-arg match,
/// no aliasing through intermediate variables.  Caller restricts to JS/TS.
pub(in crate::cfg) fn is_object_create_null_call(call_node: Node, code: &[u8]) -> bool {
    if !matches!(call_node.fkind(), "call_expression") {
        return false;
    }
    let callee = call_node
        .child_by_field_name("function")
        .and_then(|f| text_of(f, code))
        .unwrap_or_default();
    if callee != "Object.create" {
        return false;
    }
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let named: Vec<Node> = args.named_children(&mut cursor).collect();
    if named.len() != 1 {
        return false;
    }
    let mut arg = named[0];
    // Unwrap parens / await / TS type-assertions.
    for _ in 0..4 {
        match arg.fkind() {
            "parenthesized_expression" => {
                if let Some(inner) = arg.named_child(0) {
                    arg = inner;
                    continue;
                }
            }
            "await_expression" => {
                if let Some(inner) = arg.child_by_field_name("argument") {
                    arg = inner;
                    continue;
                }
            }
            "as_expression" | "type_assertion" => {
                if let Some(inner) = arg.named_child(0) {
                    arg = inner;
                    continue;
                }
            }
            _ => break,
        }
    }
    arg.fkind() == "null" || text_of(arg, code).as_deref() == Some("null")
}

/// True when the positional argument at `index` of a JS/TS call is a
/// string by construction, the shape a string-evaluating timer
/// (`setTimeout(code, ms)`) compiles:
///
/// * a string or template literal, or a `+` concatenation;
/// * a member read that classifies as a taint Source (`req.query.code`,
///   `location.hash`);
/// * a call to a string-producing method or global
///   ([`JS_STRING_METHODS`], [`JS_STRING_FUNCTIONS`]), as in
///   `location.hash.substring(1)`;
/// * a local name whose nearest declaration initialises it with one of the
///   above.
///
/// Everything else (a function reference, a parameter, an arbitrary call
/// result) is not evidence of a string: timers almost always receive a
/// callback.
pub(in crate::cfg) fn js_arg_is_string_valued(
    call_node: Node,
    index: usize,
    lang: &str,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg) = args.named_children(&mut cursor).nth(index) else {
        return false;
    };
    js_expr_is_string_valued(arg, lang, code, extra, 3)
}

/// True when the positional argument at `index` of a query-builder call
/// `method` is a value the builder turns into parameterized SQL itself.
///
/// Condition methods (`where`, `andWhere`, `orWhere`, `having` and their
/// variants) take an object of bound values, a callback, or a
/// `new Brackets(..)` / `new NotBrackets(..)` group. The other methods
/// (`orderBy`, `groupBy`, `select`, ...) put object keys into the SQL text as
/// column names, so an object counts only when every key is a static name;
/// a computed key or a spread leaves the column attacker-controlled. A
/// callback or any other `new` expression is not structured for them.
pub(in crate::cfg) fn js_arg_is_structured_condition(
    call_node: Node,
    index: usize,
    method: &str,
    code: &[u8],
) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg) = args
        .named_children(&mut cursor)
        .nth(index)
        .map(unwrap_parens)
    else {
        return false;
    };
    let is_condition_method = matches!(
        method,
        "where" | "andWhere" | "orWhere" | "having" | "andHaving" | "orHaving"
    );
    match arg.fkind() {
        "object" if is_condition_method => true,
        // TypeORM writes the values too (`orderBy({ 'u.name': dir })` puts
        // `dir` after the column), so they must be static as well.
        "object" => js_object_is_static(arg),
        "arrow_function" | "function_expression" | "function" => is_condition_method,
        "new_expression" => {
            is_condition_method
                && arg
                    .child_by_field_name("constructor")
                    .and_then(|f| text_of(f, code))
                    .is_some_and(|t| {
                        matches!(t.rsplit('.').next(), Some("Brackets" | "NotBrackets"))
                    })
        }
        _ => false,
    }
}

/// True when an object literal has only static keys and static values: string,
/// number or substitution-free template literals, or nested objects of the
/// same (`{ 'u.name': 'ASC' }`, `{ id: { order: 'DESC', nulls: 'NULLS LAST' } }`).
fn js_object_is_static(obj: Node) -> bool {
    let mut c = obj.walk();
    obj.named_children(&mut c).all(|pair| match pair.fkind() {
        "pair" => {
            pair.child_by_field_name("key")
                .is_some_and(|k| matches!(k.fkind(), "property_identifier" | "string" | "number"))
                && pair
                    .child_by_field_name("value")
                    .map(unwrap_parens)
                    .is_some_and(|v| match v.fkind() {
                        "string" | "number" => true,
                        "template_string" => {
                            let mut tc = v.walk();
                            v.named_children(&mut tc)
                                .all(|ch| ch.fkind() != "template_substitution")
                        }
                        "object" => js_object_is_static(v),
                        _ => false,
                    })
        }
        "comment" => true,
        _ => false,
    })
}

/// True when the positional argument at `index` of a JS/TS call names an
/// object's prototype: `Foo.prototype`, `x.__proto__`, `x['__proto__']`, or
/// `Object.getPrototypeOf(x)` / `Reflect.getPrototypeOf(x)`.  Properties
/// written into such a target are inherited by every object built from it,
/// which is what a shallow `Object.assign` needs to pollute a prototype.
pub(in crate::cfg) fn js_arg_is_prototype_object(
    call_node: Node,
    index: usize,
    code: &[u8],
) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg) = args.named_children(&mut cursor).nth(index) else {
        return false;
    };
    let arg = unwrap_parens(arg);
    match arg.fkind() {
        "member_expression" => arg
            .child_by_field_name("property")
            .and_then(|p| text_of(p, code))
            .is_some_and(|p| p == "prototype" || p == "__proto__"),
        "subscript_expression" => arg
            .child_by_field_name("index")
            .and_then(|i| const_string_value(i, code))
            .is_some_and(|k| k == "prototype" || k == "__proto__"),
        "call_expression" => arg
            .child_by_field_name("function")
            .and_then(|f| text_of(f, code))
            .is_some_and(|f| {
                matches!(
                    f.as_str(),
                    "Object.getPrototypeOf" | "Reflect.getPrototypeOf"
                )
            }),
        _ => false,
    }
}

/// String-returning `String.prototype` / `Array.prototype.join` methods.
const JS_STRING_METHODS: &[&str] = &[
    "substring",
    "substr",
    "slice",
    "replace",
    "replaceAll",
    "trim",
    "trimStart",
    "trimEnd",
    "toString",
    "toLowerCase",
    "toUpperCase",
    "concat",
    "join",
    "padStart",
    "padEnd",
    "repeat",
    "normalize",
];

/// String-returning global functions.
const JS_STRING_FUNCTIONS: &[&str] = &[
    "String",
    "decodeURIComponent",
    "decodeURI",
    "unescape",
    "atob",
];

fn js_expr_is_string_valued(
    expr: Node,
    lang: &str,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
    depth: u8,
) -> bool {
    let expr = unwrap_parens(expr);
    match expr.fkind() {
        "string" | "template_string" => true,
        "binary_expression" => expr
            .child_by_field_name("operator")
            .and_then(|o| text_of(o, code))
            .is_some_and(|o| o == "+"),
        "member_expression" | "subscript_expression" => matches!(
            crate::cfg::helpers::first_member_label(expr, lang, code, extra),
            Some(crate::labels::DataLabel::Source(_))
        ),
        "call_expression" => {
            let Some(func) = expr.child_by_field_name("function") else {
                return false;
            };
            match func.fkind() {
                "member_expression" => func
                    .child_by_field_name("property")
                    .and_then(|p| text_of(p, code))
                    .is_some_and(|p| JS_STRING_METHODS.contains(&p.as_str())),
                "identifier" => {
                    text_of(func, code).is_some_and(|f| JS_STRING_FUNCTIONS.contains(&f.as_str()))
                }
                _ => false,
            }
        }
        "identifier" if depth > 0 => text_of(expr, code)
            .and_then(|name| js_local_initializer(expr, &name, code))
            .is_some_and(|init| js_expr_is_string_valued(init, lang, code, extra, depth - 1)),
        _ => false,
    }
}

/// Initialiser of the nearest `const` / `let` / `var` declaration of `name`
/// in a block enclosing `from`.  `None` when a parameter of an enclosing
/// function binds `name` first, or when no initialised declaration is found.
pub(in crate::cfg) fn js_local_initializer<'a>(
    from: Node<'a>,
    name: &str,
    code: &[u8],
) -> Option<Node<'a>> {
    let mut scope = from.parent();
    while let Some(s) = scope {
        if matches!(
            s.fkind(),
            "function_expression"
                | "function"
                | "function_declaration"
                | "generator_function"
                | "generator_function_declaration"
                | "arrow_function"
                | "method_definition"
        ) && js_function_has_param(s, name, code)
        {
            return None;
        }
        if matches!(s.fkind(), "statement_block" | "program") {
            let mut cursor = s.walk();
            for stmt in s.named_children(&mut cursor) {
                if !matches!(stmt.fkind(), "lexical_declaration" | "variable_declaration") {
                    continue;
                }
                let mut dc = stmt.walk();
                for decl in stmt.named_children(&mut dc) {
                    if decl.fkind() == "variable_declarator"
                        && decl
                            .child_by_field_name("name")
                            .and_then(|n| text_of(n, code))
                            .is_some_and(|n| n == name)
                    {
                        return decl.child_by_field_name("value");
                    }
                }
            }
        }
        scope = s.parent();
    }
    None
}

/// True when the function node `func` declares a parameter named `name`.
fn js_function_has_param(func: Node, name: &str, code: &[u8]) -> bool {
    // `x => ...` keeps its lone parameter in the `parameter` field.
    if let Some(p) = func.child_by_field_name("parameter") {
        return text_of(p, code).is_some_and(|t| t == name);
    }
    let Some(params) = func.child_by_field_name("parameters") else {
        return false;
    };
    let mut cursor = params.walk();
    params.named_children(&mut cursor).any(|p| {
        // TS wraps each parameter (`required_parameter` / `optional_parameter`)
        // with the binding under `pattern`; JS default values wrap it in an
        // `assignment_pattern` under `left`.
        let binding = p
            .child_by_field_name("pattern")
            .or_else(|| p.child_by_field_name("left"))
            .unwrap_or(p);
        binding.fkind() == "identifier" && text_of(binding, code).is_some_and(|t| t == name)
    })
}
