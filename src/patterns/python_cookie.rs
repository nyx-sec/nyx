use crate::cfg::python_bindings::{PythonBindings, unparen};
use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use tree_sitter::Node;

pub(crate) const RULE_ID: &str = "py.config.insecure_cookie_secure";

pub(super) const PATTERN: Pattern = Pattern {
    id: RULE_ID,
    description: "Response cookie is set without the Secure attribute",
    query: r#"(call
                 function: (attribute attribute: (identifier) @fn (#eq? @fn "set_cookie")))
               @vuln"#,
    severity: Severity::Low,
    tier: PatternTier::A,
    category: PatternCategory::InsecureConfig,
    confidence: Confidence::High,
};

pub(crate) fn has_insecure_cookie(call: Node, bindings: &PythonBindings, code: &[u8]) -> bool {
    let Some(receiver) = call
        .child_by_field_name("function")
        .and_then(|callee| callee.child_by_field_name("object"))
    else {
        return false;
    };
    if !secure_is_disabled(call, bindings, code) {
        return false;
    }

    let Some(factory) = factory_of(receiver, bindings, code) else {
        return bindings
            .parameter(receiver, code)
            .and_then(|formal| formal.child_by_field_name("type"))
            .and_then(|annotation| annotation.named_child(0))
            .and_then(|name| bindings.qualify_imported(name, code))
            .is_some_and(|name| is_response_type(&name));
    };
    let qualified = bindings.qualify_imported(factory, code);
    if qualified.as_deref().is_some_and(|function| {
        is_response_type(function)
            || matches!(
                function,
                "flask.make_response" | "flask.helpers.make_response"
            )
    }) {
        return true;
    }

    // Flask app instances also build responses via app.make_response.
    factory
        .child_by_field_name("attribute")
        .and_then(|member| member.utf8_text(code).ok())
        == Some("make_response")
        && factory
            .child_by_field_name("object")
            .and_then(|app| factory_of(app, bindings, code))
            .and_then(|callee| bindings.qualify_imported(callee, code))
            .is_some_and(|name| matches!(name.as_str(), "flask.Flask" | "flask.app.Flask"))
}

fn is_response_type(qualified: &str) -> bool {
    matches!(
        qualified,
        "flask.Response"
            | "flask.wrappers.Response"
            | "werkzeug.wrappers.Response"
            | "werkzeug.wrappers.response.Response"
    )
}

fn factory_of<'t>(mut value: Node<'t>, bindings: &PythonBindings, code: &[u8]) -> Option<Node<'t>> {
    for _ in 0..8 {
        value = unparen(value);
        if value.kind() == "call" {
            return value.child_by_field_name("function");
        }
        value = bindings.assigned_value(value, code)?;
    }
    None
}

fn secure_is_disabled(call: Node, bindings: &PythonBindings, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut positional = 0;
    let mut known_key = false;
    let mut secure = None;
    let mut has_splat = false;
    for arg in args.named_children(&mut cursor) {
        match arg.kind() {
            "comment" => {}
            "list_splat" | "dictionary_splat" => has_splat = true,
            "keyword_argument" => {
                match arg
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(code).ok())
                {
                    Some("secure") => secure = arg.child_by_field_name("value"),
                    Some("key") => known_key = true,
                    _ => {}
                }
            }
            _ if !has_splat => {
                // Response.set_cookie(key, value, max_age, expires, path, domain, secure, ...).
                if positional == 6 {
                    secure = Some(arg);
                }
                positional += 1;
                known_key = true;
            }
            _ => {}
        }
    }
    if !known_key {
        return false;
    }
    let Some(secure) = secure else {
        // Secure defaults to False. A splat may supply it at runtime.
        return !has_splat;
    };
    let secure = bindings.assigned_value(secure, code).unwrap_or(secure);
    unparen(secure).kind() == "false"
}
