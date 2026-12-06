use super::{PythonBindings, named, string_key};
use std::collections::HashSet;
use tree_sitter::Node;

/// Visible replacements for the default parser, field deserializer or formatter.
#[derive(Default)]
pub(in crate::cfg) struct ParserHooks {
    custom_apispec_parser: bool,
    pub(super) custom_formatter: bool,
    custom_parser: bool,
    locations: HashSet<String>,
    fields: HashSet<String>,
}

impl ParserHooks {
    pub(super) fn get<'a>(node: Node, code: &[u8], bindings: &'a PythonBindings) -> &'a Self {
        bindings.flask_parser_hooks.get_or_init(|| {
            let root = std::iter::successors(Some(node), |n| n.parent())
                .last()
                .unwrap_or(node);
            let mut hooks = Self::default();
            let mut work = vec![root];
            while let Some(node) = work.pop() {
                match node.kind() {
                    "assignment" | "augmented_assignment" => {
                        if let Some(target) = node.child_by_field_name("left") {
                            hooks.inspect_write(target, code, bindings);
                        }
                    }
                    "call" => hooks.inspect_call(node, code, bindings),
                    _ => {}
                }
                work.extend(node.named_children(&mut node.walk()));
            }
            hooks
        })
    }

    fn config_key(&mut self, key: Option<&str>) {
        let Some(key) = key else {
            self.custom_formatter = true;
            self.custom_apispec_parser = true;
            return;
        };
        match key {
            "APISPEC_WEBARGS_PARSER" => self.custom_apispec_parser = true,
            "APISPEC_FORMAT_RESPONSE" => self.custom_formatter = true,
            _ => {}
        }
    }

    fn inspect_write(&mut self, target: Node, code: &[u8], bindings: &PythonBindings) {
        let attr = |n: Node| n.child_by_field_name("attribute")?.utf8_text(code).ok();
        match target.kind() {
            "subscript" => {
                let Some(receiver) = target.child_by_field_name("value") else {
                    return;
                };
                let key = target
                    .child_by_field_name("subscript")
                    .and_then(|key| string_key(key, code));
                if is_config(receiver, code, bindings) {
                    self.config_key(key);
                } else if attr(receiver) == Some("__location_map__")
                    && receiver
                        .child_by_field_name("object")
                        .is_some_and(|object| parser_receiver(object, code, bindings))
                {
                    self.location(key);
                }
            }
            "identifier" => {
                if let Ok(name) = target.utf8_text(code) {
                    self.config_key(Some(name));
                }
            }
            "attribute" => {
                let Some(method) = attr(target) else {
                    return;
                };
                let Some(object) = target.child_by_field_name("object") else {
                    return;
                };
                if matches!(
                    method,
                    "json" | "json_provider_class" | "response_class" | "make_response"
                ) && super::route_receiver(object, "get", code, bindings)
                    || matches!(method, "mimetype" | "response")
                        && object
                            .child_by_field_name("attribute")
                            .is_some_and(|attr| attr.utf8_text(code) == Ok("json"))
                        && object
                            .child_by_field_name("object")
                            .is_some_and(|app| super::route_receiver(app, "get", code, bindings))
                {
                    self.custom_formatter = true;
                }
                if parser_receiver(object, code, bindings) {
                    // A replacement parser method, schema class or default request can supply
                    // different values even when the field declaration itself is untouched.
                    self.custom_parser = true;
                } else if matches!(method, "deserialize" | "_deserialize")
                    && let Some(class) = bindings.qualify_imported_alias(object, code)
                    && let Some((module, class)) = class.rsplit_once('.')
                    && matches!(module, "marshmallow.fields" | "webargs.fields")
                {
                    self.fields.insert(class.to_owned());
                }
            }
            _ => {}
        }
    }

    fn inspect_call(&mut self, call: Node, code: &[u8], bindings: &PythonBindings) {
        let Some(function) = call.child_by_field_name("function") else {
            return;
        };
        let Some(args) = call.child_by_field_name("arguments") else {
            return;
        };
        let method = function
            .child_by_field_name("attribute")
            .and_then(|n| n.utf8_text(code).ok());
        if let Some(object) = function.child_by_field_name("object")
            && is_config(object, code, bindings)
        {
            match method {
                Some("setdefault") => {
                    self.config_key(named(args).next().and_then(|key| string_key(key, code)))
                }
                Some("update" | "from_mapping") => {
                    for arg in named(args) {
                        if arg.kind() == "keyword_argument" {
                            self.config_key(
                                arg.child_by_field_name("name")
                                    .and_then(|n| n.utf8_text(code).ok()),
                            );
                        } else if arg.kind() == "dictionary" {
                            for pair in named(arg) {
                                self.config_key(
                                    pair.child_by_field_name("key")
                                        .and_then(|key| string_key(key, code)),
                                );
                            }
                        } else {
                            self.config_key(None);
                        }
                    }
                }
                Some(
                    "from_object" | "from_pyfile" | "from_envvar" | "from_prefixed_env"
                    | "from_file",
                ) => self.config_key(None),
                _ => {}
            }
        } else if bindings
            .qualify_imported_alias(function, code)
            .is_some_and(|path| {
                path.strip_suffix(".location_loader")
                    .is_some_and(is_parser_path)
            })
        {
            self.location(named(args).next().and_then(|arg| string_key(arg, code)));
        }
    }

    fn location(&mut self, location: Option<&str>) {
        if let Some(location) = location {
            self.locations.insert(location.to_owned());
        } else {
            self.custom_parser = true;
        }
    }

    pub(super) fn overrides_input(&self, path: &str, location: Option<&str>) -> bool {
        self.custom_parser
            || (self.custom_apispec_parser && path.starts_with("flask_apispec."))
            || location.map_or_else(
                || !self.locations.is_empty(),
                |name| self.locations.contains(name),
            )
    }

    pub(super) fn field_changed(&self, kind: &str) -> bool {
        self.fields.contains("Field")
            || self.fields.contains(kind)
            || (matches!(kind, "Str" | "String" | "Url" | "URL" | "Email")
                && (self.fields.contains("String") || self.fields.contains("Str")))
            || (matches!(kind, "Url" | "URL")
                && (self.fields.contains("Url") || self.fields.contains("URL")))
    }
}

fn parser_receiver(node: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    bindings
        .qualify_imported_alias(node, code)
        .as_deref()
        .is_some_and(is_parser_path)
}

fn is_parser_path(path: &str) -> bool {
    matches!(
        path,
        "webargs.flaskparser.parser" | "webargs.flaskparser.FlaskParser" | "webargs.core.Parser"
    )
}

fn is_config(mut node: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    for _ in 0..8 {
        node = super::super::unwrap_parens(node);
        if let Some(attr) = node.child_by_field_name("attribute") {
            return attr.utf8_text(code) == Ok("config")
                && node.child_by_field_name("object").is_some_and(|receiver| {
                    super::route_receiver(receiver, "get", code, bindings)
                });
        }
        let Some(value) = bindings.constant_candidate(node, code) else {
            return false;
        };
        node = value;
    }
    false
}
