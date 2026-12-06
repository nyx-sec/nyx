use super::{PythonBindings, named, string_key};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Visible replacements for the default parser, field deserializer or formatter.
#[derive(Default)]
pub(in crate::cfg) struct ParserHooks {
    apps: HashMap<usize, AppSettings>,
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

    pub(super) fn app(
        &self,
        receiver: Node,
        code: &[u8],
        bindings: &PythonBindings,
    ) -> AppSettings {
        app_constructor(receiver, code, bindings)
            .and_then(|id| self.apps.get(&id).copied())
            .unwrap_or_default()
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
                if let Some(app) = config_app(receiver, code, bindings) {
                    self.apps.entry(app).or_default().set(key);
                } else if attr(receiver) == Some("__location_map__")
                    && receiver
                        .child_by_field_name("object")
                        .is_some_and(|object| parser_receiver(object, code, bindings))
                {
                    self.location(key);
                }
            }
            "attribute" => {
                let Some(method) = attr(target) else {
                    return;
                };
                let Some(object) = target.child_by_field_name("object") else {
                    return;
                };
                let app = match method {
                    "json" | "json_provider_class" | "response_class" | "make_response" => {
                        Some(object)
                    }
                    "mimetype" | "response" if attr(object) == Some("json") => {
                        object.child_by_field_name("object")
                    }
                    _ => None,
                };
                if let Some(id) = app.and_then(|app| app_constructor(app, code, bindings)) {
                    self.apps.entry(id).or_default().formatter = true;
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
            && let Some(app) = config_app(object, code, bindings)
        {
            let settings = self.apps.entry(app).or_default();
            match method {
                Some("setdefault") => {
                    settings.set(named(args).next().and_then(|key| string_key(key, code)))
                }
                Some("update" | "from_mapping") => {
                    for arg in named(args) {
                        if arg.kind() == "keyword_argument" {
                            settings.set(
                                arg.child_by_field_name("name")
                                    .and_then(|n| n.utf8_text(code).ok()),
                            );
                        } else if arg.kind() == "dictionary" {
                            for pair in named(arg) {
                                settings.set(
                                    pair.child_by_field_name("key")
                                        .and_then(|key| string_key(key, code)),
                                );
                            }
                        } else {
                            settings.set(None);
                        }
                    }
                }
                Some(
                    "from_object" | "from_pyfile" | "from_envvar" | "from_prefixed_env"
                    | "from_file",
                ) => settings.set(None),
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

    pub(super) fn overrides_input(&self, location: Option<&str>) -> bool {
        self.custom_parser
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

fn config_app(mut node: Node, code: &[u8], bindings: &PythonBindings) -> Option<usize> {
    for _ in 0..8 {
        node = super::super::unwrap_parens(node);
        if let Some(attr) = node.child_by_field_name("attribute") {
            if attr.utf8_text(code) != Ok("config") {
                return None;
            }
            return app_constructor(node.child_by_field_name("object")?, code, bindings);
        }
        node = bindings.constant_candidate(node, code)?;
    }
    None
}

fn app_constructor(mut app: Node, code: &[u8], bindings: &PythonBindings) -> Option<usize> {
    for _ in 0..8 {
        app = super::super::unwrap_parens(app);
        if app.kind() == "call" {
            let class =
                bindings.qualify_imported_alias(app.child_by_field_name("function")?, code)?;
            return matches!(class.as_str(), "flask.Flask" | "flask.app.Flask")
                .then_some(app.start_byte());
        }
        app = bindings.constant_candidate(app, code)?;
    }
    None
}

#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub(super) struct AppSettings {
    pub(super) parser: bool,
    pub(super) formatter: bool,
}

impl AppSettings {
    fn set(&mut self, key: Option<&str>) {
        self.parser |= key.is_none_or(|k| k == "APISPEC_WEBARGS_PARSER");
        self.formatter |= key.is_none_or(|k| k == "APISPEC_FORMAT_RESPONSE");
    }
}
