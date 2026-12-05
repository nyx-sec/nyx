//! Identify request arguments passed by verified Express and Koa registrations.

#[path = "js_h3_query.rs"]
pub(super) mod h3;

#[path = "js_session_fields.rs"]
pub(super) mod session_fields;

use std::collections::{HashMap, HashSet};

use smallvec::SmallVec;
use tree_sitter::Node;

use super::{helpers::node_str, js_host_guard::stable_builtins_except};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum JsHttpAdapter {
    Express,
    Koa,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum JsHttpHandler {
    Local { name: String },
    Imported { specifier: String, name: String },
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct JsHttpRouteProof {
    pub(super) handler: JsHttpHandler,
    pub(super) adapter: JsHttpAdapter,
    pub(super) request_parameter: usize,
    pub(super) body_parsed: bool,
    exported_koa_routes: Option<Vec<HttpRoutePath>>,
}

#[derive(Debug, Eq, PartialEq)]
struct HttpRoutePath {
    method: String,
    path: String,
}

impl HttpRoutePath {
    fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_owned(),
            path: path.to_owned(),
        }
    }

    fn parts(&self) -> (&str, &str) {
        (&self.method, &self.path)
    }
}

#[derive(Default)]
pub(super) struct JsHttpRouteInventory {
    pub(super) proofs: Vec<JsHttpRouteProof>,
    pub(super) koa_mounts: Vec<JsKoaRouterMount>,
}

pub(super) struct JsKoaRouterMount {
    pub(super) specifier: String,
    prior_routes: Vec<HttpRoutePath>,
}

impl JsKoaRouterMount {
    pub(super) fn carries_body_for(&self, proof: &JsHttpRouteProof) -> bool {
        proof.exported_koa_routes.as_ref().is_some_and(|routes| {
            routes.iter().all(|route| {
                self.prior_routes
                    .iter()
                    .all(|prior| routes_disjoint(route.parts(), prior.parts()))
            })
        })
    }
}

#[derive(Clone, Copy)]
struct Module<'a> {
    specifier: &'a str,
    export: &'a str,
    namespace: bool,
}

#[derive(Clone, Copy)]
enum Binding<'tree, 'code> {
    Module(Module<'code>),
    Const(Node<'tree>),
    Function(Node<'tree>),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Receiver {
    ExpressApp,
    ExpressRouter,
    KoaApp,
    KoaRouter,
}

impl Receiver {
    fn adapter(self) -> JsHttpAdapter {
        match self {
            Self::ExpressApp | Self::ExpressRouter => JsHttpAdapter::Express,
            Self::KoaApp | Self::KoaRouter => JsHttpAdapter::Koa,
        }
    }

    fn registers_routes(self) -> bool {
        self != Self::KoaApp
    }
}

type Nodes<'tree> = SmallVec<[Node<'tree>; 8]>;
type BindingUses<'code> = SmallVec<[&'code str; 2]>;

struct Scope<'tree, 'code> {
    code: &'code [u8],
    require_is_native: bool,
    bindings: HashMap<&'code str, (Node<'tree>, Binding<'tree, 'code>)>,
    references: HashMap<&'code str, Vec<Node<'tree>>>,
    relative_requires: HashMap<&'code str, Vec<Node<'tree>>>,
    module_aliases: HashMap<&'code str, Vec<&'code str>>,
    module_declarations: HashSet<Node<'tree>>,
}

const METHODS: &[&str] = &[
    "all", "get", "head", "post", "put", "patch", "delete", "options",
];

pub(super) fn collect_js_http_route_inventory(root: Node, code: &[u8]) -> JsHttpRouteInventory {
    if root.has_error()
        || (!code.windows(7).any(|bytes| bytes == b"express")
            && !code.windows(3).any(|bytes| bytes == b"koa"))
        || !stable_builtins_except(root, code, |_| false)
    {
        return JsHttpRouteInventory::default();
    }
    let scope = Scope::new(root, code);
    let mut receivers = scope
        .bindings
        .iter()
        .filter_map(|(&name, &(binding, value))| {
            let Binding::Const(factory) = value else {
                return None;
            };
            let kind = scope.factory(factory)?;
            Some((name, ReceiverState::new(kind, binding)))
        })
        .collect::<HashMap<_, _>>();
    let mut admitted = HashSet::new();
    let mut routes = Vec::new();
    for statement in children(root) {
        if statement.kind() == "for_in_statement"
            && let Some(table) = scope.route_table(statement)
            && let Some((object, method, _)) = method_call(table.call, code)
            && let Some(receiver) = identifier(object, code)
            && let Some(state) = receivers.get_mut(receiver)
            && state.kind.registers_routes()
            && state.binding.start_byte() < object.start_byte()
            && METHODS.contains(&method)
            && (table.wrapper.is_none() || state.kind.adapter() == JsHttpAdapter::Express)
        {
            admitted.extend([object, table.reference]);
            let mut bindings = BindingUses::from_slice(&[table.name]);
            if let Some((name, wrapper)) = table.wrapper {
                admitted.insert(wrapper);
                bindings.push(name);
            }
            for (path, handler) in table.entries {
                scope.add_route(
                    &mut routes,
                    &mut admitted,
                    state,
                    receiver,
                    method,
                    Some(path),
                    handler,
                    bindings.clone(),
                );
            }
        }
        if let Some(expression) = expression(statement) {
            let mut calls = Nodes::new();
            let mut object = expression;
            while let Some((base, _, _)) = method_call(object, code) {
                calls.push(object);
                object = base;
            }
            let Some(name) = identifier(object, code) else {
                continue;
            };
            if !receivers
                .get(name)
                .is_some_and(|state| state.binding.start_byte() < object.start_byte())
            {
                continue;
            }
            for call in calls.into_iter().rev() {
                let Some((base, method, args)) = method_call(call, code) else {
                    continue;
                };
                let state = receivers.get_mut(name).expect("receiver was identified");
                match method {
                    method if METHODS.contains(&method) && state.kind.registers_routes() => {
                        admitted.insert(base);
                        if let [path, handler] = args.as_slice() {
                            scope.add_route(
                                &mut routes,
                                &mut admitted,
                                state,
                                name,
                                method,
                                string_literal(*path, code),
                                *handler,
                                BindingUses::new(),
                            );
                        } else {
                            state.unknown = true;
                        }
                    }
                    "use" => {
                        admitted.insert(base);
                        let [middleware] = args.as_slice() else {
                            state.unknown = true;
                            continue;
                        };
                        let kind = state.kind;
                        let (clean, parsed) = (!state.unknown, state.parsed);
                        if let Some(parsed) = scope.parser(*middleware, kind.adapter()) {
                            state.parsed |= parsed;
                            continue;
                        }
                        if let Some((router, router_name, operation)) =
                            scope.koa_router_middleware(*middleware)
                            && kind == Receiver::KoaApp
                            && let Some(router_state) = receivers.get_mut(router_name)
                            && router_state.kind == Receiver::KoaRouter
                            && router_state.binding.start_byte() < router.start_byte()
                        {
                            admitted.insert(router);
                            if operation == "routes" {
                                router_state.mounts.push((name, clean, parsed));
                                receivers.get_mut(name).expect("app was identified").unknown = true;
                            }
                        } else if !scope.passive_middleware(*middleware, kind.adapter()) {
                            let state = receivers.get_mut(name).expect("receiver was identified");
                            if kind == Receiver::KoaRouter
                                && clean
                                && let Some((specifier, load)) =
                                    scope.nested_koa_router(*middleware)
                            {
                                admitted.insert(load);
                                state.nested = Some(JsKoaRouterMount {
                                    specifier: specifier.to_owned(),
                                    prior_routes: state
                                        .prior_routes
                                        .iter()
                                        .map(|&(method, path)| HttpRoutePath::new(method, path))
                                        .collect(),
                                });
                            }
                            state.unknown = true;
                        }
                    }
                    "listen" => {
                        admitted.insert(base);
                        break;
                    }
                    "on" if args.first().and_then(|node| string_literal(*node, code))
                        == Some("error") =>
                    {
                        admitted.insert(base);
                        break;
                    }
                    _ => break,
                }
            }
        }
    }
    let clean_receivers: HashSet<_> = receivers
        .iter()
        .filter_map(|(&name, state)| {
            let all_uses_known = scope.references.get(name).is_none_or(|nodes| {
                nodes.iter().all(|&node| {
                    admitted.contains(&node) || state.binding == node || is_export(node, code)
                })
            });
            all_uses_known.then_some(name)
        })
        .collect();
    let exported_routers = scope.exported_routers(&receivers);
    let receiver_escapes = |name| {
        scope
            .references
            .get(name)
            .is_some_and(|nodes| nodes.iter().any(|&node| is_export(node, code)))
    };
    let all_mounts_clean = |state: &ReceiverState<'_, '_>| {
        state
            .mounts
            .iter()
            .all(|&(app, clean, _)| clean && clean_receivers.contains(app))
    };
    let all_mounts_parsed = |state: &ReceiverState<'_, '_>| {
        !state.mounts.is_empty() && state.mounts.iter().all(|&(_, _, parsed)| parsed)
    };

    let mut handler_proofs =
        HashMap::<(JsHttpHandler, JsHttpAdapter), Option<RouteEvidence>>::new();
    for route in routes {
        let state = &receivers[route.receiver];
        let valid = route.clean
            && clean_receivers.contains(route.receiver)
            && all_mounts_clean(state)
            && route
                .bindings
                .iter()
                .all(|name| scope.uses_admitted(name, &admitted))
            && match &route.handler {
                JsHttpHandler::Local { .. } => true,
                JsHttpHandler::Imported { specifier, .. } => {
                    scope.module_uses_admitted(specifier, &admitted)
                }
            };
        let parsed = (route.parsed && state.kind == Receiver::ExpressApp)
            || (state.kind == Receiver::KoaRouter
                && !receiver_escapes(route.receiver)
                && all_mounts_parsed(state));
        let exported_koa_routes = (state.kind == Receiver::KoaRouter
            && state.mounts.is_empty()
            && exported_routers.contains(route.receiver))
        .then(|| {
            route
                .path
                .map(|path| vec![HttpRoutePath::new(route.method, path)])
        })
        .flatten();
        let proof = valid.then_some(RouteEvidence {
            parsed,
            exported_koa_routes,
        });
        let entry = handler_proofs.entry((route.handler, state.kind.adapter()));
        use std::collections::hash_map::Entry;
        match entry {
            Entry::Occupied(mut entry) => {
                let existing = entry.get_mut();
                *existing = existing.take().zip(proof).map(|(mut a, b)| {
                    a.parsed &= b.parsed;
                    a.exported_koa_routes =
                        a.exported_koa_routes
                            .zip(b.exported_koa_routes)
                            .map(|(mut a, b)| {
                                a.extend(b);
                                a
                            });
                    a
                });
            }
            Entry::Vacant(entry) => {
                entry.insert(proof);
            }
        }
    }
    let ambiguous_handlers = handler_proofs
        .keys()
        .filter(|(handler, adapter)| {
            let other = match adapter {
                JsHttpAdapter::Express => JsHttpAdapter::Koa,
                JsHttpAdapter::Koa => JsHttpAdapter::Express,
            };
            handler_proofs.contains_key(&(handler.clone(), other))
        })
        .map(|(handler, _)| handler.clone())
        .collect::<HashSet<_>>();
    let mut proofs = handler_proofs
        .into_iter()
        .filter_map(|((handler, adapter), evidence)| {
            let evidence = evidence?;
            (!ambiguous_handlers.contains(&handler)).then_some(JsHttpRouteProof {
                handler,
                adapter,
                request_parameter: 0,
                body_parsed: evidence.parsed,
                exported_koa_routes: evidence.exported_koa_routes,
            })
        })
        .collect::<Vec<_>>();
    proofs.sort_by(|a, b| handler_key(&a.handler).cmp(&handler_key(&b.handler)));
    let mut koa_mounts = receivers
        .into_iter()
        .filter_map(|(name, mut state)| {
            if clean_receivers.contains(name)
                && all_mounts_clean(&state)
                && all_mounts_parsed(&state)
                && !receiver_escapes(name)
            {
                return state
                    .nested
                    .take()
                    .filter(|mount| scope.module_uses_admitted(&mount.specifier, &admitted));
            }
            None
        })
        .collect::<Vec<_>>();
    koa_mounts.sort_by(|a, b| a.specifier.cmp(&b.specifier));
    JsHttpRouteInventory { proofs, koa_mounts }
}

struct RouteEvidence {
    parsed: bool,
    exported_koa_routes: Option<Vec<HttpRoutePath>>,
}

fn handler_key(handler: &JsHttpHandler) -> (&str, &str) {
    match handler {
        JsHttpHandler::Local { name } => ("", name),
        JsHttpHandler::Imported { specifier, name } => (specifier, name),
    }
}

struct ReceiverState<'tree, 'code> {
    kind: Receiver,
    binding: Node<'tree>,
    unknown: bool,
    parsed: bool,
    prior_routes: Vec<(&'code str, &'code str)>,
    mounts: Vec<(&'code str, bool, bool)>,
    nested: Option<JsKoaRouterMount>,
}

impl<'tree> ReceiverState<'tree, '_> {
    fn new(kind: Receiver, binding: Node<'tree>) -> Self {
        Self {
            kind,
            binding,
            unknown: false,
            parsed: false,
            prior_routes: Vec::new(),
            mounts: Vec::new(),
            nested: None,
        }
    }
}

struct Route<'code> {
    receiver: &'code str,
    method: &'code str,
    path: Option<&'code str>,
    handler: JsHttpHandler,
    bindings: BindingUses<'code>,
    clean: bool,
    parsed: bool,
}

struct RouteTable<'tree, 'code> {
    call: Node<'tree>,
    name: &'code str,
    reference: Node<'tree>,
    entries: Vec<(&'code str, Node<'tree>)>,
    wrapper: Option<(&'code str, Node<'tree>)>,
}

impl<'tree, 'code> Scope<'tree, 'code> {
    fn new(root: Node<'tree>, code: &'code [u8]) -> Self {
        let mut references = HashMap::<&str, Vec<Node>>::new();
        for node in descendants(root) {
            if let Some(name) = reference(node, code) {
                references.entry(name).or_default().push(node);
            }
        }
        let require_is_native = references.get("require").is_none_or(|nodes| {
            nodes.iter().all(|&node| {
                direct_callee(node).is_some_and(|call| call.kind() == "call_expression")
            })
        });
        let mut scope = Self {
            code,
            require_is_native,
            bindings: HashMap::new(),
            references,
            relative_requires: HashMap::new(),
            module_aliases: HashMap::new(),
            module_declarations: HashSet::new(),
        };
        for &require in scope.references.get("require").into_iter().flatten() {
            if let Some(call) = direct_callee(require)
                && let Some(specifier) = scope.required(call)
                && relative_specifier(specifier)
            {
                scope
                    .relative_requires
                    .entry(specifier)
                    .or_default()
                    .push(call);
            }
        }
        for statement in children(root) {
            let declaration = if statement.kind() == "export_statement" {
                statement
                    .child_by_field_name("declaration")
                    .unwrap_or(statement)
            } else {
                statement
            };
            match declaration.kind() {
                "import_statement" if !has_token(declaration, "type") => {
                    scope.read_imports(declaration);
                }
                "lexical_declaration" if has_token(declaration, "const") => {
                    for declarator in children(declaration) {
                        scope.read_const(declarator);
                    }
                }
                "function_declaration" | "generator_function_declaration" => {
                    if let Some(binding) = declaration.child_by_field_name("name") {
                        scope.bind(binding, Binding::Function(declaration));
                    }
                }
                _ => {}
            }
        }
        scope
    }

    fn uses_admitted(&self, name: &str, admitted: &HashSet<Node<'tree>>) -> bool {
        self.references.get(name).is_none_or(|nodes| {
            nodes.iter().all(|node| {
                admitted.contains(node)
                    || self
                        .bindings
                        .get(name)
                        .is_some_and(|(binding, _)| binding == node)
            })
        })
    }

    fn module_uses_admitted(&self, specifier: &str, admitted: &HashSet<Node<'tree>>) -> bool {
        self.relative_requires.get(specifier).is_none_or(|calls| {
            calls
                .iter()
                .all(|call| admitted.contains(call) || self.module_declarations.contains(call))
        }) && self.module_aliases.get(specifier).is_none_or(|aliases| {
            aliases
                .iter()
                .all(|name| self.uses_admitted(name, admitted))
        })
    }

    fn bind(&mut self, binding: Node<'tree>, value: Binding<'tree, 'code>) {
        if let Some(name) = reference(binding, self.code) {
            self.bindings.insert(name, (binding, value));
        }
    }

    fn read_imports(&mut self, statement: Node<'tree>) {
        let Some(specifier) = statement
            .child_by_field_name("source")
            .and_then(|node| string_literal(node, self.code))
        else {
            return;
        };
        let Some(clause) = children(statement)
            .into_iter()
            .find(|node| node.kind() == "import_clause")
        else {
            return;
        };
        for part in children(clause) {
            match part.kind() {
                "identifier" => {
                    self.bind_module(part, specifier, "default", !relative_specifier(specifier))
                }
                "namespace_import" => {
                    if let Some(binding) = children(part)
                        .into_iter()
                        .find(|node| node.kind() == "identifier")
                    {
                        self.bind_module(binding, specifier, "*", true);
                    }
                }
                "named_imports" => {
                    for spec in children(part) {
                        if has_token(spec, "type") {
                            continue;
                        }
                        if let Some(orig) = spec.child_by_field_name("name")
                            && let Some(export) = node_str(orig, self.code)
                        {
                            self.bind_module(
                                spec.child_by_field_name("alias").unwrap_or(orig),
                                specifier,
                                export,
                                false,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn read_const(&mut self, decl: Node<'tree>) {
        let (Some(pattern), Some(value)) = (
            decl.child_by_field_name("name"),
            decl.child_by_field_name("value"),
        ) else {
            return;
        };
        match pattern.kind() {
            "identifier" => {
                if let Some(specifier) = self.required(value) {
                    self.module_declarations.insert(value);
                    self.bind_module(pattern, specifier, "default", true);
                } else if let Some((object, export)) = member(value, self.code)
                    && let Some(specifier) = self.required(object)
                {
                    self.module_declarations.insert(object);
                    self.bind_module(pattern, specifier, export, false);
                } else {
                    self.bind(pattern, Binding::Const(value));
                }
            }
            "object_pattern" => {
                let Some(specifier) = self.required(value) else {
                    return;
                };
                let exports = children(pattern)
                    .into_iter()
                    .map(|pair| match pair.kind() {
                        "shorthand_property_identifier_pattern" => {
                            Some((pair, reference(pair, self.code)?))
                        }
                        "pair_pattern" => {
                            let key = pair.child_by_field_name("key")?;
                            let name = match key.kind() {
                                "string" => string_literal(key, self.code)?,
                                "property_identifier" => node_str(key, self.code)?,
                                _ => return None,
                            };
                            let binding = pair.child_by_field_name("value")?;
                            (binding.kind() == "identifier").then_some((binding, name))
                        }
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>();
                if let Some(exports) = exports {
                    self.module_declarations.insert(value);
                    for (binding, export) in exports {
                        self.bind_module(binding, specifier, export, false);
                    }
                }
            }
            _ => {}
        }
    }

    fn bind_module(
        &mut self,
        local: Node<'tree>,
        specifier: &'code str,
        export: &'code str,
        namespace: bool,
    ) {
        if let Some(name) = reference(local, self.code) {
            self.module_aliases.entry(specifier).or_default().push(name);
        }
        self.bind(
            local,
            Binding::Module(Module {
                specifier,
                export,
                namespace,
            }),
        );
    }

    fn required(&self, node: Node<'tree>) -> Option<&'code str> {
        if !self.require_is_native || node.kind() != "call_expression" {
            return None;
        }
        let callee = node.child_by_field_name("function")?;
        let args = arguments(node)?;
        let [specifier] = args.as_slice() else {
            return None;
        };
        (identifier(callee, self.code)? == "require")
            .then(|| string_literal(*specifier, self.code))
            .flatten()
    }

    fn binding(&self, use_site: Node<'tree>) -> Option<(Node<'tree>, Binding<'tree, 'code>)> {
        let name = identifier(use_site, self.code)?;
        let (binding, value) = *self.bindings.get(name)?;
        (binding.start_byte() < use_site.start_byte()
            || matches!(value, Binding::Function(_))
            || binding.parent().is_some_and(|parent| {
                matches!(
                    parent.kind(),
                    "import_clause" | "import_specifier" | "namespace_import"
                )
            }))
        .then_some((binding, value))
    }

    fn module_use(&self, node: Node<'tree>) -> Option<(Module<'code>, Node<'tree>)> {
        let (base, member) =
            member(node, self.code).map_or((node, None), |(base, member)| (base, Some(member)));
        let module = if let Some(specifier) = self.required(base) {
            Module {
                specifier,
                export: "default",
                namespace: true,
            }
        } else {
            let (_, Binding::Module(module)) = self.binding(base)? else {
                return None;
            };
            module
        };
        if let Some(export) = member {
            return module.namespace.then_some((
                Module {
                    export,
                    namespace: false,
                    ..module
                },
                base,
            ));
        }
        Some((module, base))
    }

    fn native_module(&self, node: Node<'tree>) -> Option<Module<'code>> {
        let (module, use_site) = self.module_use(node)?;
        if let Some(name) = identifier(use_site, self.code) {
            let (binding, _) = self.binding(use_site)?;
            if !self.references[name].iter().all(|&other| {
                other == binding
                    || other
                        .parent()
                        .filter(|&parent| {
                            member(parent, self.code).is_some_and(|(base, _)| base == other)
                        })
                        .map_or_else(|| direct_callee(other), direct_callee)
                        .is_some()
            }) {
                return None;
            }
        }
        Some(module)
    }

    fn factory(&self, node: Node<'tree>) -> Option<Receiver> {
        let (callee, construct) = match node.kind() {
            "call_expression" => (node.child_by_field_name("function")?, false),
            "new_expression" => (node.child_by_field_name("constructor")?, true),
            _ => return None,
        };
        if !arguments(node)?.is_empty() {
            return None;
        }
        let module = self.native_module(callee)?;
        match (module.specifier, module.export, construct) {
            ("express", "default", false) => Some(Receiver::ExpressApp),
            ("express", "Router", false | true) => Some(Receiver::ExpressRouter),
            ("koa", "default", true) => Some(Receiver::KoaApp),
            ("@koa/router" | "koa-router", "default", true) => Some(Receiver::KoaRouter),
            _ => None,
        }
    }

    fn parser(&self, node: Node<'tree>, adapter: JsHttpAdapter) -> Option<bool> {
        let args = arguments(node)?;
        let module = self.native_module(node.child_by_field_name("function")?)?;
        match (adapter, module.specifier, module.export) {
            (JsHttpAdapter::Express, "express" | "body-parser", "json" | "urlencoded" | "text") => {
                let allowed = match module.export {
                    "json" => &["limit", "inflate", "strict"][..],
                    "urlencoded" => {
                        &["limit", "inflate", "extended", "parameterLimit", "depth"][..]
                    }
                    _ => &["limit", "inflate", "type", "defaultCharset"][..],
                };
                self.parser_options(&args, allowed)?;
                Some(module.export != "text")
            }
            (
                JsHttpAdapter::Koa,
                "koa-bodyparser" | "@koa/bodyparser",
                "default" | "bodyParser",
            ) => {
                self.parser_options(
                    &args,
                    &[
                        "enableTypes",
                        "extendTypes",
                        "jsonLimit",
                        "formLimit",
                        "textLimit",
                        "xmlLimit",
                        "strict",
                        "encoding",
                    ],
                )?;
                let enable_types = args.first().and_then(|&options| {
                    object_pairs(options, self.code)?
                        .into_iter()
                        .find_map(|(key, value)| (key == "enableTypes").then_some(value))
                });
                Some(enable_types.is_none_or(|types| {
                    types.kind() == "array"
                        && children(types).into_iter().any(|value| {
                            matches!(string_literal(value, self.code), Some("json" | "form"))
                        })
                }))
            }
            _ => None,
        }
    }

    fn parser_options(&self, args: &[Node<'tree>], allowed: &[&str]) -> Option<()> {
        match args {
            [] => Some(()),
            [options] if options.kind() == "object" => object_pairs(*options, self.code)
                .filter(|pairs| {
                    pairs.iter().all(|(key, value)| {
                        allowed.contains(key) && literal_data(*value, self.code, 4)
                    })
                })
                .map(|_| ()),
            _ => None,
        }
    }

    fn koa_router_middleware(
        &self,
        node: Node<'tree>,
    ) -> Option<(Node<'tree>, &'code str, &'code str)> {
        let (router, operation, args) = method_call(node, self.code)?;
        let name = identifier(router, self.code)?;
        (matches!(operation, "routes" | "allowedMethods") && args.is_empty())
            .then_some((router, name, operation))
    }

    fn nested_koa_router(&self, node: Node<'tree>) -> Option<(&'code str, Node<'tree>)> {
        let (receiver, "routes", args) = method_call(node, self.code)? else {
            return None;
        };
        if !args.is_empty() || receiver.kind() == "member_expression" {
            return None;
        }
        let (module, load) = self.module_use(receiver)?;
        (module.export == "default" && relative_specifier(module.specifier))
            .then_some((module.specifier, load))
    }

    fn exported_routers(
        &self,
        receivers: &HashMap<&'code str, ReceiverState<'tree, 'code>>,
    ) -> HashSet<&'code str> {
        // A bare require is only linked to an exported router when the
        // child has a single CommonJS module export.
        let mut exported = HashSet::new();
        for (&name, state) in receivers {
            if state.kind != Receiver::KoaRouter {
                continue;
            }
            let export_nodes = self.references[name]
                .iter()
                .filter(|&&node| is_export(node, self.code))
                .collect::<Vec<_>>();
            let [node] = export_nodes.as_slice() else {
                continue;
            };
            if commonjs_export(**node, self.code)
                && self
                    .references
                    .get("module")
                    .is_some_and(|uses| uses.len() == 1)
                && !self.references.contains_key("exports")
            {
                exported.insert(name);
            }
        }
        exported
    }

    fn passive_middleware(&self, node: Node<'tree>, adapter: JsHttpAdapter) -> bool {
        if adapter == JsHttpAdapter::Express
            && let Some(callee) = node.child_by_field_name("function")
            && self.native_module(callee).is_some_and(|module| {
                module.specifier == "cookie-parser" && module.export == "default"
            })
            && arguments(node).is_some_and(|args| args.is_empty())
        {
            return true;
        }
        let function = self.binding(node).map_or(Some(node), |(binding, value)| {
            let name = identifier(node, self.code)?;
            self.references[name]
                .iter()
                .all(|&reference| {
                    reference == binding
                        || reference
                            .parent()
                            .and_then(|parent| parent.parent())
                            .is_some_and(|call| {
                                method_call(call, self.code).is_some_and(|(_, method, args)| {
                                    method == "use" && args.as_slice() == [reference]
                                })
                            })
                })
                .then_some(match value {
                    Binding::Const(function) | Binding::Function(function) => function,
                    Binding::Module(_) => return None,
                })
        });
        function.is_some_and(|function| passive_response_middleware(function, adapter, self.code))
    }

    #[allow(clippy::too_many_arguments)]
    fn add_route(
        &self,
        routes: &mut Vec<Route<'code>>,
        admitted: &mut HashSet<Node<'tree>>,
        state: &mut ReceiverState<'tree, 'code>,
        receiver: &'code str,
        method: &'code str,
        path: Option<&'code str>,
        handler: Node<'tree>,
        mut bindings: BindingUses<'code>,
    ) {
        let clean = path.is_some_and(|path| {
            !state.unknown
                && state
                    .prior_routes
                    .iter()
                    .all(|&(prior_method, prior_path)| {
                        routes_disjoint((method, path), (prior_method, prior_path))
                    })
        });
        if let Some(path) = path {
            state.prior_routes.push((method, path));
        } else {
            state.unknown = true;
        }
        let Some(handler) = self.handler(handler, state.kind.adapter(), admitted, &mut bindings)
        else {
            return;
        };
        routes.push(Route {
            receiver,
            method,
            path,
            handler,
            bindings,
            clean,
            parsed: state.parsed,
        });
    }

    fn handler(
        &self,
        mut node: Node<'tree>,
        adapter: JsHttpAdapter,
        admitted: &mut HashSet<Node<'tree>>,
        bindings: &mut BindingUses<'code>,
    ) -> Option<JsHttpHandler> {
        if adapter == JsHttpAdapter::Express
            && let Some((wrapper, name, inner)) = self.unwrap_handler(node)
        {
            bindings.push(name);
            admitted.insert(wrapper);
            node = inner;
        }
        if let Some((module, binding_use)) = self.module_use(node)
            && relative_specifier(module.specifier)
            && module.export != "*"
        {
            bindings.extend(identifier(binding_use, self.code));
            admitted.insert(binding_use);
            return Some(JsHttpHandler::Imported {
                specifier: module.specifier.to_owned(),
                name: module.export.to_owned(),
            });
        }
        let name = identifier(node, self.code)?;
        let (_, binding) = self.binding(node)?;
        let function = match binding {
            Binding::Const(function) | Binding::Function(function) => function,
            Binding::Module(_) => return None,
        };
        if !matches!(
            function.kind(),
            "function_declaration" | "arrow_function" | "function_expression"
        ) {
            return None;
        }
        bindings.push(name);
        admitted.insert(node);
        Some(JsHttpHandler::Local {
            name: name.to_owned(),
        })
    }

    fn unwrap_handler(&self, node: Node<'tree>) -> Option<(Node<'tree>, &'code str, Node<'tree>)> {
        let wrapper = node.child_by_field_name("function")?;
        let name = identifier(wrapper, self.code)?;
        let (_, Binding::Const(function)) = self.binding(wrapper)? else {
            return None;
        };
        let args = arguments(node)?;
        let [inner] = args.as_slice() else {
            return None;
        };
        self.passthrough_wrapper(function)
            .then_some((wrapper, name, *inner))
    }

    fn passthrough_wrapper(&self, function: Node<'tree>) -> bool {
        let verified = || {
            let handler_param = formal_parameters(function)?;
            let [handler] = handler_param.as_slice() else {
                return None;
            };
            if function.kind() != "arrow_function" {
                return None;
            }
            let inner = function.child_by_field_name("body")?;
            if inner.kind() != "arrow_function" {
                return None;
            }
            let params = formal_parameters(inner)?;
            let [request, response, next] = params.as_slice() else {
                return None;
            };
            let mut names = HashSet::new();
            if !params
                .iter()
                .all(|&param| names.insert(identifier(param, self.code)))
            {
                return None;
            }
            let body = inner.child_by_field_name("body")?;
            let call = expression_from_body(body)?;
            let (resolved, "catch", catcher) = method_call(call, self.code)? else {
                return None;
            };
            if !same_identifiers(&catcher, &[*next], self.code) {
                return None;
            }
            let invocation =
                if let Some((promise, "resolve", args)) = method_call(resolved, self.code) {
                    if identifier(promise, self.code)? != "Promise"
                        || !self.references["Promise"].iter().all(|&node| {
                            node.parent()
                                .and_then(|parent| member(parent, self.code))
                                .is_some_and(|(base, op)| base == node && op == "resolve")
                                && node.parent().and_then(direct_callee).is_some()
                        })
                    {
                        return None;
                    }
                    let [invocation] = args.as_slice() else {
                        return None;
                    };
                    *invocation
                } else {
                    resolved
                };
            let callee = invocation.child_by_field_name("function")?;
            let args = arguments(invocation)?;
            (identifier(callee, self.code)? == identifier(*handler, self.code)?
                && params
                    .iter()
                    .all(|&param| identifier(param, self.code) != identifier(*handler, self.code))
                && (same_identifiers(&args, &[*request, *response], self.code)
                    || same_identifiers(&args, &[*request, *response, *next], self.code)))
            .then_some(())
        };
        verified().is_some()
    }

    fn route_table(&self, statement: Node<'tree>) -> Option<RouteTable<'tree, 'code>> {
        if !has_token(statement, "of")
            || !has_token(statement, "const")
            || has_token(statement, "await")
        {
            return None;
        }
        let row = statement.child_by_field_name("left")?;
        let row_name = identifier(row, self.code)?;
        let table = statement.child_by_field_name("right")?;
        let table_name = identifier(table, self.code)?;
        let (_, Binding::Const(array)) = self.binding(table)? else {
            return None;
        };
        if array.kind() != "array" {
            return None;
        }
        let call = expression_from_body(statement.child_by_field_name("body")?)?;
        let (_, _, args) = method_call(call, self.code)?;
        let [path, handler] = args.as_slice() else {
            return None;
        };
        let (path_object, "path") = member(*path, self.code)? else {
            return None;
        };
        let (handler, wrapper) = if let Some((wrapper, name, inner)) = self.unwrap_handler(*handler)
        {
            (inner, Some((name, wrapper)))
        } else {
            (*handler, None)
        };
        let (handler_object, "handler") = member(handler, self.code)? else {
            return None;
        };
        if [path_object, handler_object]
            .iter()
            .any(|&node| identifier(node, self.code) != Some(row_name))
        {
            return None;
        }
        let entries = children(array)
            .into_iter()
            .map(|entry| {
                let pairs = object_pairs(entry, self.code)?;
                if pairs.len() != 2 {
                    return None;
                }
                let path = pairs.iter().find(|&&(key, _)| key == "path")?.1;
                let handler = pairs.iter().find(|&&(key, _)| key == "handler")?.1;
                Some((string_literal(path, self.code)?, handler))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(RouteTable {
            call,
            name: table_name,
            reference: table,
            entries,
            wrapper,
        })
    }
}

fn passive_response_middleware(function: Node, adapter: JsHttpAdapter, code: &[u8]) -> bool {
    let valid = || {
        if !matches!(
            function.kind(),
            "arrow_function" | "function_expression" | "function_declaration"
        ) {
            return None;
        }
        let parameters = formal_parameters(function)?;
        let (response, next, setter) = match (adapter, parameters.as_slice()) {
            (JsHttpAdapter::Express, [_, response, next]) => (*response, *next, "setHeader"),
            (JsHttpAdapter::Koa, [context, next]) => (*context, *next, "set"),
            _ => return None,
        };
        let response = identifier(response, code)?;
        let next = identifier(next, code)?;
        if response == next {
            return None;
        }
        let body = function.child_by_field_name("body")?;
        let (mut forwarded, statements) = if body.kind() == "statement_block" {
            (false, children(body))
        } else {
            (false, smallvec::smallvec![body])
        };
        for statement in statements {
            let action = if body == statement {
                statement
            } else {
                expression(statement)?
            };
            let call = if action.kind() == "await_expression" {
                let args = children(action);
                let [value] = args.as_slice() else {
                    return None;
                };
                *value
            } else {
                action
            };
            if call.kind() != "call_expression" {
                return None;
            }
            let args = arguments(call)?;
            let callee = call.child_by_field_name("function")?;
            if identifier(callee, code) == Some(next) && args.is_empty() && !forwarded {
                forwarded = true;
            } else if member(callee, code)
                .is_some_and(|(base, op)| identifier(base, code) == Some(response) && op == setter)
                && args.len() == 2
                && args.iter().all(|&arg| string_literal(arg, code).is_some())
            {
                continue;
            } else {
                return None;
            }
        }
        forwarded.then_some(())
    };
    valid().is_some()
}

fn routes_disjoint((method, path): (&str, &str), (prior_method, prior_path): (&str, &str)) -> bool {
    if method != prior_method
        && method != "all"
        && prior_method != "all"
        && !matches!((method, prior_method), ("head", "get") | ("get", "head"))
    {
        return true;
    }
    let Some(path) = simple_path(path) else {
        return false;
    };
    let Some(prior) = simple_path(prior_path) else {
        return false;
    };
    for (a, b) in path.zip(prior) {
        if !a.starts_with(':') && !b.starts_with(':') && !a.eq_ignore_ascii_case(b) {
            return true;
        }
    }
    false
}

fn simple_path(path: &str) -> Option<impl Iterator<Item = &str>> {
    let path = path.strip_prefix('/')?.trim_end_matches('/');
    let is_simple = path.split('/').all(|segment| {
        let segment = segment.strip_prefix(':').unwrap_or(segment);
        segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    });
    is_simple.then(|| path.split('/'))
}

fn relative_specifier(specifier: &str) -> bool {
    specifier.starts_with("./") || specifier.starts_with("../")
}

fn object_pairs<'tree, 'code>(
    node: Node<'tree>,
    code: &'code [u8],
) -> Option<SmallVec<[(&'code str, Node<'tree>); 4]>> {
    if node.kind() != "object" {
        return None;
    }
    let mut pairs = SmallVec::<[(&str, Node); 4]>::new();
    for pair in children(node) {
        if pair.kind() != "pair" {
            return None;
        }
        let key = pair.child_by_field_name("key")?;
        let name = match key.kind() {
            "property_identifier" => node_str(key, code)?,
            "string" => string_literal(key, code)?,
            _ => return None,
        };
        if matches!(name, "__proto__" | "prototype" | "constructor")
            || pairs.iter().any(|&(prior, _)| prior == name)
        {
            return None;
        }
        pairs.push((name, pair.child_by_field_name("value")?));
    }
    Some(pairs)
}

fn literal_data(node: Node, code: &[u8], depth: u8) -> bool {
    match node.kind() {
        "string" => string_literal(node, code).is_some(),
        "number" | "true" | "false" | "null" => true,
        "array" if depth > 0 => children(node)
            .iter()
            .all(|&child| literal_data(child, code, depth - 1)),
        "object" if depth > 0 => object_pairs(node, code).is_some_and(|pairs| {
            pairs
                .iter()
                .all(|(_, value)| literal_data(*value, code, depth - 1))
        }),
        _ => false,
    }
}

fn formal_parameters(function: Node<'_>) -> Option<Nodes<'_>> {
    let parameters = if let Some(single) = function.child_by_field_name("parameter") {
        smallvec::smallvec![single]
    } else {
        children(function.child_by_field_name("parameters")?)
    };
    parameters
        .into_iter()
        .map(|parameter| {
            let node = if parameter.kind() == "required_parameter" && !has_token(parameter, "=") {
                parameter.child_by_field_name("pattern")?
            } else {
                parameter
            };
            (node.kind() == "identifier").then_some(node)
        })
        .collect()
}

fn same_identifiers(actual: &[Node], expected: &[Node], code: &[u8]) -> bool {
    actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(&actual, &expected)| {
            identifier(actual, code).is_some_and(|name| Some(name) == identifier(expected, code))
        })
}

fn is_export(node: Node, code: &[u8]) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() == "export_statement"
        && has_token(parent, "default")
        && parent.child_by_field_name("value") == Some(node)
    {
        return parent.parent().is_some_and(|root| root.kind() == "program");
    }
    commonjs_export(node, code)
}

fn commonjs_export(node: Node, code: &[u8]) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    parent.kind() == "assignment_expression"
        && parent.child_by_field_name("right") == Some(node)
        && parent.parent().is_some_and(|stmt| {
            expression(stmt) == Some(parent)
                && stmt.parent().is_some_and(|root| root.kind() == "program")
        })
        && parent
            .child_by_field_name("left")
            .and_then(|left| member(left, code))
            .is_some_and(|(base, export)| {
                identifier(base, code) == Some("module") && export == "exports"
            })
}

fn expression(node: Node) -> Option<Node> {
    if node.kind() != "expression_statement" {
        return None;
    }
    let expr = children(node);
    let [expr] = expr.as_slice() else {
        return None;
    };
    Some(*expr)
}

fn expression_from_body(body: Node) -> Option<Node> {
    if body.kind() != "statement_block" {
        return expression(body).or(Some(body));
    }
    let statements = children(body);
    let [stmt] = statements.as_slice() else {
        return None;
    };
    expression(*stmt)
}

fn direct_callee(node: Node) -> Option<Node> {
    let parent = node.parent()?;
    let field = match parent.kind() {
        "call_expression" => "function",
        "new_expression" => "constructor",
        _ => return None,
    };
    (parent.child_by_field_name(field) == Some(node)
        && parent.child_by_field_name("optional_chain").is_none())
    .then_some(parent)
}

fn arguments(node: Node<'_>) -> Option<Nodes<'_>> {
    if node.kind() != "call_expression" && node.kind() != "new_expression"
        || node.child_by_field_name("optional_chain").is_some()
    {
        return None;
    }
    let args = match node.child_by_field_name("arguments") {
        Some(args) if args.kind() == "arguments" => children(args),
        None if node.kind() == "new_expression" => Nodes::new(),
        _ => return None,
    };
    args.iter()
        .all(|arg| arg.kind() != "spread_element")
        .then_some(args)
}

fn method_call<'tree, 'code>(
    node: Node<'tree>,
    code: &'code [u8],
) -> Option<(Node<'tree>, &'code str, Nodes<'tree>)> {
    let (base, name) = member(node.child_by_field_name("function")?, code)?;
    let args = arguments(node)?;
    Some((base, name, args))
}

fn member<'tree, 'code>(node: Node<'tree>, code: &'code [u8]) -> Option<(Node<'tree>, &'code str)> {
    if node.kind() != "member_expression" || node.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    Some((object, node_str(property, code)?))
}

fn has_token(node: Node, token: &str) -> bool {
    node.children(&mut node.walk())
        .any(|child| child.kind() == token)
}

fn identifier<'code>(node: Node, code: &'code [u8]) -> Option<&'code str> {
    (node.kind() == "identifier")
        .then(|| node_str(node, code))
        .flatten()
}

fn reference<'code>(node: Node, code: &'code [u8]) -> Option<&'code str> {
    matches!(
        node.kind(),
        "identifier" | "shorthand_property_identifier" | "shorthand_property_identifier_pattern"
    )
    .then(|| node_str(node, code))
    .flatten()
}

fn string_literal<'code>(node: Node, code: &'code [u8]) -> Option<&'code str> {
    let text = node_str(node, code)?;
    (node.kind() == "string" && !text.contains('\\')).then(|| &text[1..text.len() - 1])
}

fn children(node: Node<'_>) -> Nodes<'_> {
    node.named_children(&mut node.walk())
        .filter(|child| !child.is_extra())
        .collect()
}

fn descendants(root: Node) -> impl Iterator<Item = Node> {
    let mut pending = vec![root];
    std::iter::from_fn(move || {
        let node = pending.pop()?;
        pending.extend(node.named_children(&mut node.walk()));
        Some(node)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proofs(source: &str, typescript: bool) -> Vec<JsHttpRouteProof> {
        inventory(source, typescript).proofs
    }

    fn inventory(source: &str, typescript: bool) -> JsHttpRouteInventory {
        let mut parser = tree_sitter::Parser::new();
        let language = if typescript {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT
        } else {
            tree_sitter_javascript::LANGUAGE
        };
        parser.set_language(&language.into()).unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        collect_js_http_route_inventory(tree.root_node(), source.as_bytes())
    }

    fn imported(
        specifier: &str,
        name: &str,
        adapter: JsHttpAdapter,
        body_parsed: bool,
    ) -> JsHttpRouteProof {
        JsHttpRouteProof {
            handler: JsHttpHandler::Imported {
                specifier: specifier.to_owned(),
                name: name.to_owned(),
            },
            adapter,
            request_parameter: 0,
            body_parsed,
            exported_koa_routes: None,
        }
    }

    #[test]
    fn express_local_and_imported_handlers_receive_the_same_request_contract() {
        let source = r"
            import express from 'express';
            import { save as imported } from './named';
            const { update: destructured } = require('./destructured');
            const app = express();
            app.use(express.json());
            const handler = (req, res) => res.send(req.url);
            app.post('/local', handler);
            app.post('/destructured', destructured);
            app.post('/named', imported);
            app.post('/require', require('./required').remove);
        ";
        assert_eq!(
            proofs(source, false),
            vec![
                JsHttpRouteProof {
                    handler: JsHttpHandler::Local {
                        name: "handler".into()
                    },
                    adapter: JsHttpAdapter::Express,
                    request_parameter: 0,
                    body_parsed: true,
                    exported_koa_routes: None,
                },
                imported("./destructured", "update", JsHttpAdapter::Express, true),
                imported("./named", "save", JsHttpAdapter::Express, true),
                imported("./required", "remove", JsHttpAdapter::Express, true),
            ]
        );
    }

    #[test]
    fn express_router_and_parser_order_are_distinguished() {
        let source = r"
            import express, { Router as makeRouter } from 'express';
            import * as handlers from './handlers';
            const router = makeRouter();
            router.post('/router', handlers.standalone);
            const app = express();
            app.post('/before', handlers.before);
            app.use(express.json());
            app.post('/after', handlers.after);
            export default router;
        ";
        assert_eq!(
            proofs(source, true),
            vec![
                imported("./handlers", "after", JsHttpAdapter::Express, true),
                imported("./handlers", "before", JsHttpAdapter::Express, false),
                imported("./handlers", "standalone", JsHttpAdapter::Express, false),
            ]
        );
    }

    #[test]
    fn koa_parser_has_to_precede_the_local_router_mount() {
        for (setup, body_parsed) in [
            (
                "app.use(parser()).use(router.routes()).use(router.allowedMethods());",
                true,
            ),
            ("app.use(router.routes()); app.use(parser());", false),
            (
                "app.use(parser({ enableTypes: ['text'] })); app.use(router.routes());",
                false,
            ),
            ("app.use(parser());", false),
        ] {
            let source = format!(
                r"
                const Koa = require('koa');
                const Router = require('@koa/router');
                const parser = require('koa-bodyparser');
                const app = new Koa();
                const router = new Router();
                router.post('/x', require('./endpoint').handler);
                {setup}
                module.exports = app;
                "
            );
            assert_eq!(
                proofs(&source, false),
                vec![imported(
                    "./endpoint",
                    "handler",
                    JsHttpAdapter::Koa,
                    body_parsed
                )],
                "{setup}"
            );
        }
    }

    #[test]
    fn a_clean_nested_koa_mount_can_supply_the_child_body_parser() {
        let parent = r"
            const Koa = require('koa');
            const Router = require('@koa/router');
            const parser = require('koa-bodyparser');
            const app = new Koa();
            const router = new Router();
            app.use(parser());
            router.post('/earlier', require('./handler').first);
            router.use(require('./child').routes());
            app.use(router.routes());
            module.exports = app;
        ";
        let child = r"
            const Router = require('@koa/router');
            const router = new Router();
            router.post('/later', require('./handler').second);
            module.exports = router;
        ";
        let child_routes = inventory(child, false);
        let [proof] = child_routes.proofs.as_slice() else {
            panic!("expected one child handler");
        };
        assert!(!proof.body_parsed);
        let parent_routes = inventory(parent, false);
        let [mount] = parent_routes.koa_mounts.as_slice() else {
            panic!("expected one recognized child mount");
        };
        assert_eq!(mount.specifier, "./child");
        assert!(mount.carries_body_for(proof));

        for near_miss in [
            parent.replace("app.use(parser());", "app.use(unknown());"),
            parent.replace(
                "router.use(require('./child').routes());",
                "router.use(require('./child').routes()); opaque(require('./child'));",
            ),
            parent.replace(
                "router.use(require('./child').routes());",
                "router.use('/prefix', require('./child').routes());",
            ),
            parent.replace("module.exports = app;", "module.exports = router;"),
        ] {
            assert!(
                inventory(&near_miss, false).koa_mounts.is_empty(),
                "{near_miss}"
            );
        }
        let overlapping_parent = inventory(&parent.replace("/earlier", "/:parameter"), false);
        assert!(!overlapping_parent.koa_mounts[0].carries_body_for(proof));
        let unexported_child = inventory(&child.replace("module.exports = router;", ""), false);
        assert!(!mount.carries_body_for(&unexported_child.proofs[0]));
    }

    #[test]
    fn literal_route_table_and_exact_wrapper_preserve_provenance() {
        let source = r"
            const express = require('express');
            const parser = require('body-parser');
            const cookies = require('cookie-parser');
            const app = express();
            app.use(parser.json());
            app.use(cookies());
            const headers = (req, res, next) => {
                res.setHeader('X-Content-Type-Options', 'nosniff');
                next();
            };
            app.use(headers);
            const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
            const table = [{ path: '/x', handler: require('./endpoint').handler }];
            for (const item of table) {
                app.post(item.path, wrap(item.handler));
            }
        ";
        assert_eq!(
            proofs(source, false),
            vec![imported(
                "./endpoint",
                "handler",
                JsHttpAdapter::Express,
                true
            )]
        );
        assert!(
            proofs(
                &source.replace("fn(req, res, next)", "fn({}, res, next)"),
                false
            )
            .is_empty()
        );
        assert!(
            proofs(
                &source.replace("for (", "table[0].handler = fake; for ("),
                false
            )
            .is_empty()
        );
    }

    #[test]
    fn unverifiable_frameworks_middleware_and_handler_uses_have_no_proof() {
        let prefix = "const express = require('express'); const app = express();";
        for code in [
            "const fake = {}; fake.post('/x', require('./endpoint').handler);",
            "app.post = custom; app.post('/x', require('./endpoint').handler);",
            "app.use(opaque); app.post('/x', require('./endpoint').handler);",
            "app.use(express.json({ reviver: custom })); app.post('/x', require('./endpoint').handler);",
            "app.use((req, res, next) => { req.headers = custom; next(); }); app.post('/x', require('./endpoint').handler);",
            "app.post('/:id', opaque); app.post('/x', require('./endpoint').handler);",
            "app.post('/x', wrap(require('./endpoint').handler));",
            "app.post('/x', require('./endpoint').handler); require('./endpoint').handler(custom);",
            "const h = require('./endpoint'); app.post('/x', h.handler); invoke(h);",
            "const h = require('./endpoint'); app.post('/x', h.handler); require('./endpoint').handler = replacement;",
            "const h = require('./endpoint'); if (condition) app.use(opaque); app.post('/x', h.handler);",
            "function shadow(require) {} app.post('/x', require('./endpoint').handler);",
        ] {
            let source = format!("{prefix} {code}");
            assert!(proofs(&source, false).is_empty(), "{code}");
        }
    }
}
