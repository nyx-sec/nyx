//! Request values carried by straight-line, same-app Express middleware.
use super::*;
use crate::cfg::helpers::unwrap_ts_expression_wrappers;
use std::cell::RefCell;

type Span = (usize, usize);
type Reads = HashMap<Span, Span>;

thread_local! {
    static READS: RefCell<Reads> = RefCell::default();
}

pub(in crate::cfg) struct FileScope(Reads);

impl FileScope {
    pub(in crate::cfg) fn enter(root: Node, code: &[u8]) -> Self {
        Self(READS.replace(collect(root, code)))
    }
}

impl Drop for FileScope {
    fn drop(&mut self) {
        READS.replace(std::mem::take(&mut self.0));
    }
}

pub(in crate::cfg) fn source_for(argument: Node) -> Option<Span> {
    READS.with_borrow(|reads| reads.get(&span(argument)).copied())
}

/// The collected argument belongs to a terminal call on the registered
/// handler's response parameter. Its local name may differ from `res`.
pub(in crate::cfg) fn is_session_redirect(call: Node, code: &[u8]) -> bool {
    let Some((_, "redirect", args)) = method_call(call, code) else {
        return false;
    };
    matches!(args.as_slice(), [value] if source_for(*value).is_some())
}

fn span(node: Node) -> Span {
    (node.start_byte(), node.end_byte())
}

struct Pipeline<'t, 'c> {
    routes: Vec<(&'c str, &'c str)>,
    uses: HashSet<Node<'t>>,
    cookie_path: Option<&'c str>,
    blocked: bool,
    stable: bool,
    fields: HashMap<&'c str, RouteSources>,
    reads: Reads,
}

fn collect(root: Node, code: &[u8]) -> Reads {
    if !code.windows(15).any(|w| w == b"express-session")
        || root.has_error()
        || !stable_builtins_except(root, code, |_| false)
    {
        return Reads::new();
    }
    let scope = Scope::new(root, code);
    if !framework_uses(&scope, root) {
        return Reads::new();
    }
    let mut apps = HashMap::new();
    let mut receivers = HashMap::new();
    let mut bindings: Vec<_> = scope.bindings.iter().collect();
    bindings.sort_unstable_by_key(|(_, (binding, _))| binding.start_byte());
    for (&name, &(_, binding)) in bindings {
        let Binding::Const(value) = binding else {
            continue;
        };
        if scope.factory(value) == Some(Receiver::ExpressApp) {
            apps.insert(
                name,
                Pipeline {
                    uses: HashSet::new(),
                    routes: Vec::new(),
                    cookie_path: None,
                    blocked: false,
                    stable: true,
                    fields: HashMap::new(),
                    reads: Reads::new(),
                },
            );
            receivers.insert(name, name);
        } else if let Some(&app) = identifier(value, code).and_then(|base| receivers.get(base)) {
            apps.get_mut(app).expect("known app").uses.insert(value);
            receivers.insert(name, app);
        }
    }

    for statement in children(root) {
        let Some((receiver, method, args)) =
            expression(statement).and_then(|call| method_call(call, code))
        else {
            continue;
        };
        let Some(&app_name) = identifier(receiver, code).and_then(|name| receivers.get(name))
        else {
            continue;
        };
        let app = apps.get_mut(app_name).expect("known app");
        if scope.binding(receiver).is_none() {
            continue;
        }
        app.uses.insert(receiver);
        // Configuration and stack mutation can change earlier registrations
        // even when the mutating call appears after the route declaration.
        let configuration = matches!(method, "set" | "enable" | "disable")
            && args
                .first()
                .and_then(|&arg| string_literal(arg, code))
                .is_some_and(|key| {
                    matches!(
                        key,
                        "view engine" | "views" | "port" | "env" | "x-powered-by" | "trust proxy"
                    )
                });
        if !METHODS.contains(&method) && !matches!(method, "use" | "listen") && !configuration {
            app.stable = false;
        }
        if app.blocked {
            continue;
        }
        match (method, args.as_slice()) {
            ("use", [middleware]) if app.cookie_path.is_none() => {
                if let Some(path) = session_path(&scope, *middleware) {
                    app.cookie_path = Some(path);
                } else if !passive(&scope, *middleware) {
                    app.blocked = true;
                }
            }
            ("use", [middleware]) => {
                let store =
                    local_handler(&scope, *middleware).and_then(|handler| writer(handler, code));
                if let Some(writes) = store {
                    for (key, write) in writes.fields {
                        app.fields
                            .entry(key)
                            .or_default()
                            .apply(write, writes.guard);
                    }
                } else if !passive(&scope, *middleware) {
                    app.blocked = true;
                }
            }
            (method, [path, handler]) if METHODS.contains(&method) => {
                let Some(path) = string_literal(*path, code) else {
                    app.blocked = true;
                    continue;
                };
                if app
                    .cookie_path
                    .is_some_and(|prefix| path.starts_with(prefix))
                    && let Some(handler) = local_handler(&scope, *handler)
                    && let Some((key, read)) = reader(handler, code)
                    && let Some(source) = app.fields.get(key).and_then(|write| write.source(method))
                    && app
                        .routes
                        .iter()
                        .all(|&prior| routes_disjoint((method, path), prior))
                {
                    app.reads.insert(span(read), source);
                }
                app.routes.push((method, path));
            }
            ("listen", _) => {}
            _ if configuration => {}
            _ => app.blocked = true,
        }
    }
    let last = children(root).last().copied();
    let mut invalid = HashSet::new();
    for (name, owner) in receivers {
        let app = &apps[owner];
        let binding = scope.bindings[name].0;
        if !scope.references[name].iter().all(|&site| {
            site == binding
                || app.uses.contains(&site)
                || (is_export(site, code)
                    && site
                        .parent()
                        .is_some_and(|parent| Some(parent) == last || parent.parent() == last))
        }) {
            invalid.insert(owner);
        }
    }
    apps.into_iter()
        .filter(|(name, app)| app.stable && !invalid.contains(name))
        .flat_map(|(_, app)| app.reads)
        .collect()
}

// Inspect every load of both modules. An additional require or import may
// refer to exactly the same framework object as the factory used by this app.
fn framework_uses(scope: &Scope, root: Node) -> bool {
    let framework = |name: &str| matches!(name, "express" | "express-session");
    let call_use = |site: Node| {
        direct_callee(site).is_some()
            || site.parent().is_some_and(|parent| {
                member(parent, scope.code).is_some_and(|(base, name)| {
                    base == site
                        && matches!(
                            name,
                            "Router"
                                | "json"
                                | "urlencoded"
                                | "raw"
                                | "text"
                                | "static"
                                | "default"
                        )
                }) && direct_callee(parent).is_some()
            })
    };
    scope
        .module_aliases
        .iter()
        .filter(|(module, _)| framework(module))
        .all(|(_, aliases)| {
            aliases.iter().all(|name| {
                let binding = scope.bindings[name].0;
                scope.references[name]
                    .iter()
                    .all(|&site| site == binding || call_use(site))
            })
        })
        && descendants(root).all(|node| {
            !scope.required(node).is_some_and(framework)
                || call_use(node)
                || scope.module_declarations.contains(&node)
        })
}

fn session_path<'t, 'c>(scope: &Scope<'t, 'c>, middleware: Node<'t>) -> Option<&'c str> {
    let call = unique_value(scope, middleware)?;
    let module = scope.native_module(call.child_by_field_name("function")?)?;
    if module.specifier != "express-session" || module.export != "default" {
        return None;
    }
    let args = arguments(call)?;
    let [options] = args.as_slice() else {
        return None;
    };
    let mut has_secret = false;
    let mut path = "/";
    for (key, value) in object_pairs(*options, scope.code)? {
        if !literal_data(value, scope.code, 3) {
            return None;
        }
        match key {
            "secret" => {
                let secret =
                    |value: Node| string_literal(value, scope.code).is_some_and(|s| !s.is_empty());
                has_secret = secret(value)
                    || (value.kind() == "array"
                        && !children(value).is_empty()
                        && children(value).into_iter().all(secret));
            }
            "cookie" => {
                for (key, value) in object_pairs(value, scope.code)? {
                    match key {
                        "path" => path = string_literal(value, scope.code)?,
                        "maxAge"
                            if !matches!(value.kind(), "number" | "null")
                                || node_str(value, scope.code)
                                    .is_some_and(|text| text.ends_with('n')) =>
                        {
                            return None;
                        }
                        _ => {}
                    }
                }
            }
            "store" | "genid" if value.kind() != "null" => return None,
            "unset" if !matches!(string_literal(value, scope.code), Some("destroy" | "keep")) => {
                return None;
            }
            _ => {}
        }
    }
    (has_secret && path.starts_with('/')).then_some(path)
}

fn passive(scope: &Scope, middleware: Node) -> bool {
    if let Some(handler) = local_handler(scope, middleware) {
        return Handler::new(
            handler,
            scope.code,
            &[Value::Request, Value::Response, Value::Next],
        )
        .is_some()
            && passive_response_middleware(handler, JsHttpAdapter::Express, scope.code);
    }
    middleware.kind() == "call_expression"
        && (scope.passive_middleware(middleware, JsHttpAdapter::Express)
            || scope.parser(middleware, JsHttpAdapter::Express).is_some())
}

fn unique_value<'t>(scope: &Scope<'t, '_>, mut site: Node<'t>) -> Option<Node<'t>> {
    while site.kind() == "identifier" {
        let (binding, value) = scope.binding(site)?;
        let uses = scope.references.get(identifier(binding, scope.code)?)?;
        if !uses
            .iter()
            .all(|&reference| reference == binding || reference == site)
        {
            return None;
        }
        site = match value {
            Binding::Function(function) | Binding::Const(function) => function,
            Binding::Module(_) => return None,
        };
    }
    Some(site)
}

fn local_handler<'t>(scope: &Scope<'t, '_>, site: Node<'t>) -> Option<Node<'t>> {
    let function = unique_value(scope, site)?;
    matches!(
        function.kind(),
        "function_declaration" | "arrow_function" | "function_expression"
    )
    .then_some(function)
}

#[derive(Clone, Copy)]
enum Value<'c> {
    Request,
    Response,
    Next,
    Session,
    Query,
    Field(&'c str),
    Input(Span),
    Literal,
}

struct Handler<'c> {
    code: &'c [u8],
    locals: HashMap<&'c str, Value<'c>>,
}

impl<'c> Handler<'c> {
    fn new(function: Node, code: &'c [u8], parameters: &[Value<'c>]) -> Option<Self> {
        let params = formal_parameters(function)?;
        if params.len() != parameters.len() {
            return None;
        }
        let mut locals = HashMap::new();
        for (&param, &value) in params.iter().zip(parameters) {
            if locals.insert(identifier(param, code)?, value).is_some() {
                return None;
            }
        }
        Some(Self { code, locals })
    }

    fn value(&self, node: Node) -> Option<Value<'c>> {
        let mut left = unwrap_ts_expression_wrappers(node);
        if left.kind() != "binary_expression" {
            return self.member_value(left, 2);
        }
        // A chain of literal defaults has one possible external source.
        while left.kind() == "binary_expression" {
            let op = left.child_by_field_name("operator")?;
            if !matches!(op.kind(), "||" | "??")
                || !matches!(
                    self.member_value(left.child_by_field_name("right")?, 2),
                    Some(Value::Literal)
                )
            {
                return None;
            }
            left = unwrap_ts_expression_wrappers(left.child_by_field_name("left")?);
        }
        let field = self.member_value(left, 2)?;
        matches!(field, Value::Field(_)).then_some(field)
    }

    fn member_value(&self, node: Node, depth: usize) -> Option<Value<'c>> {
        let node = unwrap_ts_expression_wrappers(node);
        if let Some(name) = identifier(node, self.code) {
            return self.locals.get(name).copied();
        }
        if literal_data(node, self.code, 2)
            || (matches!(node.kind(), "string" | "template_string")
                && crate::cfg::literals::is_syntactic_literal(node, self.code))
        {
            return Some(Value::Literal);
        }
        if depth == 0 {
            return None;
        }
        let (base, key) = member(node, self.code).or_else(|| {
            (node.kind() == "subscript_expression"
                && node.child_by_field_name("optional_chain").is_none())
            .then_some(())?;
            Some((
                node.child_by_field_name("object")?,
                string_literal(node.child_by_field_name("index")?, self.code)?,
            ))
        })?;
        if matches!(key, "constructor" | "__proto__" | "prototype") {
            return None;
        }
        match (self.member_value(base, depth - 1)?, key) {
            (Value::Request, "session") => Some(Value::Session),
            (Value::Request, "query") => Some(Value::Query),
            (Value::Request, "url" | "originalUrl") | (Value::Query, _) => {
                Some(Value::Input(span(node)))
            }
            (Value::Session, key) if !matches!(key, "id" | "req") => Some(Value::Field(key)),
            _ => None,
        }
    }

    fn bind(&mut self, declaration: Node) -> Option<()> {
        if !has_token(declaration, "const") {
            return None;
        }
        for item in children(declaration) {
            let name = identifier(item.child_by_field_name("name")?, self.code)?;
            let value = self.value(item.child_by_field_name("value")?)?;
            if self.locals.insert(name, value).is_some() {
                return None;
            }
        }
        Some(())
    }
}

fn terminal(node: Node) -> Option<Node> {
    match node.kind() {
        "return_statement" => node.named_child(0),
        "expression_statement" => expression(node),
        _ => Some(node),
    }
}

enum FieldWrite<'c> {
    Unconditional(Option<Span>),
    ByMethod {
        method: &'c str,
        equal: Option<Span>,
        other: Option<Span>,
    },
}

impl FieldWrite<'_> {
    fn preferred_source(&self) -> Option<Span> {
        match *self {
            Self::Unconditional(source) => source,
            Self::ByMethod { equal, other, .. } => equal.or(other),
        }
    }
}

#[derive(Default)]
struct RouteSources {
    // The "all" slot represents a request with an unlisted method.
    by_method: [Option<Span>; METHODS.len()],
    preferred: Option<Span>,
}

impl RouteSources {
    fn apply(&mut self, write: FieldWrite, guard: Option<MethodGuard>) {
        for (slot, method) in self.by_method.iter_mut().zip(METHODS) {
            if guard.is_none_or(|guard| guard.matches(method)) {
                *slot = match write {
                    FieldWrite::Unconditional(value) => value,
                    FieldWrite::ByMethod {
                        method: checked,
                        equal,
                        ..
                    } if checked.eq_ignore_ascii_case(method) => equal,
                    FieldWrite::ByMethod { other, .. } => other,
                };
            }
        }
        self.preferred = write
            .preferred_source()
            .filter(|s| self.by_method.contains(&Some(*s)))
            .or_else(|| self.by_method.iter().copied().flatten().next());
    }

    fn source(&self, route: &str) -> Option<Span> {
        let for_method = |name| {
            METHODS
                .iter()
                .position(|m| *m == name)
                .and_then(|i| self.by_method[i])
        };
        match route {
            "all" => self.preferred,
            "get" => for_method("get").or_else(|| for_method("head")),
            method => for_method(method),
        }
    }
}

#[derive(Clone, Copy)]
struct MethodGuard<'c> {
    method: &'c str,
    equal: bool,
}

impl MethodGuard<'_> {
    fn matches(self, method: &str) -> bool {
        self.equal == self.method.eq_ignore_ascii_case(method)
    }
}

struct Writes<'c> {
    fields: SmallVec<[(&'c str, FieldWrite<'c>); 2]>,
    guard: Option<MethodGuard<'c>>,
}

fn assignment<'c>(statement: Node, handler: &Handler<'c>) -> Option<(&'c str, Option<Span>)> {
    let assign = unwrap_ts_expression_wrappers(expression_from_body(statement)?);
    if assign.kind() != "assignment_expression" || !has_token(assign, "=") {
        return None;
    }
    let target = unwrap_ts_expression_wrappers(assign.child_by_field_name("left")?);
    // Assigning an alias variable does not write through to the field.
    if !matches!(target.kind(), "member_expression" | "subscript_expression") {
        return None;
    }
    let Value::Field(key) = handler.value(target)? else {
        return None;
    };
    let source = match handler.value(assign.child_by_field_name("right")?)? {
        Value::Input(location) => Some(location),
        Value::Literal => None,
        _ => return None,
    };
    Some((key, source))
}

fn method_condition<'c>(statement: Node, handler: &Handler<'c>) -> Option<MethodGuard<'c>> {
    let condition = unwrap_ts_expression_wrappers(statement.child_by_field_name("condition")?);
    if condition.kind() != "binary_expression" {
        return None;
    }
    let op = condition.child_by_field_name("operator")?.kind();
    let left = unwrap_ts_expression_wrappers(condition.child_by_field_name("left")?);
    let right = unwrap_ts_expression_wrappers(condition.child_by_field_name("right")?);
    let (read, method) = string_literal(right, handler.code)
        .map(|s| (left, s))
        .or_else(|| string_literal(left, handler.code).map(|s| (right, s)))?;
    let (receiver, key) = member(read, handler.code)?;
    if key != "method"
        || !matches!(handler.value(receiver)?, Value::Request)
        || !matches!(
            method,
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        )
    {
        return None;
    }
    let equal = match op {
        "===" => true,
        "!==" => false,
        _ => return None,
    };
    Some(MethodGuard { method, equal })
}

fn early_next<'c>(statement: Node, handler: &Handler<'c>) -> Option<MethodGuard<'c>> {
    if statement.child_by_field_name("alternative").is_some() {
        return None;
    }
    let test = method_condition(statement, handler)?;
    let mut arm = statement.child_by_field_name("consequence")?;
    if arm.kind() == "statement_block" {
        let statements = children(arm);
        let &[only] = statements.as_slice() else {
            return None;
        };
        arm = only;
    }
    if arm.kind() != "return_statement" {
        return None;
    }
    let exprs = children(arm);
    let &[value] = exprs.as_slice() else {
        return None;
    };
    let call = unwrap_ts_expression_wrappers(value);
    if call.kind() != "call_expression"
        || call.child_by_field_name("optional_chain").is_some()
        || !arguments(call)?.is_empty()
        || !matches!(
            handler.value(call.child_by_field_name("function")?)?,
            Value::Next
        )
    {
        return None;
    }
    // The remaining statements execute when the early return is not taken.
    Some(MethodGuard {
        method: test.method,
        equal: !test.equal,
    })
}

fn method_write<'c>(statement: Node, handler: &Handler<'c>) -> Option<(&'c str, FieldWrite<'c>)> {
    let test = method_condition(statement, handler)?;
    let (key, yes) = assignment(statement.child_by_field_name("consequence")?, handler)?;
    let alternative = children(statement.child_by_field_name("alternative")?);
    let [other] = alternative.as_slice() else {
        return None;
    };
    let (other_key, no) = assignment(*other, handler)?;
    if key != other_key {
        return None;
    }
    let (equal, other) = if test.equal { (yes, no) } else { (no, yes) };
    Some((
        key,
        FieldWrite::ByMethod {
            method: test.method,
            equal,
            other,
        },
    ))
}

fn writer<'c>(function: Node, code: &'c [u8]) -> Option<Writes<'c>> {
    let mut handler = Handler::new(
        function,
        code,
        &[Value::Request, Value::Response, Value::Next],
    )?;
    let statements = children(function.child_by_field_name("body")?);
    let (advance, prefix) = statements.split_last()?;
    let mut writes = Writes {
        fields: SmallVec::new(),
        guard: None,
    };
    for &statement in prefix {
        if statement.kind() == "lexical_declaration" {
            handler.bind(statement)?;
            continue;
        }
        if statement.kind() == "if_statement" {
            if writes.fields.is_empty()
                && writes.guard.is_none()
                && let Some(guard) = early_next(statement, &handler)
            {
                writes.guard = Some(guard);
            } else {
                writes.fields.push(method_write(statement, &handler)?);
            }
        } else {
            let (key, source) = assignment(statement, &handler)?;
            writes.fields.push((key, FieldWrite::Unconditional(source)));
        }
    }
    let call = terminal(*advance)?;
    (arguments(call)?.is_empty()
        && matches!(
            handler.value(call.child_by_field_name("function")?)?,
            Value::Next
        ))
    .then_some(writes)
}

fn reader<'t, 'c>(function: Node<'t>, code: &'c [u8]) -> Option<(&'c str, Node<'t>)> {
    let mut handler = Handler::new(function, code, &[Value::Request, Value::Response])?;
    let body = function.child_by_field_name("body")?;
    let action = if body.kind() == "statement_block" {
        let statements = children(body);
        let (last, prefix) = statements.split_last()?;
        for &statement in prefix {
            if statement.kind() != "lexical_declaration" {
                return None;
            }
            handler.bind(statement)?;
        }
        terminal(*last)?
    } else {
        body
    };
    let (base, _, args) = method_call(action, code)?;
    if !matches!(handler.value(base)?, Value::Response) {
        return None;
    }
    let [arg] = args.as_slice() else { return None };
    let Value::Field(key) = handler.value(*arg)? else {
        return None;
    };
    Some((key, *arg))
}
