//! Request values carried by straight-line, same-app Express middleware.
use super::*;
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

fn span(node: Node) -> Span {
    (node.start_byte(), node.end_byte())
}

struct Pipeline<'t, 'c> {
    binding: Node<'t>,
    uses: HashSet<Node<'t>>,
    installed: bool,
    blocked: bool,
    fields: HashMap<&'c str, Span>,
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
    let mut apps: HashMap<_, _> = scope
        .bindings
        .iter()
        .filter_map(|(&name, &(binding, value))| {
            let Binding::Const(factory) = value else {
                return None;
            };
            (scope.factory(factory) == Some(Receiver::ExpressApp)).then(|| {
                (
                    name,
                    Pipeline {
                        binding,
                        uses: HashSet::new(),
                        installed: false,
                        blocked: false,
                        fields: HashMap::new(),
                        reads: Reads::new(),
                    },
                )
            })
        })
        .collect();
    for statement in children(root) {
        let Some((receiver, method, args)) =
            expression(statement).and_then(|call| method_call(call, code))
        else {
            continue;
        };
        let Some(app) = identifier(receiver, code).and_then(|name| apps.get_mut(name)) else {
            continue;
        };
        if receiver.start_byte() <= app.binding.start_byte() {
            continue;
        }
        app.uses.insert(receiver);
        if app.blocked {
            continue;
        }
        match (method, args.as_slice()) {
            ("use", [middleware]) if session_setup(&scope, *middleware) && !app.installed => {
                app.installed = true
            }
            ("use", [middleware]) if app.installed => {
                let store =
                    local_handler(&scope, *middleware).and_then(|handler| writer(handler, code));
                if let Some((key, source)) = store {
                    if let Some(source) = source {
                        app.fields.insert(key, source);
                    } else {
                        app.fields.remove(key);
                    }
                } else {
                    app.blocked = true;
                }
            }
            (method, [path, handler])
                if METHODS.contains(&method) && string_literal(*path, code).is_some() =>
            {
                if app.installed
                    && let Some(handler) = local_handler(&scope, *handler)
                    && let Some((key, read)) = reader(handler, code)
                    && let Some(source) = app.fields.get(key)
                {
                    app.reads.insert(span(read), *source);
                }
                // Later overlapping routes could observe mutations in this handler.
                app.blocked = true;
            }
            _ => app.blocked = true,
        }
    }
    apps.into_iter()
        .filter(|(name, app)| scope.uses_admitted(name, &app.uses))
        .flat_map(|(_, app)| app.reads)
        .collect()
}

fn session_setup(scope: &Scope, call: Node) -> bool {
    let Some(module) = call
        .child_by_field_name("function")
        .and_then(|callee| scope.native_module(callee))
    else {
        return false;
    };
    if !(module.specifier == "express-session" && module.export == "default") {
        return false;
    }
    arguments(call).is_some_and(|args| {
        matches!(args.as_slice(), [] | [_])
            && args
                .iter()
                .all(|&option| option.kind() == "object" && literal_data(option, scope.code, 3))
    })
}

fn local_handler<'t>(scope: &Scope<'t, '_>, arg: Node<'t>) -> Option<Node<'t>> {
    if matches!(arg.kind(), "arrow_function" | "function_expression") {
        return Some(arg);
    }
    let (binding, value) = scope.binding(arg)?;
    let uses = scope.references.get(identifier(binding, scope.code)?)?;
    if !uses.iter().all(|&site| site == binding || site == arg) {
        return None;
    }
    match value {
        Binding::Function(f) | Binding::Const(f)
            if matches!(
                f.kind(),
                "function_declaration" | "arrow_function" | "function_expression"
            ) =>
        {
            Some(f)
        }
        _ => None,
    }
}

fn field<'c>(node: Node, req: Node, code: &'c [u8]) -> Option<&'c str> {
    let (session, key) = member(node, code)?;
    let (base, part) = member(session, code)?;
    (part == "session"
        && identifier(base, code)? == identifier(req, code)?
        && !matches!(key, "constructor" | "__proto__" | "prototype"))
    .then_some(key)
}

fn writer<'c>(handler: Node, code: &'c [u8]) -> Option<(&'c str, Option<Span>)> {
    let params = formal_parameters(handler)?;
    let [req, _, next] = params.as_slice() else {
        return None;
    };
    let body = children(handler.child_by_field_name("body")?);
    let [store, advance] = body.as_slice() else {
        return None;
    };
    let advance = expression(*advance)?;
    if !arguments(advance)?.is_empty()
        || identifier(advance.child_by_field_name("function")?, code)? != identifier(*next, code)?
    {
        return None;
    }
    let assign = expression(*store)?;
    if assign.kind() != "assignment_expression" || !has_token(assign, "=") {
        return None;
    }
    let key = field(assign.child_by_field_name("left")?, *req, code)?;
    let value = assign.child_by_field_name("right")?;
    if literal_data(value, code, 0) {
        return Some((key, None));
    }
    let (base, name) = member(value, code)?;
    let request = identifier(*req, code)?;
    let direct = matches!(name, "url" | "originalUrl") && identifier(base, code) == Some(request);
    let query = member(base, code)
        .is_some_and(|(root, prop)| prop == "query" && identifier(root, code) == Some(request));
    (direct || query).then(|| (key, Some(span(value))))
}

fn reader<'t, 'c>(handler: Node<'t>, code: &'c [u8]) -> Option<(&'c str, Node<'t>)> {
    let params = formal_parameters(handler)?;
    let [req, response] = params.as_slice() else {
        return None;
    };
    let call = expression_from_body(handler.child_by_field_name("body")?)?;
    let (base, _, args) = method_call(call, code)?;
    if identifier(base, code)? != identifier(*response, code)? {
        return None;
    }
    let [arg] = args.as_slice() else { return None };
    Some((field(*arg, *req, code)?, *arg))
}
