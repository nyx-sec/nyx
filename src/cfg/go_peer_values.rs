//! Go values whose contents an archive author or a remote peer picks.
//!
//! The entries of an `archive/zip` reader and the headers an `archive/tar`
//! reader returns carry names chosen by whoever built the archive, and the
//! requests an `x/crypto/ssh` channel delivers carry the client's payload.
//! None of these values is a call the label rules can match by name: the
//! attacker data is a field read (`f.Name`, `hdr.Name`, `req.Payload`) on a
//! local whose type is only known from how it was bound.  This module infers
//! those types inside one function body and hands each binding name a
//! canonical receiver prefix (`ZipEntry`, `TarHeader`, `SshRequest`), so the
//! type-qualified source rules in `labels/go.rs` match the field read through
//! the receiver-alias frame (`f.Name` classifies as `ZipEntry.Name`).
//!
//! A name gets a prefix only when every binding of it in the function,
//! nested closures included, proves the same type: a formal or `var` with a
//! declared type, a call result of a known constructor or method (`zip.
//! OpenReader`, `tar.NewReader`, `(*tar.Reader).Next`, `ssh.NewServerConn`,
//! `(ssh.NewChannel).Accept`), or a `range` over a typed value (`r.File`, a
//! request channel).  Any other binding of the name, including a reuse for an
//! unrelated value, drops it.  Package qualifiers are resolved through the
//! file's imports, so a local package named `zip` does not count.
//!
//! The same inference types server-side web sessions, whose stores are sinks
//! for request data (CWE-501): a gorilla `*sessions.Session` (also what
//! echo-contrib's `session.Get` returns), a gin-contrib `sessions.Session` and
//! an alexedwards/scs `*scs.SessionManager`.  A gorilla session usually comes
//! from a store declared in another file, through the `sessions.Store`
//! interface, so the result of `Get` or `New` called with the handler's
//! request and a name, bound as `(session, err)`, is typed by that method
//! signature whatever the receiver is.  Archive and SSH values are static
//! builds only; sessions are typed in every build.

use super::text_of;
use crate::cfg::fast_kind::FastKind;
use std::cell::RefCell;
use std::collections::HashMap;
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PeerType {
    ZipReader,
    ZipEntry,
    TarReader,
    TarHeader,
    SshNewChannel,
    SshNewChannelChan,
    SshRequest,
    SshRequestChan,
    GorillaStore,
    GorillaSession,
    GinSession,
    ScsManager,
}

impl PeerType {
    fn prefix(self) -> Option<&'static str> {
        match self {
            PeerType::ZipEntry => Some("ZipEntry"),
            PeerType::TarHeader => Some("TarHeader"),
            PeerType::SshRequest => Some("SshRequest"),
            PeerType::GorillaSession => Some("GorillaSession"),
            PeerType::GinSession => Some("@go/GinSession"),
            PeerType::ScsManager => Some("@go/ScsSessionManager"),
            _ => None,
        }
    }
}

/// Local package names the file gives the modelled packages.
#[derive(Default, Clone)]
struct Packages {
    zip: Vec<String>,
    tar: Vec<String>,
    ssh: Vec<String>,
    gorilla_sessions: Vec<String>,
    gin_sessions: Vec<String>,
    echo_session: Vec<String>,
    scs: Vec<String>,
}

impl Packages {
    fn is_empty(&self) -> bool {
        self.zip.is_empty()
            && self.tar.is_empty()
            && self.ssh.is_empty()
            && self.gorilla_sessions.is_empty()
            && self.gin_sessions.is_empty()
            && self.echo_session.is_empty()
            && self.scs.is_empty()
    }
    fn is(list: &[String], q: &str) -> bool {
        list.iter().any(|p| p == q)
    }
    fn is_zip(&self, q: &str) -> bool {
        self.zip.iter().any(|p| p == q)
    }
    fn is_tar(&self, q: &str) -> bool {
        self.tar.iter().any(|p| p == q)
    }
    fn is_ssh(&self, q: &str) -> bool {
        self.ssh.iter().any(|p| p == q)
    }
}

thread_local! {
    /// The file's modelled package names, computed on the first Go function
    /// of a file.  `Some(None)` when the file imports none of them.  Cleared
    /// with the other per-file Go builder state.
    static GO_PEER_PACKAGES: RefCell<Option<Option<Packages>>> = const { RefCell::new(None) };
}

pub(super) fn clear() {
    GO_PEER_PACKAGES.with(|c| *c.borrow_mut() = None);
}

fn file_packages(func_node: Node<'_>, code: &[u8]) -> Option<Packages> {
    GO_PEER_PACKAGES.with(|cell| {
        let mut cell = cell.borrow_mut();
        cell.get_or_insert_with(|| {
            let mut root = func_node;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            let pk = index_imports(root, code);
            (!pk.is_empty()).then_some(pk)
        })
        .clone()
    })
}

fn index_imports(root: Node<'_>, code: &[u8]) -> Packages {
    let mut pk = Packages::default();
    for import in super::go_imports(root, code) {
        let slot = match import.path.as_str() {
            #[cfg(not(feature = "dynamic"))]
            "archive/zip" | "github.com/klauspost/compress/zip" => &mut pk.zip,
            #[cfg(not(feature = "dynamic"))]
            "archive/tar" => &mut pk.tar,
            #[cfg(not(feature = "dynamic"))]
            "golang.org/x/crypto/ssh" => &mut pk.ssh,
            "github.com/gorilla/sessions" => &mut pk.gorilla_sessions,
            "github.com/gin-contrib/sessions" => &mut pk.gin_sessions,
            "github.com/labstack/echo-contrib/session" => &mut pk.echo_session,
            "github.com/alexedwards/scs/v2" | "github.com/alexedwards/scs" => &mut pk.scs,
            _ => continue,
        };
        slot.push(import.name);
    }
    pk
}

/// How one binding of a name gets its value.
enum Binding<'a> {
    /// A formal or `var` with a declared type.
    Declared(String),
    /// Result `idx` of a call (`r, err := zip.OpenReader(p)`).
    CallResult(Node<'a>, usize),
    /// A single-valued expression (`x := y`).
    Expr(Node<'a>),
    /// Binder `idx` of a `range` clause.
    Range(Node<'a>, usize),
    /// Anything the inference does not model.
    Unknown,
}

/// `(name, prefix)` for every name in `func_node` bound only to a modelled
/// archive entry, tar header, SSH request or web session.  Empty when the
/// file imports none of the modelled packages and the function stores into
/// no `.Values` map (the gorilla session typed by the `Store` signature).
pub(super) fn peer_value_prefixes(func_node: Node<'_>, code: &[u8]) -> Vec<(String, &'static str)> {
    let pk = match file_packages(func_node, code) {
        Some(pk) => pk,
        None if may_store_session_values(func_node, code) => Packages::default(),
        None => return Vec::new(),
    };
    let mut bindings: HashMap<String, Vec<Binding<'_>>> = HashMap::new();
    for list in func_node
        .child_by_field_name("receiver")
        .into_iter()
        .chain(func_node.child_by_field_name("parameters"))
    {
        collect_formals(list, code, &mut bindings);
    }
    if let Some(body) = func_node.child_by_field_name("body") {
        collect_bindings(body, code, &mut bindings);
    }
    if bindings.is_empty() {
        return Vec::new();
    }

    // A name that is also a package qualifier in this function cannot be
    // read as one, so the constructors below check the qualifier is unbound.
    let mut env: HashMap<&str, PeerType> = HashMap::new();
    // Resolve one dependency level per round. Reading this round's own
    // updates would make the depth bound depend on HashMap iteration order.
    // Four levels cover chans -> newChannel -> reqs -> req.
    for _ in 0..4 {
        let mut resolved = Vec::new();
        for (name, binds) in &bindings {
            if env.contains_key(name.as_str()) {
                continue;
            }
            let mut ty = None;
            let mut agree = true;
            for b in binds {
                let t = binding_type(b, &env, &bindings, &pk, code);
                match (t, ty) {
                    (None, _) => {
                        agree = false;
                        break;
                    }
                    (Some(t), None) => ty = Some(t),
                    (Some(t), Some(prev)) if t != prev => {
                        agree = false;
                        break;
                    }
                    _ => {}
                }
            }
            if agree && let Some(ty) = ty {
                resolved.push((name.as_str(), ty));
            }
        }
        if resolved.is_empty() {
            break;
        }
        env.extend(resolved);
    }

    let mut out: Vec<(String, &'static str)> = env
        .iter()
        .filter_map(|(n, t)| t.prefix().map(|p| (n.to_string(), p)))
        .collect();
    out.sort();
    out
}

/// Cheap byte test that keeps the binding walk off functions that cannot
/// store into a gorilla session's `Values` map.
fn may_store_session_values(func_node: Node<'_>, code: &[u8]) -> bool {
    code.get(func_node.start_byte()..func_node.end_byte())
        .is_some_and(|src| src.windows(8).any(|w| w == b".Values["))
}

fn collect_formals<'a>(
    list: Node<'a>,
    code: &[u8],
    bindings: &mut HashMap<String, Vec<Binding<'a>>>,
) {
    let mut cursor = list.walk();
    for param in list.named_children(&mut cursor) {
        let kind = param.fkind();
        if kind != "parameter_declaration" && kind != "variadic_parameter_declaration" {
            continue;
        }
        let declared = if kind == "parameter_declaration" {
            param
                .child_by_field_name("type")
                .and_then(|t| text_of(t, code))
        } else {
            None
        };
        let mut nw = param.walk();
        for name in param.children_by_field_name("name", &mut nw) {
            if let Some(n) = text_of(name, code) {
                let b = match &declared {
                    Some(t) => Binding::Declared(t.clone()),
                    None => Binding::Unknown,
                };
                bindings.entry(n).or_default().push(b);
            }
        }
    }
}

/// Every name binding under `n`.  A nested function literal's formals
/// shadow inside it only, but they still count as bindings of the name here,
/// which keeps an outer name of the same spelling unproven.
fn collect_bindings<'a>(
    n: Node<'a>,
    code: &[u8],
    bindings: &mut HashMap<String, Vec<Binding<'a>>>,
) {
    match n.fkind() {
        "short_var_declaration" | "assignment_statement" => {
            let plain = n.fkind() == "short_var_declaration"
                || n.child_by_field_name("operator")
                    .is_some_and(|op| op.fkind() == "=");
            if let Some(left) = n.child_by_field_name("left") {
                bind_list(
                    left,
                    n.child_by_field_name("right").filter(|_| plain),
                    code,
                    bindings,
                );
            }
        }
        "var_spec" => {
            let declared = n.child_by_field_name("type").and_then(|t| text_of(t, code));
            let names: Vec<Node<'a>> = {
                let mut w = n.walk();
                n.children_by_field_name("name", &mut w).collect()
            };
            let values = n.child_by_field_name("value");
            let value_exprs = values.map(named_children).unwrap_or_default();
            for (i, name) in names.iter().enumerate() {
                let Some(text) = text_of(*name, code) else {
                    continue;
                };
                let b = if let Some(t) = &declared {
                    Binding::Declared(t.clone())
                } else {
                    value_binding(&value_exprs, names.len(), i)
                };
                bindings.entry(text).or_default().push(b);
            }
        }
        "range_clause" => {
            if let Some(left) = n.child_by_field_name("left") {
                for (i, id) in named_children(left).into_iter().enumerate() {
                    if id.fkind() == "identifier"
                        && let Some(text) = text_of(id, code)
                    {
                        bindings.entry(text).or_default().push(Binding::Range(n, i));
                    }
                }
            }
        }
        "receive_statement" | "type_switch_statement" | "const_spec" => {
            let field = if n.fkind() == "type_switch_statement" {
                "alias"
            } else {
                "left"
            };
            let field = if n.fkind() == "const_spec" {
                "name"
            } else {
                field
            };
            let mut w = n.walk();
            let targets: Vec<Node<'a>> = n.children_by_field_name(field, &mut w).collect();
            for t in targets {
                for id in identifiers_of(t) {
                    if let Some(text) = text_of(id, code) {
                        bindings.entry(text).or_default().push(Binding::Unknown);
                    }
                }
            }
        }
        "func_literal" => {
            if let Some(params) = n.child_by_field_name("parameters") {
                let mut shadow = HashMap::new();
                collect_formals(params, code, &mut shadow);
                for name in shadow.into_keys() {
                    bindings.entry(name).or_default().push(Binding::Unknown);
                }
            }
        }
        _ => {}
    }
    let mut cursor = n.walk();
    for child in n.named_children(&mut cursor) {
        collect_bindings(child, code, bindings);
    }
}

fn bind_list<'a>(
    left: Node<'a>,
    right: Option<Node<'a>>,
    code: &[u8],
    bindings: &mut HashMap<String, Vec<Binding<'a>>>,
) {
    let targets = named_children(left);
    let values = right.map(named_children).unwrap_or_default();
    for (i, t) in targets.iter().enumerate() {
        // `x.f = v` and `a[i] = v` write through a name without rebinding it.
        if t.fkind() != "identifier" {
            continue;
        }
        let Some(text) = text_of(*t, code) else {
            continue;
        };
        if text == "_" {
            continue;
        }
        let b = if right.is_some() {
            value_binding(&values, targets.len(), i)
        } else {
            Binding::Unknown
        };
        bindings.entry(text).or_default().push(b);
    }
}

fn value_binding<'a>(values: &[Node<'a>], targets: usize, i: usize) -> Binding<'a> {
    if values.len() == 1 && targets > 1 {
        let v = values[0];
        if v.fkind() == "call_expression" {
            return Binding::CallResult(v, i);
        }
        return Binding::Unknown;
    }
    if values.len() == targets
        && let Some(v) = values.get(i)
    {
        if v.fkind() == "call_expression" {
            return Binding::CallResult(*v, 0);
        }
        return Binding::Expr(*v);
    }
    Binding::Unknown
}

fn named_children(n: Node<'_>) -> Vec<Node<'_>> {
    let mut w = n.walk();
    if n.fkind() == "expression_list" {
        n.named_children(&mut w).collect()
    } else {
        vec![n]
    }
}

fn identifiers_of(n: Node<'_>) -> Vec<Node<'_>> {
    if n.fkind() == "identifier" {
        return vec![n];
    }
    let mut w = n.walk();
    n.named_children(&mut w)
        .filter(|c| c.fkind() == "identifier")
        .collect()
}

fn binding_type(
    b: &Binding<'_>,
    env: &HashMap<&str, PeerType>,
    bindings: &HashMap<String, Vec<Binding<'_>>>,
    pk: &Packages,
    code: &[u8],
) -> Option<PeerType> {
    match b {
        Binding::Declared(t) => declared_type(t, pk),
        Binding::CallResult(call, idx) => call_result(*call, *idx, env, bindings, pk, code),
        Binding::Expr(e) => expr_type(*e, env, code),
        Binding::Range(rc, idx) => range_type(*rc, *idx, env, code),
        Binding::Unknown => None,
    }
}

/// The modelled type a declared type text names.
fn declared_type(t: &str, pk: &Packages) -> Option<PeerType> {
    let t: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    let (chan, elem) = if let Some(rest) = t.strip_prefix("<-chan") {
        (true, rest)
    } else if t.starts_with("chan<-") {
        // Send-only: the function writes requests, it does not receive them.
        return None;
    } else if let Some(rest) = t.strip_prefix("chan") {
        (true, rest)
    } else {
        (false, t.as_str())
    };
    let elem = elem.strip_prefix('*').unwrap_or(elem);
    let (q, name) = elem.split_once('.')?;
    let ty = if pk.is_zip(q) {
        match name {
            "File" | "FileHeader" => PeerType::ZipEntry,
            "Reader" | "ReadCloser" => PeerType::ZipReader,
            _ => return None,
        }
    } else if pk.is_tar(q) {
        match name {
            "Header" => PeerType::TarHeader,
            "Reader" => PeerType::TarReader,
            _ => return None,
        }
    } else if pk.is_ssh(q) {
        match name {
            "Request" => PeerType::SshRequest,
            "NewChannel" => PeerType::SshNewChannel,
            _ => return None,
        }
    } else if Packages::is(&pk.gorilla_sessions, q) {
        match name {
            "Session" => PeerType::GorillaSession,
            "Store" | "CookieStore" | "FilesystemStore" => PeerType::GorillaStore,
            _ => return None,
        }
    } else if Packages::is(&pk.gin_sessions, q) && name == "Session" {
        PeerType::GinSession
    } else if Packages::is(&pk.scs, q) && name == "SessionManager" {
        PeerType::ScsManager
    } else {
        return None;
    };
    if !chan {
        return Some(ty);
    }
    match ty {
        PeerType::SshRequest => Some(PeerType::SshRequestChan),
        PeerType::SshNewChannel => Some(PeerType::SshNewChannelChan),
        _ => None,
    }
}

fn call_result(
    call: Node<'_>,
    idx: usize,
    env: &HashMap<&str, PeerType>,
    bindings: &HashMap<String, Vec<Binding<'_>>>,
    pk: &Packages,
    code: &[u8],
) -> Option<PeerType> {
    let func = call.child_by_field_name("function")?;
    if func.fkind() != "selector_expression" {
        return None;
    }
    let operand = func.child_by_field_name("operand")?;
    let method = text_of(func.child_by_field_name("field")?, code)?;
    if idx == 0
        && let Some(ty) = session_result(call, operand, &method, env, bindings, pk, code)
    {
        return Some(ty);
    }
    if operand.fkind() != "identifier" {
        return None;
    }
    let recv = text_of(operand, code)?;
    // A package qualifier: the name must not be a binding in this function.
    if !bindings.contains_key(&recv) {
        let ty = if pk.is_zip(&recv) {
            match (method.as_str(), idx) {
                ("OpenReader" | "NewReader", 0) => Some(PeerType::ZipReader),
                _ => None,
            }
        } else if pk.is_tar(&recv) {
            match (method.as_str(), idx) {
                ("NewReader", 0) => Some(PeerType::TarReader),
                _ => None,
            }
        } else if pk.is_ssh(&recv) {
            // `conn, chans, reqs, err := ssh.NewServerConn(c, config)`
            match (method.as_str(), idx) {
                ("NewServerConn", 1) => Some(PeerType::SshNewChannelChan),
                ("NewServerConn", 2) => Some(PeerType::SshRequestChan),
                _ => None,
            }
        } else {
            None
        };
        if ty.is_some() {
            return ty;
        }
    }
    match (env.get(recv.as_str())?, method.as_str(), idx) {
        (PeerType::TarReader, "Next", 0) => Some(PeerType::TarHeader),
        // `ch, reqs, err := newChannel.Accept()`
        (PeerType::SshNewChannel, "Accept", 1) => Some(PeerType::SshRequestChan),
        _ => None,
    }
}

/// The session type of the first result of `call`, a method `method` called
/// on `operand`: a gorilla store from `sessions.NewCookieStore` /
/// `NewFilesystemStore` and a session from its `Get` / `New`, a session from
/// `sessions.GetRegistry(r).Get(store, name)` or echo-contrib
/// `session.Get(name, c)`, a gin-contrib session from `sessions.Default(c)`,
/// an scs manager from `scs.New()`, and a gorilla session from any receiver
/// whose `Get` / `New` has the `sessions.Store` signature.
fn session_result(
    call: Node<'_>,
    operand: Node<'_>,
    method: &str,
    env: &HashMap<&str, PeerType>,
    bindings: &HashMap<String, Vec<Binding<'_>>>,
    pk: &Packages,
    code: &[u8],
) -> Option<PeerType> {
    let store_method = matches!(method, "Get" | "New");
    if operand.fkind() == "identifier" {
        let recv = text_of(operand, code)?;
        if !bindings.contains_key(&recv) {
            let ty = if Packages::is(&pk.gorilla_sessions, &recv) {
                matches!(method, "NewCookieStore" | "NewFilesystemStore")
                    .then_some(PeerType::GorillaStore)
            } else if Packages::is(&pk.echo_session, &recv) {
                (method == "Get").then_some(PeerType::GorillaSession)
            } else if Packages::is(&pk.gin_sessions, &recv) {
                matches!(method, "Default" | "DefaultMany").then_some(PeerType::GinSession)
            } else if Packages::is(&pk.scs, &recv) {
                (method == "New").then_some(PeerType::ScsManager)
            } else {
                None
            };
            if ty.is_some() {
                return ty;
            }
        } else if store_method && env.get(recv.as_str()) == Some(&PeerType::GorillaStore) {
            return Some(PeerType::GorillaSession);
        }
    }
    // `sessions.GetRegistry(r).Get(store, name)`
    if method == "Get"
        && operand.fkind() == "call_expression"
        && let Some(inner) = operand
            .child_by_field_name("function")
            .filter(|f| f.fkind() == "selector_expression")
        && let (Some(q), Some(f)) = (
            inner.child_by_field_name("operand"),
            inner.child_by_field_name("field"),
        )
        && q.fkind() == "identifier"
        && let Some(q) = text_of(q, code)
        && !bindings.contains_key(&q)
        && Packages::is(&pk.gorilla_sessions, &q)
        && text_of(f, code).as_deref() == Some("GetRegistry")
    {
        return Some(PeerType::GorillaSession);
    }
    (store_method
        && has_store_signature(call, bindings, code)
        && !local_values_result(operand, method, bindings, code))
    .then_some(PeerType::GorillaSession)
}

/// A same-file method signature can refute the fallback store shape. A local
/// struct's own Values map cannot be the embedded gorilla Session.Values.
fn local_values_result(
    operand: Node,
    method: &str,
    bindings: &HashMap<String, Vec<Binding<'_>>>,
    code: &[u8],
) -> bool {
    let Some(name) = text_of(operand, code) else {
        return false;
    };
    let Some([Binding::Declared(receiver)]) = bindings.get(&name).map(Vec::as_slice) else {
        return false;
    };
    let receiver = receiver.trim_start_matches('*');
    if receiver.contains('.') {
        return false;
    }
    let Some(root) = std::iter::successors(Some(operand), |n| n.parent()).last() else {
        return false;
    };
    if root.named_child_count() > 256 || root.end_byte() - root.start_byte() > 64 * 1024 {
        return false;
    }
    let base = |t: Node| t.utf8_text(code).ok().map(|s| s.trim_start_matches('*'));
    let mut cursor = root.walk();
    let Some(result) = root
        .named_children(&mut cursor)
        .filter(|d| {
            d.fkind() == "method_declaration"
                && d.child_by_field_name("name")
                    .is_some_and(|n| n.utf8_text(code) == Ok(method))
        })
        .find_map(|d| {
            let rec = d
                .child_by_field_name("receiver")?
                .named_child(0)?
                .child_by_field_name("type")?;
            if base(rec) != Some(receiver) {
                return None;
            }
            let results = d.child_by_field_name("result")?;
            if results.fkind() != "parameter_list" || results.named_child_count() != 2 {
                return None;
            }
            base(results.named_child(0)?.child_by_field_name("type")?)
        })
    else {
        return false;
    };
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .filter(|d| d.fkind() == "type_declaration")
        .any(|decl| {
            decl.named_children(&mut decl.walk()).any(|spec| {
                let Some(fields) = spec
                    .child_by_field_name("type")
                    .filter(|t| t.fkind() == "struct_type")
                    .and_then(|t| t.named_child(0))
                else {
                    return false;
                };
                spec.child_by_field_name("name")
                    .is_some_and(|n| n.utf8_text(code) == Ok(result))
                    && fields.named_children(&mut fields.walk()).any(|field| {
                        field
                            .child_by_field_name("type")
                            .is_some_and(|t| t.fkind() == "map_type")
                            && field
                                .children_by_field_name("name", &mut field.walk())
                                .any(|n| n.utf8_text(code) == Ok("Values"))
                    })
            })
        })
}

/// True for a call shaped like gorilla's `sessions.Store` methods,
/// `Get(r *http.Request, name string) (*Session, error)`: two arguments, the
/// first the handler's request, and its two results bound to two names.
fn has_store_signature(
    call: Node<'_>,
    bindings: &HashMap<String, Vec<Binding<'_>>>,
    code: &[u8],
) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let args: Vec<Node<'_>> = {
        let mut w = args.walk();
        args.named_children(&mut w).collect()
    };
    args.len() == 2 && is_request_expr(args[0], bindings, code) && bound_to_two_names(call)
}

/// `r` for a formal declared `*http.Request`, `c.Request` for a gin context
/// formal, `c.Request()` for an echo context formal.
fn is_request_expr(e: Node<'_>, bindings: &HashMap<String, Vec<Binding<'_>>>, code: &[u8]) -> bool {
    let declared_as = |ident: Node<'_>, prefix: &str| {
        ident.fkind() == "identifier"
            && text_of(ident, code)
                .and_then(|n| bindings.get(&n))
                .is_some_and(|binds| {
                    !binds.is_empty()
                        && binds.iter().all(|b| {
                            matches!(b, Binding::Declared(t)
                                if crate::labels::go_request_receiver_prefix(t) == Some(prefix))
                        })
                })
    };
    let field_of = |sel: Node<'_>, prefix: &str| {
        sel.fkind() == "selector_expression"
            && sel
                .child_by_field_name("field")
                .and_then(|f| text_of(f, code))
                .as_deref()
                == Some("Request")
            && sel
                .child_by_field_name("operand")
                .is_some_and(|o| declared_as(o, prefix))
    };
    match e.fkind() {
        "identifier" => declared_as(e, "Request"),
        "selector_expression" => field_of(e, "GinContext"),
        "call_expression" => e
            .child_by_field_name("function")
            .is_some_and(|f| field_of(f, "EchoContext")),
        _ => false,
    }
}

/// True when `call` is the only value of a declaration or assignment with
/// exactly two targets (`s, err := ...`, `var s, err = ...`).
fn bound_to_two_names(call: Node<'_>) -> bool {
    let Some(list) = call.parent().filter(|p| p.fkind() == "expression_list") else {
        return false;
    };
    if list.named_child_count() != 1 {
        return false;
    }
    let Some(stmt) = list.parent() else {
        return false;
    };
    match stmt.fkind() {
        "short_var_declaration" | "assignment_statement" => stmt
            .child_by_field_name("left")
            .is_some_and(|l| l.named_child_count() == 2),
        "var_spec" => {
            let mut w = stmt.walk();
            stmt.children_by_field_name("name", &mut w).count() == 2
        }
        _ => false,
    }
}

fn expr_type(e: Node<'_>, env: &HashMap<&str, PeerType>, code: &[u8]) -> Option<PeerType> {
    match e.fkind() {
        "identifier" => env.get(text_of(e, code)?.as_str()).copied(),
        "parenthesized_expression" => expr_type(e.named_child(0)?, env, code),
        // `r.File[i]`
        "index_expression" => {
            let operand = e.child_by_field_name("operand")?;
            (zip_file_list(operand, env, code)).then_some(PeerType::ZipEntry)
        }
        _ => None,
    }
}

/// True for `r.File` where `r` is a zip reader.
fn zip_file_list(n: Node<'_>, env: &HashMap<&str, PeerType>, code: &[u8]) -> bool {
    if n.fkind() != "selector_expression" {
        return false;
    }
    let (Some(operand), Some(field)) = (
        n.child_by_field_name("operand"),
        n.child_by_field_name("field"),
    ) else {
        return false;
    };
    operand.fkind() == "identifier"
        && text_of(field, code).as_deref() == Some("File")
        && text_of(operand, code).is_some_and(|r| env.get(r.as_str()) == Some(&PeerType::ZipReader))
}

fn range_type(
    rc: Node<'_>,
    idx: usize,
    env: &HashMap<&str, PeerType>,
    code: &[u8],
) -> Option<PeerType> {
    let right = rc.child_by_field_name("right")?;
    // `for i, f := range r.File`: the index is an int, the value an entry.
    if zip_file_list(right, env, code) {
        return (idx == 1).then_some(PeerType::ZipEntry);
    }
    if right.fkind() != "identifier" {
        return None;
    }
    // `for req := range reqs`: a channel range has one binder.
    match (env.get(text_of(right, code)?.as_str())?, idx) {
        (PeerType::SshRequestChan, 0) => Some(PeerType::SshRequest),
        (PeerType::SshNewChannelChan, 0) => Some(PeerType::SshNewChannel),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefixes(src: &str, func: &str) -> Vec<(String, &'static str)> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        clear();
        let root = tree.root_node();
        let mut w = root.walk();
        let f = root
            .named_children(&mut w)
            .find(|n| {
                n.child_by_field_name("name")
                    .and_then(|n| text_of(n, src.as_bytes()))
                    .as_deref()
                    == Some(func)
            })
            .unwrap();
        let out = peer_value_prefixes(f, src.as_bytes());
        clear();
        out
    }

    // Archive and SSH values are typed in static builds only.
    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn alias_depth_is_independent_of_hash_order() {
        let src = r#"package p
import "archive/zip"
func a(f *zip.File) { a := f; b := a; c := b; d := c; e := d; _ = e }
"#;
        let expected: Vec<_> = ["a", "b", "c", "f"].map(|n| (n.into(), "ZipEntry")).into();
        for _ in 0..16 {
            assert_eq!(prefixes(src, "a"), expected);
        }
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn zip_range_entry_and_tar_next_header() {
        let src = r#"package p
import ("archive/zip"; "archive/tar"; "io")
func a(p string, in io.Reader) {
	r, _ := zip.OpenReader(p)
	for _, f := range r.File { _ = f.Name }
	tr := tar.NewReader(in)
	hdr, _ := tr.Next()
	_ = hdr
}
"#;
        assert_eq!(
            prefixes(src, "a"),
            vec![("f".into(), "ZipEntry"), ("hdr".into(), "TarHeader")]
        );
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn reused_name_is_not_an_entry() {
        let src = r#"package p
import ("archive/zip"; "os")
func a(p string) {
	r, _ := zip.OpenReader(p)
	for _, f := range r.File { _ = f.Name }
	f, _ := os.Open(p)
	_ = f
}
"#;
        assert!(prefixes(src, "a").is_empty());
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn local_package_named_zip_is_not_archive_zip() {
        let src = r#"package p
import zip "example.com/zip"
func a(p string) {
	r, _ := zip.OpenReader(p)
	for _, f := range r.File { _ = f.Name }
}
"#;
        assert!(prefixes(src, "a").is_empty());
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn ssh_request_chain_through_accept() {
        let src = r#"package p
import "golang.org/x/crypto/ssh"
func a(chans <-chan ssh.NewChannel) {
	for nc := range chans {
		_, reqs, _ := nc.Accept()
		for req := range reqs { _ = req.Payload }
	}
}
func b(in <-chan *ssh.Request) {
	for req := range in { _ = req.Payload }
}
"#;
        assert_eq!(prefixes(src, "a"), vec![("req".into(), "SshRequest")]);
        assert_eq!(prefixes(src, "b"), vec![("req".into(), "SshRequest")]);
    }

    #[test]
    fn gorilla_session_from_store_signature_and_declared_type() {
        let src = r#"package p
import ("net/http"; "github.com/gorilla/sessions")
var store = sessions.NewCookieStore([]byte("k"))
func h(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	session.Values["role"] = r.FormValue("role")
}
func g(s *sessions.Session, v string) { s.Values["k"] = v }
func reg(r *http.Request) {
	s, _ := sessions.GetRegistry(r).Get(store, "app")
	s.Values["k"] = 1
}
"#;
        assert_eq!(
            prefixes(src, "h"),
            vec![("session".into(), "GorillaSession")]
        );
        assert_eq!(prefixes(src, "g"), vec![("s".into(), "GorillaSession")]);
        assert_eq!(prefixes(src, "reg"), vec![("s".into(), "GorillaSession")]);
    }

    #[test]
    fn store_signature_without_import_needs_request_and_two_results() {
        let src = r#"package p
import "net/http"
func h(w http.ResponseWriter, r *http.Request) {
	session, err := SessionStore.Get(r, "app")
	if err != nil { return }
	session.Values["role"] = r.FormValue("role")
}
func one(r *http.Request) {
	v := Cache.Get(r, "app")
	v.Values["x"] = 1
}
func notRequest(key string) {
	s, _ := Cache.Get(key, "app")
	s.Values["x"] = 1
}
"#;
        assert_eq!(
            prefixes(src, "h"),
            vec![("session".into(), "GorillaSession")]
        );
        assert!(prefixes(src, "one").is_empty());
        assert!(prefixes(src, "notRequest").is_empty());
    }

    #[test]
    fn gin_echo_and_scs_sessions() {
        let src = r#"package p
import (
	"net/http"
	"github.com/gin-gonic/gin"
	"github.com/gin-contrib/sessions"
	"github.com/labstack/echo/v4"
	session "github.com/labstack/echo-contrib/session"
	"github.com/alexedwards/scs/v2"
)
func a(c *gin.Context) { s := sessions.Default(c); s.Set("u", c.Query("u")) }
func b(c echo.Context) error {
	sess, _ := session.Get("s", c)
	sess.Values["u"] = c.QueryParam("u")
	return nil
}
func d(sm *scs.SessionManager, r *http.Request) { sm.Put(r.Context(), "u", r.FormValue("u")) }
func e() { m := scs.New(); _ = m }
"#;
        assert_eq!(prefixes(src, "a"), vec![("s".into(), "@go/GinSession")]);
        assert_eq!(prefixes(src, "b"), vec![("sess".into(), "GorillaSession")]);
        assert_eq!(
            prefixes(src, "d"),
            vec![("sm".into(), "@go/ScsSessionManager")]
        );
        assert_eq!(
            prefixes(src, "e"),
            vec![("m".into(), "@go/ScsSessionManager")]
        );
    }

    #[test]
    fn local_package_named_sessions_is_not_a_session() {
        let src = r#"package p
import sessions "example.com/sessions"
func g(s *sessions.Session, v string) { s.Values["k"] = v }
func h() { s := sessions.Default(nil); s.Set("k", 1) }
"#;
        assert!(prefixes(src, "g").is_empty());
        assert!(prefixes(src, "h").is_empty());
    }
}
