//! Go decodes whose target type is not fixed by the program.
//!
//! `json.Unmarshal(b, &cfg)` into a concrete struct fills the fields the
//! program declared and nothing else.  The same decode into `interface{}`,
//! `any` or a `map[string]interface{}` hands the document's own structure to
//! the program, and a target built with `reflect.New(registry[name])` lets the
//! input pick which type is instantiated.  `encoding/gob` goes further: a value
//! decoded into an interface-typed slot is created from whichever registered
//! type the stream names.  This module decides, from the syntax of one decode
//! call and the declarations visible to it, which of those shapes the target
//! has.  A target it cannot resolve (a formal parameter, a type from another
//! package, a value of unknown origin) is never dynamic: the caller or the
//! other package owns the type.
//!
//! Package qualifiers are resolved through the file's imports, and a local
//! binding of the qualifier name hides the package, so a variable named
//! `json` is not `encoding/json`.

use super::GoDecodeTarget;
use super::fast_kind::FastKind;
use super::helpers::node_str;
use tree_sitter::Node;

/// The decoder family of a package path, with the name the package declares.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Codec {
    Json,
    Xml,
    Yaml,
    Gob,
}

fn codec_of_path(path: &str) -> Option<(Codec, &'static str)> {
    Some(match path {
        "encoding/json" | "github.com/goccy/go-json" => (Codec::Json, "json"),
        "github.com/json-iterator/go" => (Codec::Json, "jsoniter"),
        "encoding/xml" => (Codec::Xml, "xml"),
        "gopkg.in/yaml.v2"
        | "gopkg.in/yaml.v3"
        | "go.yaml.in/yaml/v2"
        | "go.yaml.in/yaml/v3"
        | "sigs.k8s.io/yaml"
        | "github.com/ghodss/yaml"
        | "github.com/goccy/go-yaml" => (Codec::Yaml, "yaml"),
        "encoding/gob" => (Codec::Gob, "gob"),
        _ => return None,
    })
}

/// How a decode target is typed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Target {
    /// `interface{}` / `any`, or a map, slice or pointer of them: json and
    /// yaml build generic values (maps, slices, strings, numbers) only.
    Untyped,
    /// A non-empty interface type, or a struct with an interface-typed field.
    /// Only gob fills these, from the types the stream names.
    Interface,
    /// `reflect.New(t)` where `t` was looked up by key at run time.
    TypeSelected,
}

/// A taint sink for a decode of untrusted bytes into a dynamic target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodeSink {
    /// The positional argument carrying the document (`Unmarshal(data, v)`),
    /// or `None` when the decoder receiver carries it (`dec.Decode(&v)`).
    pub(crate) payload_arg: Option<usize>,
    pub(crate) target: GoDecodeTarget,
}

/// The decode sink of one CFG node, see [`node_decode_sink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeDecodeSink {
    pub(crate) sink: DecodeSink,
    /// The names inside the expression that carries the document, the only
    /// ones that can reach the decode.  The target is written by the decode,
    /// not read, so a value it held before is not the payload.  `None` when
    /// `sink.payload_arg` already names the payload.
    pub(crate) reaching: Option<Vec<String>>,
    /// The position of the node call's argument that is the decode, when the
    /// decode is an argument of that call rather than the call itself.
    pub(crate) nested_arg: Option<usize>,
}

/// The sink a Go `json` / `xml` / `yaml` decode call forms, when its target
/// is untyped or reflect-built from a looked-up type, with the expression
/// that carries the document.  gob is left to the `go.deser.gob_decode`
/// pattern, which needs no source.
#[inline(never)]
fn decode_sink<'a>(call: Node<'a>, code: &[u8]) -> Option<(DecodeSink, Node<'a>)> {
    let (codec, target, payload_arg, payload) = decode_call(call, code)?;
    if codec == Codec::Gob {
        return None;
    }
    let target = match classify_target(target, call, code)? {
        Target::Untyped if interface_var_holds_value(target, call, code) => return None,
        Target::Untyped => GoDecodeTarget::Untyped,
        Target::TypeSelected => GoDecodeTarget::TypeSelected,
        Target::Interface => return None,
    };
    Some((
        DecodeSink {
            payload_arg,
            target,
        },
        payload,
    ))
}

/// The decode sink of a CFG node whose call is `call`: the call itself, or a
/// decode passed straight to it (`check(json.Unmarshal(b, &v))`).  For the
/// nested form the payload is not a position of `call`.
#[inline(never)]
pub(crate) fn node_decode_sink(call: Node<'_>, code: &[u8]) -> Option<NodeDecodeSink> {
    if let Some((sink, payload)) = decode_sink(call, code) {
        return Some(NodeDecodeSink {
            sink,
            reaching: sink.payload_arg.is_none().then(|| names_in(payload, code)),
            nested_arg: None,
        });
    }
    positional_args(call)
        .into_iter()
        .enumerate()
        .find_map(|(pos, arg)| {
            let (sink, payload) = decode_sink(outer_parens_down(arg), code)?;
            Some(NodeDecodeSink {
                sink: DecodeSink {
                    payload_arg: None,
                    ..sink
                },
                reaching: Some(names_in(payload, code)),
                nested_arg: Some(pos),
            })
        })
}

/// The identifiers and member paths inside `n`.
fn names_in(n: Node<'_>, code: &[u8]) -> Vec<String> {
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    super::helpers::collect_idents_with_paths(n, code, &mut idents, &mut paths);
    paths.extend(idents);
    paths
}

/// `&x` where `x` is declared `interface{}` or `any` and is given a value, at
/// its declaration or by an assignment in its scope.  json, xml and yaml
/// decode into the value an interface holds when it is a pointer
/// (`var req interface{} = &CreateReq{}`), so the target type is the
/// program's.
fn interface_var_holds_value(target: Node<'_>, call: Node<'_>, code: &[u8]) -> bool {
    let target = outer_parens_down(target);
    if target.fkind() != "unary_expression"
        || target
            .child_by_field_name("operator")
            .and_then(|o| node_str(o, code))
            != Some("&")
    {
        return false;
    }
    let Some(x) = target
        .child_by_field_name("operand")
        .map(outer_parens_down)
        .filter(|x| x.fkind() == "identifier")
    else {
        return false;
    };
    let Some(name) = node_str(x, code) else {
        return false;
    };
    let Some(Binding::Declared(t)) = binding_of(name, call, code) else {
        return false;
    };
    if !is_empty_interface(t, call, code) {
        return false;
    }
    let Some(spec) = t.parent().filter(|p| p.fkind() == "var_spec") else {
        return false;
    };
    if spec.child_by_field_name("value").is_some() {
        return true;
    }
    let mut decl = spec;
    while decl.fkind() != "var_declaration" {
        match decl.parent() {
            Some(p) => decl = p,
            None => return false,
        }
    }
    let Some(scope) = decl.parent() else {
        return false;
    };
    let mut assigned = false;
    visit_kind(scope, "assignment_statement", &mut |a| {
        if assigned {
            return;
        }
        let Some(left) = a.child_by_field_name("left") else {
            return;
        };
        if identifiers(left).any(|i| node_str(i, code) == Some(name))
            && matches!(binding_of(name, a, code), Some(Binding::Declared(d)) if d.id() == t.id())
        {
            assigned = true;
        }
    });
    assigned
}

/// `interface{}`, or `any` when the file does not declare a type of that name.
fn is_empty_interface(t: Node<'_>, at: Node<'_>, code: &[u8]) -> bool {
    match t.fkind() {
        "interface_type" => {
            let mut w = t.walk();
            !t.named_children(&mut w).any(|c| c.fkind() != "comment")
        }
        "type_identifier" => {
            node_str(t, code) == Some("any") && file_type_decl("any", at, code).is_none()
        }
        _ => false,
    }
}

/// Whether the `gob.NewDecoder(..)` call `new_decoder` feeds a `Decode`
/// whose target is interface-typed, untyped or reflect-built: the chained
/// `gob.NewDecoder(r).Decode(&v)`, `dec := gob.NewDecoder(r)` followed by
/// `dec.Decode(&v)` in the same function, or a decoder stored in a
/// `*gob.Decoder` struct field and decoded through that field in this file.
pub(crate) fn gob_decoder_has_dynamic_target(new_decoder: Node<'_>, code: &[u8]) -> bool {
    let new_decoder = outer_parens(new_decoder);
    let Some(parent) = new_decoder.parent() else {
        return false;
    };
    if parent.fkind() == "selector_expression"
        && parent.child_by_field_name("operand").map(|o| o.id()) == Some(new_decoder.id())
    {
        return parent
            .parent()
            .filter(|c| c.fkind() == "call_expression")
            .and_then(|c| {
                let (codec, target, _, _) = decode_call(c, code)?;
                (codec == Codec::Gob).then(|| classify_target(target, c, code))
            })
            .flatten()
            .is_some();
    }
    // `p.dec = gob.NewDecoder(r)` / `&peer{dec: gob.NewDecoder(r)}`: a
    // decoder kept in a struct field and read through `<x>.dec.Decode(..)`.
    if let Some(field) = stored_field_of_value(new_decoder, code) {
        let mut root = new_decoder;
        while let Some(p) = root.parent() {
            root = p;
        }
        let mut found = false;
        visit_calls(root, &mut |c| {
            if found {
                return;
            }
            let Some(sel) = c.child_by_field_name("function") else {
                return;
            };
            if sel.fkind() != "selector_expression"
                || sel
                    .child_by_field_name("field")
                    .and_then(|f| node_str(f, code))
                    != Some("Decode")
            {
                return;
            }
            let Some(recv) = sel.child_by_field_name("operand").map(outer_parens_down) else {
                return;
            };
            if recv.fkind() != "selector_expression"
                || recv
                    .child_by_field_name("field")
                    .and_then(|f| node_str(f, code))
                    != Some(field)
                || !field_is_gob_decoder(recv, c, code)
            {
                return;
            }
            if let [target] = positional_args(c).as_slice()
                && classify_target(*target, c, code).is_some()
            {
                found = true;
            }
        });
        return found;
    }
    // `dec := gob.NewDecoder(r)` / `var dec = gob.NewDecoder(r)`.
    let Some(name) = bound_name_of_value(new_decoder, code) else {
        return false;
    };
    let Some(func) = enclosing_function(new_decoder) else {
        return false;
    };
    let mut found = false;
    visit_calls(func, &mut |c| {
        if found {
            return;
        }
        let Some(sel) = c.child_by_field_name("function") else {
            return;
        };
        if sel.fkind() != "selector_expression"
            || sel
                .child_by_field_name("field")
                .and_then(|f| node_str(f, code))
                != Some("Decode")
        {
            return;
        }
        let Some(recv) = sel.child_by_field_name("operand") else {
            return;
        };
        if recv.fkind() != "identifier" || node_str(recv, code) != Some(name) {
            return;
        }
        // The `dec` this call reads must be the one bound to `new_decoder`.
        let Some(Binding::Value(v)) = binding_of(name, c, code) else {
            return;
        };
        if v.id() != new_decoder.id() {
            return;
        }
        if let Some((Codec::Gob, target, _, _)) = decode_call(c, code)
            && classify_target(target, c, code).is_some()
        {
            found = true;
        }
    });
    found
}

/// The field name `x.f = <value>` or `T{f: <value>}` stores `value` in.
fn stored_field_of_value<'c>(value: Node<'_>, code: &'c [u8]) -> Option<&'c str> {
    let parent = value.parent()?;
    match parent.fkind() {
        "expression_list" => {
            let assign = parent.parent()?;
            if assign.fkind() != "assignment_statement"
                || assign.child_by_field_name("right").map(|r| r.id()) != Some(parent.id())
            {
                return None;
            }
            let mut w = parent.walk();
            let idx = parent
                .named_children(&mut w)
                .position(|c| c.id() == value.id())?;
            let left = assign.child_by_field_name("left")?;
            let mut lw = left.walk();
            let lhs = left.named_children(&mut lw).nth(idx)?;
            (lhs.fkind() == "selector_expression")
                .then(|| lhs.child_by_field_name("field"))
                .flatten()
                .and_then(|f| node_str(f, code))
        }
        "literal_element" => {
            let keyed = parent.parent()?;
            if keyed.fkind() != "keyed_element"
                || keyed.child_by_field_name("value").map(|v| v.id()) != Some(parent.id())
            {
                return None;
            }
            let key = keyed.child_by_field_name("key")?;
            let mut kw = key.walk();
            let name = key
                .named_children(&mut kw)
                .find(|c| matches!(c.fkind(), "identifier" | "field_identifier"))?;
            node_str(name, code)
        }
        _ => None,
    }
}

/// Whether the field `x.f` is declared `*gob.Decoder` in a struct of this
/// file, `x` being a local, parameter or receiver of that struct type.
fn field_is_gob_decoder(sel: Node<'_>, at: Node<'_>, code: &[u8]) -> bool {
    let Some(base) = sel.child_by_field_name("operand").map(outer_parens_down) else {
        return false;
    };
    let Some(field) = sel
        .child_by_field_name("field")
        .and_then(|f| node_str(f, code))
    else {
        return false;
    };
    if base.fkind() != "identifier" {
        return false;
    }
    let base_ty = match node_str(base, code).and_then(|n| binding_of(n, at, code)) {
        Some(Binding::Declared(t) | Binding::Formal(Some(t))) => t,
        Some(Binding::Value(v)) => match value_type(v, code) {
            Some(t) => t,
            None => return false,
        },
        _ => return false,
    };
    let Some(ft) = struct_of(base_ty, at, code).and_then(|st| struct_field(st, field, code)) else {
        return false;
    };
    let ft = strip_pointer(ft);
    ft.fkind() == "qualified_type"
        && ft
            .child_by_field_name("name")
            .and_then(|n| node_str(n, code))
            == Some("Decoder")
        && ft
            .child_by_field_name("package")
            .and_then(|p| node_str(p, code))
            .and_then(|p| imported_codec(p, at, code))
            == Some(Codec::Gob)
}

/// The codec, target argument, payload position and payload expression of a
/// decode call: `<pkg>.Unmarshal(data, v)` (payload `data`), or
/// `<pkg>.NewDecoder(r).Decode(v)` / `dec.Decode(v)` on a decoder of a
/// modelled package (payload the decoder).
fn decode_call<'a>(
    call: Node<'a>,
    code: &[u8],
) -> Option<(Codec, Node<'a>, Option<usize>, Node<'a>)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let sel = call.child_by_field_name("function")?;
    if sel.fkind() != "selector_expression" {
        return None;
    }
    let method = node_str(sel.child_by_field_name("field")?, code)?;
    if !matches!(method, "Unmarshal" | "Decode") {
        return None;
    }
    let args = positional_args(call);
    let operand = outer_parens_down(sel.child_by_field_name("operand")?);
    match method {
        "Unmarshal" if args.len() == 2 => {
            let codec = package_codec(operand, call, code)?;
            Some((codec, args[1], Some(0), args[0]))
        }
        "Decode" if args.len() == 1 => {
            let codec = decoder_codec(operand, call, code)?;
            Some((codec, args[0], None, operand))
        }
        _ => None,
    }
}

/// The codec of a decoder value: a `<pkg>.NewDecoder(r)` call, or a name
/// bound to one or declared `*<pkg>.Decoder`.
fn decoder_codec(recv: Node<'_>, at: Node<'_>, code: &[u8]) -> Option<Codec> {
    match recv.fkind() {
        "call_expression" => new_decoder_codec(recv, code),
        "identifier" => match binding_of(node_str(recv, code)?, at, code)? {
            Binding::Value(v) => new_decoder_codec(outer_parens_down(v), code),
            Binding::Declared(t) | Binding::Formal(Some(t)) => {
                let t = strip_pointer(t);
                if t.fkind() != "qualified_type"
                    || t.child_by_field_name("name")
                        .and_then(|n| node_str(n, code))
                        != Some("Decoder")
                {
                    return None;
                }
                let pkg = t.child_by_field_name("package")?;
                imported_codec(node_str(pkg, code)?, at, code)
            }
            _ => None,
        },
        _ => None,
    }
}

fn new_decoder_codec(call: Node<'_>, code: &[u8]) -> Option<Codec> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let sel = call.child_by_field_name("function")?;
    if sel.fkind() != "selector_expression"
        || node_str(sel.child_by_field_name("field")?, code) != Some("NewDecoder")
    {
        return None;
    }
    package_codec(sel.child_by_field_name("operand")?, call, code)
}

/// The codec of a package qualifier expression (`json` in `json.Unmarshal`).
fn package_codec(qualifier: Node<'_>, at: Node<'_>, code: &[u8]) -> Option<Codec> {
    if qualifier.fkind() != "identifier" {
        return None;
    }
    imported_codec(node_str(qualifier, code)?, at, code)
}

/// The codec the file imports under the local name `name`, unless a local
/// binding of `name` hides the package at `at`.
fn imported_codec(name: &str, at: Node<'_>, code: &[u8]) -> Option<Codec> {
    let codec = imported_path(name, at, code, codec_of_path)?;
    binding_of(name, at, code).is_none().then_some(codec)
}

/// Whether `name` at `at` is the `reflect` package.
fn is_reflect_package(name: &str, at: Node<'_>, code: &[u8]) -> bool {
    imported_path(name, at, code, |p| {
        (p == "reflect").then_some(((), "reflect"))
    })
    .is_some()
        && binding_of(name, at, code).is_none()
}

/// Scan the file's imports for one bound to the local `name` whose path
/// `pick` maps to a value.
fn imported_path<T>(
    name: &str,
    at: Node<'_>,
    code: &[u8],
    pick: impl Fn(&str) -> Option<(T, &'static str)>,
) -> Option<T> {
    let mut root = at;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut top = root.walk();
    for decl in root.named_children(&mut top) {
        if decl.fkind() != "import_declaration" {
            continue;
        }
        let mut specs = Vec::new();
        let mut dw = decl.walk();
        for child in decl.named_children(&mut dw) {
            match child.fkind() {
                "import_spec" => specs.push(child),
                "import_spec_list" => {
                    let mut lw = child.walk();
                    specs.extend(
                        child
                            .named_children(&mut lw)
                            .filter(|s| s.fkind() == "import_spec"),
                    );
                }
                _ => {}
            }
        }
        for spec in specs {
            let Some(path) = spec
                .child_by_field_name("path")
                .and_then(|p| node_str(p, code))
            else {
                continue;
            };
            let Some((value, default_name)) = pick(path.trim_matches(|c| c == '"' || c == '`'))
            else {
                continue;
            };
            // `_` and `.` imports give no qualifier to match.
            let local = match spec.child_by_field_name("name") {
                Some(n) if n.fkind() == "package_identifier" => node_str(n, code),
                Some(_) => None,
                None => Some(default_name),
            };
            if local == Some(name) {
                return Some(value);
            }
        }
    }
    None
}

/// How the decode target argument `arg` is typed, when that is known.
fn classify_target(arg: Node<'_>, call: Node<'_>, code: &[u8]) -> Option<Target> {
    let arg = outer_parens_down(arg);
    match arg.fkind() {
        "unary_expression" => {
            if arg
                .child_by_field_name("operator")
                .and_then(|o| node_str(o, code))
                != Some("&")
            {
                return None;
            }
            let e = outer_parens_down(arg.child_by_field_name("operand")?);
            match e.fkind() {
                "identifier" => match binding_of(node_str(e, code)?, call, code)? {
                    Binding::Declared(t) => classify_type(t, call, code, 0),
                    Binding::Value(v) => {
                        value_type(v, code).and_then(|t| classify_type(t, call, code, 0))
                    }
                    Binding::Formal(_) => None,
                },
                "selector_expression" => {
                    field_type(e, call, code).and_then(|t| classify_type(t, call, code, 0))
                }
                _ => None,
            }
        }
        "call_expression" => reflect_interface_call(arg, call, code),
        "identifier" => match binding_of(node_str(arg, code)?, call, code)? {
            Binding::Value(v) => {
                let v = outer_parens_down(v);
                match v.fkind() {
                    "call_expression" => reflect_interface_call(v, call, code).or_else(|| {
                        new_call_type(v, code).and_then(|t| classify_type(t, call, code, 0))
                    }),
                    "unary_expression" => {
                        value_type(v, code).and_then(|t| classify_type(t, call, code, 0))
                    }
                    _ => None,
                }
            }
            Binding::Declared(t) if strip_pointer(t).id() != t.id() => {
                classify_type(t, call, code, 0)
            }
            _ => None,
        },
        _ => None,
    }
}

/// `reflect.New(t).Interface()`, or `v.Interface()` on `v := reflect.New(t)`,
/// with `t` looked up by key.
fn reflect_interface_call(call: Node<'_>, at: Node<'_>, code: &[u8]) -> Option<Target> {
    let sel = call.child_by_field_name("function")?;
    if sel.fkind() != "selector_expression"
        || node_str(sel.child_by_field_name("field")?, code) != Some("Interface")
        || !positional_args(call).is_empty()
    {
        return None;
    }
    let recv = outer_parens_down(sel.child_by_field_name("operand")?);
    let new_call = match recv.fkind() {
        "call_expression" => recv,
        "identifier" => match binding_of(node_str(recv, code)?, at, code)? {
            Binding::Value(v) => outer_parens_down(v),
            _ => return None,
        },
        _ => return None,
    };
    reflect_new_of_lookup(new_call, at, code).then_some(Target::TypeSelected)
}

/// `reflect.New(t)` where `t` is a map or slice element (`types[name]`) or a
/// name bound to one (`t, ok := types[name]`): the type is chosen by a key at
/// run time.  `reflect.New(reflect.TypeOf(x))`, a formal `t` or a lookup by a
/// constant key (`types["user"]`) is not: the program or its caller fixes the
/// type.
fn reflect_new_of_lookup(call: Node<'_>, at: Node<'_>, code: &[u8]) -> bool {
    if call.fkind() != "call_expression" {
        return false;
    }
    let Some(sel) = call.child_by_field_name("function") else {
        return false;
    };
    if sel.fkind() != "selector_expression"
        || sel
            .child_by_field_name("field")
            .and_then(|f| node_str(f, code))
            != Some("New")
    {
        return false;
    }
    let Some(pkg) = sel.child_by_field_name("operand") else {
        return false;
    };
    if pkg.fkind() != "identifier"
        || !node_str(pkg, code).is_some_and(|p| is_reflect_package(p, at, code))
    {
        return false;
    }
    let args = positional_args(call);
    let [t] = args.as_slice() else {
        return false;
    };
    let t = outer_parens_down(*t);
    let lookup = match t.fkind() {
        "index_expression" => t,
        "identifier" => match node_str(t, code).and_then(|n| binding_of(n, at, code)) {
            Some(Binding::Value(v)) if outer_parens_down(v).fkind() == "index_expression" => {
                outer_parens_down(v)
            }
            _ => return false,
        },
        _ => return false,
    };
    lookup
        .child_by_field_name("index")
        .is_some_and(|key| !is_constant_key(key, code))
}

/// A literal, or a name declared by a `const` visible at `key`.
fn is_constant_key(key: Node<'_>, code: &[u8]) -> bool {
    let key = outer_parens_down(key);
    match key.fkind() {
        "interpreted_string_literal"
        | "raw_string_literal"
        | "int_literal"
        | "float_literal"
        | "rune_literal"
        | "imaginary_literal"
        | "true"
        | "false" => true,
        "identifier" => node_str(key, code).is_some_and(|name| {
            binding_of(name, key, code).is_none() && const_declared(name, key, code)
        }),
        _ => false,
    }
}

/// Whether a `const` declaration in a scope enclosing `at` declares `name`.
fn const_declared(name: &str, at: Node<'_>, code: &[u8]) -> bool {
    scoped_declarations(at, "const_declaration", |decl| {
        let mut found = false;
        visit_kind(decl, "const_spec", &mut |spec| {
            let mut w = spec.walk();
            found |= spec
                .children_by_field_name("name", &mut w)
                .any(|n| node_str(n, code) == Some(name));
        });
        found.then_some(())
    })
    .is_some()
}

/// The first `kind` declaration visible at `at` for which `pick` returns a
/// value: statements before `at` in each enclosing block, innermost first,
/// then every top-level declaration of the file.
fn scoped_declarations<'a, T>(
    at: Node<'a>,
    kind: &str,
    mut pick: impl FnMut(Node<'a>) -> Option<T>,
) -> Option<T> {
    let mut child = at;
    while let Some(parent) = child.parent() {
        let top = parent.fkind() == "source_file";
        let mut w = parent.walk();
        for decl in parent.named_children(&mut w) {
            if !top && decl.start_byte() >= child.start_byte() {
                break;
            }
            if decl.fkind() == kind
                && let Some(v) = pick(decl)
            {
                return Some(v);
            }
        }
        child = parent;
    }
    None
}

/// The type `new(T)` allocates.
fn new_call_type<'a>(call: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let f = call.child_by_field_name("function")?;
    if f.fkind() != "identifier" || node_str(f, code) != Some("new") {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut w = args.walk();
    let t = args
        .named_children(&mut w)
        .find(|c| c.fkind() != "comment")?;
    Some(t)
}

/// The static type of a binding's initial value, for the value shapes whose
/// type is spelled out: a composite literal, `&T{..}`, `make(T, ..)`,
/// `new(T)`.
fn value_type<'a>(v: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let v = outer_parens_down(v);
    match v.fkind() {
        "composite_literal" => v.child_by_field_name("type"),
        "unary_expression" => {
            if v.child_by_field_name("operator")
                .and_then(|o| node_str(o, code))
                != Some("&")
            {
                return None;
            }
            let inner = outer_parens_down(v.child_by_field_name("operand")?);
            (inner.fkind() == "composite_literal")
                .then(|| inner.child_by_field_name("type"))
                .flatten()
        }
        "call_expression" => {
            let f = v.child_by_field_name("function")?;
            if f.fkind() != "identifier" {
                return None;
            }
            match node_str(f, code)? {
                "make" | "new" => {
                    let args = v.child_by_field_name("arguments")?;
                    let mut w = args.walk();
                    args.named_children(&mut w).find(|c| c.fkind() != "comment")
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The declared type of field `x.f` (or `x.a.f`), resolved through the
/// declared type of `x` to a struct declared in this file.
fn field_type<'a>(sel: Node<'a>, at: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let base = outer_parens_down(sel.child_by_field_name("operand")?);
    let field = node_str(sel.child_by_field_name("field")?, code)?;
    let base_ty = match base.fkind() {
        "identifier" => match binding_of(node_str(base, code)?, at, code)? {
            Binding::Declared(t) => t,
            Binding::Value(v) => value_type(v, code)?,
            Binding::Formal(_) => return None,
        },
        "selector_expression" => field_type(base, at, code)?,
        _ => return None,
    };
    let st = struct_of(base_ty, at, code)?;
    struct_field(st, field, code)
}

/// The `struct_type` a type names: inline, or a type declared in this file.
fn struct_of<'a>(t: Node<'a>, at: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let t = strip_pointer(t);
    match t.fkind() {
        "struct_type" => Some(t),
        "type_identifier" => {
            let decl = file_type_decl(node_str(t, code)?, at, code)?;
            (decl.fkind() == "struct_type").then_some(decl)
        }
        _ => None,
    }
}

fn struct_field<'a>(st: Node<'a>, field: &str, code: &[u8]) -> Option<Node<'a>> {
    let list = first_named_of_kind(st, "field_declaration_list")?;
    let mut w = list.walk();
    for fd in list.named_children(&mut w) {
        if fd.fkind() != "field_declaration" {
            continue;
        }
        let mut nw = fd.walk();
        if fd
            .children_by_field_name("name", &mut nw)
            .any(|n| node_str(n, code) == Some(field))
        {
            return fd.child_by_field_name("type");
        }
    }
    None
}

/// The type a `type <name> ...` declaration visible at `at` binds: one in an
/// enclosing block before `at`, or a top-level one.  A `type A = B` alias
/// yields `B`, which the caller resolves in turn.
pub(super) fn file_type_decl<'a>(name: &str, at: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    scoped_declarations(at, "type_declaration", |decl| {
        let mut w = decl.walk();
        for spec in decl.named_children(&mut w) {
            if !matches!(spec.fkind(), "type_spec" | "type_alias") {
                continue;
            }
            if spec.child_by_field_name("type_parameters").is_some() {
                continue;
            }
            if spec
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code))
                == Some(name)
            {
                return spec.child_by_field_name("type");
            }
        }
        None
    })
}

/// How a type node is typed for decoding.  `depth` bounds the walk through
/// named types and struct fields.
fn classify_type(t: Node<'_>, at: Node<'_>, code: &[u8], depth: u32) -> Option<Target> {
    if depth > 3 {
        return None;
    }
    let t = strip_pointer(t);
    match t.fkind() {
        "interface_type" => {
            let mut w = t.walk();
            let empty = !t.named_children(&mut w).any(|c| c.fkind() != "comment");
            Some(if empty {
                Target::Untyped
            } else {
                Target::Interface
            })
        }
        "type_identifier" => {
            let name = node_str(t, code)?;
            match file_type_decl(name, at, code) {
                Some(decl) => classify_type(decl, at, code, depth + 1),
                None if name == "any" => Some(Target::Untyped),
                None => None,
            }
        }
        "map_type" => classify_type(t.child_by_field_name("value")?, at, code, depth + 1),
        "slice_type" | "array_type" | "implicit_length_array_type" => {
            classify_type(t.child_by_field_name("element")?, at, code, depth + 1)
        }
        "struct_type" => {
            let list = first_named_of_kind(t, "field_declaration_list")?;
            let mut w = list.walk();
            list.named_children(&mut w)
                .filter(|fd| fd.fkind() == "field_declaration")
                .filter_map(|fd| fd.child_by_field_name("type"))
                .any(|ft| classify_type(ft, at, code, depth + 1).is_some())
                .then_some(Target::Interface)
        }
        _ => None,
    }
}

/// How a name visible at a use is bound.
#[derive(Clone, Copy)]
enum Binding<'a> {
    /// `var x T` / `var x T = v`: the declared type.
    Declared(Node<'a>),
    /// `x := v` / `var x = v`: the initial value.
    Value(Node<'a>),
    /// A parameter, receiver or named result, with its declared type.
    Formal(Option<Node<'a>>),
}

/// The innermost declaration of `name` visible at `at`, walking out through
/// blocks, statement initialisers and enclosing function literals to the
/// package scope.  `None` when the name is not declared in this file
/// (a package qualifier, a builtin) or is bound by a form this does not
/// model (a `range` or type-switch binder).
fn binding_of<'a>(name: &str, at: Node<'a>, code: &[u8]) -> Option<Binding<'a>> {
    let mut child = at;
    while let Some(parent) = child.parent() {
        match parent.fkind() {
            "function_declaration" | "method_declaration" | "func_literal" => {
                for field in ["receiver", "parameters", "result"] {
                    if let Some(list) = parent.child_by_field_name(field)
                        && list.id() != child.id()
                        && let Some(b) = formal_binding(list, name, code)
                    {
                        return Some(b);
                    }
                }
            }
            "source_file" => {
                let mut w = parent.walk();
                for decl in parent.named_children(&mut w) {
                    if decl.fkind() == "var_declaration"
                        && let Some(b) = declaration_binding(decl, name, code)
                    {
                        return Some(b);
                    }
                }
                return None;
            }
            _ => {
                let mut w = parent.walk();
                let mut found = None;
                for sib in parent.named_children(&mut w) {
                    if sib.start_byte() >= child.start_byte() {
                        break;
                    }
                    match sib.fkind() {
                        "range_clause" => {
                            if binds_name(sib, name, code) {
                                return None;
                            }
                        }
                        _ => {
                            if let Some(b) = declaration_binding(sib, name, code) {
                                found = Some(b);
                            }
                        }
                    }
                }
                if found.is_some() {
                    return found;
                }
                // A type switch puts its binder (`switch v := x.(type)`) on
                // the statement itself, not in a header node.
                if parent.fkind() == "type_switch_statement"
                    && parent
                        .child_by_field_name("alias")
                        .is_some_and(|a| identifiers(a).any(|i| node_str(i, code) == Some(name)))
                {
                    return None;
                }
            }
        }
        child = parent;
    }
    None
}

fn binds_name(n: Node<'_>, name: &str, code: &[u8]) -> bool {
    n.child_by_field_name("left")
        .or_else(|| n.child_by_field_name("alias"))
        .is_some_and(|l| identifiers(l).any(|i| node_str(i, code) == Some(name)))
}

fn formal_binding<'a>(list: Node<'a>, name: &str, code: &[u8]) -> Option<Binding<'a>> {
    let mut w = list.walk();
    for decl in list.named_children(&mut w) {
        if !matches!(
            decl.fkind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        ) {
            continue;
        }
        let mut nw = decl.walk();
        if decl
            .children_by_field_name("name", &mut nw)
            .any(|n| node_str(n, code) == Some(name))
        {
            return Some(Binding::Formal(decl.child_by_field_name("type")));
        }
    }
    None
}

/// The binding a statement gives `name`, for `var` and `:=` declarations.
fn declaration_binding<'a>(stmt: Node<'a>, name: &str, code: &[u8]) -> Option<Binding<'a>> {
    match stmt.fkind() {
        "var_declaration" => {
            let mut w = stmt.walk();
            let mut out = None;
            for child in stmt.named_children(&mut w) {
                match child.fkind() {
                    "var_spec" => {
                        if let Some(b) = var_spec_binding(child, name, code) {
                            out = Some(b);
                        }
                    }
                    "var_spec_list" => {
                        let mut lw = child.walk();
                        for spec in child.named_children(&mut lw) {
                            if spec.fkind() == "var_spec"
                                && let Some(b) = var_spec_binding(spec, name, code)
                            {
                                out = Some(b);
                            }
                        }
                    }
                    _ => {}
                }
            }
            out
        }
        "short_var_declaration" => {
            let left = stmt.child_by_field_name("left")?;
            let right = stmt.child_by_field_name("right")?;
            let names: Vec<Node<'a>> = identifiers(left).collect();
            let idx = names
                .iter()
                .position(|n| node_str(*n, code) == Some(name))?;
            Some(match value_at(right, idx, names.len()) {
                Some(v) => Binding::Value(v),
                // Bound by a form whose value is not spelled out here (a
                // multi-result call): a binding, but of unknown type.
                None => Binding::Formal(None),
            })
        }
        _ => None,
    }
}

fn var_spec_binding<'a>(spec: Node<'a>, name: &str, code: &[u8]) -> Option<Binding<'a>> {
    let mut w = spec.walk();
    let names: Vec<Node<'a>> = spec.children_by_field_name("name", &mut w).collect();
    let idx = names
        .iter()
        .position(|n| node_str(*n, code) == Some(name))?;
    if let Some(t) = spec.child_by_field_name("type") {
        return Some(Binding::Declared(t));
    }
    Some(
        match spec
            .child_by_field_name("value")
            .and_then(|v| value_at(v, idx, names.len()))
        {
            Some(v) => Binding::Value(v),
            None => Binding::Formal(None),
        },
    )
}

/// The value bound to binder `idx` of `count`: the matching element of the
/// value list, or for `v, ok := m[k]` (one value, two binders) the lookup
/// itself for the first binder.
fn value_at<'a>(values: Node<'a>, idx: usize, count: usize) -> Option<Node<'a>> {
    let vals: Vec<Node<'a>> = if values.fkind() == "expression_list" {
        let mut w = values.walk();
        values
            .named_children(&mut w)
            .filter(|c| c.fkind() != "comment")
            .collect()
    } else {
        vec![values]
    };
    if vals.len() == count {
        return vals.get(idx).copied();
    }
    if vals.len() == 1 && count == 2 && idx == 0 {
        let v = outer_parens_down(vals[0]);
        if matches!(v.fkind(), "index_expression" | "type_assertion_expression") {
            return Some(v);
        }
    }
    None
}

/// The name a `x := <value>` / `var x = <value>` binds to `value`.
fn bound_name_of_value<'c>(value: Node<'_>, code: &'c [u8]) -> Option<&'c str> {
    let list = value.parent()?;
    if list.fkind() != "expression_list" {
        return None;
    }
    let decl = list.parent()?;
    let mut w = list.walk();
    let idx = list
        .named_children(&mut w)
        .position(|c| c.id() == value.id())?;
    let names: Vec<Node<'_>> = match decl.fkind() {
        "short_var_declaration" => identifiers(decl.child_by_field_name("left")?).collect(),
        "var_spec" => {
            let mut nw = decl.walk();
            decl.children_by_field_name("name", &mut nw).collect()
        }
        _ => return None,
    };
    node_str(*names.get(idx)?, code)
}

fn enclosing_function(n: Node<'_>) -> Option<Node<'_>> {
    let mut cur = n.parent();
    while let Some(p) = cur {
        if matches!(
            p.fkind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

fn identifiers<'a>(n: Node<'a>) -> impl Iterator<Item = Node<'a>> {
    let mut w = n.walk();
    let items: Vec<Node<'a>> = if n.fkind() == "identifier" {
        vec![n]
    } else {
        n.named_children(&mut w)
            .filter(|c| c.fkind() == "identifier")
            .collect()
    };
    items.into_iter()
}

fn positional_args(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut w = args.walk();
    args.named_children(&mut w)
        .filter(|c| c.fkind() != "comment")
        .collect()
}

fn strip_pointer(mut t: Node<'_>) -> Node<'_> {
    while matches!(t.fkind(), "pointer_type" | "parenthesized_type") {
        let mut w = t.walk();
        match t.named_children(&mut w).find(|c| c.fkind() != "comment") {
            Some(inner) => t = inner,
            None => break,
        }
    }
    t
}

fn outer_parens_down(mut n: Node<'_>) -> Node<'_> {
    while n.fkind() == "parenthesized_expression" {
        let mut w = n.walk();
        match n.named_children(&mut w).find(|c| c.fkind() != "comment") {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

fn outer_parens(mut n: Node<'_>) -> Node<'_> {
    while let Some(p) = n.parent()
        && p.fkind() == "parenthesized_expression"
    {
        n = p;
    }
    n
}

fn first_named_of_kind<'a>(n: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut w = n.walk();
    n.named_children(&mut w).find(|c| c.fkind() == kind)
}

/// Visit every call expression under `n`, function literals included.
fn visit_calls<'a>(n: Node<'a>, f: &mut impl FnMut(Node<'a>)) {
    visit_kind(n, "call_expression", f);
}

fn visit_kind<'a>(n: Node<'a>, kind: &str, f: &mut impl FnMut(Node<'a>)) {
    let mut cursor = n.walk();
    let mut stack = vec![n];
    while let Some(cur) = stack.pop() {
        if cur.fkind() == kind {
            f(cur);
        }
        for child in cur.named_children(&mut cursor) {
            stack.push(child);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gob_dynamic(src: &str) -> Vec<bool> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let code = src.as_bytes();
        let mut out = Vec::new();
        let mut calls = Vec::new();
        visit_calls(tree.root_node(), &mut |c| calls.push(c));
        calls.sort_by_key(|c| c.start_byte());
        for c in calls {
            if c.child_by_field_name("function")
                .and_then(|f| f.child_by_field_name("field"))
                .and_then(|f| node_str(f, code))
                == Some("NewDecoder")
            {
                out.push(gob_decoder_has_dynamic_target(c, code));
            }
        }
        out
    }

    #[test]
    fn gob_into_interface_targets_is_dynamic() {
        let src = r#"package p
import (
	"encoding/gob"
	"io"
)
type Plugin interface{ Run() }
type Box struct {
	Name  string
	Value interface{}
}
func a(r io.Reader) {
	var v interface{}
	gob.NewDecoder(r).Decode(&v)
}
func b(r io.Reader) {
	dec := gob.NewDecoder(r)
	var p Plugin
	if err := dec.Decode(&p); err != nil {
		return
	}
}
func c(r io.Reader) {
	var box Box
	gob.NewDecoder(r).Decode(&box)
}
func d(r io.Reader) {
	b := &Box{}
	gob.NewDecoder(r).Decode(&b.Value)
}
"#;
        assert_eq!(gob_dynamic(src), vec![true, true, true, true]);
    }

    #[test]
    fn gob_into_concrete_targets_is_not_dynamic() {
        let src = r#"package p
import (
	"encoding/gob"
	"io"
)
type Session struct {
	UserID int
	Name   string
	Tags   []string
}
func a(r io.Reader) {
	var s Session
	gob.NewDecoder(r).Decode(&s)
}
func b(r io.Reader) {
	dec := gob.NewDecoder(r)
	var list []Session
	dec.Decode(&list)
}
func c(r io.Reader, out interface{}) {
	gob.NewDecoder(r).Decode(out)
}
func d(r io.Reader) *gob.Decoder {
	return gob.NewDecoder(r)
}
"#;
        assert_eq!(gob_dynamic(src), vec![false, false, false, false]);
    }

    #[test]
    fn gob_decoder_name_must_be_the_bound_one() {
        // The interface-typed decode reads a different `dec` than the one
        // bound to the first decoder.
        let src = r#"package p
import (
	"encoding/gob"
	"io"
)
type Session struct{ ID int }
func a(r, q io.Reader) {
	dec := gob.NewDecoder(r)
	var s Session
	dec.Decode(&s)
	func() {
		dec := gob.NewDecoder(q)
		var v interface{}
		dec.Decode(&v)
	}()
}
"#;
        assert_eq!(gob_dynamic(src), vec![false, true]);
    }

    #[test]
    fn gob_decoder_in_struct_field() {
        let src = r#"package p
import (
	"encoding/gob"
	"net"
)
type peer struct {
	dec *gob.Decoder
}
type Hello struct{ Name string }
func (p *peer) serve(c net.Conn) {
	p.dec = gob.NewDecoder(c)
	var msg interface{}
	p.dec.Decode(&msg)
}
func dial(c net.Conn) *peer {
	return &peer{dec: gob.NewDecoder(c)}
}
type session struct {
	in *gob.Decoder
}
func (s *session) run(c net.Conn) {
	s.in = gob.NewDecoder(c)
	var h Hello
	s.in.Decode(&h)
}
"#;
        assert_eq!(gob_dynamic(src), vec![true, true, false]);
    }
}
