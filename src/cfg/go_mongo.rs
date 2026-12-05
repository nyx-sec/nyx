//! Go driver filter arguments are BSON documents. A request string used as
//! an encoded scalar cannot introduce a key, whereas a decoded document can.
use super::{BodyCfg, helpers::node_str, imports::go_imports};
use crate::labels::{Cap, DataLabel};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
};
use tree_sitter::Node;

const DRIVER: &str = "go.mongodb.org/mongo-driver";
fn driver_package(path: &str, package: &str) -> bool {
    path.strip_prefix(DRIVER)
        .and_then(|s| s.strip_prefix("/v2/").or_else(|| s.strip_prefix('/')))
        == Some(package)
}
fn pkg<'a>(root: Node, code: &'a [u8]) -> Option<&'a str> {
    let mut c = root.walk();
    root.named_children(&mut c)
        .find(|n| n.kind() == "package_clause")
        .and_then(|n| n.named_child(0))
        .and_then(|n| node_str(n, code))
}
type Imports = HashMap<String, String>;
fn imports(root: Node, code: &[u8]) -> Imports {
    go_imports(root, code)
        .into_iter()
        .map(|i| (i.name, i.path))
        .collect()
}
fn parts<'a>(node: Node, code: &'a [u8]) -> Option<(&'a str, &'a str)> {
    let n = if node.kind() == "pointer_type" {
        node.named_child(0)?
    } else {
        node
    };
    let qualifier = n.child_by_field_name("package")?;
    Some((
        node_str(qualifier, code)?,
        node_str(n.child_by_field_name("name")?, code)?,
    ))
}
fn locals<'a>(root: Node<'_>, code: &'a [u8], imports: Imports) -> Vec<&'a str> {
    if !imports.values().any(|p| driver_package(p, "mongo")) {
        return vec![];
    }
    let model = Model::new(root, code, imports, None);
    model
        .bindings
        .iter()
        .filter_map(|(&(scope, name), bindings)| {
            let binding = bindings.first()?;
            (scope == root.id()
                && !binding.type_name
                && binding.ty.is_some_and(|t| model.ty(t) == Kind::Collection))
            .then_some(name)
        })
        .collect()
}

#[doc(hidden)]
#[derive(Debug, Default)]
pub struct MongoPackages(BTreeMap<PathBuf, BTreeMap<String, BTreeSet<String>>>);
impl MongoPackages {
    pub(crate) fn collect(root: &Path, files: &[PathBuf]) -> Option<Self> {
        let mut found = Self::default();
        for path in files
            .iter()
            .filter(|p| p.extension().is_some_and(|s| s == "go"))
        {
            // A platform or build-tag declaration only exists in some builds.
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            const BUILD_SUFFIXES: &str = "test linux darwin windows freebsd openbsd netbsd android aix illumos ios solaris dragonfly plan9 js wasip1 386 amd64 arm arm64 riscv64 s390x mips mips64 mipsle mips64le ppc64 ppc64le loong64 wasm";
            if stem.rsplit_once('_').is_some_and(|(_, suffix)| {
                BUILD_SUFFIXES.split_ascii_whitespace().any(|s| s == suffix)
            }) {
                continue;
            }
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            let Ok(src) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if !src.contains(DRIVER)
                || !src.contains("Collection")
                || src
                    .lines()
                    .take_while(|line| !line.trim_start().starts_with("package "))
                    .any(|l| {
                        l.trim_start().starts_with("//go:build")
                            || l.trim_start().starts_with("// +build")
                    })
            {
                continue;
            }
            let Some(tree) = crate::ast::go_declaration_tree(&bytes, path, root) else {
                continue;
            };
            let node = tree.root_node();
            let Some(pkg) = pkg(node, &bytes) else {
                continue;
            };
            let names = locals(node, &bytes, imports(node, &bytes));
            if !names.is_empty() {
                let Some(dir) = path.parent().and_then(|d| d.canonicalize().ok()) else {
                    continue;
                };
                found
                    .0
                    .entry(dir)
                    .or_default()
                    .entry(pkg.to_owned())
                    .or_default()
                    .extend(names.into_iter().map(str::to_owned));
            }
        }
        (!found.0.is_empty()).then_some(found)
    }
    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(&self.0)
    }
    pub(super) fn names(&self, path: &Path, package: &str) -> Option<&BTreeSet<String>> {
        self.0
            .get(&path.parent()?.canonicalize().ok()?)?
            .get(package)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Collection,
    Database,
    Client,
    Request,
    Url,
    Values,
    Scalar,
    Document,
    Unknown,
}
#[derive(Clone, Copy)]
struct Binding<'t> {
    start: usize,
    ty: Option<Node<'t>>,
    value: Option<Node<'t>>,
    inferred: Option<Node<'t>>,
    type_name: bool,
    conditional: bool,
}
struct Model<'a, 't> {
    code: &'a [u8],
    imports: Imports,
    globals: Option<&'a BTreeSet<String>>,
    scopes: HashMap<usize, usize>,
    parents: HashMap<usize, usize>,
    bindings: HashMap<(usize, &'a str), Vec<Binding<'t>>>,
    fields: HashMap<(usize, &'a str), Node<'t>>,
}
impl<'a, 't> Model<'a, 't> {
    fn new(
        root: Node<'t>,
        code: &'a [u8],
        imports: Imports,
        globals: Option<&'a BTreeSet<String>>,
    ) -> Self {
        let mut model = Self {
            code,
            imports,
            globals,
            scopes: HashMap::new(),
            parents: HashMap::new(),
            bindings: HashMap::new(),
            fields: HashMap::new(),
        };
        let mut pending = vec![(root, root.id())];
        let mut writes = vec![];
        while let Some((n, outer)) = pending.pop() {
            let scope = match n.kind() {
                "function_declaration"
                | "method_declaration"
                | "func_literal"
                | "block"
                | "if_statement"
                | "for_statement"
                | "expression_switch_statement"
                | "type_switch_statement"
                | "expression_case"
                | "type_case"
                | "communication_case" => {
                    model.parents.insert(n.id(), outer);
                    n.id()
                }
                _ => outer,
            };
            model.scopes.insert(n.id(), scope);
            match n.kind() {
                "parameter_declaration"
                | "variadic_parameter_declaration"
                | "var_spec"
                | "const_spec" => {
                    let mut c = n.walk();
                    let vals = n.child_by_field_name("value");
                    for (i, name) in n.children_by_field_name("name", &mut c).enumerate() {
                        if let Some(name) = node_str(name, code) {
                            model
                                .bindings
                                .entry((scope, name))
                                .or_default()
                                .push(Binding {
                                    start: if scope == root.id() || n.kind().contains("parameter") {
                                        0
                                    } else {
                                        n.end_byte()
                                    },
                                    ty: n.child_by_field_name("type"),
                                    value: vals.and_then(|v| v.named_child(i as u32)),
                                    inferred: vals.and_then(|v| v.named_child(i as u32)),
                                    type_name: false,
                                    conditional: false,
                                });
                        }
                    }
                }
                "short_var_declaration" | "assignment_statement" | "range_clause" => {
                    if let Some(left) = n.child_by_field_name("left") {
                        let declare = n.kind() == "short_var_declaration"
                            || (n.kind() == "range_clause"
                                && node_str(n, code).is_some_and(|s| s.contains(":=")));
                        let mut c = left.walk();
                        for (i, l) in left
                            .named_children(&mut c)
                            .enumerate()
                            .filter(|(_, l)| l.kind() == "identifier")
                        {
                            let Some(name) = node_str(l, code) else {
                                continue;
                            };
                            let val = n.child_by_field_name("right").and_then(|rhs| {
                                (rhs.kind() == "expression_list")
                                    .then(|| rhs.named_child(i as u32))
                                    .flatten()
                            });
                            let b = Binding {
                                start: n.end_byte(),
                                ty: None,
                                value: val,
                                inferred: val,
                                type_name: false,
                                conditional: false,
                            };
                            if declare {
                                model.bindings.entry((scope, name)).or_default().push(b);
                            } else {
                                writes.push((scope, name, b));
                            }
                        }
                    }
                }
                "type_spec" | "type_alias" => {
                    if let (Some(name), Some(t)) = (
                        n.child_by_field_name("name")
                            .and_then(|v| node_str(v, code)),
                        n.child_by_field_name("type"),
                    ) {
                        // A distinct defined type does not inherit the driver methods.
                        let ty =
                            (n.kind() == "type_alias" || t.kind() == "struct_type").then_some(t);
                        model
                            .bindings
                            .entry((scope, name))
                            .or_default()
                            .push(Binding {
                                start: if scope == root.id() {
                                    0
                                } else {
                                    n.start_byte()
                                },
                                ty,
                                value: None,
                                inferred: None,
                                type_name: true,
                                conditional: false,
                            });
                    }
                }
                "struct_type" => {
                    if let Some(list) = n.named_child(0) {
                        let mut c = list.walk();
                        for f in list.named_children(&mut c) {
                            let Some(ty) = f.child_by_field_name("type") else {
                                continue;
                            };
                            let mut cursor = f.walk();
                            for field in f
                                .children_by_field_name("name", &mut cursor)
                                .filter_map(|n| node_str(n, code))
                            {
                                model.fields.insert((n.id(), field), ty);
                            }
                        }
                    }
                }
                _ => {}
            }
            let mut c = n.walk();
            pending.extend(n.named_children(&mut c).map(|child| (child, scope)));
        }
        for vals in model.bindings.values_mut() {
            vals.sort_unstable_by_key(|v| v.start);
        }
        let assignments: Vec<_> = writes
            .into_iter()
            .filter_map(|(write_scope, name, mut b)| {
                let (scope, decl) = model.lookup(write_scope, name, b.start)?;
                b.ty = decl.ty;
                b.inferred = decl.inferred;
                // Outside a conditional write, both the previous and assigned
                // literal operator may reach the use. Retain the value in this case.
                b.conditional = scope != write_scope;
                Some((scope, name, b))
            })
            .collect();
        for (s, name, b) in assignments {
            model.bindings.entry((s, name)).or_default().push(b);
        }
        for vals in model.bindings.values_mut() {
            vals.sort_unstable_by_key(|v| v.start);
        }
        model
    }
    fn lookup(&self, mut scope: usize, name: &str, at: usize) -> Option<(usize, Binding<'t>)> {
        loop {
            if let Some(bs) = self.bindings.get(&(scope, name)) {
                let i = bs.partition_point(|b| b.start <= at);
                if i > 0 {
                    return Some((scope, bs[i - 1]));
                }
            }
            scope = *self.parents.get(&scope)?;
        }
    }
    fn binding(&self, n: Node<'t>) -> Option<Binding<'t>> {
        self.lookup(
            *self.scopes.get(&n.id())?,
            node_str(n, self.code)?,
            n.start_byte(),
        )
        .map(|(_, b)| b)
    }
    fn pkg_of(&self, n: Node<'t>) -> Option<&str> {
        if self.binding(n).is_some() {
            return None;
        }
        self.imports
            .get(node_str(n, self.code)?)
            .map(String::as_str)
    }
    fn resolved_type(&self, mut n: Node<'t>) -> Node<'t> {
        for _ in 0..16 {
            if n.kind() == "pointer_type"
                && let Some(t) = n.named_child(0)
            {
                n = t;
            } else if n.kind() == "type_identifier"
                && let Some(b) = self.binding(n)
                && b.type_name
                && let Some(t) = b.ty
            {
                n = t;
            } else {
                break;
            }
        }
        n
    }
    fn ty(&self, n: Node<'t>) -> Kind {
        let n = self.resolved_type(n);
        if let Some((_, name)) = parts(n, self.code)
            && let Some(p) = n
                .child_by_field_name("package")
                .and_then(|q| self.pkg_of(q))
        {
            if driver_package(p, "mongo") {
                return match name {
                    "Collection" => Kind::Collection,
                    "Database" => Kind::Database,
                    "Client" => Kind::Client,
                    "Pipeline" => Kind::Document,
                    _ => Kind::Unknown,
                };
            }
            if driver_package(p, "bson") || driver_package(p, "bson/primitive") {
                return match name {
                    "M" | "D" | "E" | "A" | "Raw" => Kind::Document,
                    "ObjectID" => Kind::Scalar,
                    _ => Kind::Unknown,
                };
            }
            return match (p, name) {
                ("net/http", "Request") => Kind::Request,
                ("net/url", "Values") | ("net/http", "Header") => Kind::Values,
                ("net/url", "URL") => Kind::Url,
                _ => Kind::Unknown,
            };
        }
        match node_str(n, self.code) {
            Some(
                "string" | "bool" | "int" | "int32" | "int64" | "uint" | "uint32" | "uint64"
                | "float32" | "float64",
            ) => Kind::Scalar,
            _ if n.kind() == "map_type" => Kind::Document,
            _ => Kind::Unknown,
        }
    }
    fn kind(&self, n: Node<'t>, depth: usize) -> Kind {
        if depth > 16 {
            return Kind::Unknown;
        }
        match n.kind() {
            "identifier" => {
                if let Some(b) = self.binding(n) {
                    b.ty.map(|n| self.ty(n))
                        .or_else(|| b.inferred.map(|v| self.kind(v, depth + 1)))
                        .unwrap_or(Kind::Unknown)
                } else if self
                    .globals
                    .is_some_and(|g| node_str(n, self.code).is_some_and(|s| g.contains(s)))
                {
                    Kind::Collection
                } else {
                    Kind::Unknown
                }
            }
            "interpreted_string_literal"
            | "raw_string_literal"
            | "int_literal"
            | "float_literal"
            | "true"
            | "false" => Kind::Scalar,
            "parenthesized_expression" | "literal_element" | "unary_expression" => n
                .named_child(0)
                .map(|v| self.kind(v, depth + 1))
                .unwrap_or(Kind::Unknown),
            "composite_literal" => n
                .child_by_field_name("type")
                .map(|v| self.ty(v))
                .unwrap_or(Kind::Unknown),
            "binary_expression"
                if n.named_child(0)
                    .is_some_and(|v| self.kind(v, depth + 1) == Kind::Scalar) =>
            {
                Kind::Scalar
            }
            "selector_expression" => {
                let Some(obj) = n.child_by_field_name("operand") else {
                    return Kind::Unknown;
                };
                let prop = n
                    .child_by_field_name("field")
                    .and_then(|n| node_str(n, self.code))
                    .unwrap_or("");
                if self.kind(obj, depth + 1) == Kind::Request {
                    return match prop {
                        "URL" => Kind::Url,
                        "Header" | "Form" | "PostForm" => Kind::Values,
                        _ => Kind::Unknown,
                    };
                }
                self.binding(obj)
                    .and_then(|b| {
                        b.ty.or_else(|| b.inferred.and_then(|v| v.child_by_field_name("type")))
                    })
                    .and_then(|t| self.fields.get(&(self.resolved_type(t).id(), prop)))
                    .map(|t| self.ty(*t))
                    .unwrap_or(Kind::Unknown)
            }
            "call_expression" => {
                let Some(f) = n.child_by_field_name("function") else {
                    return Kind::Unknown;
                };
                if f.kind() == "identifier"
                    && self.binding(f).is_none()
                    && node_str(f, self.code) == Some("string")
                {
                    return Kind::Scalar;
                }
                let Some(obj) = f.child_by_field_name("operand") else {
                    return Kind::Unknown;
                };
                let name = f
                    .child_by_field_name("field")
                    .and_then(|n| node_str(n, self.code))
                    .unwrap_or("");
                if let Some(p) = self.pkg_of(obj) {
                    if (driver_package(p, "bson") || driver_package(p, "bson/primitive"))
                        && matches!(name, "ObjectIDFromHex" | "NewObjectID")
                    {
                        return Kind::Scalar;
                    }
                    if driver_package(p, "mongo") && matches!(name, "Connect" | "NewClient") {
                        return Kind::Client;
                    }
                    if p == "strconv"
                        && matches!(
                            name,
                            "Atoi" | "ParseInt" | "ParseUint" | "ParseFloat" | "Itoa"
                        )
                    {
                        return Kind::Scalar;
                    }
                }
                match (self.kind(obj, depth + 1), name) {
                    (Kind::Client, "Database") => Kind::Database,
                    (Kind::Database, "Collection") => Kind::Collection,
                    (Kind::Request, "FormValue" | "PostFormValue") | (Kind::Values, "Get") => {
                        Kind::Scalar
                    }
                    (Kind::Url, "Query") => Kind::Values,
                    _ => Kind::Unknown,
                }
            }
            _ => Kind::Unknown,
        }
    }
    /// Select variables that can affect document syntax. Unknown values keep
    /// their ordinary SSA flow; only positively typed scalar data is excluded.
    fn structure(&self, n: Node<'t>) -> Option<Vec<String>> {
        let n = unwrap(n);
        if n.kind() != "composite_literal" {
            return None;
        }
        let t = n.child_by_field_name("type")?;
        let form = self.form(t)?;
        let mut names = vec![];
        self.document(n.child_by_field_name("body")?, form, &mut names, 0);
        names.sort_unstable();
        names.dedup();
        Some(names)
    }
    fn form(&self, t: Node<'t>) -> Option<&'a str> {
        if matches!(t.kind(), "slice_type" | "array_type") {
            let item = t.child_by_field_name("element")?;
            return match self.form(item) {
                Some("M") => Some("maps"),
                Some("D") => Some("documents"),
                Some("E") => Some("elements"),
                _ if self.ty(item) == Kind::Scalar => Some("scalars"),
                _ => None,
            };
        }
        if t.kind() == "map_type" {
            return (t
                .child_by_field_name("key")
                .and_then(|n| node_str(n, self.code))
                == Some("string"))
            .then_some("M");
        }
        let (_, name) = parts(t, self.code)?;
        let pkg = self.pkg_of(t.child_by_field_name("package")?)?;
        if (driver_package(pkg, "bson") || driver_package(pkg, "bson/primitive"))
            && matches!(name, "M" | "D" | "E" | "Regex" | "A")
        {
            Some(name)
        } else {
            None
        }
    }
    fn names(&self, n: Node<'t>, out: &mut Vec<String>) {
        let mut paths = vec![];
        super::helpers::collect_idents_with_paths(n, self.code, out, &mut paths);
        out.extend(paths);
    }
    fn value(&self, key: Option<&str>, val: Node<'t>, out: &mut Vec<String>, depth: usize) {
        let val = unwrap(val);
        if matches!(
            key,
            Some("$where" | "$regex" | "$function" | "$accumulator" | "$expr")
        ) {
            self.names(val, out);
            return;
        }
        if matches!(key, Some("$eq" | "$ne" | "$lt" | "$lte" | "$gt" | "$gte")) {
            return;
        }
        if val.kind() == "composite_literal"
            && let Some(kind) = val.child_by_field_name("type").and_then(|t| self.form(t))
            && let Some(body) = val.child_by_field_name("body")
        {
            self.document(body, kind, out, depth + 1)
        } else if self.kind(val, 0) != Kind::Scalar {
            self.names(val, out);
        }
    }
    fn literal_key(&self, n: Node<'t>, depth: usize) -> Option<Node<'t>> {
        if depth > 16 {
            return None;
        }
        let n = unwrap(n);
        match n.kind() {
            "raw_string_literal" | "interpreted_string_literal" => Some(n),
            "identifier" => self.literal_key(self.binding(n)?.value?, depth + 1),
            _ => None,
        }
    }
    fn pair(&self, key: Node<'t>, val: Node<'t>, out: &mut Vec<String>, depth: usize) {
        let key = unwrap(key);
        if key.kind() == "identifier" && self.binding(key).is_some_and(|b| b.conditional) {
            self.names(key, out);
            self.names(val, out);
            return;
        }
        let literal_node = self.literal_key(key, 0);
        let literal = literal_node
            .and_then(|n| node_str(n, self.code))
            .and_then(|s| s.get(1..s.len().checked_sub(1)?));
        if literal.is_none() {
            self.names(key, out)
        }
        // A Go escape can spell an operator. If its spelling has not been
        // decoded, retain the value as structural input.
        if literal_node.is_some_and(|n| n.kind() == "interpreted_string_literal")
            && literal.is_some_and(|s| s.contains('\\'))
        {
            self.names(val, out);
        } else {
            self.value(literal, val, out, depth)
        }
    }
    fn document(&self, n: Node<'t>, form: &str, out: &mut Vec<String>, depth: usize) {
        if depth > 24 {
            self.names(n, out);
            return;
        }
        let mut cursor = n.walk();
        let mut key = None;
        let mut val = None;
        for (idx, e) in n
            .named_children(&mut cursor)
            .filter(|e| e.kind() != "comment")
            .enumerate()
        {
            let e = unwrap(e);
            if form == "scalars" {
                continue;
            }
            if e.kind() == "literal_value" {
                let item = match form {
                    "maps" => Some("M"),
                    "documents" => Some("D"),
                    "elements" => Some("E"),
                    _ => None,
                };
                if let Some(item) = item {
                    self.document(e, item, out, depth + 1);
                    continue;
                }
            }
            if form == "D" && e.kind() == "literal_value" {
                self.document(e, "E", out, depth + 1);
                continue;
            }
            if form == "E" {
                if e.kind() == "keyed_element" {
                    match e
                        .named_child(0)
                        .map(unwrap)
                        .and_then(|k| node_str(k, self.code))
                    {
                        Some("Key") => key = e.named_child(1),
                        Some("Value") => val = e.named_child(1),
                        _ => self.names(e, out),
                    }
                } else if idx == 0 {
                    key = Some(e)
                } else {
                    val = Some(e)
                }
            } else if form == "Regex" {
                if e.kind() != "keyed_element"
                    || e.named_child(0)
                        .map(unwrap)
                        .and_then(|k| node_str(k, self.code))
                        == Some("Pattern")
                {
                    self.names(e, out)
                }
            } else if e.kind() == "keyed_element"
                && let (Some(k), Some(v)) = (e.named_child(0), e.named_child(1))
            {
                self.pair(k, v, out, depth + 1)
            } else {
                self.value(None, e, out, depth + 1)
            }
        }
        if let (Some(k), Some(v)) = (key, val) {
            self.pair(k, v, out, depth + 1);
        }
    }
}

fn unwrap(mut n: Node) -> Node {
    while matches!(
        n.kind(),
        "literal_element" | "parenthesized_expression" | "expression_list"
    ) && n.named_child_count() == 1
    {
        let Some(k) = n.named_child(0) else { break };
        n = k;
    }
    n
}

pub(super) fn annotate(
    bodies: &mut [BodyCfg],
    root: Node,
    code: &[u8],
    path: &Path,
    packages: Option<&MongoPackages>,
) {
    let im = imports(root, code);
    let globals = pkg(root, code).and_then(|name| packages?.names(path, name));
    if globals.is_none() && !im.values().any(|p| p.starts_with(DRIVER)) {
        return;
    }
    let model = Model::new(root, code, im, globals);
    for body in bodies {
        for info in body.graph.node_weights_mut() {
            let (a, b) = info.ast.span;
            if a >= b {
                continue;
            }
            let Some(n) = root.descendant_for_byte_range(a, b) else {
                continue;
            };
            let val = n
                .child_by_field_name("right")
                .or_else(|| n.child_by_field_name("value"))
                .map(unwrap);
            if info.taint.defines.is_some()
                && let Some(shape) = val.and_then(|v| model.structure(v))
            {
                info.bson_structure = Some(shape)
            }
            if info.call.callee.as_deref() == Some("__index_set__")
                && let Some(index) = n.child_by_field_name("left").map(unwrap)
                && index.kind() == "index_expression"
                && let Some(base) = index.child_by_field_name("operand")
                && model.kind(base, 0) == Kind::Document
                && let (Some(key), Some(value)) = (index.child_by_field_name("index"), val)
            {
                let mut names = vec![];
                model.pair(key, value, &mut names, 0);
                names.sort_unstable();
                names.dedup();
                info.bson_structure = Some(names);
            }
            if info
                .call
                .callee
                .as_deref()
                .is_some_and(|c| c.ends_with(".Unmarshal"))
                && let Some(call) = super::literals::find_call_node(n, "go")
                && let Some(f) = call.child_by_field_name("function")
                && f.child_by_field_name("field")
                    .and_then(|v| node_str(v, code))
                    == Some("Unmarshal")
                && let Some(pkg) = f
                    .child_by_field_name("operand")
                    .and_then(|obj| model.pkg_of(obj))
                && (pkg == "encoding/json" || driver_package(pkg, "bson"))
                && let Some(args) = call.child_by_field_name("arguments")
                && let Some(dest) = args.named_child(1)
                && dest.kind() == "unary_expression"
                && dest.child(0).is_some_and(|op| op.kind() == "&")
                && dest
                    .named_child(0)
                    .is_some_and(|d| model.kind(d, 0) == Kind::Document)
            {
                info.bson_unmarshal = true;
            }
            if !info
                .call
                .callee
                .as_ref()
                .is_some_and(|c| c.ends_with(".Find") || c.ends_with(".FindOne"))
            {
                continue;
            }
            let Some(call) = super::literals::find_call_node(n, "go") else {
                continue;
            };
            let Some(f) = call.child_by_field_name("function") else {
                continue;
            };
            if !f
                .child_by_field_name("field")
                .and_then(|n| node_str(n, code))
                .is_some_and(|s| matches!(s, "Find" | "FindOne"))
            {
                continue;
            }
            let Some(obj) = f.child_by_field_name("operand") else {
                continue;
            };
            if model.kind(obj, 0) != Kind::Collection {
                continue;
            }
            let Some(args) = call.child_by_field_name("arguments") else {
                continue;
            };
            let mut cursor = args.walk();
            let Some(filter) = args
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "comment")
                .nth(1)
            else {
                continue;
            };
            if model.kind(filter, 0) == Kind::Scalar {
                continue;
            }
            let shape = model.structure(filter);
            if shape.as_ref().is_some_and(Vec::is_empty) {
                continue;
            }
            info.taint.labels.push(DataLabel::Sink(Cap::NOSQL_QUERY));
            info.call.sink_payload_args = Some(vec![1]);
            if let Some(names) = shape {
                info.call.sink_reaching_uses = Some(names);
            }
        }
    }
}
