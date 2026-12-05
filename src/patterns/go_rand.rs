//! Go `math/rand` output used as a secret.
//!
//! `math/rand` and `math/rand/v2` are not cryptographic generators.  The
//! output of their sources reveals the generator state, so a stream can be
//! predicted from values an attacker sees, and `rand.New(rand.NewSource(s))`
//! is as guessable as `s`.  Since Go 1.20 the top-level functions are seeded
//! at random and `math/rand/v2` runs them on ChaCha8, but both packages are
//! documented as unsuitable for security-sensitive work, so the rule still
//! reports them, at low severity like the weak random rules of the other
//! languages.
//!
//! Most uses are jitter, sampling, shuffles, load balancing and test data, so
//! a finding needs evidence that the value protects something.  The value is
//! followed from the call through what carries it: conversions, formatting
//! and encoding calls, arithmetic, characters picked from a constant
//! alphabet, slices and builders written with it, ranges over it, channels,
//! and the in-file functions it is passed to or returned from.  It is
//! reported when it reaches
//!
//! * a variable, struct field, map key, JSON key, function or result name
//!   whose last word names a secret (`sessionToken`, `api_key`, `nonce`,
//!   `resetCode`, `session.ID`, `cookie.Value`); `tokenCount`, `cacheKey`
//!   and `sessionTimeoutJitter` name something else,
//! * the value of a `Set-Cookie`, CSP or secret-named header, gin's
//!   `SetCookie(name, value, ..)` or a `SetToken(v)` style setter,
//! * a SQL bind value whose column names a secret,
//! * a key, nonce, salt or entropy argument of a supported cryptographic API,
//!   a JWT `SignedString` key or an
//!   AEAD nonce.
//!
//! Comparisons, delays, lengths, elements picked from a list of values and
//! anything not modelled end the path without a finding.
//!
//! The package comes from the imports: `rand` imported from `crypto/rand` is
//! never a source, an alias of `math/rand` is, and a local that shadows the
//! package name is not.  A `*rand.Rand` is a source when the file binds it to
//! `rand.New(rand.NewSource(..))` (`rand.NewPCG` in v2) in a local, a package
//! variable, or every write of a struct field.  Seeding that source from
//! `crypto/rand` does not change the verdict: the generator still exposes
//! its state through its output.  `rand.New` of any other source is left
//! alone, since a custom `Source` can read `crypto/rand` and a ChaCha8
//! source is as strong as its seed.

use std::collections::{HashMap, HashSet};

use crate::evidence::Confidence;
use crate::patterns::crypto_purpose::{PURPOSE_SEGMENTS, segments};
use crate::patterns::go_secrets::{NON_HOLDER_PREFIXES, names_credential};
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use tree_sitter::Node;

pub(crate) const RULE_ID: &str = "go.crypto.insecure_random";

/// The query names every call of a generator method; [`GoRandIndex`] keeps
/// those on `math/rand` whose value is followed to a secret.
pub(super) const PATTERN: Pattern = Pattern {
    id: RULE_ID,
    description: "math/rand value used as a token, key, nonce, salt, session id or other secret",
    query: r#"(call_expression
                 function: (selector_expression
                   field: (field_identifier) @f
                     (#match? @f "^(Int|Intn|IntN|Int31|Int31n|Int32|Int32N|Int63|Int63n|Int64|Int64N|Uint|UintN|Uint32|Uint32N|Uint64|Uint64N|Float32|Float64|NormFloat64|ExpFloat64|Perm|Shuffle|Read|N)$")))
               @vuln"#,
    severity: Severity::Low,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::Medium,
};

/// Work allowed per source call, in visited nodes.
const BUDGET: u32 = 4_000;
/// Variables, functions and channels followed in a row.
const MAX_HOPS: u8 = 8;
/// Parents climbed from one expression.
const MAX_CLIMB: usize = 48;
/// Bindings followed back when resolving a generator.
const MAX_RESOLVE: u8 = 4;

/// The `math/rand` calls of one file whose value reaches a secret.  Built
/// once per file, on the first match of [`PATTERN`].
#[derive(Default)]
pub(crate) struct GoRandIndex {
    reported: HashSet<(usize, usize)>,
}

impl GoRandIndex {
    pub(crate) fn build(root: Node<'_>, code: &[u8]) -> Self {
        let mut index = GoRandIndex::default();
        let imports: Vec<(String, String)> = crate::cfg::go_imports(root, code)
            .into_iter()
            .map(|i| (i.name, i.path))
            .collect();
        let rand_names: Vec<String> = imports
            .iter()
            .filter(|(_, path)| matches!(path.as_str(), "math/rand" | "math/rand/v2"))
            .map(|(name, _)| name.clone())
            .collect();
        if rand_names.is_empty() {
            return index;
        }
        let facts = Facts::collect(root, code, imports, rand_names);
        for &call in &facts.candidates {
            let Some(start) = facts.source_start(call) else {
                continue;
            };
            let mut walk = Walk {
                facts: &facts,
                work: Vec::new(),
                seen: HashSet::new(),
                entered: HashMap::new(),
                shuffle: matches!(start, Start::Shuffle(_)),
                budget: BUDGET,
                found: false,
            };
            walk.start(call, start);
            while let Some((node, hop, result)) = walk.work.pop() {
                if walk.found || walk.budget == 0 {
                    break;
                }
                walk.climb(node, hop, result);
            }
            if walk.found {
                index.reported.insert((call.start_byte(), call.end_byte()));
            }
        }
        index
    }

    /// Whether the call `call` matched by [`PATTERN`] is reported.
    pub(crate) fn reports(&self, call: Node<'_>) -> bool {
        self.reported
            .contains(&(call.start_byte(), call.end_byte()))
    }
}

/// Where the randomness of a source call comes out.
enum Start<'t> {
    /// The call's result.
    Result,
    /// `Read(buf)` fills its argument.
    Buffer(Node<'t>),
    /// `Shuffle(n, swap)` reorders what `swap` writes.
    Shuffle(Node<'t>),
}

/// Per-file facts, gathered in one walk.
struct Facts<'t, 'c> {
    code: &'c [u8],
    rand_names: Vec<String>,
    candidates: Vec<Node<'t>>,
    idents: HashMap<&'c str, Vec<Node<'t>>>,
    functions: HashMap<&'c str, Vec<Node<'t>>>,
    methods: HashMap<&'c str, Vec<Node<'t>>>,
    function_calls: HashMap<&'c str, Vec<Node<'t>>>,
    method_calls: HashMap<&'c str, Vec<Node<'t>>>,
    /// Values written to a struct field by name, in keyed literals and
    /// assignments.
    field_writes: HashMap<&'c str, Vec<Node<'t>>>,
    /// Local declarations by name, in source order.
    decls: HashMap<&'c str, Vec<Decl<'t>>>,
    /// Values of the file's package-level `var` and `const` names.
    package_values: HashMap<&'c str, Node<'t>>,
    /// `(name, path)` of each import.
    imports: Vec<(String, String)>,
}

/// A local declaration of a name: the declared identifier, the declaring
/// node (the statement, range clause or parameter list, as
/// [`crate::labels::go_name_bound_locally`] finds it) and the node it is
/// visible in.
#[derive(Clone, Copy)]
struct Decl<'t> {
    ident: Node<'t>,
    binding: Node<'t>,
    scope: Node<'t>,
}

impl<'t, 'c> Facts<'t, 'c> {
    fn collect(
        root: Node<'t>,
        code: &'c [u8],
        imports: Vec<(String, String)>,
        rand_names: Vec<String>,
    ) -> Self {
        let mut facts = Facts {
            code,
            rand_names,
            candidates: Vec::new(),
            idents: HashMap::new(),
            functions: HashMap::new(),
            methods: HashMap::new(),
            function_calls: HashMap::new(),
            method_calls: HashMap::new(),
            field_writes: HashMap::new(),
            decls: HashMap::new(),
            package_values: HashMap::new(),
            imports,
        };
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            facts.record(node);
            if cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return facts;
                }
            }
        }
    }

    fn record(&mut self, node: Node<'t>) {
        match node.kind() {
            "identifier" => {
                if let Some(name) = self.text(node) {
                    self.idents.entry(name).or_default().push(node);
                    if let Some((binding, scope)) = declaration_of(node) {
                        if scope.kind() == "source_file" {
                            if let Some(value) = declared_value(binding, node, self.code) {
                                self.package_values.entry(name).or_insert(value);
                            }
                        } else {
                            self.decls.entry(name).or_default().push(Decl {
                                ident: node,
                                binding,
                                scope,
                            });
                        }
                    }
                }
            }
            "function_declaration" | "method_declaration" => {
                if let Some(name) = node.child_by_field_name("name").and_then(|n| self.text(n)) {
                    let map = if node.kind() == "function_declaration" {
                        &mut self.functions
                    } else {
                        &mut self.methods
                    };
                    map.entry(name).or_default().push(node);
                }
            }
            "call_expression" => {
                let Some(function) = node.child_by_field_name("function") else {
                    return;
                };
                match function.kind() {
                    "identifier" => {
                        if let Some(name) = self.text(function) {
                            self.function_calls.entry(name).or_default().push(node);
                        }
                    }
                    "selector_expression" => {
                        let Some(field) = function
                            .child_by_field_name("field")
                            .and_then(|f| self.text(f))
                        else {
                            return;
                        };
                        self.method_calls.entry(field).or_default().push(node);
                        if is_generator_method(field) {
                            self.candidates.push(node);
                        }
                    }
                    _ => {}
                }
            }
            "keyed_element" => {
                let key = node
                    .child_by_field_name("key")
                    .map(|k| k.named_child(0).unwrap_or(k));
                let value = node
                    .child_by_field_name("value")
                    .map(|v| v.named_child(0).unwrap_or(v));
                if let (Some(key), Some(value)) = (key, value)
                    && matches!(key.kind(), "identifier" | "field_identifier")
                    && let Some(name) = self.text(key)
                {
                    self.field_writes.entry(name).or_default().push(value);
                }
            }
            "assignment_statement" => {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return;
                };
                let left = list_items(left);
                let right = list_items(right);
                if left.len() != right.len() {
                    return;
                }
                for (target, value) in left.into_iter().zip(right) {
                    if target.kind() == "selector_expression"
                        && let Some(field) = target
                            .child_by_field_name("field")
                            .and_then(|f| self.text(f))
                    {
                        self.field_writes.entry(field).or_default().push(value);
                    }
                }
            }
            _ => {}
        }
    }

    fn text(&self, node: Node<'_>) -> Option<&'c str> {
        node.utf8_text(self.code).ok()
    }

    /// Whether `ident` names the `math/rand` package where it stands.
    fn is_rand_package(&self, ident: Node<'_>) -> bool {
        ident.kind() == "identifier"
            && self.text(ident).is_some_and(|name| {
                self.rand_names.iter().any(|n| n == name) && self.binding(ident).is_none()
            })
    }

    /// `rand.F(..)` with `rand` the `math/rand` package and `F` one of `names`.
    fn is_rand_call(&self, call: Node<'_>, names: &[&str]) -> bool {
        call.kind() == "call_expression"
            && call
                .child_by_field_name("function")
                .filter(|f| f.kind() == "selector_expression")
                .is_some_and(|f| {
                    f.child_by_field_name("operand")
                        .is_some_and(|o| self.is_rand_package(o))
                        && f.child_by_field_name("field")
                            .and_then(|n| self.text(n))
                            .is_some_and(|n| names.contains(&n))
                })
    }

    /// How the candidate `call` produces `math/rand` output, if it does.
    fn source_start(&self, call: Node<'t>) -> Option<Start<'t>> {
        let function = call.child_by_field_name("function")?;
        let operand = function.child_by_field_name("operand")?;
        let method = self.text(function.child_by_field_name("field")?)?;
        if !self.is_rand_package(operand) && !self.is_weak_generator(operand, 0) {
            return None;
        }
        let args = call_args(call);
        match method {
            "Read" => args.first().map(|a| Start::Buffer(*a)),
            "Shuffle" => args.get(1).map(|a| Start::Shuffle(*a)),
            _ => Some(Start::Result),
        }
    }

    /// Whether `expr` holds a `*rand.Rand` built on a `math/rand` source.
    fn is_weak_generator(&self, expr: Node<'t>, depth: u8) -> bool {
        if depth > MAX_RESOLVE {
            return false;
        }
        match expr.kind() {
            "parenthesized_expression" => expr
                .named_child(0)
                .is_some_and(|e| self.is_weak_generator(e, depth + 1)),
            "call_expression" => {
                self.is_rand_call(expr, &["New"])
                    && call_args(expr)
                        .first()
                        .is_some_and(|s| self.is_weak_source(*s, depth + 1))
            }
            "identifier" => {
                // Every later `rng = ..` of the same variable must store one
                // too.
                self.bound_value(expr)
                    .is_some_and(|v| self.is_weak_generator(v, depth + 1))
                    && self
                        .reassigned_values(expr)
                        .is_some_and(|vs| vs.iter().all(|v| self.is_weak_generator(*v, depth + 1)))
            }
            "selector_expression" => {
                let Some(field) = expr.child_by_field_name("field").and_then(|f| self.text(f))
                else {
                    return false;
                };
                // Every write of the field must store such a generator.
                self.field_writes.get(field).is_some_and(|writes| {
                    !writes.is_empty()
                        && writes.iter().all(|w| self.is_weak_generator(*w, depth + 1))
                })
            }
            _ => false,
        }
    }

    fn is_weak_source(&self, expr: Node<'t>, depth: u8) -> bool {
        if depth > MAX_RESOLVE {
            return false;
        }
        match expr.kind() {
            "call_expression" => self.is_rand_call(expr, &["NewSource", "NewPCG"]),
            "identifier" => self
                .bound_value(expr)
                .is_some_and(|v| self.is_weak_source(v, depth + 1)),
            _ => false,
        }
    }

    /// The values plain `=` assignments store to the variable `ident` reads,
    /// `None` when one of them cannot be paired with its target.
    fn reassigned_values(&self, ident: Node<'t>) -> Option<Vec<Node<'t>>> {
        let name = self.text(ident)?;
        let binding = self.binding(ident);
        let (from, to) = match binding.and_then(|b| enclosing_declaration(b)) {
            Some(func) => (func.start_byte(), func.end_byte()),
            None => (0, usize::MAX),
        };
        let occurrences = self.idents.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let first = occurrences.partition_point(|o| o.start_byte() < from);
        let mut out = Vec::new();
        for &occ in &occurrences[first..] {
            if occ.start_byte() >= to {
                break;
            }
            let Some(list) = occ.parent().filter(|p| p.kind() == "expression_list") else {
                continue;
            };
            let Some(stmt) = list.parent().filter(|s| {
                s.kind() == "assignment_statement" && s.child_by_field_name("left") == Some(list)
            }) else {
                continue;
            };
            if self.binding(occ).map(|b| b.id()) != binding.map(|b| b.id()) {
                continue;
            }
            let targets = list_items(list);
            let values = list_items(stmt.child_by_field_name("right")?);
            if targets.len() != values.len() {
                return None;
            }
            let index = targets.iter().position(|t| *t == occ)?;
            out.push(values[index]);
        }
        Some(out)
    }

    /// The value the variable `ident` is bound to by its declaration: a
    /// local `:=` / `var` / `=`, or a package-level `var` or `const` of the
    /// file.
    fn bound_value(&self, ident: Node<'t>) -> Option<Node<'t>> {
        let name = self.text(ident)?;
        match self.binding(ident) {
            Some(decl) => declared_value(decl, ident, self.code),
            None => self.package_values.get(name).copied(),
        }
    }

    /// The local declaration the identifier `ident` refers to, `None` for a
    /// package-level name or an import.  The innermost declaration of the
    /// name whose scope holds `ident` and that comes before it, in the
    /// function around `ident`; this gives what
    /// [`crate::labels::go_name_bound_locally`] finds by walking every
    /// enclosing statement list, without that per-identifier cost.
    fn binding(&self, ident: Node<'t>) -> Option<Node<'t>> {
        let name = self.text(ident)?;
        let decls = self.decls.get(name)?;
        let end = decls.partition_point(|d| d.ident.start_byte() < ident.start_byte());
        if let Some(own) = decls.get(end).filter(|d| d.ident == ident) {
            return Some(own.binding);
        }
        let func_start = enclosing_declaration(ident).map_or(0, |f| f.start_byte());
        decls[..end]
            .iter()
            .rev()
            .take_while(|d| d.ident.start_byte() >= func_start)
            .find(|d| {
                contains(d.scope, ident)
                    && (d.binding.kind() == "parameter_list"
                        || d.binding.end_byte() <= ident.start_byte())
            })
            .map(|d| d.binding)
    }

    /// The import path the identifier `ident` names as a package qualifier.
    fn import_path(&self, ident: Node<'t>) -> Option<&str> {
        if !matches!(ident.kind(), "identifier" | "package_identifier") {
            return None;
        }
        let name = self.text(ident)?;
        let (_, path) = self.imports.iter().find(|(n, _)| n == name)?;
        self.binding(ident).is_none().then_some(path.as_str())
    }

    /// Type of a local receiver whose declaration or construction is visible.
    fn local_receiver_type(&self, receiver: Node<'t>) -> Option<&'c str> {
        let mut ty = receiver;
        for _ in 0..8 {
            ty = match ty.kind() {
                "type_identifier" => return self.text(ty),
                "identifier" => {
                    let Some(binding) = self.binding(ty) else {
                        ty = *self.package_values.get(self.text(ty)?)?;
                        continue;
                    };
                    if binding.kind() == "parameter_list" {
                        let param = parameter_names(binding)
                            .into_iter()
                            .find(|n| self.text(*n) == self.text(ty))?;
                        param.parent()?.child_by_field_name("type")?
                    } else if let Some(explicit) = binding.child_by_field_name("type") {
                        explicit
                    } else {
                        self.bound_value(ty)?
                    }
                }
                "call_expression" => {
                    let callee = ty.child_by_field_name("function")?;
                    if callee.kind() != "identifier" || self.binding(callee).is_some() {
                        return None;
                    }
                    let name = self.text(callee)?;
                    if name == "new" && !self.functions.contains_key(name) {
                        let arg = ty.child_by_field_name("arguments")?.named_child(0)?;
                        return matches!(arg.kind(), "identifier" | "type_identifier")
                            .then(|| self.text(arg))
                            .flatten();
                    }
                    let [declaration] = self.functions.get(name)?.as_slice() else {
                        return None;
                    };
                    declaration.child_by_field_name("result")?
                }
                "composite_literal" => ty.child_by_field_name("type")?,
                "pointer_type" | "parenthesized_expression" => ty.named_child(0)?,
                "unary_expression" => ty.child_by_field_name("operand")?,
                _ => return None,
            };
        }
        None
    }

    fn can_call_method(&self, method: Node<'t>, call: Node<'t>) -> bool {
        let Some(formals) = method.child_by_field_name("receiver") else {
            return true;
        };
        let Some(receiver) = call
            .child_by_field_name("function")
            .and_then(|f| f.child_by_field_name("operand"))
        else {
            return false;
        };
        let Some(actual) = self.local_receiver_type(receiver) else {
            return false;
        };
        let expected = formals
            .named_child(0)
            .and_then(|p| p.child_by_field_name("type"))
            .and_then(|t| self.local_receiver_type(t));
        expected == Some(actual)
    }

    /// Whether `expr` is a constant alphabet: a string literal, or a
    /// variable or constant bound to one or to `[]byte` / `[]rune` of one.
    /// Indexing it with a random number picks a random character.
    fn is_alphabet(&self, expr: Node<'t>) -> bool {
        let value = match expr.kind() {
            "identifier" => match self.bound_value(expr) {
                Some(v) => v,
                None => return false,
            },
            _ => expr,
        };
        match value.kind() {
            "interpreted_string_literal" | "raw_string_literal" => true,
            "call_expression" | "type_conversion_expression" => {
                let args = call_args(value);
                let operand = value
                    .child_by_field_name("operand")
                    .or(args.first().copied());
                operand.is_some_and(|o| {
                    matches!(
                        o.kind(),
                        "interpreted_string_literal" | "raw_string_literal"
                    )
                })
            }
            _ => false,
        }
    }
}

/// The value of the constant `name` in a `const` declaration.
fn const_value<'t>(decl: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let mut specs = Vec::new();
    let mut cursor = decl.walk();
    for child in decl.named_children(&mut cursor) {
        match child.kind() {
            "const_spec" => specs.push(child),
            "const_spec_list" => {
                let mut lc = child.walk();
                specs.extend(
                    child
                        .named_children(&mut lc)
                        .filter(|s| s.kind() == "const_spec"),
                );
            }
            _ => {}
        }
    }
    specs.into_iter().find_map(|spec| {
        let mut nc = spec.walk();
        let index = spec
            .children_by_field_name("name", &mut nc)
            .position(|n| n.utf8_text(code).ok() == Some(name))?;
        spec.child_by_field_name("value")
            .and_then(|v| list_items(v).get(index).copied())
    })
}

/// Generator methods of `math/rand`, `math/rand/v2` and `*rand.Rand`.
fn is_generator_method(name: &str) -> bool {
    matches!(
        name,
        "Int"
            | "Intn"
            | "IntN"
            | "Int31"
            | "Int31n"
            | "Int32"
            | "Int32N"
            | "Int63"
            | "Int63n"
            | "Int64"
            | "Int64N"
            | "Uint"
            | "UintN"
            | "Uint32"
            | "Uint32N"
            | "Uint64"
            | "Uint64N"
            | "Float32"
            | "Float64"
            | "NormFloat64"
            | "ExpFloat64"
            | "Perm"
            | "Shuffle"
            | "Read"
            | "N"
    )
}

/// The value is followed from one source call.
struct Walk<'f, 't, 'c> {
    facts: &'f Facts<'t, 'c>,
    /// Expressions holding the value, with the hop count and, for a call of
    /// an in-file function, the result index that holds it.
    work: Vec<(Node<'t>, u8, Option<usize>)>,
    /// Bindings, functions and channels already followed.
    seen: HashSet<(usize, String, usize)>,
    /// Return only to call sites whose actual argument carried the value.
    entered: HashMap<usize, Vec<Node<'t>>>,
    /// Reordering a collection changes its order, not each element's bytes.
    shuffle: bool,
    budget: u32,
    found: bool,
}

/// How the path goes on after a call the value is an argument of.
enum Next {
    /// The call's result carries the value.
    Result,
    /// The path ends here.
    End,
}

impl<'t, 'c> Walk<'_, 't, 'c> {
    fn charge(&mut self, n: u32) -> bool {
        self.budget = self.budget.saturating_sub(n);
        self.budget > 0
    }

    fn text(&self, node: Node<'_>) -> &'c str {
        self.facts.text(node).unwrap_or("")
    }

    fn evidence(&mut self) {
        self.found = true;
    }

    fn start(&mut self, call: Node<'t>, start: Start<'t>) {
        match start {
            Start::Result => self.work.push((call, 0, None)),
            Start::Buffer(arg) => self.follow_written(arg, call.end_byte(), 0),
            Start::Shuffle(swap) => {
                // `rand.Shuffle(n, func(i, j int) { s[i], s[j] = s[j], s[i] })`
                // puts the randomness in the order of `s`.
                if swap.kind() != "func_literal" {
                    return;
                }
                let mut stack = vec![swap];
                let mut targets = Vec::new();
                while let Some(node) = stack.pop() {
                    if !self.charge(1) {
                        return;
                    }
                    if node.kind() == "assignment_statement"
                        && let Some(left) = node.child_by_field_name("left")
                    {
                        for t in list_items(left) {
                            if t.kind() == "index_expression"
                                && let Some(base) = t.child_by_field_name("operand")
                            {
                                targets.push(base);
                            }
                        }
                    }
                    let mut c = node.walk();
                    stack.extend(node.named_children(&mut c));
                }
                for base in targets {
                    self.follow_written(base, call.end_byte(), 0);
                }
            }
        }
    }

    /// The location `target` was written with the value (a buffer filled by
    /// `Read`, an element store, a builder): its name is evidence, and a
    /// variable is followed from `after` on.
    fn follow_written(&mut self, target: Node<'t>, after: usize, hop: u8) {
        let mut target = target;
        while matches!(
            target.kind(),
            "slice_expression" | "parenthesized_expression" | "unary_expression"
        ) {
            match target
                .child_by_field_name("operand")
                .or_else(|| target.named_child(0))
            {
                Some(t) => target = t,
                None => return,
            }
        }
        match target.kind() {
            "identifier" => self.follow_var(target, after, hop),
            "selector_expression" if self.selector_names_secret(target) => self.evidence(),
            _ => {}
        }
    }

    /// Follow the reads of the variable `ident` refers to that come after
    /// byte `after`.  A package-level variable is read anywhere in the file.
    fn follow_var(&mut self, ident: Node<'t>, after: usize, hop: u8) {
        let name = self.text(ident).to_owned();
        if name == "_" {
            return;
        }
        if names_secret(&name) {
            self.evidence();
            return;
        }
        if hop > MAX_HOPS {
            return;
        }
        let binding = self.facts.binding(ident);
        if !self
            .seen
            .insert((binding.map_or(0, |b| b.id()), name.clone(), after))
        {
            return;
        }
        let scope = binding.and_then(enclosing_declaration);
        if binding.is_some() && scope.is_none() {
            return;
        }
        let Some(occurrences) = self.facts.idents.get(name.as_str()) else {
            return;
        };
        // Occurrences are in source order: only those of the declaring
        // function after `after` are looked at; a package-level variable is
        // read anywhere.
        let (from, to) = match scope {
            Some(func) => (after.max(func.start_byte()), func.end_byte()),
            None => (0, usize::MAX),
        };
        let first = occurrences.partition_point(|o| o.start_byte() < from);
        let block = std::iter::successors(Some(ident), |n| n.parent())
            .find(|n| n.kind() == "statement_list");
        for &occ in &occurrences[first..] {
            if occ.start_byte() >= to {
                break;
            }
            if self.found || !self.charge(8) {
                return;
            }
            if occ.id() == ident.id() {
                continue;
            }
            let same = self.facts.binding(occ).map(|b| b.id()) == binding.map(|b| b.id());
            if same {
                if block.is_some_and(|block| self.overwritten_in_block(occ, block)) {
                    break;
                }
                self.work.push((occ, hop, None));
            }
        }
    }

    /// The order of iteration can feed a new value through an accumulator
    /// or a positional store. Sending each element separately consumes only
    /// the pre-existing value.
    fn follow_ordered_writes(&mut self, element: Node<'t>, clause: Node<'t>, hop: u8) {
        let Some(body) = clause.parent().and_then(|n| n.child_by_field_name("body")) else {
            return;
        };
        let Some(uses) = self.facts.idents.get(self.text(element)) else {
            return;
        };
        let first = uses.partition_point(|n| n.start_byte() < body.start_byte());
        for &usage in &uses[first..] {
            if usage.start_byte() >= body.end_byte() || !self.charge(2) {
                break;
            }
            if self.facts.binding(usage) != self.facts.binding(element) {
                continue;
            }
            for parent in std::iter::successors(usage.parent(), |n| n.parent()).take(MAX_CLIMB) {
                if !self.charge(1) {
                    return;
                }
                match parent.kind() {
                    "call_expression" => {
                        if parent.child_by_field_name("function").is_some_and(|f| {
                            matches!(self.text(f), "append" | "copy")
                                || f.child_by_field_name("field").is_some_and(|n| {
                                    matches!(
                                        self.text(n),
                                        "Write" | "WriteByte" | "WriteRune" | "WriteString"
                                    )
                                })
                        }) {
                            self.work.push((usage, hop + 1, None));
                            break;
                        }
                    }
                    "assignment_statement" => {
                        if parent.child_by_field_name("left").is_some_and(|left| {
                            list_items(left)
                                .into_iter()
                                .any(|n| n.kind() == "index_expression")
                        }) || parent
                            .child_by_field_name("operator")
                            .is_some_and(|op| op.kind() == "+=")
                        {
                            self.work.push((usage, hop + 1, None));
                        }
                        break;
                    }
                    "statement_list" | "short_var_declaration" | "return_statement" => break,
                    _ => {}
                }
            }
        }
    }

    /// An unconditional replacement by a distinct variable or a literal
    /// stops this definition. A branch, compound update or self-read may
    /// preserve it. A tainted replacement reaches the target independently.
    fn overwritten_in_block(&self, ident: Node<'t>, block: Node<'t>) -> bool {
        let Some(left) = ident.parent() else {
            return false;
        };
        let Some(stmt) = left.parent() else {
            return false;
        };
        if stmt.kind() != "assignment_statement"
            || stmt.parent() != Some(block)
            || stmt.child_by_field_name("left") != Some(left)
            || stmt
                .child_by_field_name("operator")
                .is_none_or(|op| op.kind() != "=")
        {
            return false;
        }
        let targets = list_items(left);
        let Some(rhs) = stmt.child_by_field_name("right") else {
            return false;
        };
        let values = list_items(rhs);
        if values.len() != targets.len() {
            return false;
        }
        targets.iter().position(|&t| t == ident).is_some_and(|i| {
            let value = values[i];
            (value.kind() == "identifier" && self.text(value) != self.text(ident))
                || matches!(
                    value.kind(),
                    "int_literal"
                        | "float_literal"
                        | "interpreted_string_literal"
                        | "raw_string_literal"
                        | "true"
                        | "false"
                        | "nil"
                )
        })
    }

    /// Walk up from `start`, which holds the value, until a use ends the
    /// path.  `result` is the result index the value has when `start` is a
    /// call of an in-file function returning several values.
    fn climb(&mut self, start: Node<'t>, hop: u8, result: Option<usize>) {
        let mut cur = start;
        for _ in 0..MAX_CLIMB {
            if self.found || !self.charge(1) {
                return;
            }
            let Some(parent) = cur.parent() else {
                return;
            };
            match parent.kind() {
                "parenthesized_expression"
                | "type_conversion_expression"
                | "type_assertion_expression"
                | "variadic_argument"
                | "unary_expression" => {}
                "selector_expression" => {
                    // A field of the value, or a method called on it
                    // (`sb.String()`, `buf.Bytes()`): the result carries it.
                    if let Some(call) = parent.parent().filter(|g| {
                        g.kind() == "call_expression"
                            && g.child_by_field_name("function") == Some(parent)
                    }) {
                        cur = call;
                        continue;
                    }
                }
                "index_expression" => {
                    let operand = parent.child_by_field_name("operand");
                    if operand != Some(cur) {
                        // A random index: only a character picked from a
                        // constant alphabet carries randomness of its own.
                        // An element picked from a list of values is a
                        // selection (a backend, a quote, a session).
                        if !operand.is_some_and(|o| self.facts.is_alphabet(o)) {
                            return;
                        }
                    }
                }
                "slice_expression" => {
                    if parent.child_by_field_name("operand") != Some(cur) {
                        // A random bound only picks a length.
                        return;
                    }
                }
                "binary_expression" => {
                    let op = parent
                        .child_by_field_name("operator")
                        .map(|o| o.kind())
                        .unwrap_or("");
                    if matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||") {
                        // A comparison: a sampling or branch decision.
                        return;
                    }
                }
                "argument_list" => {
                    let Some(call) = parent.parent() else {
                        return;
                    };
                    match self.on_argument(call, cur, hop) {
                        Next::Result => {
                            cur = call;
                            continue;
                        }
                        Next::End => return,
                    }
                }
                "literal_element" => {
                    let Some(holder) = parent.parent() else {
                        return;
                    };
                    if holder.kind() == "keyed_element" {
                        self.on_keyed_value(holder, parent);
                        return;
                    }
                }
                "keyed_element" => {
                    self.on_keyed_value(parent, cur);
                    return;
                }
                // Elements of a slice or array literal: the literal carries
                // the value.
                "literal_value" | "composite_literal" => {}
                "expression_list" => {
                    self.on_list(parent, cur, hop, result);
                    return;
                }
                "short_var_declaration"
                | "assignment_statement"
                | "var_spec"
                | "return_statement" => {
                    // A single expression outside a list.
                    self.on_list(cur, cur, hop, result);
                    return;
                }
                "send_statement" => {
                    if parent.child_by_field_name("value") == Some(cur)
                        && let Some(ch) = parent.child_by_field_name("channel")
                        && ch.kind() == "identifier"
                    {
                        self.follow_var(ch, 0, hop + 1);
                    }
                    return;
                }
                "range_clause" => {
                    if parent.child_by_field_name("right") == Some(cur)
                        && let Some(left) = parent.child_by_field_name("left")
                    {
                        // The element variable of `for i, v := range perm`;
                        // the index of a slice is not random.
                        let vars = list_items(left);
                        if let [_, element] = vars.as_slice() {
                            if self.shuffle {
                                self.follow_ordered_writes(*element, parent, hop);
                            } else {
                                self.follow_var(*element, element.end_byte(), hop + 1);
                            }
                        }
                    }
                    return;
                }
                _ => return,
            }
            cur = parent;
        }
    }

    /// The value is the item `cur` of the expression list `list`: the right
    /// side of an assignment, a `var` value or a return.
    fn on_list(&mut self, list: Node<'t>, cur: Node<'t>, hop: u8, result: Option<usize>) {
        let (holder, items) = if list.kind() == "expression_list" {
            match list.parent() {
                Some(h) => (h, list_items(list)),
                None => return,
            }
        } else {
            (list.parent().unwrap_or(list), vec![cur])
        };
        let Some(index) = items.iter().position(|i| *i == cur) else {
            return;
        };
        match holder.kind() {
            "short_var_declaration" | "assignment_statement" => {
                let (Some(left), Some(right)) = (
                    holder.child_by_field_name("left"),
                    holder.child_by_field_name("right"),
                ) else {
                    return;
                };
                if contains(left, cur) {
                    // Written to, not read.
                    return;
                }
                let targets = list_items(left);
                let values = list_items(right);
                let target = if targets.len() == values.len() {
                    targets.get(index)
                } else if values.len() == 1 {
                    result.and_then(|r| targets.get(r))
                } else {
                    None
                };
                if let Some(t) = target {
                    self.on_target(*t, holder, hop);
                }
            }
            "var_spec" => {
                let mut c = holder.walk();
                let names: Vec<Node<'t>> = holder.children_by_field_name("name", &mut c).collect();
                let target = if names.len() == items.len() {
                    names.get(index)
                } else {
                    result.and_then(|r| names.get(r))
                };
                if let Some(t) = target {
                    self.on_target(*t, holder, hop);
                }
            }
            "return_statement" => self.on_return(holder, index, hop),
            _ => {}
        }
    }

    /// The value is stored to `target` by the statement `stmt`.
    fn on_target(&mut self, target: Node<'t>, stmt: Node<'t>, hop: u8) {
        match target.kind() {
            "identifier" => self.follow_var(target, stmt.end_byte(), hop + 1),
            "selector_expression" => {
                if self.selector_names_secret(target) {
                    self.evidence();
                }
            }
            "index_expression" => {
                // `m["token"] = v`, `buf[i] = v`: the key names the value,
                // and the container carries it.
                if let Some(index) = target.child_by_field_name("index")
                    && let Some(key) = string_content(index, self.facts.code)
                    && names_secret(key)
                {
                    self.evidence();
                    return;
                }
                if let Some(base) = target.child_by_field_name("operand") {
                    self.follow_written(base, stmt.end_byte(), hop + 1);
                }
            }
            _ => {}
        }
    }

    /// `x.f` names a secret: the field alone (`u.ResetToken`) or with the
    /// name of what holds it (`session.ID`, `cookie.Value`).
    fn selector_names_secret(&self, sel: Node<'_>) -> bool {
        let field = sel
            .child_by_field_name("field")
            .map(|f| self.text(f))
            .unwrap_or("");
        if names_secret(field) {
            return true;
        }
        let owner = sel
            .child_by_field_name("operand")
            .map(|o| match o.kind() {
                "selector_expression" => o
                    .child_by_field_name("field")
                    .map(|f| self.text(f))
                    .unwrap_or(""),
                "identifier" => self.text(o),
                _ => "",
            })
            .unwrap_or("");
        !owner.is_empty() && names_secret(&format!("{owner}_{field}"))
    }

    /// The value is stored under the key of the keyed literal element
    /// `entry`: a struct field (`Token: v`, `http.Cookie{Value: v}`) or a map
    /// key (`"csrf_token": v`).
    fn on_keyed_value(&mut self, entry: Node<'t>, value: Node<'t>) {
        let Some(key) = entry
            .child_by_field_name("key")
            .map(|k| k.named_child(0).unwrap_or(k))
        else {
            return;
        };
        if contains(key, value) {
            return;
        }
        let code = self.facts.code;
        let key_text = match key.kind() {
            "identifier" | "field_identifier" => key.utf8_text(code).ok(),
            _ => string_content(key, code),
        };
        let Some(key_text) = key_text else {
            return;
        };
        if names_secret(key_text) {
            self.evidence();
            return;
        }
        // A struct field read with the type's name: `Session{ID: v}`,
        // `http.Cookie{Value: v}`.
        let type_name = entry
            .parent()
            .and_then(|lv| lv.parent())
            .filter(|c| c.kind() == "composite_literal")
            .and_then(|c| c.child_by_field_name("type"))
            .map(|t| {
                let text = self.text(t);
                text.rsplit('.').next().unwrap_or(text).to_owned()
            });
        if type_name.as_deref() == Some("Cookie") && key_text == "Value" {
            // An ordinary preference cookie needs no unpredictability. A
            // literal name can establish a session, CSRF or signing purpose.
            let Some(body) = entry.parent() else { return };
            let standard_cookie = body
                .parent()
                .and_then(|lit| lit.child_by_field_name("type"))
                .and_then(|ty| ty.child_by_field_name("package"))
                .is_some_and(|pkg| self.facts.import_path(pkg) == Some("net/http"));
            if !standard_cookie {
                return;
            }
            let mut cursor = body.walk();
            let sensitive_cookie = body.named_children(&mut cursor).take(32).any(|field| {
                let name = field
                    .child_by_field_name("key")
                    .and_then(|k| k.named_child(0));
                let value = field
                    .child_by_field_name("value")
                    .and_then(|v| v.named_child(0));
                name.is_some_and(|n| self.text(n) == "Name")
                    && value
                        .and_then(|v| string_content(v, code))
                        .is_some_and(|n| names_secret(n) || super::go_cookie::is_session_name(n))
            });
            if sensitive_cookie {
                self.evidence();
            }
            return;
        }
        if let Some(ty) = type_name
            && matches!(key.kind(), "identifier" | "field_identifier")
            && names_secret(&format!("{ty}_{key_text}"))
        {
            self.evidence();
        }
    }

    /// The value is returned as result `index` by `ret`.  A function named
    /// for a secret, or a named result that is one, is evidence; otherwise
    /// its calls in the file carry the value.
    fn on_return(&mut self, ret: Node<'t>, index: usize, hop: u8) {
        let Some(func) = enclosing_function(ret) else {
            return;
        };
        if func.kind() == "func_literal" || hop >= MAX_HOPS {
            return;
        }
        let Some(name) = func
            .child_by_field_name("name")
            .map(|n| self.text(n).to_owned())
        else {
            return;
        };
        if names_secret(&name) {
            self.evidence();
            return;
        }
        if let Some(results) = func.child_by_field_name("result")
            && results.kind() == "parameter_list"
            && parameter_names(results)
                .get(index)
                .is_some_and(|n| names_secret(self.text(*n)))
        {
            self.evidence();
            return;
        }
        if let Some(entries) = self.entered.get(&func.id()) {
            for &call in entries {
                self.work.push((call, hop + 1, Some(index)));
            }
            return;
        }
        if !self.seen.insert((func.id(), String::new(), index)) {
            return;
        }
        let calls = if func.kind() == "method_declaration" {
            self.facts.method_calls.get(name.as_str())
        } else {
            self.facts.function_calls.get(name.as_str())
        };
        let Some(calls) = calls else {
            return;
        };
        for &call in calls {
            if !self.charge(2) {
                return;
            }
            // `rand.Int63()` inside a wrapper named `Int63` is the package,
            // not the wrapper.
            let on_package = call
                .child_by_field_name("function")
                .and_then(|f| f.child_by_field_name("operand"))
                .is_some_and(|o| o.kind() == "identifier" && self.facts.import_path(o).is_some());
            if !on_package && self.facts.can_call_method(func, call) {
                self.work.push((call, hop + 1, Some(index)));
            }
        }
    }

    /// The value is the argument `arg` of `call`.
    fn on_argument(&mut self, call: Node<'t>, arg: Node<'t>, hop: u8) -> Next {
        let args = call_args(call);
        let Some(pos) = args.iter().position(|a| *a == arg) else {
            return Next::End;
        };
        let Some(function) = call.child_by_field_name("function") else {
            return Next::End;
        };
        match function.kind() {
            "identifier" => {
                let name = self.text(function).to_owned();
                match name.as_str() {
                    "len" | "cap" | "make" | "new" | "delete" | "close" | "panic" | "print"
                    | "println" => return Next::End,
                    "copy" => {
                        if pos == 1
                            && let Some(dst) = args.first()
                        {
                            self.follow_written(*dst, call.end_byte(), hop + 1);
                        }
                        return Next::End;
                    }
                    _ => {}
                }
                if setter_names_secret(&name, args.len(), pos) {
                    self.evidence();
                    return Next::End;
                }
                if self.facts.binding(function).is_none() {
                    if matches!(
                        name.as_str(),
                        "string"
                            | "byte"
                            | "rune"
                            | "int"
                            | "uint"
                            | "uintptr"
                            | "int8"
                            | "int16"
                            | "int32"
                            | "int64"
                            | "uint8"
                            | "uint16"
                            | "uint32"
                            | "uint64"
                            | "float32"
                            | "float64"
                            | "complex64"
                            | "complex128"
                            | "append"
                            | "complex"
                            | "real"
                            | "imag"
                    ) {
                        return Next::Result;
                    }
                    self.enter_functions(self.facts.functions.get(name.as_str()), call, pos, hop);
                }
                Next::End
            }
            "selector_expression" => {
                let operand = function.child_by_field_name("operand");
                let method = function
                    .child_by_field_name("field")
                    .map(|f| self.text(f).to_owned())
                    .unwrap_or_default();
                if let Some(o) = operand
                    && o.kind() == "identifier"
                    && let Some(path) = self.facts.import_path(o)
                {
                    if crypto_material_argument(path, &method, pos) {
                        self.evidence();
                        return Next::End;
                    }
                    // The return is a lookup result, error, or external object.
                    // The spelling of its argument does not supply its bytes.
                    if matches!(
                        (path, method.as_str()),
                        ("os", "Getenv" | "LookupEnv")
                            | ("fmt", "Errorf")
                            | (
                                "crypto/tls",
                                "Listen" | "Dial" | "DialWithDialer" | "LoadX509KeyPair"
                            )
                    ) {
                        return Next::End;
                    }
                    return Next::Result;
                }
                self.on_method_argument(call, operand, &method, &args, pos, hop)
            }
            _ => Next::Result,
        }
    }

    fn on_method_argument(
        &mut self,
        call: Node<'t>,
        receiver: Option<Node<'t>>,
        method: &str,
        args: &[Node<'t>],
        pos: usize,
        hop: u8,
    ) -> Next {
        let code = self.facts.code;
        // gin and fiber `SetCookie(name, value, ..)`, a JWT signing key, an
        // AEAD nonce.
        if (method == "SetCookie" && pos == 1 && args.len() > 2)
            || (method == "SignedString" && pos == 0 && args.len() == 1)
            || (matches!(method, "Seal" | "Open") && pos == 1 && args.len() == 4)
            || setter_names_secret(method, args.len(), pos)
        {
            self.evidence();
            return Next::End;
        }
        // `w.Header().Set("Set-Cookie", v)`, `ctx.Set("csrf_token", v)`.
        if matches!(method, "Set" | "Add" | "Put" | "Store" | "SetString")
            && pos >= 1
            && let Some(key) = string_content(args[pos - 1], code)
        {
            if is_secret_header(key) || names_secret(key) {
                self.evidence();
            }
            return Next::End;
        }
        if is_sql_method(method) {
            if let Some(sql) = crate::labels::go_sql_text_argument(call)
                && let Some(sql_pos) = args.iter().position(|a| contains(*a, sql))
                && pos > sql_pos
                && let Some(text) = string_content(sql, code)
                && bind_column(text, pos - sql_pos - 1).is_some_and(|c| names_secret(&c))
            {
                self.evidence();
            }
            return Next::End;
        }
        if matches!(method, "Write" | "WriteString" | "WriteByte" | "WriteRune") {
            // A builder or buffer the function declares itself collects the
            // value; a writer it was handed (a response) is not followed.
            if let Some(r) = receiver
                && r.kind() == "identifier"
                && let Some(decl) = self.facts.binding(r)
                && matches!(decl.kind(), "short_var_declaration" | "var_declaration")
            {
                self.follow_var(r, call.end_byte(), hop + 1);
            }
            return Next::End;
        }
        if let Some(decls) = self.facts.methods.get(method) {
            self.enter_functions(Some(decls), call, pos, hop);
            return Next::End;
        }
        // An encoder reached through a package (`base64.StdEncoding`), or a
        // method named for encoding or formatting, returns the value
        // transformed.  What another method returns for it (a cache or
        // store lookup) is not the value.
        let from_package = receiver.is_some_and(|mut r| {
            while r.kind() == "selector_expression" {
                match r.child_by_field_name("operand") {
                    Some(o) => r = o,
                    None => return false,
                }
            }
            self.facts.import_path(r).is_some()
        });
        if from_package
            || ["Encode", "Format", "Append"]
                .iter()
                .any(|p| method.starts_with(p))
        {
            return Next::Result;
        }
        Next::End
    }

    /// The value is argument `pos` of a call that may reach one of the
    /// file's functions `decls`: follow the parameter in each.
    fn enter_functions(
        &mut self,
        decls: Option<&Vec<Node<'t>>>,
        call: Node<'t>,
        pos: usize,
        hop: u8,
    ) {
        let Some(decls) = decls else {
            return;
        };
        if hop >= MAX_HOPS {
            return;
        }
        for &func in decls {
            if !self.charge(1) {
                return;
            }
            if !self.facts.can_call_method(func, call) {
                continue;
            }
            let Some(params) = func.child_by_field_name("parameters") else {
                continue;
            };
            let Some(param) = parameter_names(params)
                .get(pos)
                .copied()
                .filter(|p| p.kind() == "identifier")
            else {
                continue;
            };
            let entries = self.entered.entry(func.id()).or_default();
            if !entries.contains(&call) {
                entries.push(call);
            }
            self.follow_var(param, param.end_byte(), hop + 1);
            if self.found {
                return;
            }
        }
    }
}

/// The declaring node and the scope of `ident` when it is the name a
/// declaration introduces: `x := ..` (visible in its statement list, or in
/// the `if`, `switch` or `for` it initializes), a range or `select` receive
/// binder, a `var` or `const` name, or a parameter, receiver or named
/// result.  The scope of a package-level name is the source file.
fn declaration_of(ident: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let parent = ident.parent()?;
    let named = |holder: Node<'_>| {
        let mut c = holder.walk();
        holder
            .children_by_field_name("name", &mut c)
            .any(|n| n == ident)
    };
    match parent.kind() {
        "expression_list" => {
            let holder = parent.parent()?;
            if holder.child_by_field_name("left") != Some(parent) {
                return None;
            }
            let defines = || {
                let mut c = holder.walk();
                holder.children(&mut c).any(|t| t.kind() == ":=")
            };
            match holder.kind() {
                "short_var_declaration" => {
                    let outer = holder.parent()?;
                    let scope = if outer.kind() == "for_clause" {
                        outer.parent()?
                    } else {
                        outer
                    };
                    Some((holder, scope))
                }
                "range_clause" | "receive_statement" if defines() => {
                    Some((holder, holder.parent()?))
                }
                _ => None,
            }
        }
        "var_spec" | "const_spec" if named(parent) => {
            let mut decl = parent.parent()?;
            if matches!(decl.kind(), "var_spec_list" | "const_spec_list") {
                decl = decl.parent()?;
            }
            Some((decl, decl.parent()?))
        }
        "parameter_declaration" | "variadic_parameter_declaration" if named(parent) => {
            let list = parent.parent()?;
            Some((list, list.parent()?))
        }
        _ => None,
    }
}

/// The value the declaring node `decl` gives the name of `ident`: `x := e`,
/// `var x = e`, `const x = e`.  `None` for a parameter, a range binder or
/// one result of a call with several.
fn declared_value<'t>(decl: Node<'t>, ident: Node<'_>, code: &[u8]) -> Option<Node<'t>> {
    let name = ident.utf8_text(code).ok()?;
    match decl.kind() {
        "const_declaration" => const_value(decl, name, code),
        _ => match crate::labels::go_bound_expression(decl, name, code)? {
            (value, None) => Some(value),
            _ => None,
        },
    }
}

/// Only arguments supplying the key, nonce, salt, or random reader establish
/// a security use. Other arguments can be addresses, lengths, or public data.
fn crypto_material_argument(path: &str, method: &str, position: usize) -> bool {
    matches!(
        (path, method, position),
        ("crypto/aes" | "crypto/des" | "crypto/rc4", "NewCipher", 0)
            | ("crypto/des", "NewTripleDESCipher", 0)
            | ("crypto/ed25519", "NewKeyFromSeed", 0)
            | ("crypto/hmac", "New", 1)
            | (
                "crypto/cipher",
                "NewCTR"
                    | "NewOFB"
                    | "NewCBCEncrypter"
                    | "NewCBCDecrypter"
                    | "NewCFBEncrypter"
                    | "NewCFBDecrypter",
                1
            )
            | ("crypto/ecdsa" | "crypto/dsa", "GenerateKey", 1)
            | ("crypto/ed25519" | "crypto/rsa", "GenerateKey", 0)
            | ("golang.org/x/crypto/chacha20poly1305", "New" | "NewX", 0)
            | (
                "golang.org/x/crypto/chacha20",
                "NewUnauthenticatedCipher",
                0 | 1
            )
            | (
                "golang.org/x/crypto/scrypt"
                    | "golang.org/x/crypto/argon2"
                    | "golang.org/x/crypto/pbkdf2",
                "Key" | "IDKey",
                0 | 1
            )
            | ("golang.org/x/crypto/bcrypt", "GenerateFromPassword", 0)
    )
}

fn is_sql_method(name: &str) -> bool {
    matches!(
        name,
        "Exec"
            | "ExecContext"
            | "Query"
            | "QueryContext"
            | "QueryRow"
            | "QueryRowContext"
            | "MustExec"
            | "MustExecContext"
            | "Queryx"
            | "QueryRowx"
            | "Get"
            | "GetContext"
            | "Select"
            | "SelectContext"
    )
}

/// `Set-Cookie`, a content security policy (its nonce), or a header named
/// for a secret (`X-CSRF-Token`).
fn is_secret_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "set-cookie" || lower.starts_with("content-security-policy")
}

/// `SetToken(v)`, `setPassword(v)`: a one-argument setter whose name, past
/// `Set`, names a secret.
fn setter_names_secret(name: &str, args: usize, pos: usize) -> bool {
    args == 1
        && pos == 0
        && name
            .strip_prefix("Set")
            .or_else(|| name.strip_prefix("set"))
            .is_some_and(|rest| !rest.is_empty() && names_secret(rest))
}

/// Words that, ending a name, make it hold a secret: a nonce, salt, IV,
/// one-time code or session id.  Credential nouns (`token`, `password`,
/// `apiKey`) come from [`names_credential`].
const SECRET_NOUNS: &[&str] = &[
    "nonce", "nonces", "salt", "iv", "otp", "totp", "hotp", "csrf", "xsrf", "passcode", "pin",
    "sid", "sessid", "session",
];

/// Words before a final `key` that make it a secret key (`sessionKey`,
/// `aesKey`).  [`names_credential`] covers `secret`, `private`, `signing`,
/// `api` and the like.
const SECRET_KEY_QUALIFIERS: &[&str] = &[
    "session",
    "auth",
    "aes",
    "hmac",
    "cipher",
    "crypto",
    "encryption",
    "decryption",
    "otp",
    "totp",
    "mfa",
    "csrf",
];

/// Words before a final `code`, `link` or `url` that make it a code that
/// grants access, beyond [`PURPOSE_SEGMENTS`] (`resetCode`, `inviteCode`).
const CODE_QUALIFIERS: &[&str] = &["otp", "auth", "mfa", "sms", "verify", "security", "access"];

/// Whether the name (an identifier, a key, a column) holds a secret: its
/// last word names one.  `sessionToken`, `api_key`, `nonce`, `csrf`,
/// `resetCode`, `sessionID` and `keyMaterial` do; `tokenCount`, `cacheKey`,
/// `requestID` and `sessionTimeoutJitter` do not.
pub(crate) fn names_secret(name: &str) -> bool {
    let segs = segments(name);
    if names_credential(&segs) {
        return true;
    }
    if segs.len() > 1 && NON_HOLDER_PREFIXES.contains(&segs[0].as_str()) {
        return false;
    }
    let Some((last, rest)) = segs.split_last() else {
        return false;
    };
    let prev = rest.last().map(String::as_str).unwrap_or("");
    match last.as_str() {
        word if SECRET_NOUNS.contains(&word) => true,
        "key" | "keys" => SECRET_KEY_QUALIFIERS.contains(&prev),
        "id" | "ids" => matches!(prev, "session" | "sess" | "csrf" | "xsrf"),
        "value" => matches!(prev, "cookie" | "session" | "csrf" | "xsrf"),
        "code" | "codes" | "link" | "url" => {
            PURPOSE_SEGMENTS.contains(&prev) || CODE_QUALIFIERS.contains(&prev)
        }
        "state" => matches!(prev, "oauth" | "csrf"),
        "material" => matches!(prev, "key" | "keying" | "secret"),
        "verifier" | "challenge" => matches!(prev, "code" | "pkce"),
        _ => false,
    }
}

/// The column the `index`-th bind value of the SQL text `sql` is written to
/// or compared with: the column before `= ?` (`SET token = ?`, `WHERE id =
/// $2`), or the column at the same position of an `INSERT .. (cols) VALUES
/// (?, ?)` list.  `?` and `$n` placeholders.
fn bind_column(sql: &str, index: usize) -> Option<String> {
    let bytes = sql.as_bytes();
    let mut ordinal = 0;
    let mut at = None;
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'?' => {
                if ordinal == index {
                    at = Some(i);
                    break;
                }
                ordinal += 1;
            }
            b'$' => {
                let digits: String = bytes[i + 1..]
                    .iter()
                    .take_while(|c| c.is_ascii_digit())
                    .map(|c| *c as char)
                    .collect();
                if digits.parse::<usize>().ok() == Some(index + 1) {
                    at = Some(i);
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let at = at?;
    let before = sql[..at].trim_end();
    if let Some(lhs) = before.strip_suffix('=')
        && !lhs.ends_with(['<', '>', '!'])
    {
        return last_identifier(lhs);
    }
    // Inside `VALUES (..)`: the position within the row, then the column
    // list before `VALUES`.
    let open = before.rfind('(')?;
    let row = &sql[open + 1..at];
    if row.contains(')') {
        return None;
    }
    let position = row.matches(',').count();
    let mut head = sql[..open].trim_end();
    loop {
        if head.len() >= 6 && head[head.len() - 6..].eq_ignore_ascii_case("values") {
            break;
        }
        // A later row of a multi-row insert: skip back over earlier rows.
        let prev_row = head.strip_suffix(',')?.trim_end().strip_suffix(')')?;
        let start = prev_row.rfind('(')?;
        head = prev_row[..start].trim_end();
    }
    let cols_end = head[..head.len() - 6].trim_end().strip_suffix(')')?;
    let cols_start = cols_end.rfind('(')?;
    let column = cols_end[cols_start + 1..].split(',').nth(position)?;
    last_identifier(column)
}

/// The last identifier of `text`, quotes and a table prefix removed.
fn last_identifier(text: &str) -> Option<String> {
    let trimmed = text.trim_end();
    let start = trimmed
        .rfind(|c: char| {
            !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '`' | '"' | '[' | ']'))
        })
        .map_or(0, |i| i + 1);
    let word = trimmed[start..].trim_matches(|c| matches!(c, '`' | '"' | '[' | ']'));
    let word = word.rsplit('.').next().unwrap_or(word);
    let word = word.trim_matches(|c| matches!(c, '`' | '"' | '[' | ']'));
    (!word.is_empty()).then(|| word.to_owned())
}

/// Text between the quotes of a Go string literal.
fn string_content<'a>(node: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    if !matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        return None;
    }
    let text = node.utf8_text(code).ok()?;
    text.strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .or_else(|| text.strip_prefix('`').and_then(|t| t.strip_suffix('`')))
}

fn call_args(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut c = args.walk();
    args.named_children(&mut c)
        .filter(|a| a.kind() != "comment")
        .collect()
}

fn list_items(node: Node<'_>) -> Vec<Node<'_>> {
    if node.kind() != "expression_list" {
        return vec![node];
    }
    let mut c = node.walk();
    node.named_children(&mut c)
        .filter(|a| a.kind() != "comment")
        .collect()
}

/// Names declared by a parameter list, in order.
fn parameter_names(list: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut c = list.walk();
    for p in list.named_children(&mut c) {
        if !matches!(
            p.kind(),
            "parameter_declaration" | "variadic_parameter_declaration"
        ) {
            continue;
        }
        let mut nc = p.walk();
        let names: Vec<Node<'_>> = p.children_by_field_name("name", &mut nc).collect();
        if names.is_empty() {
            // An unnamed parameter still takes a position; a placeholder
            // keeps the following names aligned.  Its type node never
            // matches a variable.
            out.push(p);
        }
        out.extend(names);
    }
    out
}

fn contains(outer: Node<'_>, inner: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// The function declaration, method or function literal around `node`.
fn enclosing_function(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if matches!(
            n.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            return Some(n);
        }
        cur = n.parent();
    }
    None
}

/// The top-level function or method around `node`: a local declared in it
/// is visible to its closures too.
fn enclosing_declaration(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node.parent();
    while let Some(n) = cur {
        if matches!(n.kind(), "function_declaration" | "method_declaration") {
            return Some(n);
        }
        cur = n.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names_go_by_the_last_word() {
        for name in [
            "sessionToken",
            "api_key",
            "nonce",
            "csrf_token",
            "resetCode",
            "invite_code",
            "sessionID",
            "session_key",
            "keyMaterial",
            "salt",
            "iv",
            "otp",
            "Cookie_Value",
            "session",
            "oauthState",
        ] {
            assert!(names_secret(name), "{name}");
        }
        for name in [
            "tokenCount",
            "sessionTimeoutJitter",
            "cacheKey",
            "requestID",
            "fakeID",
            "retry_after_ms",
            "backend",
            "nextPageToken",
            "key",
            "id",
            "accountID",
            "Cookie_MaxAge",
            "errInvalidToken",
            "fieldToken",
        ] {
            assert!(!names_secret(name), "{name}");
        }
    }

    fn reported_lines(src: &str) -> Vec<usize> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let index = GoRandIndex::build(tree.root_node(), src.as_bytes());
        let mut lines: Vec<usize> = index
            .reported
            .iter()
            .map(|(start, _)| src[..*start].matches('\n').count() + 1)
            .collect();
        lines.sort_unstable();
        lines
    }

    #[test]
    fn range_over_a_permutation_carries_its_elements() {
        let src = "package p\n\nimport (\n\t\"fmt\"\n\t\"math/rand\"\n\t\"strings\"\n)\n\nfunc f() string {\n\tperm := rand.Perm(10)\n\tparts := make([]string, len(perm))\n\tfor i, v := range perm {\n\t\tparts[i] = fmt.Sprintf(\"%d\", v)\n\t}\n\ttoken := strings.Join(parts, \"\")\n\treturn token\n}\n";
        assert_eq!(reported_lines(src), vec![10]);
    }

    // A marker belongs to the random source whose output becomes a secret.
    fn assert_marked_sources(src: &str) {
        let expected: Vec<usize> = src
            .lines()
            .enumerate()
            .filter_map(|(i, line)| line.ends_with("// report").then_some(i + 1))
            .collect();
        assert_eq!(reported_lines(src), expected);
    }

    #[test]
    fn api_positions_and_cookie_names_identify_secret_material() {
        assert_marked_sources(
            r#"package sample
import ("crypto/aes"; "crypto/tls"; "fmt"; "math/rand"; "net/http"; "os"; "strconv")
func notify(w http.ResponseWriter, cfg *tls.Config) {
    http.SetCookie(w, &http.Cookie{Name:"display_mode", Value:strconv.Itoa(rand.Intn(3))})
    http.SetCookie(w, &http.Cookie{Name:"session_id", Value:strconv.Itoa(rand.Intn(99))}) // report
    tls.Listen("tcp",fmt.Sprintf(":%d",rand.Intn(20)+6000),cfg)
    token := os.Getenv("KEY_SLOT_"+strconv.Itoa(rand.Intn(4)))
    _ = token
    keyBytes := make([]byte,16)
    rand.Read(keyBytes) // report
    aes.NewCipher(keyBytes)
}
func newAPIToken() (string,error) {
    return "", fmt.Errorf("request number %d",rand.Intn(20))
}
"#,
        );
    }

    #[test]
    fn ordinary_replacement_and_conditional_replacement_have_distinct_flows() {
        assert_marked_sources(
            r#"package sample
import ("math/rand"; "strconv")
func value(i int) string {return strconv.Itoa(i)}
func code(flag bool, fixed int) {
    a := rand.Intn(30)
    _ = value(a)
    a = fixed
    resetToken := value(a)
    _ = resetToken
    b := rand.Intn(40) // report
    if flag { b = fixed }
    csrfToken := value(b)
    _ = csrfToken
    authToken := value(rand.Intn(50)) // report
    _ = authToken
}
"#,
        );
    }

    #[test]
    fn shuffled_order_only_taints_values_assembled_from_it() {
        assert_marked_sources(
            r#"package sample
import ("math/rand"; "strings")
func sendEach(keys []string) {
    rand.Shuffle(len(keys), func(i,j int){keys[i],keys[j] = keys[j],keys[i]})
    for _, token := range keys { _ = token }
}
func encode(buf []byte) string {
    rand.Shuffle(len(buf), func(i,j int){buf[i],buf[j] = buf[j],buf[i]}) // report
    var b strings.Builder
    for _, item := range buf { b.WriteByte(item) }
    sessionToken := b.String()
    return sessionToken
}
"#,
        );
    }

    #[test]
    fn method_results_flow_through_their_own_receiver() {
        assert_marked_sources(
            r#"package sample
import ("math/rand"; "strconv")
type schedule struct{}
type vault struct{}
func (*schedule) Next() int { return rand.Intn(20) }
func (*vault) Next() int { return 7 }
func label(v *vault, s *schedule) {
    _ = s.Next()
    token := strconv.Itoa(v.Next())
    _ = token
}
type wheel struct{}
func (*wheel) Turn() int { return rand.Intn(26) } // report
func makeWheel() *wheel {return new(wheel)}
func issue() string {
    w := makeWheel()
    alias := w
    apiToken := strconv.Itoa(alias.Turn())
    return apiToken
}
"#,
        );
    }

    #[test]
    fn package_initialized_receivers_keep_their_concrete_methods() {
        assert_marked_sources(
            r#"package sample
import ("math/rand"; "strconv")
type supply interface { Pick() int }
type weak struct{}
func (weak) Pick() int { return rand.Intn(70) } // report
type fixed struct{}
func (fixed) Pick() int { return 9 }
var global supply = weak{}
var stable = fixed{}
func issue() string {
    apiToken := strconv.Itoa(global.Pick())
    return apiToken
}
func display() int { return stable.Pick() }
"#,
        );
    }

    #[test]
    fn bind_columns_of_insert_and_update() {
        let insert = "INSERT INTO sessions (username, token, created_at) VALUES (?, ?, ?)";
        assert_eq!(bind_column(insert, 1).as_deref(), Some("token"));
        assert_eq!(bind_column(insert, 0).as_deref(), Some("username"));
        let update = "UPDATE sessions SET csrf_token = ? WHERE id = ?";
        assert_eq!(bind_column(update, 0).as_deref(), Some("csrf_token"));
        assert_eq!(bind_column(update, 1).as_deref(), Some("id"));
        let pg = "UPDATE users SET \"api_key\" = $2 WHERE users.id = $1";
        assert_eq!(bind_column(pg, 1).as_deref(), Some("api_key"));
        assert_eq!(bind_column(pg, 0).as_deref(), Some("id"));
        let rows = "INSERT INTO t (a, nonce) VALUES (?, ?), (?, ?)";
        assert_eq!(bind_column(rows, 3).as_deref(), Some("nonce"));
        assert_eq!(
            bind_column("SELECT id FROM products LIMIT 10 OFFSET ?", 0),
            None
        );
        assert_eq!(bind_column("SELECT * FROM t WHERE n > ?", 0), None);
    }
}
