//! Bounded writes into C and C++ buffers whose proven capacity is smaller
//! than the write.
//!
//! `memcpy(data, source, 100)` into a 50 byte object, `strncpy` or
//! `snprintf` with a bound larger than the destination, and a counted loop
//! `for (i = 0; i < 100; i++) data[i] = ..` over a 50 element buffer all
//! write, or allow a write, past the end of the destination.  The bound and
//! the capacity must both be proven: the bound is folded from literals and
//! `sizeof`, the capacity comes from the [`ExtentFact`] of the destination
//! pointer, solved over SSA from its definitions (a local array, `malloc`,
//! `calloc`, `alloca`, `realloc`, `new T[N]`, copies and casts of those).
//! Anything the folding or the domain cannot follow is unknown and reports
//! nothing.
//!
//! A bound may also read the length of a string: `strlen(src) + 1`, or a
//! local assigned from it.  The length comes from the string length facts
//! of local buffers ([`lengths`]), proven only where something wrote a known
//! string (a literal, `memset` and a terminator, `strcpy` of a known
//! string, `snprintf`).
//!
//! The same facts answer the opposite question for `strcpy(dst, src)` and
//! `strcat(dst, src)`: when the length of `src`, plus the terminator and for
//! `strcat` the length already in `dst`, is proven on every path to fit the
//! smallest object `dst` can point to, the copy fits ([`string_copy_fits`]).
//!
//! The pointer is followed through SSA definitions only while nothing can
//! change it behind the SSA form: its address is never taken, no C++
//! reference binds it, and it is not handed to a C++ call that could take it
//! by reference.  A pointer written in a loop that also writes through it
//! is left to the domain's join, which never shrinks a capacity.

mod constant_index;
mod lengths;
mod offsets;

use super::{CfgFinding, Confidence};
use crate::abstract_interp::IntervalFact;
use crate::abstract_interp::extent::{
    DefIndex, ExtentFact, ExtentTransfer, LengthFact, Size, Unit, solve_extents,
};
use crate::cfg::{BodyCfg, BodyKind, Cfg};
use crate::patterns::Severity;
use crate::ssa::{SsaBlock, SsaBody, SsaInst, SsaOp, SsaValue, Terminator};
use crate::symbol::Lang;
use lengths::{FileNames, Lengths, Scope, Width};
use petgraph::graph::NodeIndex;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Rule id of the findings.
pub const RULE_ID: &str = "cfg-buffer-overflow";

/// How a bound argument counts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BoundUnit {
    Bytes,
    /// Characters of the destination: `wchar_t` for a wide destination
    /// (`SNPRINTF` spelled for both), bytes otherwise.
    Chars,
    Wide,
}

/// Whether the function writes the whole bound or at most the bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WriteKind {
    Exact,
    Limit,
}

struct CopyFn {
    name: &'static str,
    bound_arg: usize,
    unit: BoundUnit,
    kind: WriteKind,
}

/// Functions writing through their first argument, with the argument that
/// bounds the write.  `strncpy` pads to the bound, so it writes all of it;
/// `strncat`, the `snprintf` family and `fgets` write at most the bound, and
/// a bound larger than the destination no longer protects it.
const COPY_FNS: &[CopyFn] = &[
    CopyFn {
        name: "memcpy",
        bound_arg: 2,
        unit: BoundUnit::Bytes,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "memmove",
        bound_arg: 2,
        unit: BoundUnit::Bytes,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "memset",
        bound_arg: 2,
        unit: BoundUnit::Bytes,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "wmemcpy",
        bound_arg: 2,
        unit: BoundUnit::Wide,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "wmemmove",
        bound_arg: 2,
        unit: BoundUnit::Wide,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "wmemset",
        bound_arg: 2,
        unit: BoundUnit::Wide,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "strncpy",
        bound_arg: 2,
        unit: BoundUnit::Chars,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "wcsncpy",
        bound_arg: 2,
        unit: BoundUnit::Wide,
        kind: WriteKind::Exact,
    },
    CopyFn {
        name: "strncat",
        bound_arg: 2,
        unit: BoundUnit::Chars,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "wcsncat",
        bound_arg: 2,
        unit: BoundUnit::Wide,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "snprintf",
        bound_arg: 1,
        unit: BoundUnit::Chars,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "vsnprintf",
        bound_arg: 1,
        unit: BoundUnit::Chars,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "_snprintf",
        bound_arg: 1,
        unit: BoundUnit::Chars,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "swprintf",
        bound_arg: 1,
        unit: BoundUnit::Wide,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "vswprintf",
        bound_arg: 1,
        unit: BoundUnit::Wide,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "_snwprintf",
        bound_arg: 1,
        unit: BoundUnit::Wide,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "fgets",
        bound_arg: 1,
        unit: BoundUnit::Chars,
        kind: WriteKind::Limit,
    },
    CopyFn {
        name: "fgetws",
        bound_arg: 1,
        unit: BoundUnit::Wide,
        kind: WriteKind::Limit,
    },
];

/// Allocators returning a fresh object of the size of their arguments.
/// Macro spellings (`ALLOCA`) are matched without case.
fn allocator_size_args(name: &str) -> Option<&'static [usize]> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "malloc" | "alloca" | "_alloca" | "__builtin_alloca" => Some(&[0]),
        "calloc" => Some(&[0, 1]),
        "realloc" => Some(&[1]),
        _ => None,
    }
}

fn copy_fn(name: &str) -> Option<&'static CopyFn> {
    COPY_FNS.iter().find(|f| f.name.eq_ignore_ascii_case(name))
}

/// Name a call expression calls: a plain identifier, or the last segment of
/// a `std::` qualified name.
fn callee_name<'a>(call: Node, code: &'a [u8]) -> Option<&'a str> {
    crate::cfg::c_library_identifier(call, code)?
        .utf8_text(code)
        .ok()
}

fn call_args(call: Node) -> Vec<Node> {
    let Some(list) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = list.walk();
    list.named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .collect()
}

/// `e` without parentheses and casts.
fn strip(mut e: Node) -> Node {
    loop {
        match e.kind() {
            "parenthesized_expression" => match e.named_child(0) {
                Some(inner) => e = inner,
                None => return e,
            },
            "cast_expression" => match e.child_by_field_name("value") {
                Some(inner) => e = inner,
                None => return e,
            },
            _ => return e,
        }
    }
}

/// Value of a C integer literal: decimal, octal with a leading `0`, hex,
/// binary, digit separators and `u`/`l`/`z` suffixes.  `None` for anything
/// else (floats, characters).
pub(crate) fn parse_c_int(text: &str) -> Option<i64> {
    let t: String = text.chars().filter(|c| *c != '\'').collect();
    let t = t.trim_end_matches(['u', 'U', 'l', 'L', 'z', 'Z']);
    if t.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (h, 16)
    } else if let Some(b) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        (b, 2)
    } else if t.len() > 1 && t.starts_with('0') {
        (&t[1..], 8)
    } else {
        (t, 10)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    i64::from_str_radix(digits, radix).ok()
}

/// A number or a size, folded from an expression.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Quantity {
    /// `None` for a plain number.
    unit: Option<Unit>,
    count: IntervalFact,
}

impl Quantity {
    fn number(n: i64) -> Self {
        Quantity {
            unit: None,
            count: IntervalFact::exact(n),
        }
    }

    fn size(unit: Unit, count: IntervalFact) -> Self {
        Quantity {
            unit: Some(unit),
            count,
        }
    }

    fn exact(&self) -> Option<i64> {
        match (self.count.lo, self.count.hi) {
            (Some(a), Some(b)) if a == b => Some(a),
            _ => None,
        }
    }

    fn in_bytes(&self) -> Option<IntervalFact> {
        match &self.unit {
            None => None,
            Some(u) => Size::new(u.clone(), self.count.clone())?
                .to_bytes()
                .map(|s| s.count),
        }
    }

    /// The quantity as a size counted in `unit` when it is a plain number,
    /// or as itself when it already is a size.  A size used where elements
    /// of a wider type are counted converts through its exact byte value.
    fn as_size(&self, unit: &Unit) -> Option<Size> {
        match &self.unit {
            None => Size::new(unit.clone(), self.count.clone()),
            Some(u) if *unit == Unit::Byte || u == unit => Size::new(u.clone(), self.count.clone()),
            Some(_) => {
                let bytes = self.in_bytes()?;
                let width = unit.byte_range().filter(|(a, b)| a == b)?.0;
                let n = exact_interval(&bytes)?;
                (n % width == 0).then(|| Size::exact(unit.clone(), n / width))?
            }
        }
    }
}

fn exact_interval(i: &IntervalFact) -> Option<i64> {
    match (i.lo, i.hi) {
        (Some(a), Some(b)) if a == b => Some(a),
        _ => None,
    }
}

/// The syntax of one function body and the lookups the checks share.
struct FnSyntax<'t, 'c> {
    body: Node<'t>,
    code: &'c [u8],
    /// Copy bounds on selected literal branches must hold on every feasible path.
    literal_paths: bool,
}

/// A local variable declaration found by scope lookup.
#[derive(Clone, Copy)]
struct LocalDecl<'t> {
    /// The `declaration` node.
    decl: Node<'t>,
    /// The declarator naming the variable (an identifier, possibly wrapped
    /// in pointer, array or init declarators).
    declarator: Node<'t>,
}

/// Shape of a declared local, as far as the checks need it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LocalShape {
    /// `T x[N]` with a proven `N`.
    Array {
        elem: Unit,
        len: i64,
    },
    /// `T *x`.
    Pointer {
        pointee: Unit,
    },
    Other,
}

impl<'t, 'c> FnSyntax<'t, 'c> {
    fn text(&self, n: Node) -> &'c str {
        n.utf8_text(self.code).unwrap_or("")
    }

    /// The identifier a declarator names.
    fn declarator_name(&self, d: Node<'t>) -> Option<Node<'t>> {
        declarator_identifier(d)
    }

    /// Declarators of a declaration naming `name`.
    fn decl_declarator(&self, decl: Node<'t>, name: &str) -> Option<Node<'t>> {
        let mut cursor = decl.walk();
        decl.children_by_field_name("declarator", &mut cursor)
            .find(|d| {
                self.declarator_name(*d)
                    .is_some_and(|id| self.text(id) == name)
            })
    }

    /// Innermost local declaration of `name` visible at `at`, or `None` when
    /// the name is a parameter, a global or not declared.
    fn lookup(&self, name: &str, at: Node<'t>) -> Option<LocalDecl<'t>> {
        let mut child = at;
        let mut cur = at.parent();
        while let Some(n) = cur {
            if n.id() == self.body.id() || n.start_byte() < self.body.start_byte() {
                if n.id() == self.body.id() {
                    if let Some(d) = self.lookup_in_block(n, child, name) {
                        return Some(d);
                    }
                }
                return None;
            }
            match n.kind() {
                "compound_statement" => {
                    if let Some(d) = self.lookup_in_block(n, child, name) {
                        return Some(d);
                    }
                }
                "if_statement" | "while_statement" | "switch_statement" => {
                    if let Some(cond) = n.child_by_field_name("condition")
                        && cond.kind() == "condition_clause"
                    {
                        for decl in [
                            cond.child_by_field_name("value"),
                            cond.child_by_field_name("initializer")
                                .and_then(|init| init.named_child(0)),
                        ]
                        .into_iter()
                        .flatten()
                        {
                            if decl.start_byte() < at.start_byte()
                                && let Some(binding) = self.statement_binding(decl, name)
                            {
                                return Some(binding);
                            }
                        }
                    }
                }
                "for_statement" => {
                    if let Some(init) = n.child_by_field_name("initializer")
                        && init.kind() == "declaration"
                        && init.id() != child.id()
                        && let Some(dd) = self.decl_declarator(init, name)
                    {
                        return Some(LocalDecl {
                            decl: init,
                            declarator: dd,
                        });
                    }
                }
                "lambda_expression" | "function_definition" => return None,
                _ => {}
            }
            child = n;
            cur = n.parent();
        }
        None
    }

    fn parameters(&self) -> Option<Node<'t>> {
        let mut d = self.body.parent()?.child_by_field_name("declarator")?;
        for _ in 0..8 {
            if d.kind() == "function_declarator" {
                return d.child_by_field_name("parameters");
            }
            d = d.child_by_field_name("declarator")?;
        }
        None
    }

    fn parameter(&self, params: Node<'t>, name: &str) -> Option<LocalDecl<'t>> {
        params.named_children(&mut params.walk()).find_map(|decl| {
            let declarator = self.decl_declarator(decl, name)?;
            Some(LocalDecl { decl, declarator })
        })
    }

    fn is_parameter(&self, name: &str) -> bool {
        self.parameters()
            .is_none_or(|params| self.parameter(params, name).is_some())
    }

    /// C++ operator overload resolution requires a class or enum operand.
    fn builtin_operand(
        &self,
        expr: Node<'t>,
        root: Node<'t>,
        lengths: &Lengths<'_, 't, 'c>,
        depth: usize,
    ) -> bool {
        if depth > 12 {
            return false;
        }
        let expr = strip_parens(expr);
        match expr.kind() {
            "number_literal" | "true" | "false" | "char_literal" | "string_literal" | "null"
            | "new_expression" | "sizeof_expression" | "alignof_expression" => true,
            "identifier" | "subscript_expression" => {
                let element = expr.kind() == "subscript_expression";
                let id = if element {
                    expr.child_by_field_name("argument").map(strip_parens)
                } else {
                    Some(expr)
                };
                let Some(id) = id.filter(|id| id.kind() == "identifier") else {
                    return false;
                };
                let name = self.text(id);
                let Some(d) = self
                    .lookup(name, id)
                    .or_else(|| self.parameter(self.parameters()?, name))
                else {
                    return false;
                };
                let declarator = if d.declarator.kind() == "init_declarator" {
                    d.declarator
                        .child_by_field_name("declarator")
                        .unwrap_or(d.declarator)
                } else {
                    d.declarator
                };
                let array_or_pointer =
                    matches!(declarator.kind(), "array_declarator" | "pointer_declarator");
                if element && !array_or_pointer {
                    return false;
                }
                if !element && array_or_pointer {
                    return true;
                }
                d.decl.child_by_field_name("type").is_some_and(|ty| {
                    let name = self.text(ty);
                    match name {
                        "wchar_t" | "char8_t" | "char16_t" | "char32_t" => true,
                        "size_t" | "ssize_t" | "ptrdiff_t" | "intptr_t" | "uintptr_t"
                        | "int8_t" | "int16_t" | "int32_t" | "int64_t" | "uint8_t" | "uint16_t"
                        | "uint32_t" | "uint64_t" => !lengths.declares_type(root, name),
                        // The grammar also labels user-redefinable names such as
                        // size_t and the possibly aggregate max_align_t as primitive.
                        _ => {
                            !name.ends_with("_t")
                                && matches!(ty.kind(), "primitive_type" | "sized_type_specifier")
                        }
                    }
                })
            }
            "binary_expression" => expr
                .child_by_field_name("left")
                .zip(expr.child_by_field_name("right"))
                .is_some_and(|(left, right)| {
                    self.builtin_operand(left, root, lengths, depth + 1)
                        && self.builtin_operand(right, root, lengths, depth + 1)
                }),
            "call_expression" => callee_name(expr, self.code).is_some_and(|name| {
                (allocator_size_args(name).is_some() || is_c_library_reader(name))
                    && lengths.library_call(root, expr, name)
            }),
            _ => false,
        }
    }

    fn lookup_in_block(
        &self,
        block: Node<'t>,
        child: Node<'t>,
        name: &str,
    ) -> Option<LocalDecl<'t>> {
        let mut found = None;
        for stmt in block.named_children(&mut block.walk()) {
            if stmt.start_byte() > child.start_byte() {
                break;
            }
            if let Some(binding) = self.statement_binding(stmt, name) {
                found = Some(binding);
            }
        }
        found
    }

    /// A conditional declaration or a C++ using declaration can hide an
    /// outer local even when its own type and extent are unknown.
    fn statement_binding(&self, stmt: Node<'t>, name: &str) -> Option<LocalDecl<'t>> {
        if !matches!(
            stmt.kind(),
            "declaration" | "using_declaration" | "preproc_if" | "preproc_ifdef" | "enum_specifier"
        ) {
            return None;
        }
        let opaque = LocalDecl {
            decl: stmt,
            declarator: stmt,
        };
        let mut pending = vec![stmt];
        while let Some(n) = pending.pop() {
            match n.kind() {
                "declaration" => {
                    if let Some(dd) = self.decl_declarator(n, name) {
                        return Some(if n == stmt {
                            LocalDecl {
                                decl: n,
                                declarator: dd,
                            }
                        } else {
                            opaque
                        });
                    }
                    if let Some(ty) = n.child_by_field_name("type")
                        && ty.kind() == "enum_specifier"
                    {
                        pending.push(ty);
                    }
                    for mut dd in n.children_by_field_name("declarator", &mut n.walk()) {
                        while let Some(inner) = dd.child_by_field_name("declarator").or_else(|| {
                            (dd.kind() == "reference_declarator")
                                .then(|| dd.named_child(0))
                                .flatten()
                        }) {
                            dd = inner;
                        }
                        if dd.kind() == "structured_binding_declarator"
                            && dd
                                .named_children(&mut dd.walk())
                                .any(|id| self.text(id) == name)
                        {
                            return Some(opaque);
                        }
                    }
                }
                "enum_specifier" => {
                    if !n
                        .children(&mut n.walk())
                        .any(|c| matches!(c.kind(), "class" | "struct"))
                        && n.child_by_field_name("body").is_some_and(|body| {
                            body.named_children(&mut body.walk()).any(|enumerator| {
                                enumerator
                                    .child_by_field_name("name")
                                    .is_some_and(|id| self.text(id) == name)
                            })
                        })
                    {
                        return Some(opaque);
                    }
                }
                "using_declaration" => {
                    let mut id = n.named_child(0)?;
                    while let Some(inner) = id.child_by_field_name("name") {
                        id = inner;
                    }
                    if self.text(id) == name {
                        return Some(opaque);
                    }
                }
                "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_else" => {
                    pending.extend(n.named_children(&mut n.walk()));
                }
                _ => {}
            }
        }
        None
    }

    fn has_storage_class(&self, decl: Node, classes: &[&str]) -> bool {
        let mut cursor = decl.walk();
        decl.children(&mut cursor)
            .any(|c| c.kind() == "storage_class_specifier" && classes.contains(&self.text(c)))
    }

    /// A `static`, `extern` or thread-local declaration keeps its value
    /// across calls, so an uninitialised one is not empty at entry.
    fn is_static_or_extern(&self, decl: Node) -> bool {
        self.has_storage_class(decl, &["static", "extern", "thread_local", "_Thread_local"])
    }

    /// A selected branch proves byte counts only for the built-in character types.
    /// A typedef can shadow a familiar type name, and other element sizes vary by target.
    fn element_type(&self, spelling: &str) -> Option<Unit> {
        if self.literal_paths && !matches!(spelling, "char" | "signed char" | "unsigned char") {
            return None;
        }
        Some(Unit::of_type(spelling))
    }

    fn shape(&self, d: LocalDecl<'t>) -> LocalShape {
        let Some(ty) = d.decl.child_by_field_name("type") else {
            return LocalShape::Other;
        };
        let Some(base) = self.element_type(self.text(ty)) else {
            return LocalShape::Other;
        };
        let mut decl = d.declarator;
        if decl.kind() == "init_declarator" {
            match decl.child_by_field_name("declarator") {
                Some(inner) => decl = inner,
                None => return LocalShape::Other,
            }
        }
        match decl.kind() {
            "array_declarator" => {
                let inner_is_name = decl
                    .child_by_field_name("declarator")
                    .is_some_and(|n| n.kind() == "identifier");
                // An `extern` declaration may not repeat the defining size.
                if !inner_is_name || self.has_storage_class(d.decl, &["extern"]) {
                    return LocalShape::Other;
                }
                let len = match decl.child_by_field_name("size") {
                    Some(size) => self
                        .eval(size)
                        .filter(|q| q.unit.is_none())
                        .and_then(|q| q.exact())
                        .filter(|n| *n > 0),
                    None => d
                        .declarator
                        .child_by_field_name("value")
                        .and_then(|init| crate::cfg::c_string_literal(init, self.code))
                        .filter(|s| Width::of(&base) == Some(Width::of_literal(s)))
                        .map(|s| s.size),
                };
                match len {
                    Some(len) => LocalShape::Array { elem: base, len },
                    None => LocalShape::Other,
                }
            }
            "pointer_declarator" => {
                let inner_is_name = decl
                    .child_by_field_name("declarator")
                    .is_some_and(|n| n.kind() == "identifier");
                if inner_is_name {
                    LocalShape::Pointer { pointee: base }
                } else {
                    LocalShape::Other
                }
            }
            _ => LocalShape::Other,
        }
    }

    /// Element unit of a pointer or array named by `e` at `e`.
    fn element_unit(&self, e: Node<'t>) -> Option<Unit> {
        let e = strip(e);
        if e.kind() != "identifier" {
            return None;
        }
        match self.shape(self.lookup(self.text(e), e)?) {
            LocalShape::Array { elem, .. } => Some(elem),
            LocalShape::Pointer { pointee } => Some(pointee),
            LocalShape::Other => None,
        }
    }

    /// C integer literals denote nonnegative mathematical values in comparisons
    /// until an operator or conversion changes their type or value.
    fn literal_condition(&self, condition: Node, lang: Lang) -> Option<bool> {
        let condition = if condition.kind() == "condition_clause" {
            if condition.child_by_field_name("initializer").is_some() {
                return None;
            }
            condition.child_by_field_name("value")?
        } else {
            condition
        };
        let number = |n: Node| {
            let n = strip_parens(n);
            (n.kind() == "number_literal").then(|| parse_c_int(self.text(n)))?
        };
        let mut expr = strip_parens(condition);
        let mut negate = false;
        while expr.kind() == "unary_expression"
            && expr.child_by_field_name("operator")?.kind() == "!"
        {
            negate = !negate;
            expr = strip_parens(expr.child_by_field_name("argument")?);
        }
        let value = match expr.kind() {
            "true" | "false" if lang == Lang::Cpp => expr.kind() == "true",
            "binary_expression" => {
                let left = number(expr.child_by_field_name("left")?)?;
                let right = number(expr.child_by_field_name("right")?)?;
                compare_integers(expr.child_by_field_name("operator")?.kind(), left, right)?
            }
            _ => number(expr)? != 0,
        };
        Some(value != negate)
    }

    /// Fold a size or count expression.
    fn eval(&self, e: Node<'t>) -> Option<Quantity> {
        self.eval_with(e, 0, &mut |_, _| None)
    }

    /// Fold `e`; `leaf` folds the names and calls the syntax alone does not.
    fn eval_with(
        &self,
        e: Node<'t>,
        depth: usize,
        leaf: &mut dyn FnMut(Node<'t>, usize) -> Option<Quantity>,
    ) -> Option<Quantity> {
        if depth > 16 {
            return None;
        }
        let value = match e.kind() {
            "number_literal" => parse_c_int(self.text(e)).map(Quantity::number),
            "parenthesized_expression" => self.eval_with(e.named_child(0)?, depth + 1, leaf),
            "cast_expression" if self.literal_paths => None,
            "cast_expression" => self.eval_with(e.child_by_field_name("value")?, depth + 1, leaf),
            "sizeof_expression" => self.eval_sizeof(e),
            "binary_expression" => {
                let l = self.eval_with(e.child_by_field_name("left")?, depth + 1, leaf)?;
                let r = self.eval_with(e.child_by_field_name("right")?, depth + 1, leaf)?;
                let op = self.text(e.child_by_field_name("operator")?);
                combine(op, l, r)
            }
            _ => leaf(e, depth),
        }?;
        // Every operation stays inside the range shared by the promoted C
        // integer types. A later small result cannot undo an earlier wrap.
        self.checked_count(value)
    }

    fn checked_count(&self, value: Quantity) -> Option<Quantity> {
        (!self.literal_paths
            || value
                .exact()
                .is_some_and(|n| (0..=i64::from(i16::MAX)).contains(&n)))
        .then_some(value)
    }

    fn eval_sizeof(&self, e: Node<'t>) -> Option<Quantity> {
        if let Some(t) = e.child_by_field_name("type") {
            // `sizeof(T *)` and other declarator forms are left alone.
            if t.child_by_field_name("declarator").is_some() {
                return None;
            }
            let ty = t.child_by_field_name("type")?;
            // `sizeof(buf)` parses as a type when the name is ambiguous.
            if ty.kind() == "type_identifier"
                && let Some(d) = self.lookup(self.text(ty), e)
            {
                return match self.shape(d) {
                    LocalShape::Array { elem, len } => {
                        Some(Quantity::size(elem, IntervalFact::exact(len)))
                    }
                    _ => None,
                };
            }
            return Some(Quantity::size(
                self.element_type(self.text(ty))?,
                IntervalFact::exact(1),
            ));
        }
        let v = strip_parens(e.child_by_field_name("value")?);
        match v.kind() {
            "identifier" => match self.lookup(self.text(v), v) {
                Some(d) => match self.shape(d) {
                    LocalShape::Array { elem, len } => {
                        Some(Quantity::size(elem, IntervalFact::exact(len)))
                    }
                    _ => None,
                },
                // C++ parses `sizeof(T)` with a class name as an expression.
                // A name that is no local and no parameter is taken as the
                // type; its unit only compares against objects declared with
                // that same element type.
                None if !self.is_parameter(self.text(v)) => Some(Quantity::size(
                    self.element_type(self.text(v))?,
                    IntervalFact::exact(1),
                )),
                None => None,
            },
            "pointer_expression"
                if v.child_by_field_name("operator")
                    .is_some_and(|o| self.text(o) == "*") =>
            {
                let unit = self.element_unit(v.child_by_field_name("argument")?)?;
                Some(Quantity::size(unit, IntervalFact::exact(1)))
            }
            "subscript_expression" => {
                let unit = self.element_unit(v.child_by_field_name("argument")?)?;
                Some(Quantity::size(unit, IntervalFact::exact(1)))
            }
            _ => None,
        }
    }
}

fn strip_parens(mut e: Node) -> Node {
    while e.kind() == "parenthesized_expression" {
        match e.named_child(0) {
            Some(inner) => e = inner,
            None => break,
        }
    }
    e
}

fn compare_integers(op: &str, left: i64, right: i64) -> Option<bool> {
    Some(match op {
        "<" => left < right,
        "<=" => left <= right,
        ">" => left > right,
        ">=" => left >= right,
        "==" => left == right,
        "!=" => left != right,
        _ => return None,
    })
}

fn combine(op: &str, l: Quantity, r: Quantity) -> Option<Quantity> {
    let checked = |c: IntervalFact| (c.lo.is_some_and(|lo| lo >= 0) && c.hi.is_some()).then_some(c);
    match op {
        "*" => match (&l.unit, &r.unit) {
            (None, None) => checked(l.count.mul(&r.count)).map(|c| Quantity {
                unit: None,
                count: c,
            }),
            (Some(u), None) | (None, Some(u)) => {
                checked(l.count.mul(&r.count)).map(|c| Quantity::size(u.clone(), c))
            }
            _ => None,
        },
        "+" | "-" => {
            let (lc, rc, unit) = match (&l.unit, &r.unit) {
                (a, b) if a == b => (l.count.clone(), r.count.clone(), l.unit.clone()),
                (Some(_), None) => (l.in_bytes()?, r.count.clone(), Some(Unit::Byte)),
                (None, Some(_)) => (l.count.clone(), r.in_bytes()?, Some(Unit::Byte)),
                _ => (l.in_bytes()?, r.in_bytes()?, Some(Unit::Byte)),
            };
            let c = if op == "+" { lc.add(&rc) } else { lc.sub(&rc) };
            checked(c).map(|c| Quantity { unit, count: c })
        }
        "/" => {
            let (a, b) = (l.exact()?, r.exact()?);
            if b <= 0 || a % b != 0 {
                return None;
            }
            match (&l.unit, &r.unit) {
                (x, y) if x == y => Some(Quantity::number(a / b)),
                (Some(u), None) => Some(Quantity::size(u.clone(), IntervalFact::exact(a / b))),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Names the function may write where their SSA definitions do not show,
/// collected once per function.
struct HiddenWrites<'t, 'c> {
    lang: Lang,
    root: Node<'t>,
    code: &'c [u8],
    /// Names whose address is taken or that a C++ reference binds.
    aliased: HashSet<String>,
    /// Calls passing a name bare, with their callee.  A C++ reference
    /// parameter or a C macro can rebind the name.
    calls: Vec<(Node<'t>, &'c str, Vec<String>)>,
    /// Function-like macros the function body defines.
    local_macros: HashSet<&'c str>,
    /// Function-like macros the file defines, read on first use.
    file_macros: std::cell::OnceCell<HashSet<&'c str>>,
    /// Statements that rebind each name: its declarators, and assignments
    /// and updates of the name itself.
    writes: HashMap<String, Vec<Node<'t>>>,
    /// A lambda can capture any local by reference.
    has_lambda: bool,
}

impl<'t, 'c> HiddenWrites<'t, 'c> {
    fn collect(
        body: Node<'t>,
        root: Node<'t>,
        code: &'c [u8],
        lang: Lang,
        lengths: &Lengths<'_, 't, 'c>,
    ) -> Self {
        let syn = FnSyntax {
            body,
            code,
            literal_paths: false,
        };
        let text = |n: Node| n.utf8_text(code).unwrap_or("").to_string();
        let mut out = HiddenWrites {
            lang,
            root,
            code,
            aliased: HashSet::new(),
            calls: Vec::new(),
            local_macros: HashSet::new(),
            file_macros: std::cell::OnceCell::new(),
            writes: HashMap::new(),
            has_lambda: false,
        };
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            if lengths.inactive.contains(&n.id()) {
                continue;
            }
            let written = match n.kind() {
                "assignment_expression" => n.child_by_field_name("left"),
                "update_expression" => n.child_by_field_name("argument"),
                "init_declarator" | "array_declarator" | "pointer_declarator" | "identifier"
                    if n.parent().is_some_and(|p| p.kind() == "declaration") =>
                {
                    Some(n)
                }
                _ => None,
            };
            if let Some(id) = written.and_then(|w| match n.kind() {
                "assignment_expression" | "update_expression" => {
                    Some(strip_parens(w)).filter(|w| w.kind() == "identifier")
                }
                _ => declarator_identifier(w),
            }) {
                out.writes.entry(text(id)).or_default().push(n);
            }
            match n.kind() {
                "preproc_function_def" => {
                    if let Some(name) = n
                        .child_by_field_name("name")
                        .and_then(|m| m.utf8_text(code).ok())
                    {
                        out.local_macros.insert(name);
                    }
                }
                "pointer_expression"
                    if n.child_by_field_name("operator")
                        .is_some_and(|o| text(o) == "&") =>
                {
                    if let Some(a) = n
                        .child_by_field_name("argument")
                        .map(strip_parens)
                        .filter(|a| a.kind() == "identifier")
                    {
                        out.aliased.insert(text(a));
                    }
                }
                "reference_declarator" => {
                    // `T *&r = name;` binds a second name to the pointer.
                    if let Some(v) = n
                        .parent()
                        .filter(|p| p.kind() == "init_declarator")
                        .and_then(|p| p.child_by_field_name("value"))
                        .map(strip_parens)
                        .filter(|v| v.kind() == "identifier")
                    {
                        out.aliased.insert(text(v));
                    }
                }
                "binary_expression" | "assignment_expression" if lang == Lang::Cpp => {
                    if let Some((left, right)) = n
                        .child_by_field_name("left")
                        .zip(n.child_by_field_name("right"))
                    {
                        // Only plain assignment must be a member of the left operand.
                        // Compound assignment can dispatch a free operator on either operand.
                        let builtin_assignment = n
                            .child_by_field_name("operator")
                            .is_some_and(|op| op.kind() == "=")
                            && syn.builtin_operand(left, root, lengths, 0);
                        for (arg, other) in [(left, right), (right, left)] {
                            let arg = strip_parens(arg);
                            if arg.kind() == "identifier"
                                && !builtin_assignment
                                && !syn.builtin_operand(other, root, lengths, 0)
                            {
                                // A class operand can dispatch an overload taking the
                                // scalar operand by mutable reference.
                                out.calls.push((n, "", vec![text(arg)]));
                            }
                        }
                    }
                }
                "initializer_list" | "argument_list"
                    if lang == Lang::Cpp
                        && !n
                            .parent()
                            .is_some_and(|parent| parent.kind() == "call_expression") =>
                {
                    let names: Vec<_> = n
                        .named_children(&mut n.walk())
                        .map(strip_parens)
                        .filter(|arg| arg.kind() == "identifier")
                        .map(text)
                        .collect();
                    if !names.is_empty() {
                        out.calls.push((n, "", names));
                    }
                }
                "lambda_expression" => out.has_lambda = true,
                "call_expression" => {
                    let names: Vec<String> = call_args(n)
                        .into_iter()
                        .map(strip_parens)
                        .filter(|a| a.kind() == "identifier")
                        .map(text)
                        .collect();
                    if !names.is_empty() {
                        out.calls
                            .push((n, callee_name(n, code).unwrap_or(""), names));
                    }
                }
                _ => {}
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        out
    }

    /// Whether a call to `callee` can rebind a name passed to it bare: any
    /// C++ call (a reference parameter), and a C macro, which is spelled in
    /// upper case or defined in the file.
    fn call_may_rebind(&self, callee: &str) -> bool {
        self.lang == Lang::Cpp
            || callee.is_empty()
            || looks_like_macro(callee)
            || self.local_macros.contains(callee)
            || self
                .file_macros
                .get_or_init(|| function_like_macros(self.root, self.code))
                .contains(callee)
    }

    /// Whether `name`, read at `at`, may hold a value its SSA definitions do
    /// not show.
    fn may_change(&self, name: &str, at: Node, lengths: &Lengths<'_, 't, 'c>) -> bool {
        self.has_lambda
            || self.aliased.contains(name)
            || self.calls.iter().any(|(call, callee, names)| {
                names.iter().any(|n| n == name)
                    // A copy reads its own pointer argument before the call.
                    // A different call in this loop may have run on an earlier iteration.
                    && (call.end_byte() <= at.start_byte()
                        || (self.lang == Lang::Cpp && same_assignment_rhs(*call, at))
                        || (shares_loop(*call, at)
                            && !call_args(*call).iter().any(|arg| strip_parens(*arg).id() == at.id())))
                    && self.call_may_rebind(callee)
                    && !((copy_fn(callee).is_some()
                        || allocator_size_args(callee).is_some()
                        || is_c_library_reader(callee))
                        && lengths.library_call(self.root, *call, callee))
            })
    }

    /// Statements that rebind `name`.
    fn writes_of(&self, name: &str) -> &[Node<'t>] {
        self.writes.get(name).map_or(&[], Vec::as_slice)
    }
}

/// C++ evaluates an assignment's right operand before its left operand.
fn same_assignment_rhs(call: Node, index: Node) -> bool {
    if call.start_byte() <= index.end_byte() {
        return false;
    }
    let mut n = index;
    while let Some(parent) = n.parent() {
        if parent.kind().ends_with("_statement") {
            break;
        }
        if parent.kind() == "assignment_expression"
            && parent.child_by_field_name("left") == Some(n)
            && parent.end_byte() >= call.end_byte()
        {
            return true;
        }
        n = parent;
    }
    false
}

/// The identifier a declarator declares.
fn declarator_identifier(mut d: Node) -> Option<Node> {
    for _ in 0..16 {
        match d.kind() {
            "identifier" => return Some(d),
            "init_declarator"
            | "pointer_declarator"
            | "array_declarator"
            | "reference_declarator"
            | "parenthesized_declarator"
            | "attributed_declarator" => {
                d = d
                    .child_by_field_name("declarator")
                    .or_else(|| d.named_child(0))?;
            }
            _ => return None,
        }
    }
    None
}

/// A C macro name by convention: no lower case letter.
fn looks_like_macro(name: &str) -> bool {
    name.bytes().any(|b| b.is_ascii_uppercase()) && !name.bytes().any(|b| b.is_ascii_lowercase())
}

/// Names of the function-like macros a file defines outside function
/// bodies.
fn function_like_macros<'c>(root: Node, code: &'c [u8]) -> HashSet<&'c str> {
    let mut out = HashSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "preproc_function_def" => {
                if let Some(name) = n
                    .child_by_field_name("name")
                    .and_then(|m| m.utf8_text(code).ok())
                {
                    out.insert(name);
                }
            }
            "translation_unit"
            | "preproc_if"
            | "preproc_ifdef"
            | "preproc_else"
            | "preproc_elif"
            | "preproc_elifdef"
            | "linkage_specification"
            | "declaration_list"
            | "namespace_definition" => {
                let mut cursor = n.walk();
                stack.extend(n.named_children(&mut cursor));
            }
            _ => {}
        }
    }
    out
}

/// Whether every `goto` of the function jumps to the statement right after
/// it.  The CFG does not follow other jumps, so the SSA definitions reaching
/// a read could be wrong.
fn gotos_are_trivial(body: Node, code: &[u8]) -> bool {
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        if n.kind() == "goto_statement" {
            let Some(label) = n.child_by_field_name("label") else {
                return false;
            };
            let mut next = n.next_named_sibling();
            while next.is_some_and(|x| x.kind() == "comment") {
                next = next.and_then(|x| x.next_named_sibling());
            }
            let lands_next = next.is_some_and(|x| {
                x.kind() == "labeled_statement"
                    && x.child_by_field_name("label")
                        .is_some_and(|l| l.utf8_text(code).ok() == label.utf8_text(code).ok())
            });
            if !lands_next {
                return false;
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// C library functions that always return to their caller, spelled in
/// lower case (an upper case spelling is a macro of unknown body).
fn always_returns(name: &str) -> bool {
    let lower_case = !name.bytes().any(|b| b.is_ascii_uppercase());
    lower_case
        && (copy_fn(name).is_some()
            || allocator_size_args(name).is_some()
            || is_c_library_reader(name)
            || matches!(
                name,
                "tolower"
                    | "toupper"
                    | "towlower"
                    | "towupper"
                    | "isalpha"
                    | "isdigit"
                    | "isalnum"
                    | "isspace"
                    | "isupper"
                    | "islower"
                    | "isxdigit"
                    | "isprint"
                    | "abs"
                    | "labs"
                    | "rand"
                    | "getc"
                    | "fgetc"
                    | "getchar"
                    | "strchr"
                    | "memchr"
                    | "fprintf"
            ))
}

/// C library functions that take a pointer by value only.
fn is_c_library_reader(name: &str) -> bool {
    matches!(
        name,
        "strlen"
            | "wcslen"
            | "strcpy"
            | "wcscpy"
            | "strcat"
            | "wcscat"
            | "printf"
            | "wprintf"
            | "puts"
            | "fputs"
            | "free"
            | "strcmp"
            | "strncmp"
            | "memcmp"
    )
}

/// Whether some loop statement contains both nodes.
fn shares_loop(a: Node, b: Node) -> bool {
    let mut cur = a.parent();
    while let Some(n) = cur {
        if matches!(
            n.kind(),
            "for_statement" | "while_statement" | "do_statement" | "for_range_loop"
        ) && n.start_byte() <= b.start_byte()
            && b.end_byte() <= n.end_byte()
        {
            return true;
        }
        if n.kind() == "function_definition" {
            return false;
        }
        cur = n.parent();
    }
    false
}

/// Per-body state: the SSA form the checks read and the solved extents.
struct BodyFacts<'a, 't, 'c> {
    cfg: &'a Cfg,
    entry: NodeIndex,
    ssa: &'a SsaBody,
    defs: DefIndex<'a>,
    syn: FnSyntax<'t, 'c>,
    hidden: HiddenWrites<'t, 'c>,
    root: Node<'t>,
    cache: HashMap<(SsaValue, bool), ExtentFact>,
    /// Per name, whether the SSA form has a definition for each statement
    /// that rebinds it.
    seen_writes: std::cell::RefCell<HashMap<String, bool>>,
    lengths: Lengths<'a, 't, 'c>,
}

/// Values a walk over the definitions of one variable visits before it
/// gives up.
const MAX_DEF_WALK: usize = 256;

impl<'a, 't, 'c> BodyFacts<'a, 't, 'c> {
    fn new(
        body: &'a BodyCfg,
        ssa: &'a SsaBody,
        fn_body: Node<'t>,
        file: &'a BufferFile<'t, 'c>,
        inactive: HashSet<usize>,
    ) -> Self {
        let BufferFile {
            root, code, lang, ..
        } = *file;
        let lengths = Lengths::new(fn_body, code, &file.names, inactive);
        BodyFacts {
            cfg: &body.graph,
            entry: body.entry,
            ssa,
            defs: DefIndex::new(ssa),
            syn: FnSyntax {
                body: fn_body,
                code,
                literal_paths: false,
            },
            hidden: HiddenWrites::collect(fn_body, root, code, lang, &lengths),
            root,
            cache: HashMap::new(),
            seen_writes: std::cell::RefCell::new(HashMap::new()),
            lengths,
        }
    }

    fn scope(&self) -> Scope<'_, 't, 'c> {
        Scope {
            syn: &self.syn,
            lang: self.hidden.lang,
            cfg: self.cfg,
            entry: self.entry,
            root: self.root,
        }
    }

    /// Length fact of the buffer `e` names, read where `e` is.
    fn string_length(&self, e: Node<'t>, width: Width) -> Option<LengthFact> {
        self.lengths.length_at(self.scope(), e, width)
    }

    /// Fold `e`, read at CFG node `at`: besides literals and `sizeof`, a
    /// `strlen` or `wcslen` of a buffer with a known length, and a local
    /// integer whose every reaching definition folds.
    fn eval_at(&self, e: Node<'t>, at: NodeIndex) -> Option<Quantity> {
        self.eval_in(e, at, 0)
    }

    fn eval_in(&self, e: Node<'t>, at: NodeIndex, depth: usize) -> Option<Quantity> {
        self.syn
            .eval_with(e, depth, &mut |leaf, d| self.eval_leaf(leaf, at, d))
    }

    fn eval_leaf(&self, n: Node<'t>, at: NodeIndex, depth: usize) -> Option<Quantity> {
        match n.kind() {
            "call_expression" => {
                let name = callee_name(n, self.syn.code)?;
                if self.lengths.redefined(self.root, n, name) {
                    return None;
                }
                let width = match name {
                    "strlen" => Width::Narrow,
                    "wcslen" => Width::Wide,
                    _ => return None,
                };
                let [arg] = call_args(n)[..] else {
                    return None;
                };
                let (len, _) = self.string_length(arg, width)?.bounded()?;
                Some(Quantity {
                    unit: None,
                    count: len,
                })
            }
            "identifier" => self.int_value(n, at, depth),
            _ => None,
        }
    }

    /// Value of the local integer `ident` read at CFG node `at`: the hull of
    /// what each SSA definition reaching the read assigns, when nothing
    /// writes it behind the SSA form.
    fn int_value(&self, ident: Node<'t>, at: NodeIndex, depth: usize) -> Option<Quantity> {
        self.fold_int(ident, at, |rhs, at, _| self.eval_in(rhs, at, depth + 1))
    }

    fn fold_int(
        &self,
        ident: Node<'t>,
        at: NodeIndex,
        mut fold: impl FnMut(Node<'t>, NodeIndex, LocalDecl<'t>) -> Option<Quantity>,
    ) -> Option<Quantity> {
        let name = self.syn.text(ident);
        let decl = self.syn.lookup(name, ident)?;
        let inner = match decl.declarator.kind() {
            "init_declarator" => decl.declarator.child_by_field_name("declarator")?,
            _ => decl.declarator,
        };
        if inner.kind() != "identifier" || !self.follows_ssa(name, decl, ident) {
            return None;
        }
        let v = self
            .value_read_at(at, name)
            .or_else(|| self.value_reaching(at, name))
            .filter(|v| self.defs_match_decl(*v, name, decl))?;
        let mut acc: Option<Quantity> = None;
        let mut stack = vec![v];
        let mut seen: HashSet<SsaValue> = HashSet::new();
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            if seen.len() > MAX_DEF_WALK {
                return None;
            }
            let inst = self.defs.get(x)?;
            if let SsaOp::Phi(ops) = &inst.op {
                stack.extend(ops.iter().map(|(_, o)| *o));
                continue;
            }
            let (def, _) = self.def_decl(inst, name)?;
            let rhs = match def.kind() {
                "assignment_expression"
                    if def
                        .child_by_field_name("operator")
                        .is_some_and(|o| self.syn.text(o) == "=")
                        && def
                            .child_by_field_name("left")
                            .map(strip_parens)
                            .is_some_and(|l| l.kind() == "identifier") =>
                {
                    def.child_by_field_name("right")?
                }
                "init_declarator" => def.child_by_field_name("value")?,
                _ => return None,
            };
            let q = fold(rhs, inst.cfg_node, decl)?;
            acc = Some(match acc {
                None => q,
                Some(a) if a.unit == q.unit => Quantity {
                    unit: a.unit,
                    count: a.count.join(&q.count),
                },
                Some(_) => return None,
            });
        }
        acc
    }

    fn var_of(&self, v: SsaValue) -> Option<&'a str> {
        self.ssa
            .value_defs
            .get(v.0 as usize)
            .and_then(|d| d.var_name.as_deref())
    }

    /// Whether the pointer `name`, declared by `decl` and read at `at`, is
    /// written only where its SSA definitions show: not `static` (a previous
    /// call left its value), no hidden write ([`HiddenWrites::may_change`]),
    /// and every statement rebinding it lowered to a definition at the CFG
    /// node holding it.
    fn follows_ssa(&self, name: &str, decl: LocalDecl<'t>, at: Node) -> bool {
        if self.syn.is_static_or_extern(decl.decl)
            || self.hidden.may_change(name, at, &self.lengths)
        {
            return false;
        }
        if let Some(seen) = self.seen_writes.borrow().get(name) {
            return *seen;
        }
        // A declarator of a plain name without an initializer defines no
        // value: a read it reaches with no other definition is unset.
        let seen = self.hidden.writes_of(name).iter().all(|w| {
            w.kind() == "identifier"
                || self.node_covering(*w).is_some_and(|node| {
                    self.ssa.blocks.iter().any(|b| {
                        b.body
                            .iter()
                            .any(|i| i.cfg_node == node && i.var_name.as_deref() == Some(name))
                    })
                })
        });
        self.seen_writes.borrow_mut().insert(name.to_string(), seen);
        seen
    }

    /// Whether a statement inside CFG node `node` rebinds `name`.  A read
    /// in the same node may then see either value.
    fn node_rebinds(&self, node: NodeIndex, name: &str) -> bool {
        let (s, e) = self.cfg[node].ast.span;
        self.hidden
            .writes_of(name)
            .iter()
            .any(|w| s <= w.start_byte() && w.end_byte() <= e)
    }

    /// The declaration of the variable the definition `inst` of `name`
    /// writes, with the construct that writes it.
    fn def_decl(&self, inst: &SsaInst, name: &str) -> Option<(Node<'t>, LocalDecl<'t>)> {
        let info = self.cfg.node_weight(inst.cfg_node)?;
        let def = self.defining_construct(info.ast.span, name)?;
        let decl = self.syn.lookup(name, def).or_else(|| {
            // A declaration's own declarator is not visible to itself.
            def.parent()
                .filter(|p| p.kind() == "declaration")
                .and_then(|d| {
                    Some(LocalDecl {
                        decl: d,
                        declarator: self.syn.decl_declarator(d, name)?,
                    })
                })
        })?;
        Some((def, decl))
    }

    /// Whether every definition reaching `v` through phis writes the
    /// variable `decl` declares.  The SSA form keys variables by name, so
    /// the value of a `p` declared in an inner block can reach a read of
    /// an outer `p` after the block.
    fn defs_match_decl(&self, v: SsaValue, name: &str, decl: LocalDecl<'t>) -> bool {
        let mut stack = vec![v];
        let mut seen: HashSet<SsaValue> = HashSet::new();
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            if seen.len() > MAX_DEF_WALK {
                return false;
            }
            let Some(inst) = self.defs.get(x) else {
                continue;
            };
            if let SsaOp::Phi(ops) = &inst.op {
                stack.extend(ops.iter().map(|(_, o)| *o));
                continue;
            }
            match self.def_decl(inst, name) {
                Some((_, d)) if d.decl.id() == decl.decl.id() => {}
                _ => return false,
            }
        }
        true
    }

    /// `ExtentTransfer::Copy` of the value of the pointer `name` that
    /// `inst` reads, when that value is the variable `decl` declares.
    fn copy_of_var(&self, inst: &SsaInst, name: &str, decl: LocalDecl<'t>) -> ExtentTransfer {
        match self.copy_of(inst, name) {
            ExtentTransfer::Copy(u) if self.defs_match_decl(u, name, decl) => {
                ExtentTransfer::Copy(u)
            }
            _ => ExtentTransfer::Seed(ExtentFact::Top),
        }
    }

    /// The value a read of `name` at CFG node `node` sees. Phi operands
    /// are read on the incoming edges, not at the node the phi sits on.
    fn value_read_at(&self, node: NodeIndex, name: &str) -> Option<SsaValue> {
        let mut found: Option<SsaValue> = None;
        for block in &self.ssa.blocks {
            for inst in &block.body {
                if inst.cfg_node != node {
                    continue;
                }
                for u in inst.uses_iter() {
                    if self.var_of(u) == Some(name) {
                        match found {
                            None => found = Some(u),
                            Some(f) if f == u => {}
                            Some(_) => return None,
                        }
                    }
                }
            }
        }
        found
    }

    /// The value of `name` reaching CFG node `node` when no instruction there
    /// reads it, as for a loop or `if` condition, which lowers to no
    /// instruction.  Walks back from the node to the definitions reaching
    /// it; more than one without a phi joining them gives `None`.
    fn value_reaching(&self, node: NodeIndex, name: &str) -> Option<SsaValue> {
        let blocks = &self.ssa.blocks;
        let (start, pos) = blocks.iter().enumerate().find_map(|(bi, b)| {
            b.body
                .iter()
                .position(|i| i.cfg_node == node)
                .or_else(|| match &b.terminator {
                    Terminator::Branch { cond, .. } if *cond == node => Some(b.body.len()),
                    _ => None,
                })
                .map(|p| (bi, p))
        })?;
        let defines = |i: &SsaInst| i.var_name.as_deref() == Some(name);
        let last_def = |b: &SsaBlock, upto: usize| {
            b.body[..upto]
                .iter()
                .rev()
                .chain(b.phis.iter().rev())
                .find(|i| defines(i))
                .map(|i| i.value)
        };
        if let Some(v) = last_def(&blocks[start], pos) {
            return Some(v);
        }
        let mut found: Option<SsaValue> = None;
        let mut seen: HashSet<usize> = HashSet::new();
        let mut stack: Vec<usize> = blocks[start].preds.iter().map(|p| p.0 as usize).collect();
        while let Some(bi) = stack.pop() {
            if !seen.insert(bi) {
                continue;
            }
            if seen.len() > MAX_DEF_WALK {
                return None;
            }
            let b = blocks.get(bi)?;
            match last_def(b, b.body.len()) {
                Some(v) if found.is_none_or(|f| f == v) => found = Some(v),
                Some(_) => return None,
                None if b.preds.is_empty() => return None,
                None => stack.extend(b.preds.iter().map(|p| p.0 as usize)),
            }
        }
        found
    }

    fn node_covering(&self, n: Node) -> Option<NodeIndex> {
        node_covering(self.cfg, n)
    }

    /// The single statement-level construct in `span` that defines `name`.
    fn defining_construct(&self, span: (usize, usize), name: &str) -> Option<Node<'t>> {
        let (start, end) = span;
        if start >= end {
            return None;
        }
        let top = self.root.descendant_for_byte_range(start, end)?;
        let mut found: Option<Node<'t>> = None;
        let mut stack = vec![top];
        while let Some(n) = stack.pop() {
            if n.end_byte() <= start || n.start_byte() >= end {
                continue;
            }
            let hit = match n.kind() {
                "init_declarator" | "array_declarator" | "pointer_declarator" | "identifier"
                    if n.parent().is_some_and(|p| p.kind() == "declaration")
                        && self
                            .syn
                            .declarator_name(n)
                            .is_some_and(|id| self.syn.text(id) == name) =>
                {
                    true
                }
                "assignment_expression" => n
                    .child_by_field_name("left")
                    .and_then(|l| base_identifier(strip_parens(l)))
                    .is_some_and(|id| self.syn.text(id) == name),
                "update_expression" => n
                    .child_by_field_name("argument")
                    .and_then(|a| base_identifier(strip_parens(a)))
                    .is_some_and(|id| self.syn.text(id) == name),
                "lambda_expression" => {
                    continue;
                }
                _ => false,
            };
            if hit {
                if found.replace(n).is_some() {
                    return None;
                }
                // A definition nested in this one (`p = q = buf`) is its own
                // construct; keep looking below.
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        found
    }

    /// What the definition `inst` does to the extent of its value.
    fn transfer(&self, inst: &SsaInst) -> ExtentTransfer {
        let top = ExtentTransfer::Seed(ExtentFact::Top);
        // A declaration without initializer lowers to a named `Nop`.
        if !matches!(
            inst.op,
            SsaOp::Assign(_) | SsaOp::Call { .. } | SsaOp::Const(_) | SsaOp::Nop
        ) {
            return top;
        }
        let Some(name) = inst.var_name.as_deref() else {
            return top;
        };
        // The declaration of the name must be a local of this function.
        let Some((def, decl)) = self.def_decl(inst, name) else {
            return top;
        };
        let shape = self.syn.shape(decl);
        if let LocalShape::Array { elem, len } = shape {
            return ExtentTransfer::Seed(ExtentFact::known(Size::exact(elem, len)));
        }
        // Nothing may write the pointer behind the SSA form.
        if !matches!(shape, LocalShape::Pointer { .. }) || !self.follows_ssa(name, decl, def) {
            return top;
        }
        match def.kind() {
            "assignment_expression" => {
                let left = strip_parens(def.child_by_field_name("left").unwrap_or(def));
                if left.kind() != "identifier" {
                    // A store through the pointer (`p[0] = 0`, `p->f = x`)
                    // leaves the pointer as it was.
                    return self.copy_of_var(inst, name, decl);
                }
                let op = def
                    .child_by_field_name("operator")
                    .map(|o| self.syn.text(o));
                if op != Some("=") {
                    return top;
                }
                match def.child_by_field_name("right") {
                    Some(v) => self.value_transfer(inst, v),
                    None => top,
                }
            }
            "update_expression" => {
                let arg = strip_parens(def.child_by_field_name("argument").unwrap_or(def));
                if arg.kind() == "identifier" {
                    top
                } else {
                    self.copy_of_var(inst, name, decl)
                }
            }
            _ => {
                // A declarator of a pointer that is not `static`.
                let init = if def.kind() == "init_declarator" {
                    def.child_by_field_name("value")
                } else {
                    None
                };
                match init {
                    Some(v) => self.value_transfer(inst, v),
                    // `T *p;` at block scope holds no object yet.
                    None => ExtentTransfer::Seed(ExtentFact::Bottom),
                }
            }
        }
    }

    /// The operand of `inst` holding `name`'s previous value.
    fn copy_of(&self, inst: &SsaInst, name: &str) -> ExtentTransfer {
        let mut found = None;
        for u in inst.uses_iter() {
            if self.var_of(u) == Some(name) {
                if found.is_some_and(|f| f != u) {
                    return ExtentTransfer::Seed(ExtentFact::Top);
                }
                found = Some(u);
            }
        }
        match found {
            Some(u) => ExtentTransfer::Copy(u),
            None => ExtentTransfer::Seed(ExtentFact::Top),
        }
    }

    /// Extent of the object a pointer expression assigned by `inst` refers
    /// to.
    fn value_transfer(&self, inst: &SsaInst, v: Node<'t>) -> ExtentTransfer {
        let top = ExtentTransfer::Seed(ExtentFact::Top);
        let v = strip(v);
        match v.kind() {
            "null" | "nullptr" => ExtentTransfer::Seed(ExtentFact::Bottom),
            "number_literal" if parse_c_int(self.syn.text(v)) == Some(0) => {
                ExtentTransfer::Seed(ExtentFact::Bottom)
            }
            "identifier" => {
                let name = self.syn.text(v);
                if name == "NULL" {
                    return ExtentTransfer::Seed(ExtentFact::Bottom);
                }
                let Some(d) = self.syn.lookup(name, v) else {
                    return top;
                };
                match self.syn.shape(d) {
                    LocalShape::Array { elem, len } => {
                        ExtentTransfer::Seed(ExtentFact::known(Size::exact(elem, len)))
                    }
                    LocalShape::Pointer { .. } if self.follows_ssa(name, d, v) => {
                        self.copy_of_var(inst, name, d)
                    }
                    _ => top,
                }
            }
            "call_expression" => {
                let Some(callee) = callee_name(v, self.syn.code) else {
                    return top;
                };
                let Some(idx) = allocator_size_args(callee) else {
                    return top;
                };
                if !self.lengths.library_call(self.root, v, callee) {
                    return top;
                }
                let args = call_args(v);
                let mut total: Option<Quantity> = None;
                for i in idx {
                    let Some(q) = args.get(*i).and_then(|a| self.syn.eval(*a)) else {
                        return top;
                    };
                    total = match total {
                        None => Some(q),
                        Some(t) => {
                            combine("*", t, q).and_then(|product| self.syn.checked_count(product))
                        }
                    };
                }
                let size = total.and_then(|q| q.as_size(&Unit::Byte));
                ExtentTransfer::Seed(ExtentFact::known(size))
            }
            "new_expression" => {
                let (Some(ty), Some(d)) = (
                    v.child_by_field_name("type"),
                    v.child_by_field_name("declarator"),
                ) else {
                    return top;
                };
                // `new T[N]`; `new T[N][M]` nests a second declarator.
                if d.named_child_count() != 1 || v.child_by_field_name("placement").is_some() {
                    return top;
                }
                let len = d
                    .child_by_field_name("length")
                    .and_then(|l| self.syn.eval(l))
                    .filter(|q| q.unit.is_none());
                match len.zip(self.syn.element_type(self.syn.text(ty))) {
                    Some((q, unit)) => {
                        ExtentTransfer::Seed(ExtentFact::known(Size::new(unit, q.count)))
                    }
                    None => top,
                }
            }
            _ => top,
        }
    }

    /// Extent of the object the expression `e`, read at `node`, refers to.
    fn extent_at(&mut self, node: NodeIndex, e: Node<'t>, require_object: bool) -> ExtentFact {
        let e = strip(e);
        if e.kind() != "identifier" {
            return ExtentFact::Top;
        }
        let name = self.syn.text(e);
        let Some(decl) = self.syn.lookup(name, e) else {
            return ExtentFact::Top;
        };
        match self.syn.shape(decl) {
            LocalShape::Array { elem, len } => ExtentFact::known(Size::exact(elem, len)),
            LocalShape::Pointer { .. } => {
                if !self.follows_ssa(name, decl, e) || self.node_rebinds(node, name) {
                    return ExtentFact::Top;
                }
                let Some(v) = self
                    .value_read_at(node, name)
                    .filter(|v| self.defs_match_decl(*v, name, decl))
                else {
                    return ExtentFact::Top;
                };
                let key = (v, require_object);
                if let Some(f) = self.cache.get(&key) {
                    return f.clone();
                }
                let facts = solve_extents(&self.defs, &[v], |inst| match self.transfer(inst) {
                    // A missing object contributes no too-small allocation, but it
                    // cannot establish capacity for a proof about every path.
                    ExtentTransfer::Seed(ExtentFact::Bottom) if require_object => {
                        ExtentTransfer::Seed(ExtentFact::Top)
                    }
                    other => other,
                });
                let f = facts.get(&v).cloned().unwrap_or(ExtentFact::Top);
                self.cache.insert(key, f.clone());
                f
            }
            LocalShape::Other => ExtentFact::Top,
        }
    }
}

/// Innermost CFG node whose span covers `n`.
fn node_covering(cfg: &Cfg, n: Node) -> Option<NodeIndex> {
    let (start, end) = (n.start_byte(), n.end_byte());
    let mut best: Option<(usize, NodeIndex)> = None;
    for idx in cfg.node_indices() {
        let (s, e) = cfg[idx].ast.span;
        if s <= start && end <= e && best.is_none_or(|(w, _)| e - s < w) {
            best = Some((e - s, idx));
        }
    }
    best.map(|(_, i)| i)
}

/// The identifier at the root of `a[i]`, `a->f`, `*a`, or `a` itself.
fn base_identifier(mut e: Node) -> Option<Node> {
    for _ in 0..16 {
        e = strip_parens(e);
        match e.kind() {
            "identifier" => return Some(e),
            "subscript_expression" => e = e.child_by_field_name("argument")?,
            "field_expression" => e = e.child_by_field_name("argument")?,
            "pointer_expression" => e = e.child_by_field_name("argument")?,
            _ => return None,
        }
    }
    None
}

/// The `function_definition` body of a function body CFG.
fn function_body<'t>(body: &BodyCfg, root: Node<'t>) -> Option<Node<'t>> {
    if body.meta.kind != BodyKind::NamedFunction {
        return None;
    }
    let (s, e) = body.meta.span;
    let mut n = root.descendant_for_byte_range(s, e)?;
    while n.kind() != "function_definition" {
        n = n.parent()?;
    }
    if n.start_byte() > s || n.end_byte() < e {
        return None;
    }
    n.child_by_field_name("body")
}

fn lang_ok(lang: Lang) -> bool {
    matches!(lang, Lang::C | Lang::Cpp) && crate::abstract_interp::is_enabled()
}

#[derive(Default)]
struct BufferOperations<'t> {
    calls: Vec<Node<'t>>,
    loops: Vec<Node<'t>>,
    stores: Vec<constant_index::IndexedWrite<'t>>,
    subtracts_literal: bool,
}

/// Collect candidate operations in one body, without entering lambdas.
fn collect<'t>(body: Node<'t>, code: &[u8], lang: Lang) -> BufferOperations<'t> {
    let mut ops = BufferOperations::default();
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "lambda_expression" => continue,
            "call_expression" => {
                if callee_name(n, code).is_some_and(|name| {
                    copy_fn(name).is_some() || matches!(name, "wcscpy" | "wcscat")
                }) && evaluated_copy(n, code, lang)
                {
                    ops.calls.push(n);
                }
            }
            "for_statement" => ops.loops.push(n),
            "expression_statement" => {
                if let Some(store) = constant_index::indexed_assignment(n) {
                    ops.stores.push(store);
                }
            }
            "binary_expression" if !ops.subtracts_literal => {
                ops.subtracts_literal = n
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "-")
                    && n.child_by_field_name("right")
                        .is_some_and(|rhs| strip_parens(rhs).kind() == "number_literal");
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    ops.calls.sort_by_key(|n| n.start_byte());
    ops.loops.sort_by_key(|n| n.start_byte());
    ops
}

/// Type inquiries do not call a copy appearing in their operand. A C
/// variably modified type can still evaluate its array bound.
fn evaluated_copy(call: Node, code: &[u8], lang: Lang) -> bool {
    let mut in_array_bound = false;
    let mut parent = call.parent();
    while let Some(n) = parent {
        if n.kind().ends_with("_statement") || n.kind() == "function_definition" {
            break;
        }
        if lang == Lang::C && matches!(n.kind(), "array_declarator" | "abstract_array_declarator") {
            in_array_bound = true;
        }
        if !in_array_bound
            && (crate::cfg::is_c_unevaluated_operand(n, code)
                || (lang == Lang::Cpp
                    && (matches!(n.kind(), "noexcept" | "requires_expression")
                        || (n.kind() == "call_expression"
                            && callee_name(n, code) == Some("noexcept")))))
        {
            return false;
        }
        parent = n.parent();
    }
    true
}

fn finding(
    span: (usize, usize),
    node: NodeIndex,
    confidence: Confidence,
    message: String,
) -> CfgFinding {
    CfgFinding {
        rule_id: RULE_ID.to_string(),
        severity: Severity::High,
        confidence,
        span,
        message,
        evidence: vec![node],
        score: None,
        #[cfg(not(feature = "dynamic"))]
        quality: false,
    }
}

/// Bounded copies and counted loop writes of `body` that write past the
/// proven capacity of their destination.
pub fn findings(body: &BodyCfg, root: Node, code: &[u8], lang: Lang) -> Vec<CfgFinding> {
    findings_in_file(body, &BufferFile::new(root, code, lang))
}

/// File-wide declarations used by the per-body C and C++ buffer analysis.
pub(crate) struct BufferFile<'t, 'c> {
    root: Node<'t>,
    code: &'c [u8],
    lang: Lang,
    names: std::cell::OnceCell<FileNames<'t, 'c>>,
}

impl<'t, 'c> BufferFile<'t, 'c> {
    pub(crate) fn new(root: Node<'t>, code: &'c [u8], lang: Lang) -> Self {
        Self {
            root,
            code,
            lang,
            names: std::cell::OnceCell::new(),
        }
    }
}

pub(crate) fn findings_in_file(body: &BodyCfg, file: &BufferFile) -> Vec<CfgFinding> {
    let BufferFile {
        root, code, lang, ..
    } = *file;
    if !lang_ok(lang) {
        return Vec::new();
    }
    let Some(fn_body) = function_body(body, root) else {
        return Vec::new();
    };
    let BufferOperations {
        calls,
        loops,
        stores,
        subtracts_literal,
    } = collect(fn_body, code, lang);
    // Only writes with a constant length into a local array or pointer can
    // be proven; the SSA form is built only when there is one.
    let syn = FnSyntax {
        body: fn_body,
        code,
        literal_paths: false,
    };
    // A bound read from `strlen` or `wcslen` folds only with the string
    // length facts, which need the SSA form too.
    let names = length_names(fn_body, code);
    let calls: Vec<Node> = calls
        .into_iter()
        .filter(|c| {
            if matches!(callee_name(*c, code), Some("wcscpy" | "wcscat")) {
                return call_args(*c).first().is_some_and(|dest| {
                    strip_parens(*dest).kind() == "identifier"
                        && syn.element_unit(*dest) == Some(Unit::of_type("wchar_t"))
                });
            }
            copy_call(&syn, *c).is_some_and(|(dest, bound, spec)| {
                syn.eval(bound)
                    .and_then(|q| q.as_size(&copy_unit(&syn, dest, spec)))
                    .is_some()
                    || mentions_length(bound, code, &names)
            })
        })
        .collect();
    let loops: Vec<_> = loops
        .into_iter()
        .filter_map(|l| {
            let cl = counted_loop(&syn, l)?;
            let capacity_bound = syn.eval(cl.bound).is_some_and(|q| q.unit.is_none())
                || mentions_length(cl.bound, code, &names);
            // The underwrite check can also prove a named integer bound after
            // applying the conversion at each reaching definition.
            let bound = strip_parens(cl.bound);
            (capacity_bound
                || (subtracts_literal
                    && bound.kind() == "identifier"
                    && syn.lookup(syn.text(bound), bound).is_some()))
            .then_some((l, cl, capacity_bound))
        })
        .collect();
    let stores: Vec<_> = stores
        .into_iter()
        .filter_map(|store| {
            let decl = syn.lookup(syn.text(store.array), store.array)?;
            let array = decl
                .declarator
                .child_by_field_name("declarator")
                .filter(|_| decl.declarator.kind() == "init_declarator")
                .unwrap_or(decl.declarator);
            if array.kind() != "array_declarator"
                || array.child_by_field_name("declarator")?.kind() != "identifier"
                || syn.has_storage_class(decl.decl, &["extern"])
            {
                return None;
            }
            let size = array.child_by_field_name("size");
            let literal = match size {
                Some(n) => parse_c_int(syn.text(strip_parens(n))),
                None => match syn.shape(decl) {
                    LocalShape::Array { len, .. } => Some(len),
                    _ => return None,
                },
            };
            if literal.is_some_and(|len| store.literal_index(&syn).is_some_and(|i| i < len)) {
                return None;
            }
            Some((store, literal, size))
        })
        .collect();
    if (calls.is_empty() && loops.is_empty() && stores.is_empty())
        || !gotos_are_trivial(fn_body, code)
    {
        return Vec::new();
    }
    let Some(ssa) = super::go_values::lower_unpropagated(body) else {
        return Vec::new();
    };
    let mut facts = BodyFacts::new(body, &ssa, fn_body, file, HashSet::new());
    let mut out = Vec::new();
    if !stores.is_empty() {
        let reachable = constant_index::reachable_writes(&facts);
        for (store, literal, size) in stores {
            let len = literal.or_else(|| offsets::constant(&facts, size?, &mut 32));
            if let Some(len) = len.filter(|len| *len > 0)
                && let Some(finding) = constant_index::check(&facts, store, len, &reachable)
            {
                out.push(finding);
            }
        }
    }
    for call in calls {
        if let Some(f) = check_call(&mut facts, call) {
            out.push(f);
        }
    }
    for (l, cl, capacity_bound) in loops {
        out.extend(check_loop(&mut facts, l, cl, capacity_bound));
    }
    out
}

/// Names the function assigns from an expression that calls `strlen` or
/// `wcslen`.
fn length_names<'c>(body: Node, code: &'c [u8]) -> HashSet<&'c str> {
    let mut out = HashSet::new();
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        let (target, value) = match n.kind() {
            "assignment_expression" => (
                n.child_by_field_name("left").map(strip_parens),
                n.child_by_field_name("right"),
            ),
            "init_declarator" => (
                n.child_by_field_name("declarator"),
                n.child_by_field_name("value"),
            ),
            _ => (None, None),
        };
        if let (Some(t), Some(v)) = (target, value)
            && t.kind() == "identifier"
            && calls_length(v, code)
            && let Ok(name) = t.utf8_text(code)
        {
            out.insert(name);
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    out
}

/// Whether `e` calls `strlen` or `wcslen`.
fn calls_length(e: Node, code: &[u8]) -> bool {
    let mut stack = vec![e];
    while let Some(n) = stack.pop() {
        if n.kind() == "call_expression"
            && callee_name(n, code).is_some_and(|c| c == "strlen" || c == "wcslen")
        {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// Whether folding `e` may need a string length: it calls `strlen` or
/// `wcslen`, or reads a name assigned from such a call.
fn mentions_length(e: Node, code: &[u8], names: &HashSet<&str>) -> bool {
    if calls_length(e, code) {
        return true;
    }
    let mut stack = vec![e];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" && n.utf8_text(code).is_ok_and(|t| names.contains(t)) {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// A bounded copy call into a local array or pointer: its destination, its
/// bound argument and the callee.
fn copy_call<'t>(
    syn: &FnSyntax<'t, '_>,
    call: Node<'t>,
) -> Option<(Node<'t>, Node<'t>, &'static CopyFn)> {
    let spec = copy_fn(callee_name(call, syn.code)?)?;
    let args = call_args(call);
    let dest = *args.first()?;
    let bound = *args.get(spec.bound_arg)?;
    let d = strip(dest);
    if d.kind() != "identifier" {
        return None;
    }
    match syn.shape(syn.lookup(syn.text(d), d)?) {
        LocalShape::Array { .. } | LocalShape::Pointer { .. } => Some((dest, bound, spec)),
        LocalShape::Other => None,
    }
}

/// Unit in which this call's bound measures its destination.
fn copy_unit(syn: &FnSyntax, dest: Node, spec: &CopyFn) -> Unit {
    match spec.unit {
        BoundUnit::Bytes => Unit::Byte,
        BoundUnit::Wide => Unit::of_type("wchar_t"),
        BoundUnit::Chars => match syn.element_unit(dest) {
            Some(u @ Unit::Type(_)) if &*u_name(&u) == "wchar_t" => u,
            _ => Unit::Byte,
        },
    }
}

fn check_call<'t>(facts: &mut BodyFacts<'_, 't, '_>, call: Node<'t>) -> Option<CfgFinding> {
    let name = callee_name(call, facts.syn.code)?;
    if matches!(name, "wcscpy" | "wcscat") {
        return check_wide_string_copy(facts, call, name);
    }
    let (dest, bound, spec) = copy_call(&facts.syn, call)?;
    let unit = copy_unit(&facts.syn, dest, spec);
    if facts.syn.eval(bound).is_none()
        && facts
            .lengths
            .redefined_unless(facts.root, call, name, |target| {
                copy_fn(target).is_some_and(|other| {
                    target == other.name
                        && (target == name || !facts.lengths.redefined(facts.root, call, target))
                        && other.bound_arg == spec.bound_arg
                        && other.kind == spec.kind
                        && copy_unit(&facts.syn, dest, other) == unit
                })
            })
    {
        return None;
    }
    let node = facts.node_covering(call)?;
    let need = facts.eval_at(bound, node)?.as_size(&unit)?;
    let cap = facts.extent_at(node, dest, false);
    if !cap.some_definition_too_small(&need) {
        return None;
    }
    let smallest = cap.smallest()?;
    let dest_text = facts.syn.text(strip(dest));
    let message = match spec.kind {
        WriteKind::Exact => format!(
            "{name} writes {need} into `{dest_text}`, which points to a buffer of {smallest}"
        ),
        WriteKind::Limit => {
            format!("{name} is bounded by {need}, more than the {smallest} `{dest_text}` points to")
        }
    };
    let confidence = match spec.kind {
        WriteKind::Exact => Confidence::High,
        WriteKind::Limit => Confidence::Medium,
    };
    Some(finding(
        (call.start_byte(), call.end_byte()),
        node,
        confidence,
        message,
    ))
}

/// An unbounded wide-string operation writes both the source and the final NUL.
/// For concatenation the destination already holds a prefix. Compare the
/// shortest possible result with the destination's capacity in wide elements.
fn check_wide_string_copy<'t>(
    facts: &mut BodyFacts<'_, 't, '_>,
    call: Node<'t>,
    name: &str,
) -> Option<CfgFinding> {
    let args = call_args(call);
    let &[dest, src] = args.as_slice() else {
        return None;
    };
    if !facts.lengths.unshadowed_call(facts.root, call, name)
        || facts
            .lengths
            .redefined_unless(facts.root, call, name, |_| false)
    {
        return None;
    }
    let min_length = |value| {
        let (length, initialized) = facts
            .lengths
            .source(facts.scope(), value, Width::Wide)?
            .bounded()?;
        initialized.then_some(length.lo).flatten()
    };
    let prefix = if name == "wcscat" {
        min_length(dest)?
    } else {
        0
    };
    let count = prefix.checked_add(min_length(src)?)?.checked_add(1)?;
    let need = Size::exact(Unit::of_type("wchar_t"), count)?;
    let node = facts.node_covering(call)?;
    let capacity = facts.extent_at(node, dest, false);
    if !capacity.some_definition_too_small(&need) {
        return None;
    }
    let smallest = capacity.smallest()?;
    let destination = facts.syn.text(dest);
    Some(finding(
        (call.start_byte(), call.end_byte()),
        node,
        Confidence::High,
        format!(
            "{name} needs at least {need} including the terminator, but `{destination}` can point to a buffer of {smallest}"
        ),
    ))
}

fn u_name(u: &Unit) -> Box<str> {
    match u {
        Unit::Byte => "char".into(),
        Unit::Type(t) => t.clone(),
    }
}

/// A counted loop `for (i = s; i < n; i++)` whose body cannot leave early
/// and never writes `i`.
struct CountedLoop<'t> {
    body: Node<'t>,
    var: String,
    counter: Node<'t>,
    initial: Node<'t>,
    start: i64,
    /// `i <= n` rather than `i < n`.
    inclusive: bool,
    cond: Node<'t>,
    /// `n`.
    bound: Node<'t>,
}

impl CountedLoop<'_> {
    /// The largest index the loop reaches when the bound folds to `n`.
    fn max(&self, n: &Quantity) -> Option<IntervalFact> {
        if n.unit.is_some() {
            return None;
        }
        let max = if self.inclusive {
            n.count.clone()
        } else {
            n.count.sub(&IntervalFact::exact(1))
        };
        (max.hi.is_some() && max.lo.is_some_and(|lo| self.start <= lo)).then_some(max)
    }
}

fn counted_loop<'t>(syn: &FnSyntax<'t, '_>, l: Node<'t>) -> Option<CountedLoop<'t>> {
    let init = l.child_by_field_name("initializer")?;
    let (var, initial) = match init.kind() {
        "assignment_expression" => {
            let left = init.child_by_field_name("left")?;
            if left.kind() != "identifier"
                || init.child_by_field_name("operator").map(|o| syn.text(o)) != Some("=")
            {
                return None;
            }
            (left, init.child_by_field_name("right")?)
        }
        "declaration" => {
            let mut cursor = init.walk();
            let ds: Vec<Node> = init
                .children_by_field_name("declarator", &mut cursor)
                .collect();
            let [d] = ds.as_slice() else { return None };
            if d.kind() != "init_declarator" {
                return None;
            }
            let id = d.child_by_field_name("declarator")?;
            if id.kind() != "identifier" {
                return None;
            }
            (id, d.child_by_field_name("value")?)
        }
        _ => return None,
    };
    let name = var.utf8_text(syn.code).ok()?.to_string();
    let start = syn.eval(initial)?;
    let start = start.exact().filter(|_| start.unit.is_none())?;
    let cond = strip_parens(l.child_by_field_name("condition")?);
    if cond.kind() != "binary_expression" {
        return None;
    }
    let op = syn.text(cond.child_by_field_name("operator")?);
    let (lhs, rhs) = (
        strip_parens(cond.child_by_field_name("left")?),
        strip_parens(cond.child_by_field_name("right")?),
    );
    let is_var = |n: Node| n.kind() == "identifier" && syn.text(n) == name.as_str();
    let (counter, op, bound) = if is_var(lhs) {
        (lhs, op, rhs)
    } else if is_var(rhs) {
        (
            rhs,
            match op {
                ">" => "<",
                ">=" => "<=",
                _ => return None,
            },
            lhs,
        )
    } else {
        return None;
    };
    let inclusive = match op {
        "<" => false,
        "<=" => true,
        _ => return None,
    };
    let update = strip_parens(l.child_by_field_name("update")?);
    let steps_by_one = match update.kind() {
        "update_expression" => {
            update.child_by_field_name("operator").map(|o| syn.text(o)) == Some("++")
                && update.child_by_field_name("argument").is_some_and(is_var)
        }
        "assignment_expression" => {
            update.child_by_field_name("operator").map(|o| syn.text(o)) == Some("+=")
                && update.child_by_field_name("left").is_some_and(is_var)
                && update
                    .child_by_field_name("right")
                    .and_then(|r| parse_c_int(syn.text(r)))
                    == Some(1)
        }
        _ => false,
    };
    if !steps_by_one || start < 0 {
        return None;
    }
    let body = l.child_by_field_name("body")?;
    if !body_runs_to_the_end(syn, body, &name) {
        return None;
    }
    Some(CountedLoop {
        body,
        var: name,
        counter,
        initial,
        start,
        inclusive,
        cond,
        bound,
    })
}

/// No statement of the loop body leaves it or skips the rest of an
/// iteration, and nothing in it writes the counter `var`.  A call may not
/// return (`die`, `exit`) or be a macro hiding a `break`, so only library
/// functions that always return are allowed.
fn body_runs_to_the_end(syn: &FnSyntax, body: Node, var: &str) -> bool {
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "break_statement" | "continue_statement" | "goto_statement" | "return_statement"
            | "throw_statement" | "lambda_expression" => return false,
            "call_expression" => {
                if !callee_name(n, syn.code).is_some_and(always_returns) {
                    return false;
                }
            }
            "assignment_expression" => {
                if n.child_by_field_name("left")
                    .map(strip_parens)
                    .is_some_and(|l| l.kind() == "identifier" && syn.text(l) == var)
                {
                    return false;
                }
            }
            "update_expression" => {
                if n.child_by_field_name("argument")
                    .map(strip_parens)
                    .is_some_and(|a| a.kind() == "identifier" && syn.text(a) == var)
                {
                    return false;
                }
            }
            "pointer_expression" => {
                if n.child_by_field_name("operator")
                    .is_some_and(|o| syn.text(o) == "&")
                    && n.child_by_field_name("argument")
                        .map(strip_parens)
                        .is_some_and(|a| a.kind() == "identifier" && syn.text(a) == var)
                {
                    return false;
                }
            }
            "declaration" if syn.decl_declarator(n, var).is_some() => {
                return false;
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// Whether the loop writes the name `dest` itself (not through it).
fn loop_rebinds(syn: &FnSyntax, l: Node, dest: &str) -> bool {
    let mut stack = vec![l];
    while let Some(n) = stack.pop() {
        let target = match n.kind() {
            "assignment_expression" => n.child_by_field_name("left"),
            "update_expression" => n.child_by_field_name("argument"),
            "declaration" => {
                if syn.decl_declarator(n, dest).is_some() {
                    return true;
                }
                None
            }
            _ => None,
        };
        if target
            .map(strip_parens)
            .is_some_and(|t| t.kind() == "identifier" && syn.text(t) == dest)
        {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    false
}

/// The index expression of a subscript: `a[i]` in C, the single index of
/// the C++ `subscript_argument_list`.
fn subscript_index(s: Node) -> Option<Node> {
    if let Some(i) = s.child_by_field_name("index") {
        return Some(i);
    }
    let list = s.child_by_field_name("indices")?;
    (list.named_child_count() == 1)
        .then(|| list.named_child(0))
        .flatten()
}

fn check_loop<'t>(
    facts: &mut BodyFacts<'_, 't, '_>,
    l: Node<'t>,
    cl: CountedLoop<'t>,
    capacity_bound: bool,
) -> Vec<CfgFinding> {
    let mut out = Vec::new();
    // The capacity check reads its bound at the loop header.
    let max = if capacity_bound {
        facts
            .node_covering(cl.cond)
            .and_then(|header| facts.eval_at(cl.bound, header))
            .and_then(|n| cl.max(&n))
    } else {
        None
    };
    let first_index = std::cell::OnceCell::new();
    let (body, var) = (cl.body, &cl.var);
    if facts.hidden.aliased.contains(var) {
        return out;
    }
    // Statements every iteration runs: the body's direct statements.
    let stmts: Vec<Node> = if body.kind() == "compound_statement" {
        let mut cursor = body.walk();
        body.named_children(&mut cursor).collect()
    } else {
        vec![body]
    };
    for stmt in stmts {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        let Some(assign) = stmt
            .named_child(0)
            .filter(|a| a.kind() == "assignment_expression")
        else {
            continue;
        };
        let Some(left) = assign.child_by_field_name("left").map(strip_parens) else {
            continue;
        };
        if left.kind() != "subscript_expression" {
            continue;
        }
        let (Some(base), Some(index)) = (
            left.child_by_field_name("argument").map(strip_parens),
            subscript_index(left).map(strip_parens),
        ) else {
            continue;
        };
        if base.kind() != "identifier"
            || index.kind() != "identifier"
            || facts.syn.text(index) != var.as_str()
        {
            continue;
        }
        let dest = facts.syn.text(base);
        if loop_rebinds(&facts.syn, l, dest) {
            continue;
        }
        let Some(elem) = facts.syn.element_unit(base) else {
            continue;
        };
        let Some(node) = facts.node_covering(assign) else {
            continue;
        };
        // An offset is measured in the destination element type. Prove that
        // the first indexed store is before the object even on the path
        // with the largest pointer offset.
        if let Some(offset) = offsets::upper_offset(facts, node, base, &elem)
            && offset < 0
            && let Some(start) = *first_index.get_or_init(|| offsets::first_index(facts, &cl))
            && let Some(first) = offset.checked_add(start)
            && first < 0
            && !facts
                .lengths
                .macro_can_precede(facts.root, facts.syn.body, assign)
        {
            let distance = first.unsigned_abs();
            let unit = if distance == 1 { "element" } else { "elements" };
            out.push(CfgFinding {
                rule_id: "cfg-buffer-underwrite".into(),
                ..finding(
                    (assign.start_byte(), assign.end_byte()),
                    node,
                    Confidence::High,
                    format!("The first indexed write through `{dest}` is at least {distance} {unit} before its array"),
                )
            });
            continue;
        }
        let Some(max) = &max else { continue };
        let Some(need) = Size::new(elem, max.add(&IntervalFact::exact(1))) else {
            continue;
        };
        let cap = facts.extent_at(node, base, false);
        if !cap.some_definition_too_small(&need) {
            continue;
        }
        let Some(smallest) = cap.smallest() else {
            continue;
        };
        let max_text = match (max.lo, max.hi) {
            (Some(a), Some(b)) if a == b => a.to_string(),
            (Some(a), Some(b)) => format!("{a} to {b}"),
            _ => continue,
        };
        out.push(finding(
            (assign.start_byte(), assign.end_byte()),
            node,
            Confidence::High,
            format!(
                "loop writes `{dest}[{var}]` up to index {max_text}, past the {smallest} `{dest}` points to"
            ),
        ));
    }
    out
}

/// A source-only scan can resolve these calls when the translation unit imports
/// their standard headers and contains no declarations or directives replacing them.
fn imports_format_library(root: Node, call: Node, code: &[u8]) -> bool {
    if root.has_error() {
        return false;
    }
    let mut stdio = false;
    let mut string = false;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() >= call.start_byte() {
            continue;
        }
        match node.kind() {
            "preproc_include" => {
                let path = node
                    .child_by_field_name("path")
                    .map(|p| &code[p.byte_range()]);
                let unconditional = node.parent().is_some_and(|p| p == root);
                match path {
                    Some(b"<stdio.h>" | b"<cstdio>") => stdio |= unconditional,
                    Some(b"<string.h>" | b"<cstring>") => string |= unconditional,
                    Some(
                        b"<stddef.h>" | b"<stdint.h>" | b"<stdlib.h>" | b"<limits.h>"
                        | b"<stdbool.h>" | b"<cstddef>" | b"<cstdint>" | b"<cstdlib>"
                        | b"<climits>",
                    ) => {}
                    _ => return false,
                }
                continue;
            }
            "preproc_def"
            | "preproc_function_def"
            | "preproc_call"
            | "using_declaration"
            | "gnu_asm_expression" => return false,
            "identifier" | "field_identifier" | "type_identifier" => {
                // A block or global prototype can overload a reader or allocator
                // used by the size and escape proofs as well as the copy itself.
                if node.parent().is_some_and(|p| {
                    p.kind() == "function_declarator"
                        && p.child_by_field_name("declarator") == Some(node)
                }) && node.utf8_text(code).is_ok_and(|name| {
                    lengths::models_pointer_arguments(name) || allocator_size_args(name).is_some()
                }) {
                    return false;
                }
                match &code[node.byte_range()] {
                    b"import" | b"_Pragma" | b"__pragma" => return false,
                    b"strcpy" | b"printf"
                        if !node.parent().is_some_and(|p| {
                            p.kind() == "call_expression"
                                && p.child_by_field_name("function") == Some(node)
                        }) =>
                    {
                        return false;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        stack.extend(node.named_children(&mut node.walk()));
    }
    stdio && string
}

/// A standalone printf immediately after a fitting strcpy sees the bytes copied
/// into that local object. Unknown encodings and format directives stay visible.
pub fn fixed_local_format(body: &BodyCfg, root: Node, code: &[u8], lang: Lang, call: Node) -> bool {
    let args = call_args(call);
    let [format] = args.as_slice() else {
        return false;
    };
    let Some(statement) = call.parent().filter(|node| {
        node.kind() == "expression_statement"
            && node
                .parent()
                .is_some_and(|block| block.kind() == "compound_statement")
    }) else {
        return false;
    };
    // Labels, switches and other statements can enter or alter the flow.
    // Comments between two ordinary sibling statements have no effect.
    let Some(previous) =
        std::iter::successors(statement.prev_named_sibling(), |n| n.prev_named_sibling())
            .find(|n| n.kind() != "comment")
            .filter(|n| n.kind() == "expression_statement")
    else {
        return false;
    };
    let Some(copy) = previous
        .named_child(0)
        .filter(|n| n.kind() == "call_expression")
    else {
        return false;
    };
    let copied = call_args(copy);
    let [target, source] = copied.as_slice() else {
        return false;
    };
    if format.kind() != "identifier"
        || target.kind() != "identifier"
        || format.utf8_text(code).ok() != target.utf8_text(code).ok()
        || source.kind() != "string_literal"
    {
        return false;
    }
    let bytes = &code[source.byte_range()];
    let Some(plain) = bytes
        .strip_prefix(b"\"")
        .and_then(|s| s.strip_suffix(b"\""))
    else {
        return false;
    };
    if !plain.iter().all(|c| c.is_ascii_graphic() || *c == b' ')
        || plain
            .iter()
            .any(|c| matches!(c, b'%' | b'\\' | b'?' | b'"'))
        || callee_name(copy, code) != Some("strcpy")
        || !crate::cfg::c_library_callee(copy, "strcpy", code)
        || !crate::cfg::c_library_callee(call, "printf", code)
    {
        return false;
    }
    if !imports_format_library(root, call, code) {
        return false;
    }
    copy_fits(body, root, code, lang, copy, CopyUse::Format(*format))
}

#[derive(Clone, Copy)]
enum CopyUse<'t> {
    Copy,
    Append,
    Format(Node<'t>),
}

/// Whether `strcpy(dst, src)` (or `strcat` when `append`) at `call`
/// provably fits: on every path reaching the call the string in `src` has a
/// proven terminator, and its length plus the terminator, plus for `strcat`
/// the proven length already in `dst`, is at most the smallest object `dst`
/// can point to.
pub fn string_copy_fits(
    body: &BodyCfg,
    root: Node,
    code: &[u8],
    lang: Lang,
    call: Node,
    append: bool,
) -> bool {
    let operation = if append {
        CopyUse::Append
    } else {
        CopyUse::Copy
    };
    copy_fits(body, root, code, lang, call, operation)
}

/// Project both the length pass and SSA extents onto the same feasible edges.
fn literal_copy_branches(
    body: &BodyCfg,
    syn: &FnSyntax,
    lang: Lang,
) -> Option<(BodyCfg, HashSet<usize>)> {
    use petgraph::visit::EdgeRef;

    let mut skip = HashSet::new();
    let mut inactive_arms = HashSet::new();
    for node in body.graph.node_indices() {
        let info = &body.graph[node];
        let Some(arms) = info.if_arms.as_ref() else {
            continue;
        };
        let (start, end) = info.ast.span;
        let Some(statement) = syn
            .body
            .named_descendant_for_byte_range(start, end)
            .filter(|s| s.kind() == "if_statement" && s.byte_range() == (start..end))
        else {
            continue;
        };
        let Some(taken) = statement
            .child_by_field_name("condition")
            .and_then(|c| syn.literal_condition(c, lang))
        else {
            continue;
        };
        // An empty explicit arm can leave the guard itself on the frontier.
        // Its outgoing edge to the continuation then belongs to that arm.
        if arms.then_start >= arms.else_start || arms.else_start >= arms.end {
            continue;
        }
        let inactive = if taken {
            arms.else_start..arms.end
        } else {
            arms.then_start..arms.else_start
        };
        for edge in body.graph.edges(node) {
            // Lowering emits a sequential edge alongside the named branch edge.
            if inactive.contains(&(edge.target().index() as u32)) {
                skip.insert(edge.id());
            }
        }
        if let Some(arm) =
            statement.child_by_field_name(if taken { "alternative" } else { "consequence" })
        {
            inactive_arms.insert(arm.id());
        }
    }
    if skip.is_empty() {
        return None;
    }
    // Translation can shorten a literal, splice a comment or introduce a directive.
    if syn.code.windows(3).any(|w| {
        w.starts_with(b"??")
            && matches!(
                w[2],
                b'=' | b'/' | b'\'' | b'(' | b')' | b'!' | b'<' | b'>' | b'-'
            )
    }) {
        return None;
    }
    // A switch label can enter an if arm without evaluating its condition.
    // A conditional directive can remove a statement present in the syntax.
    let mut pending = vec![syn.body];
    while let Some(n) = pending.pop() {
        // Array aliases may pass through pointer casts. A conversion through
        // an integer can truncate the address before it is cast back.
        if n.kind() == "cast_expression"
            && !n
                .child_by_field_name("type")
                .and_then(|ty| ty.child_by_field_name("declarator"))
                .is_some_and(|d| d.kind() == "abstract_pointer_declarator")
        {
            return None;
        }
        if matches!(
            n.kind(),
            "case_statement" | "goto_statement" | "gnu_asm_expression" | "seh_try_statement"
        ) || n.kind().starts_with("preproc_")
            || n.is_error()
        {
            return None;
        }
        pending.extend(n.named_children(&mut n.walk()));
    }
    let mut graph = body.graph.clone();
    graph.retain_edges(|_, edge| !skip.contains(&edge));
    Some((
        BodyCfg {
            graph,
            meta: body.meta.clone(),
            entry: body.entry,
        },
        inactive_arms,
    ))
}

fn copy_fits<'t>(
    body: &BodyCfg,
    root: Node<'t>,
    code: &[u8],
    lang: Lang,
    call: Node<'t>,
    operation: CopyUse<'t>,
) -> bool {
    if !lang_ok(lang) {
        return false;
    }
    let Some(fn_body) = function_body(body, root) else {
        return false;
    };
    let args = call_args(call);
    let (Some(dst), Some(src)) = (args.first().copied(), args.get(1).copied()) else {
        return false;
    };
    let syn = FnSyntax {
        body: fn_body,
        code,
        literal_paths: false,
    };
    let local = |e: Node| {
        let e = strip(e);
        e.kind() == "identifier"
            && syn
                .lookup(syn.text(e), e)
                .is_some_and(|d| syn.shape(d) != LocalShape::Other)
    };
    if !local(dst) || !gotos_are_trivial(fn_body, code) {
        return false;
    }
    let file = BufferFile::new(root, code, lang);
    if let Some(ssa) = super::go_values::lower_unpropagated(body)
        && super::go_values::branches_folded_on_literals_only(&body.graph, &ssa)
    {
        let mut facts = BodyFacts::new(body, &ssa, fn_body, &file, HashSet::new());
        if copy_fits_on_paths(&mut facts, call, dst, src, operation) {
            return true;
        }
    }
    if matches!(operation, CopyUse::Format(_)) {
        return false;
    }
    let Some((body, inactive)) = literal_copy_branches(body, &syn, lang) else {
        return false;
    };
    // Only the edges proved infeasible in the C source may lose definitions.
    let Ok(ssa) = crate::ssa::lower_to_ssa_with_params(
        &body.graph,
        body.entry,
        body.meta.name.as_deref(),
        body.meta.parent_body_id.is_none(),
        &body.meta.params,
    ) else {
        return false;
    };
    let mut facts = BodyFacts::new(&body, &ssa, fn_body, &file, inactive);
    facts.syn.literal_paths = true;
    !facts.lengths.macro_can_precede(root, fn_body, call)
        && copy_fits_on_paths(&mut facts, call, dst, src, operation)
}

fn copy_fits_on_paths<'t>(
    facts: &mut BodyFacts<'_, 't, '_>,
    call: Node<'t>,
    dst: Node<'t>,
    src: Node<'t>,
    operation: CopyUse<'t>,
) -> bool {
    let root = facts.root;
    let strict = facts.syn.literal_paths;
    let Some(node) = facts.node_covering(call) else {
        return false;
    };
    let proven = |f: Option<LengthFact>| match f.as_ref().and_then(LengthFact::bounded) {
        Some((len, true)) => len.hi,
        _ => None,
    };
    if callee_name(call, facts.syn.code)
        .is_some_and(|name| facts.lengths.redefined(root, call, name))
    {
        return false;
    }
    let src_len = match facts.lengths.literal_len(facts.scope(), src, Width::Narrow) {
        Some(n) => Some(n),
        None => {
            let len = proven(facts.string_length(src, Width::Narrow));
            if strict {
                let Some(occupied) = len.and_then(|n| Size::exact(Unit::Byte, n.checked_add(1)?))
                else {
                    return false;
                };
                if !facts.lengths.distinct_objects(facts.scope(), src, dst)
                    || !facts
                        .extent_at(node, src, true)
                        .every_definition_holds(&occupied)
                {
                    return false;
                }
            }
            len
        }
    };
    if let CopyUse::Format(format) = operation {
        // The length pass follows the local object through aliases and stops
        // recording writes once the object escapes. Both reads must see one
        // complete narrow string in an ordinary free function.
        let Some(function) = facts.syn.body.parent() else {
            return false;
        };
        if facts.hidden.lang == Lang::Cpp
            && !(function.parent() == Some(root)
                && function
                    .child_by_field_name("declarator")
                    .and_then(|d| d.child_by_field_name("declarator"))
                    .is_some_and(|n| n.kind() == "identifier"))
        {
            return false;
        }
        let length = facts.string_length(format, Width::Narrow);
        if !length
            .as_ref()
            .and_then(LengthFact::bounded)
            .is_some_and(|(range, written)| {
                written && src_len.is_some() && range.lo == src_len && range.hi == src_len
            })
        {
            return false;
        }
    }
    let dst_state = if strict || matches!(operation, CopyUse::Append) {
        facts.string_length(dst, Width::Narrow)
    } else {
        None
    };
    if strict && !matches!(dst_state, Some(LengthFact::Known { .. })) {
        return false;
    }
    let dst_len = if matches!(operation, CopyUse::Append) {
        proven(dst_state)
    } else {
        Some(0)
    };
    let Some(need) = src_len
        .zip(dst_len)
        .and_then(|(s, d)| s.checked_add(d)?.checked_add(1))
    else {
        return false;
    };
    let Some(need) = Size::exact(Unit::Byte, need) else {
        return false;
    };
    facts
        .extent_at(node, dst, strict)
        .every_definition_holds(&need)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_integer_literals_fold_by_radix() {
        assert_eq!(parse_c_int("100"), Some(100));
        assert_eq!(parse_c_int("0x40"), Some(64));
        assert_eq!(parse_c_int("010"), Some(8));
        assert_eq!(parse_c_int("0"), Some(0));
        assert_eq!(parse_c_int("0b101"), Some(5));
        assert_eq!(parse_c_int("100UL"), Some(100));
        assert_eq!(parse_c_int("1'000"), Some(1000));
        assert_eq!(parse_c_int("09"), None);
        assert_eq!(parse_c_int("1.5"), None);
        assert_eq!(parse_c_int("1e3"), None);
    }
}
