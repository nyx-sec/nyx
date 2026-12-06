//! String lengths of local C and C++ buffers.
//!
//! A buffer object is a local array or the single allocation a set of local
//! pointers can hold.  The pointers and the array that are copied into one
//! another form one class; it is followed only when nothing else can point
//! into the object: every pointer of the class is assigned only from the
//! class, the allocation or null, its address is never taken, and no macro
//! body names it.  The class must hold exactly one object, so a write
//! through any of its names writes that object.
//!
//! For each such object a forward pass over the CFG keeps a [`LengthFact`]:
//! where the first NUL can be.  Only what proves a length sets it: a literal
//! initialiser (also through a same-file object-like `#define`), `strcpy` or
//! `strcat` of a literal or of another buffer with a known length, `memset`
//! or `wmemset` with a nonzero fill followed by a NUL store, and `snprintf`.
//! Every other write, a store whose value or index is not constant, and a
//! call that receives the buffer and is not known to leave it alone weakens
//! or drops the fact.  A call or an alias the pass does not follow lets the
//! object escape, and nothing is known about it from there on.

use super::{
    FnSyntax, LocalDecl, LocalShape, allocator_size_args, call_args, callee_name,
    declarator_identifier, exact_interval, node_covering, parse_c_int, strip, strip_parens,
    subscript_index,
};
use crate::abstract_interp::extent::{LengthFact, NulRange, Stored, Unit};
use crate::cfg::{
    CStringLiteral, Cfg, EdgeKind, c_char_literal, c_define_string_literal, c_string_literal,
};
use crate::symbol::Lang;
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use tree_sitter::Node;

/// Character type of a string buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Width {
    Narrow,
    Wide,
}

impl Width {
    pub(super) fn of(unit: &Unit) -> Option<Width> {
        match unit {
            Unit::Byte => Some(Width::Narrow),
            Unit::Type(t) if &**t == "wchar_t" => Some(Width::Wide),
            Unit::Type(_) => None,
        }
    }

    fn unit(self) -> Unit {
        match self {
            Width::Narrow => Unit::Byte,
            Width::Wide => Unit::of_type("wchar_t"),
        }
    }

    pub(super) fn of_literal(lit: &CStringLiteral) -> Width {
        if lit.wide { Width::Wide } else { Width::Narrow }
    }
}

/// What one construct does to the string in the object.
#[derive(Clone, Debug)]
enum Effect {
    /// A zero-count operation leaves the object untouched.
    Unchanged,
    /// A successful line read terminates the buffer. Failure gives no bound.
    ReadLine(EdgeKind, i64),
    /// The object starts over with contents nobody wrote.
    Fresh,
    Set(NulRange),
    /// The first `n` elements are written with a value that is not NUL.
    Fill(i64),
    Store(i64, Stored),
    /// `strcpy` of a source with this length.
    CopyFrom(LengthFact),
    /// `strcat` of a source with this length.
    AppendFrom(LengthFact),
    /// `strncpy` of `n` elements from a source of this length, if known.
    Strncpy(Option<NulRange>, i64),
    /// Written in a way that proves nothing.
    Kill,
    Escape,
}

impl Effect {
    /// Effects that can narrow the fact.  Applied where the construct does
    /// not run on every path through its CFG node, they would claim a length
    /// the path does not have.
    fn narrows(&self) -> bool {
        !matches!(
            self,
            Effect::Unchanged
                | Effect::ReadLine(..)
                | Effect::Fresh
                | Effect::Kill
                | Effect::Escape
                | Effect::Store(_, Stored::NonNul | Stored::Unknown)
        )
    }

    fn apply(&self, s: &LengthFact) -> LengthFact {
        if matches!(s, LengthFact::Unreached | LengthFact::Escaped) {
            return s.clone();
        }
        match self {
            Effect::Unchanged => s.clone(),
            Effect::ReadLine(..) => LengthFact::any(),
            Effect::Fresh => LengthFact::fresh(),
            Effect::Set(r) => LengthFact::set(*r),
            Effect::Fill(n) => LengthFact::set(NulRange { lo: *n, hi: None }),
            Effect::Store(j, v) => s.store(*j, *v),
            Effect::CopyFrom(f) => match f {
                LengthFact::Known { .. } => f.clone(),
                _ => LengthFact::any(),
            },
            Effect::AppendFrom(f) => match f {
                LengthFact::Known {
                    range: Some(r),
                    unwritten: false,
                } => s.append(*r),
                _ => LengthFact::any(),
            },
            Effect::Strncpy(src, n) => {
                let src = src.unwrap_or(NulRange::ANY);
                if src.hi.is_some_and(|h| h < *n) {
                    // The terminator is copied; the rest is padded with NUL.
                    LengthFact::set(src)
                } else {
                    LengthFact::set(NulRange {
                        lo: src.lo.min(*n),
                        hi: None,
                    })
                }
            }
            Effect::Kill => LengthFact::any(),
            Effect::Escape => LengthFact::Escaped,
        }
    }
}

struct Event<'t> {
    /// The construct the effect belongs to: a call, an assignment or a
    /// declarator.
    anchor: Node<'t>,
    effect: Effect,
}

/// The solved pass of one object.
struct Solved<'t> {
    object: Node<'t>,
    width: Width,
    /// Effects by CFG node, in evaluation order.
    events: HashMap<NodeIndex, Vec<Event<'t>>>,
    /// Fact on entry to each CFG node.
    entry: Vec<LengthFact>,
}

/// The syntax and CFG of the function the queries are about.
#[derive(Clone, Copy)]
pub(super) struct Scope<'a, 't, 'c> {
    pub syn: &'a FnSyntax<'t, 'c>,
    pub lang: Lang,
    pub cfg: &'a Cfg,
    pub entry: NodeIndex,
    pub root: Node<'t>,
}

/// Value a pointer is assigned.
enum Rhs<'t> {
    Null,
    Copy(LocalDecl<'t>),
    Alloc(Node<'t>),
    Other,
}

/// How one occurrence of a member name uses the object.
enum Role<'t> {
    /// The name in its own declaration.
    Declarator,
    /// The value is copied into another local pointer.
    CopiedTo(LocalDecl<'t>),
    /// The pointer itself is assigned (`p = rhs`).
    Rebound(Node<'t>, Node<'t>),
    Effect(Node<'t>, Effect),
    Read,
    /// The class cannot be followed.
    Invalid,
}

#[derive(Default)]
pub(super) struct FileNames<'t, 'c> {
    declared_types: HashSet<&'c str>,
    words: HashSet<&'c str>,
    directives: HashMap<&'c str, Vec<Node<'t>>>,
    possible_wide_binding: bool,
}

/// String length facts of one function body, solved per object on demand.
pub(super) struct Lengths<'a, 't, 'c> {
    /// AST roots of if arms excluded from the CFG used for this proof.
    pub(super) inactive: HashSet<usize>,
    code: &'c [u8],
    /// The body has a lambda, which can capture any local by reference.
    has_lambda: bool,
    idents: OnceCell<HashMap<&'c str, Vec<Node<'t>>>>,
    first_macro: OnceCell<Option<usize>>,
    library_calls: RefCell<HashMap<usize, bool>>,
    macros: &'a OnceCell<FileNames<'t, 'c>>,
    solved: RefCell<HashMap<usize, Option<Rc<Solved<'t>>>>>,
    busy: RefCell<HashSet<usize>>,
}

/// Library functions that read their pointer arguments and keep no copy.
fn reads_only(name: &str) -> bool {
    matches!(
        name,
        "strlen"
            | "wcslen"
            | "strnlen"
            | "wcsnlen"
            | "strcmp"
            | "strncmp"
            | "wcscmp"
            | "wcsncmp"
            | "strcasecmp"
            | "strncasecmp"
            | "memcmp"
            | "wmemcmp"
            | "strspn"
            | "strcspn"
            | "wcsspn"
            | "wcscspn"
            | "strcoll"
            | "puts"
            | "fputs"
            | "fputws"
            | "printf"
            | "wprintf"
            | "fprintf"
            | "fwprintf"
            | "atoi"
            | "atol"
            | "atoll"
            | "atof"
    )
}

/// Calls whose pointer arguments the length solver can keep tracking.
pub(super) fn models_pointer_arguments(name: &str) -> bool {
    reads_only(name) || name == "free" || writes_arg(name).is_some()
}

/// Library functions writing through one pointer argument: its position,
/// and whether the other pointer arguments are only read.
fn writes_arg(name: &str) -> Option<usize> {
    match name {
        "strcpy" | "wcscpy" | "strcat" | "wcscat" | "strncpy" | "wcsncpy" | "strncat"
        | "wcsncat" | "memcpy" | "memmove" | "wmemcpy" | "wmemmove" | "memset" | "wmemset"
        | "sprintf" | "swprintf" | "snprintf" | "vsnprintf" | "vsprintf" | "fgets" | "fgetws"
        | "gets" | "fread" => Some(0),
        "read" | "recv" => Some(1),
        _ => None,
    }
}

/// Whether a constant remains zero or nonzero after conversion to a
/// character element. Values above the portable range, including a byte
/// fill of 256, may become zero. A cast can narrow the value first.
fn stored_value(e: Node, code: &[u8]) -> Stored {
    let mut v = strip_parens(e);
    while v.kind() == "cast_expression" {
        let character = v
            .child_by_field_name("type")
            .and_then(|ty| ty.utf8_text(code).ok())
            .is_some_and(|ty| {
                matches!(
                    ty.trim(),
                    "char" | "unsigned char" | "signed char" | "wchar_t"
                )
            });
        let Some(value) = v.child_by_field_name("value").filter(|_| character) else {
            return Stored::Unknown;
        };
        v = strip_parens(value);
    }
    let n = match v.kind() {
        "number_literal" => v.utf8_text(code).ok().and_then(parse_c_int),
        "char_literal" => c_char_literal(v, code).map(|(_, c)| i64::from(c)),
        _ => None,
    };
    match n {
        Some(0) => Stored::Nul,
        Some(1..=127) => Stored::NonNul,
        _ => Stored::Unknown,
    }
}

/// Which branch proves a direct line-read call returned a nonnull pointer.
fn read_success_edge(call: Node, code: &[u8]) -> Option<EdgeKind> {
    let mut node = call;
    let mut success = EdgeKind::True;
    loop {
        let parent = node.parent()?;
        let text = |f| {
            parent
                .child_by_field_name(f)
                .and_then(|v| v.utf8_text(code).ok())
        };
        match parent.kind() {
            "parenthesized_expression" | "condition_clause" => {}
            "unary_expression" if text("operator") == Some("!") => {
                success = if success == EdgeKind::True {
                    EdgeKind::False
                } else {
                    EdgeKind::True
                };
            }
            "binary_expression" if matches!(text("operator"), Some("==" | "!=")) => {
                let left = parent.child_by_field_name("left")?;
                let right = parent.child_by_field_name("right")?;
                let other = if left.id() == node.id() { right } else { left };
                if !matches!(
                    strip_parens(other).utf8_text(code),
                    Ok("NULL" | "nullptr" | "0")
                ) {
                    return None;
                }
                if text("operator") == Some("==") {
                    success = if success == EdgeKind::True {
                        EdgeKind::False
                    } else {
                        EdgeKind::True
                    };
                }
            }
            "if_statement" if parent.child_by_field_name("condition")?.id() == node.id() => {
                return Some(success);
            }
            _ => return None,
        }
        node = parent;
    }
}

/// Whether `n` is the whole expression of an expression statement, so it
/// runs whenever its CFG node does.
fn whole_statement(n: Node) -> bool {
    let mut cur = n;
    while let Some(p) = cur.parent() {
        match p.kind() {
            "parenthesized_expression" => cur = p,
            "cast_expression" => cur = p,
            "expression_statement" => return true,
            _ => return false,
        }
    }
    false
}

fn is_ancestor(a: Node, b: Node) -> bool {
    a.start_byte() <= b.start_byte() && b.end_byte() <= a.end_byte() && a.id() != b.id()
}

/// The statement or declaration `n` is part of.
fn enclosing_statement(n: Node) -> Option<Node> {
    let mut cur = Some(n);
    while let Some(c) = cur {
        if c.kind() == "declaration" || c.kind().ends_with("_statement") {
            return Some(c);
        }
        cur = c.parent();
    }
    None
}

impl<'a, 't, 'c> Lengths<'a, 't, 'c> {
    pub(super) fn new(
        body: Node<'t>,
        code: &'c [u8],
        macros: &'a OnceCell<FileNames<'t, 'c>>,
        inactive: HashSet<usize>,
    ) -> Self {
        let mut has_lambda = false;
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            if n.kind() == "lambda_expression" {
                has_lambda = true;
                break;
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        Lengths {
            inactive,
            code,
            has_lambda,
            idents: OnceCell::new(),
            macros,
            first_macro: OnceCell::new(),
            library_calls: RefCell::new(HashMap::new()),
            solved: RefCell::new(HashMap::new()),
            busy: RefCell::new(HashSet::new()),
        }
    }

    fn text(&self, n: Node) -> &'c str {
        n.utf8_text(self.code).unwrap_or("")
    }

    fn idents(&self, body: Node<'t>) -> &HashMap<&'c str, Vec<Node<'t>>> {
        self.idents.get_or_init(|| {
            let mut out: HashMap<&'c str, Vec<Node<'t>>> = HashMap::new();
            let mut stack = vec![body];
            while let Some(n) = stack.pop() {
                if self.inactive.contains(&n.id()) {
                    continue;
                }
                if n.kind() == "identifier" {
                    out.entry(self.text(n)).or_default().push(n);
                }
                let mut cursor = n.walk();
                stack.extend(n.named_children(&mut cursor));
            }
            out
        })
    }

    /// Identifiers macro bodies of the file use.  A macro naming a local
    /// can write it where the function body shows no write.
    fn macros(&self, root: Node<'t>) -> &FileNames<'t, 'c> {
        self.macros.get_or_init(|| {
            let mut out = FileNames::default();
            let mut stack = vec![root];
            while let Some(n) = stack.pop() {
                let declared = match n.kind() {
                    "type_definition" => {
                        let mut cursor = n.walk();
                        for name in n.children_by_field_name("declarator", &mut cursor) {
                            out.declared_types.insert(self.text(name));
                        }
                        None
                    }
                    "alias_declaration" | "class_specifier" | "struct_specifier"
                    | "union_specifier" | "enum_specifier" => n.child_by_field_name("name"),
                    _ => None,
                };
                if let Some(name) = declared {
                    out.declared_types.insert(self.text(name));
                }
                if !out.possible_wide_binding
                    && n.child_count() == 0
                    && matches!(self.text(n), "wcscpy" | "wcscat" | "std")
                {
                    // A direct call site cannot declare its callee. Any other
                    // occurrence merits ordinary lexical lookup.
                    let mut callee = n;
                    while let Some(parent) = callee
                        .parent()
                        .filter(|p| p.kind() == "qualified_identifier")
                    {
                        callee = parent;
                    }
                    out.possible_wide_binding = !callee.parent().is_some_and(|p| {
                        p.kind() == "call_expression"
                            && p.child_by_field_name("function") == Some(callee)
                    });
                }
                if matches!(n.kind(), "preproc_def" | "preproc_function_def") {
                    if let Some(id) = n.child_by_field_name("name") {
                        out.possible_wide_binding |=
                            matches!(self.text(id), "wcscpy" | "wcscat" | "std");
                        out.directives.entry(self.text(id)).or_default().push(n);
                    }
                    if let Some(v) = n.child_by_field_name("value") {
                        out.words.extend(
                            self.text(v)
                                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                                .filter(|w| !w.is_empty()),
                        );
                    }
                    continue;
                }
                if n.kind() == "preproc_call"
                    && n.child_by_field_name("directive")
                        .is_some_and(|d| self.text(d) == "#undef")
                    && let Some(id) = n.child_by_field_name("argument")
                {
                    out.directives
                        .entry(self.text(id).trim())
                        .or_default()
                        .push(n);
                }
                let mut cursor = n.walk();
                stack.extend(n.named_children(&mut cursor));
            }
            for directives in out.directives.values_mut() {
                directives.sort_unstable_by_key(|n| n.start_byte());
            }
            out
        })
    }

    /// Whether compilation can include the directive on a path reaching the
    /// call. A directive in the call's own arm is certain; one behind an
    /// unrelated, unknown condition is only possible.
    fn directive_reaches(&self, directive: Node, call: Node) -> Option<bool> {
        let mut certain = true;
        let mut parent = directive.parent();
        while let Some(scope) = parent {
            parent = scope.parent();
            if !matches!(
                scope.kind(),
                "preproc_if" | "preproc_ifdef" | "preproc_elif"
            ) {
                continue;
            }
            let alternative = scope.child_by_field_name("alternative");
            let in_alt = |n: Node| alternative.is_some_and(|a| a.start_byte() <= n.start_byte());
            if scope.start_byte() <= call.start_byte() && call.start_byte() < scope.end_byte() {
                if in_alt(directive) != in_alt(call) {
                    return None;
                }
            } else {
                let test = scope
                    .child_by_field_name("condition")
                    .map(strip_parens)
                    .filter(|n| n.kind() == "number_literal")
                    .and_then(|n| parse_c_int(self.text(n)));
                match test {
                    Some(n) if (n != 0) == in_alt(directive) => return None,
                    Some(_) => {}
                    None => certain = false,
                }
            }
        }
        Some(certain)
    }

    pub(super) fn declares_type(&self, root: Node<'t>, name: &str) -> bool {
        self.macros(root).declared_types.contains(name)
    }

    /// A macro expansion before the store can hide a pointer reassignment
    /// or an early loop exit, even when it takes no arguments.
    pub(super) fn macro_can_precede(
        &self,
        root: Node<'t>,
        body: Node<'t>,
        store: Node<'t>,
    ) -> bool {
        self.first_macro
            .get_or_init(|| {
                let directives = &self.macros(root).directives;
                if directives.is_empty() {
                    return None;
                }
                let mut earliest = None;
                let mut stack = vec![body];
                while let Some(site) = stack.pop() {
                    if site.child_count() != 0 {
                        stack.extend(site.children(&mut site.walk()));
                        continue;
                    }
                    let name = self.text(site);
                    if directives.contains_key(name)
                        && self.redefined_unless(root, site, name, |_| false)
                    {
                        let mut pos = site.start_byte();
                        let mut ancestor = site.parent();
                        while let Some(n) = ancestor {
                            if n.id() == body.id() {
                                break;
                            }
                            if matches!(
                                n.kind(),
                                "for_statement"
                                    | "while_statement"
                                    | "do_statement"
                                    | "for_range_loop"
                            ) {
                                pos = n.start_byte();
                            }
                            ancestor = n.parent();
                        }
                        earliest = Some(earliest.map_or(pos, |old: usize| old.min(pos)));
                    }
                }
                earliest
            })
            .is_some_and(|pos| pos < store.end_byte())
    }

    /// Whether the library spelling can expand to something else at this call.
    pub(super) fn redefined(&self, root: Node<'t>, call: Node<'t>, name: &str) -> bool {
        self.redefined_unless(root, call, name, |callee| {
            callee != name && callee.eq_ignore_ascii_case(name)
        })
    }

    /// A file containing only direct uses of the wide names has no local binding to resolve.
    pub(super) fn unshadowed_call(&self, root: Node<'t>, call: Node<'t>, name: &str) -> bool {
        (matches!(name, "wcscpy" | "wcscat") && !self.macros(root).possible_wide_binding)
            || crate::cfg::c_library_callee(call, name, self.code)
    }

    /// Resolve lexical bindings and macro overrides once per modeled call.
    pub(super) fn library_call(&self, root: Node<'t>, call: Node<'t>, name: &str) -> bool {
        if let Some(known) = self.library_calls.borrow().get(&call.id()) {
            return *known;
        }
        let library = !self.redefined(root, call, name) && self.unshadowed_call(root, call, name);
        self.library_calls.borrow_mut().insert(call.id(), library);
        library
    }

    /// A direct object-like alias may preserve the property being checked
    /// even when its library target has a different platform spelling.
    pub(super) fn redefined_unless(
        &self,
        root: Node<'t>,
        call: Node<'t>,
        name: &str,
        equivalent: impl Fn(&str) -> bool,
    ) -> bool {
        let Some(directives) = self.macros(root).directives.get(name) else {
            return false;
        };
        let mut overridden = false;
        for d in directives
            .iter()
            .take_while(|d| d.start_byte() < call.start_byte())
        {
            let Some(certain) = self.directive_reaches(*d, call) else {
                continue;
            };
            let standard_alias = d.kind() == "preproc_def"
                && d.child_by_field_name("value")
                    .is_some_and(|v| equivalent(self.text(v).trim()));
            if d.kind() == "preproc_call" || standard_alias {
                // A conditional undef cannot restore the library on all paths.
                if certain {
                    overridden = false;
                }
            } else {
                overridden = true;
            }
        }
        overridden
    }

    /// Fact of the object the buffer expression `e` names, read where `e`
    /// is.  Constructs that contain `e` (the call it is an argument of) run
    /// after the read.
    pub(super) fn length_at(
        &self,
        sc: Scope<'_, 't, 'c>,
        e: Node<'t>,
        width: Width,
    ) -> Option<LengthFact> {
        if self.has_lambda {
            return None;
        }
        let id = strip(e);
        if id.kind() != "identifier" {
            return None;
        }
        let decl = sc.syn.lookup(self.text(id), id)?;
        let solved = self.solve(sc, decl)?;
        if solved.width != width {
            return None;
        }
        if sc.syn.literal_paths
            && matches!(solved.object.kind(), "init_declarator" | "array_declarator")
        {
            let block = solved.object.parent()?.parent()?;
            if block.kind() != "compound_statement" || !is_ancestor(block, e) {
                return None;
            }
        }
        let node = node_covering(sc.cfg, e)?;
        let mut state = solved.entry.get(node.index())?.clone();
        for ev in solved.events.get(&node).map_or(&[][..], Vec::as_slice) {
            if is_ancestor(ev.anchor, e) {
                continue;
            }
            let before = ev.anchor.end_byte() <= e.start_byte();
            if before || !ev.effect.narrows() {
                state = ev.effect.apply(&state);
            }
        }
        Some(state)
    }

    /// Each solved alias class has exactly one array or allocation.
    pub(super) fn distinct_objects(
        &self,
        sc: Scope<'_, 't, 'c>,
        left: Node<'t>,
        right: Node<'t>,
    ) -> bool {
        let object = |arg: Node<'t>| {
            let id = strip(arg);
            self.solve(sc, sc.syn.lookup(self.text(id), id)?)
        };
        object(left)
            .zip(object(right))
            .is_some_and(|(a, b)| !Rc::ptr_eq(&a, &b))
    }

    fn solve(&self, sc: Scope<'_, 't, 'c>, decl: LocalDecl<'t>) -> Option<Rc<Solved<'t>>> {
        let key = decl.declarator.id();
        if let Some(s) = self.solved.borrow().get(&key) {
            return s.clone();
        }
        if !self.busy.borrow_mut().insert(key) {
            return None;
        }
        let result = self.build(sc, decl);
        self.busy.borrow_mut().remove(&key);
        let solved = match result {
            Some((members, s)) => {
                let s = Some(Rc::new(s));
                let mut cache = self.solved.borrow_mut();
                for m in members {
                    cache.insert(m, s.clone());
                }
                s
            }
            None => None,
        };
        self.solved.borrow_mut().insert(key, solved.clone());
        solved
    }

    /// Width of a local that can name a string buffer, with whether it is
    /// an array.
    fn member_kind(&self, sc: Scope<'_, 't, 'c>, d: LocalDecl<'t>) -> Option<(Width, bool)> {
        if sc.syn.is_static_or_extern(d.decl) {
            return None;
        }
        match sc.syn.shape(d) {
            LocalShape::Array { elem, .. } => Some((Width::of(&elem)?, true)),
            LocalShape::Pointer { pointee } => Some((Width::of(&pointee)?, false)),
            LocalShape::Other => {
                // `T x[] = "..."` takes its size from the initialiser.
                let inner = match d.declarator.kind() {
                    "init_declarator" => d.declarator.child_by_field_name("declarator")?,
                    _ => d.declarator,
                };
                let unsized_array = inner.kind() == "array_declarator"
                    && inner.child_by_field_name("size").is_none()
                    && inner
                        .child_by_field_name("declarator")
                        .is_some_and(|n| n.kind() == "identifier")
                    && d.declarator.kind() == "init_declarator";
                if !unsized_array {
                    return None;
                }
                let ty = d.decl.child_by_field_name("type")?;
                Some((Width::of(&Unit::of_type(self.text(ty)))?, true))
            }
        }
    }

    fn rhs(&self, sc: Scope<'_, 't, 'c>, e: Node<'t>) -> Rhs<'t> {
        let v = strip(e);
        match v.kind() {
            "null" | "nullptr" => Rhs::Null,
            "number_literal" if parse_c_int(self.text(v)) == Some(0) => Rhs::Null,
            "identifier" if self.text(v) == "NULL" => Rhs::Null,
            "identifier" => match sc.syn.lookup(self.text(v), v) {
                Some(d) => Rhs::Copy(d),
                None => Rhs::Other,
            },
            "call_expression" => match callee_name(v, self.code) {
                Some(c)
                    if allocator_size_args(c).is_some() && !c.eq_ignore_ascii_case("realloc") =>
                {
                    Rhs::Alloc(v)
                }
                _ => Rhs::Other,
            },
            "new_expression"
                if v.child_by_field_name("placement").is_none()
                    && v.child_by_field_name("arguments").is_none() =>
            {
                Rhs::Alloc(v)
            }
            _ => Rhs::Other,
        }
    }

    /// The local pointer a declarator or an assigned name stands for.
    fn pointer_target(&self, sc: Scope<'_, 't, 'c>, d: LocalDecl<'t>) -> Option<LocalDecl<'t>> {
        matches!(sc.syn.shape(d), LocalShape::Pointer { .. }).then_some(d)
    }

    fn role(&self, sc: Scope<'_, 't, 'c>, member: LocalDecl<'t>, occ: Node<'t>) -> Role<'t> {
        if declarator_identifier(member.declarator).is_some_and(|i| i.id() == occ.id()) {
            return Role::Declarator;
        }
        let mut top = occ;
        while let Some(p) = top.parent() {
            let wraps = match p.kind() {
                "parenthesized_expression" => true,
                "cast_expression" => p
                    .child_by_field_name("value")
                    .is_some_and(|v| v.id() == top.id()),
                _ => false,
            };
            if !wraps {
                break;
            }
            top = p;
        }
        let Some(p) = top.parent() else {
            return Role::Invalid;
        };
        let is = |f: &str| p.child_by_field_name(f).is_some_and(|c| c.id() == top.id());
        let escape = Role::Effect(p, Effect::Escape);
        match p.kind() {
            "init_declarator" if is("value") => {
                let target = p
                    .parent()
                    .filter(|d| d.kind() == "declaration")
                    .and_then(|d| {
                        self.pointer_target(
                            sc,
                            LocalDecl {
                                decl: d,
                                declarator: p,
                            },
                        )
                    });
                match target {
                    Some(t) if !sc.syn.is_static_or_extern(t.decl) => Role::CopiedTo(t),
                    _ => escape,
                }
            }
            "assignment_expression" => {
                let op = p.child_by_field_name("operator").map(|o| self.text(o));
                if is("right") {
                    let target = p
                        .child_by_field_name("left")
                        .map(strip_parens)
                        .filter(|l| l.kind() == "identifier")
                        .and_then(|l| sc.syn.lookup(self.text(l), l))
                        .and_then(|d| self.pointer_target(sc, d));
                    match target {
                        Some(t) if op == Some("=") => Role::CopiedTo(t),
                        _ => escape,
                    }
                } else if is("left") && op == Some("=") {
                    match p.child_by_field_name("right") {
                        Some(r) => Role::Rebound(p, r),
                        None => Role::Invalid,
                    }
                } else {
                    Role::Invalid
                }
            }
            "update_expression" => Role::Invalid,
            "subscript_expression" if is("argument") => {
                self.element_role(sc, member, p, subscript_index(p))
            }
            "pointer_expression" => match p.child_by_field_name("operator").map(|o| self.text(o)) {
                Some("*") => self.element_role(sc, member, p, None),
                // The address of an array is a pointer into it; the address
                // of a pointer lets something else rebind it.
                Some("&") if self.member_kind(sc, member).is_some_and(|(_, a)| a) => escape,
                _ => Role::Invalid,
            },
            "argument_list" => match p.parent() {
                Some(call) if call.kind() == "call_expression" => {
                    self.call_role(sc, member, call, top)
                }
                _ => escape,
            },
            "binary_expression" => {
                let op = p.child_by_field_name("operator").map(|o| self.text(o));
                if matches!(
                    op,
                    Some("==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||")
                ) && (!sc.syn.literal_paths
                    || sc.lang != Lang::Cpp
                    || sc.syn.builtin_operand(p, sc.root, self, 0))
                {
                    Role::Read
                } else {
                    escape
                }
            }
            "unary_expression" => Role::Read,
            "conditional_expression" if is("condition") => Role::Read,
            "comma_expression" if is("left") => {
                if sc.syn.literal_paths
                    && sc.lang == Lang::Cpp
                    && !p
                        .child_by_field_name("right")
                        .is_some_and(|r| sc.syn.builtin_operand(r, sc.root, self, 0))
                {
                    escape
                } else {
                    Role::Read
                }
            }
            "sizeof_expression"
            | "alignof_expression"
            | "decltype"
            | "expression_statement"
            | "if_statement"
            | "while_statement"
            | "do_statement"
            | "for_statement"
            | "condition_clause" => Role::Read,
            _ => escape,
        }
    }

    /// An element access `p[index]` or `*p` (no index).
    fn element_role(
        &self,
        sc: Scope<'_, 't, 'c>,
        member: LocalDecl<'t>,
        access: Node<'t>,
        index: Option<Node<'t>>,
    ) -> Role<'t> {
        let mut t = access;
        while let Some(p) = t
            .parent()
            .filter(|p| p.kind() == "parenthesized_expression")
        {
            t = p;
        }
        let Some(p) = t.parent() else {
            return Role::Invalid;
        };
        let unit = match self.member_kind(sc, member) {
            Some((w, _)) => w.unit(),
            None => return Role::Invalid,
        };
        let j = match index {
            None => Some(0),
            Some(i) => sc.syn.eval(i).and_then(|q| match &q.unit {
                None => q.exact(),
                Some(u) if *u == unit => q.exact(),
                Some(_) => None,
            }),
        }
        .filter(|j| *j >= 0);
        let is = |f: &str| p.child_by_field_name(f).is_some_and(|c| c.id() == t.id());
        match p.kind() {
            "assignment_expression" if is("left") => {
                let op = p.child_by_field_name("operator").map(|o| self.text(o));
                let rhs = p.child_by_field_name("right");
                if sc.syn.literal_paths
                    && sc.lang == Lang::Cpp
                    && op != Some("=")
                    && !rhs.is_some_and(|r| sc.syn.builtin_operand(r, sc.root, self, 0))
                {
                    return Role::Effect(p, Effect::Escape);
                }
                let value = match (op, rhs) {
                    (Some("="), Some(r)) => stored_value(r, self.code),
                    _ => Stored::Unknown,
                };
                Role::Effect(p, j.map_or(Effect::Kill, |j| Effect::Store(j, value)))
            }
            "update_expression" => Role::Effect(
                p,
                j.map_or(Effect::Kill, |j| Effect::Store(j, Stored::Unknown)),
            ),
            "pointer_expression"
                if p.child_by_field_name("operator").map(|o| self.text(o)) == Some("&") =>
            {
                Role::Effect(p, Effect::Escape)
            }
            // A C++ element is an lvalue. A reference, an overloaded operator
            // or a conditional lvalue can expose it to a later write.
            _ if sc.syn.literal_paths && sc.lang == Lang::Cpp => match p.kind() {
                "condition_clause"
                | "unary_expression"
                | "sizeof_expression"
                | "alignof_expression"
                | "expression_statement" => Role::Read,
                "binary_expression" if sc.syn.builtin_operand(p, sc.root, self, 0) => Role::Read,
                _ => Role::Effect(p, Effect::Escape),
            },
            _ => Role::Read,
        }
    }

    /// The object passed as an argument of `call`.
    fn call_role(
        &self,
        sc: Scope<'_, 't, 'c>,
        member: LocalDecl<'t>,
        call: Node<'t>,
        arg: Node<'t>,
    ) -> Role<'t> {
        let escape = Role::Effect(call, Effect::Escape);
        let Some(name) = callee_name(call, self.code) else {
            return escape;
        };
        // An upper case spelling is a macro of unknown body.
        if name.bytes().any(|b| b.is_ascii_uppercase())
            || !models_pointer_arguments(name)
            || !self.library_call(sc.root, call, name)
        {
            return escape;
        }
        let args = call_args(call);
        let Some(pos) = args.iter().position(|a| a.id() == arg.id()) else {
            return escape;
        };
        // A variadic pointer can be the output of a %n conversion.
        if sc.syn.literal_paths {
            let format = match name {
                "printf" | "wprintf" => Some(0),
                "fprintf" | "fwprintf" | "sprintf" => Some(1),
                // The legacy swprintf signature omits the size argument.
                "swprintf" if !args.get(1).is_some_and(|size| sc.syn.eval(*size).is_some()) => {
                    Some(1)
                }
                "snprintf" | "swprintf" => Some(2),
                _ => None,
            };
            if let Some(format) = format.filter(|f| pos > *f) {
                let fmt = args[format];
                if fmt.kind() != "string_literal" || self.text(fmt).contains(['n', '\\']) {
                    return Role::Effect(call, Effect::Kill);
                }
            }
        }
        if reads_only(name) {
            return Role::Read;
        }
        if name == "free" {
            // A proof that relies on the object's lifetime cannot restore it
            // with a subsequent write.
            let effect = if sc.syn.literal_paths {
                Effect::Escape
            } else {
                Effect::Kill
            };
            return Role::Effect(call, effect);
        }
        match writes_arg(name) {
            Some(w) if w == pos => {
                let width = match self.member_kind(sc, member) {
                    Some((w, _)) => w,
                    None => return Role::Invalid,
                };
                let effect = if matches!(
                    (name, width),
                    ("fgets", Width::Narrow) | ("fgetws", Width::Wide)
                ) {
                    match (
                        read_success_edge(call, self.code),
                        self.count(sc, args.get(1), width, false),
                    ) {
                        (Some(edge), Some(n)) if n > 1 => Effect::ReadLine(edge, n - 1),
                        _ => Effect::Kill,
                    }
                } else {
                    self.write_effect(sc, name, &args, width)
                };
                Role::Effect(call, effect)
            }
            Some(_) => Role::Read,
            None => escape,
        }
    }

    /// A count argument in elements of `width`; `memset` counts bytes.
    fn count(
        &self,
        sc: Scope<'_, 't, 'c>,
        e: Option<&Node<'t>>,
        width: Width,
        bytes: bool,
    ) -> Option<i64> {
        let q = sc.syn.eval(*e?)?;
        let n = match (&q.unit, bytes) {
            (None, _) => q.exact()?,
            (Some(_), true) => exact_interval(&q.in_bytes()?)?,
            (Some(u), false) if *u == width.unit() => q.exact()?,
            _ => return None,
        };
        (n >= 0).then_some(n)
    }

    /// Length of a source argument that is a literal or a same-file macro
    /// of one.
    pub(super) fn literal_len(
        &self,
        sc: Scope<'_, 't, 'c>,
        e: Node<'t>,
        width: Width,
    ) -> Option<i64> {
        let v = strip(e);
        let lit = match v.kind() {
            "identifier" if sc.syn.lookup(self.text(v), v).is_none() => {
                c_define_string_literal(sc.root, self.text(v), v.start_byte(), self.code)?
            }
            _ => c_string_literal(v, self.code)?,
        };
        (Width::of_literal(&lit) == width).then_some(lit.len)
    }

    /// Fact of a source buffer argument: a literal, or a local buffer.
    pub(super) fn source(
        &self,
        sc: Scope<'_, 't, 'c>,
        e: Node<'t>,
        width: Width,
    ) -> Option<LengthFact> {
        if let Some(n) = self.literal_len(sc, e, width) {
            return Some(LengthFact::set(NulRange::exact(n)));
        }
        self.length_at(sc, e, width)
    }

    fn write_effect(
        &self,
        sc: Scope<'_, 't, 'c>,
        name: &str,
        args: &[Node<'t>],
        width: Width,
    ) -> Effect {
        let narrow = width == Width::Narrow;
        let src = args.get(1).copied();
        let count_arg = match name {
            "strncpy" | "wcsncpy" | "strncat" | "wcsncat" | "memset" | "wmemset" | "memcpy"
            | "memmove" | "wmemcpy" | "wmemmove" => args.get(2),
            "snprintf" | "vsnprintf" => args.get(1),
            _ => None,
        };
        if count_arg
            .and_then(|e| sc.syn.eval(*e))
            .and_then(|q| q.exact())
            == Some(0)
        {
            return Effect::Unchanged;
        }
        match name {
            "memcpy" | "memmove" | "wmemcpy" | "wmemmove" if narrow != name.starts_with('w') => {
                let literal = src.and_then(|v| c_string_literal(strip(v), self.code));
                match (literal, self.count(sc, args.get(2), width, narrow)) {
                    (Some(l), Some(n))
                        if Width::of_literal(&l) == width && n > l.len && n <= l.size =>
                    {
                        Effect::Set(NulRange::exact(l.len))
                    }
                    _ => Effect::Kill,
                }
            }
            "strcpy" | "wcscpy" if narrow == (name == "strcpy") => {
                match src.and_then(|s| self.source(sc, s, width)) {
                    Some(f) => Effect::CopyFrom(f),
                    None => Effect::Kill,
                }
            }
            "strcat" | "wcscat" if narrow == (name == "strcat") => {
                match src.and_then(|s| self.source(sc, s, width)) {
                    Some(f) => Effect::AppendFrom(f),
                    None => Effect::Kill,
                }
            }
            "strncpy" | "wcsncpy" if narrow == (name == "strncpy") => {
                match self.count(sc, args.get(2), width, false) {
                    Some(n) => {
                        let s = src
                            .and_then(|s| self.source(sc, s, width))
                            .and_then(|f| match f {
                                LengthFact::Known {
                                    range: Some(r),
                                    unwritten: false,
                                } => Some(r),
                                _ => None,
                            });
                        Effect::Strncpy(s, n)
                    }
                    None => Effect::Kill,
                }
            }
            "memset" | "wmemset" => {
                let bytes = name == "memset";
                let fill = args.get(1).map(|v| stored_value(*v, self.code));
                let n = self.count(sc, args.get(2), width, bytes);
                match (fill, n) {
                    // A zero first element, for `memset` of a wide buffer
                    // once the count covers the widest `wchar_t`.
                    (Some(Stored::Nul), Some(n)) if n >= 1 && (!bytes || narrow || n >= 4) => {
                        Effect::Set(NulRange::exact(0))
                    }
                    (Some(Stored::NonNul), Some(n)) if bytes == narrow => Effect::Fill(n),
                    _ => Effect::Kill,
                }
            }
            "snprintf" | "vsnprintf" if narrow => match self.count(sc, args.get(1), width, true) {
                Some(n) if n >= 1 => {
                    let lit = args
                        .get(2)
                        .and_then(|f| c_string_literal(strip(*f), self.code))
                        .filter(|l| !l.wide && !l.has_percent);
                    match lit {
                        Some(l) => Effect::Set(NulRange::exact(l.len.min(n - 1))),
                        None => Effect::Set(NulRange {
                            lo: 0,
                            hi: Some(n - 1),
                        }),
                    }
                }
                _ => Effect::Kill,
            },
            "sprintf" if narrow && args.len() == 2 => {
                let lit = src
                    .and_then(|f| c_string_literal(strip(f), self.code))
                    .filter(|l| !l.wide && !l.has_percent);
                match lit {
                    Some(l) => Effect::Set(NulRange::exact(l.len)),
                    None => Effect::Kill,
                }
            }
            _ => Effect::Kill,
        }
    }

    /// Effect of the declaration of an array member.
    fn declared(&self, sc: Scope<'_, 't, 'c>, d: LocalDecl<'t>, width: Width) -> Effect {
        let Some(init) = (d.declarator.kind() == "init_declarator")
            .then(|| d.declarator.child_by_field_name("value"))
            .flatten()
        else {
            return Effect::Fresh;
        };
        let size = match sc.syn.shape(d) {
            LocalShape::Array { len, .. } => Some(len),
            _ => None,
        };
        let init = strip_parens(init);
        if init.kind() == "initializer_list" {
            let mut cursor = init.walk();
            let mut count = 0i64;
            for v in init.named_children(&mut cursor) {
                if v.kind() == "comment" {
                    continue;
                }
                match stored_value(v, self.code) {
                    Stored::Nul => return Effect::Set(NulRange::exact(count)),
                    Stored::NonNul => count += 1,
                    Stored::Unknown => return Effect::Kill,
                }
            }
            // The elements not listed are zero.
            return match size {
                Some(n) if count < n => Effect::Set(NulRange::exact(count)),
                _ => Effect::Kill,
            };
        }
        match self.literal_len(sc, init, width) {
            // Without room for the terminator the array holds no string.
            Some(len) if size.is_none_or(|n| len < n) => Effect::Set(NulRange::exact(len)),
            _ => Effect::Kill,
        }
    }

    /// Collect the class of `decl` and its effects, and solve the pass.
    /// Returns the declarator ids of the members with the solution.
    fn build(
        &self,
        sc: Scope<'_, 't, 'c>,
        decl: LocalDecl<'t>,
    ) -> Option<(Vec<usize>, Solved<'t>)> {
        let (width, _) = self.member_kind(sc, decl)?;
        let idents = self.idents(sc.syn.body);
        let mut members: Vec<LocalDecl<'t>> = Vec::new();
        let mut keys: HashSet<usize> = HashSet::new();
        let mut roots: Vec<Node<'t>> = Vec::new();
        let mut effects: Vec<(Node<'t>, Effect)> = Vec::new();
        let mut queue = vec![decl];
        while let Some(m) = queue.pop() {
            if !keys.insert(m.declarator.id()) {
                continue;
            }
            let (w, is_array) = self.member_kind(sc, m)?;
            let name = self.text(declarator_identifier(m.declarator)?);
            if w != width || self.macros(sc.root).words.contains(name) {
                return None;
            }
            members.push(m);
            if is_array {
                roots.push(m.declarator);
                effects.push((m.declarator, self.declared(sc, m, width)));
            } else if let Some(init) = (m.declarator.kind() == "init_declarator")
                .then(|| m.declarator.child_by_field_name("value"))
                .flatten()
            {
                match self.rhs(sc, init) {
                    Rhs::Null => {}
                    Rhs::Copy(d) => queue.push(d),
                    Rhs::Alloc(a) => {
                        roots.push(a);
                        effects.push((m.declarator, Effect::Fresh));
                    }
                    Rhs::Other => return None,
                }
            }
            for occ in idents.get(name).map_or(&[][..], Vec::as_slice) {
                if !sc
                    .syn
                    .lookup(name, *occ)
                    .is_some_and(|d| d.declarator.id() == m.declarator.id())
                {
                    continue;
                }
                match self.role(sc, m, *occ) {
                    Role::Declarator | Role::Read => {}
                    Role::CopiedTo(t) => queue.push(t),
                    Role::Rebound(assign, rhs) => match self.rhs(sc, rhs) {
                        Rhs::Null => {}
                        Rhs::Copy(d) => queue.push(d),
                        Rhs::Alloc(a) => {
                            roots.push(a);
                            effects.push((assign, Effect::Fresh));
                        }
                        Rhs::Other => return None,
                    },
                    Role::Effect(anchor, e) => effects.push((anchor, e)),
                    Role::Invalid => return None,
                }
            }
        }
        if roots.len() != 1 {
            return None;
        }
        let mut events: HashMap<NodeIndex, Vec<Event<'t>>> = HashMap::new();
        for (anchor, effect) in effects {
            let node = node_covering(sc.cfg, anchor)?;
            // The node must stand for the statement the construct is in, not
            // for a branch or loop around it.
            let stmt = enclosing_statement(anchor)?;
            let (s, e) = sc.cfg[node].ast.span;
            if s < stmt.start_byte() || e > stmt.end_byte() {
                return None;
            }
            let whole = anchor.kind() != "call_expression"
                && anchor.kind() != "assignment_expression"
                || whole_statement(anchor);
            let effect = if effect.narrows() && !whole {
                Effect::Kill
            } else {
                effect
            };
            events
                .entry(node)
                .or_default()
                .push(Event { anchor, effect });
        }
        // An allocation run again would start a second object.
        if roots[0].kind() != "init_declarator" && roots[0].kind() != "array_declarator" {
            let node = node_covering(sc.cfg, roots[0])?;
            let mut stack: Vec<NodeIndex> = sc
                .cfg
                .neighbors_directed(node, Direction::Outgoing)
                .collect();
            let mut seen = HashSet::new();
            while let Some(n) = stack.pop() {
                if n == node {
                    return None;
                }
                if seen.insert(n) {
                    stack.extend(sc.cfg.neighbors_directed(n, Direction::Outgoing));
                }
            }
        }
        for evs in events.values_mut() {
            evs.sort_by_key(|e| {
                (
                    e.anchor.end_byte(),
                    std::cmp::Reverse(e.anchor.start_byte()),
                )
            });
        }
        let entry = solve_pass(sc, &events)?;
        let keys = members.iter().map(|m| m.declarator.id()).collect();
        Some((
            keys,
            Solved {
                object: roots[0],
                width,
                events,
                entry,
            },
        ))
    }
}

/// Forward pass over the CFG: the fact on entry to each node.
fn solve_pass<'t>(
    sc: Scope<'_, 't, '_>,
    events: &HashMap<NodeIndex, Vec<Event<'t>>>,
) -> Option<Vec<LengthFact>> {
    let n = sc.cfg.node_count();
    let mut state = vec![LengthFact::Unreached; n];
    let mut visits = vec![0u32; n];
    let mut queued = vec![false; n];
    state[sc.entry.index()] = LengthFact::fresh();
    let mut work = VecDeque::from([sc.entry]);
    queued[sc.entry.index()] = true;
    let mut budget = n.saturating_mul(32).saturating_add(64);
    while let Some(v) = work.pop_front() {
        queued[v.index()] = false;
        budget = budget.checked_sub(1)?;
        let mut out = state[v.index()].clone();
        for ev in events.get(&v).map_or(&[][..], Vec::as_slice) {
            out = ev.effect.apply(&out);
        }
        for edge in sc.cfg.edges_directed(v, Direction::Outgoing) {
            let s = edge.target();
            let mut outgoing = out.clone();
            if matches!(outgoing, LengthFact::Known { .. })
                && let Some(Effect::ReadLine(success, max)) = events
                    .get(&v)
                    .and_then(|es| es.last())
                    .map(|event| &event.effect)
                && edge.weight() == success
            {
                outgoing = LengthFact::set(NulRange {
                    lo: 0,
                    hi: Some(*max),
                });
            }
            let old = &state[s.index()];
            let mut next = old.join(&outgoing);
            if next == *old {
                continue;
            }
            visits[s.index()] += 1;
            if visits[s.index()] > 4 {
                next = old.widen(&next);
            }
            state[s.index()] = next;
            if !queued[s.index()] {
                queued[s.index()] = true;
                work.push_back(s);
            }
        }
    }
    Some(state)
}
