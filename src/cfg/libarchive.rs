//! libarchive extraction to disk (C and C++).
//!
//! `archive_read_next_header(reader, &entry)` fills `entry` with the next
//! header of the archive being read, so the entry's path name and link
//! targets are whatever the author of the archive wrote.  Writing such an
//! entry to disk through `archive_write_header(writer, entry)` on a disk
//! writer, or through `archive_read_extract(reader, entry, flags)`, creates
//! the file at that path.  libarchive refuses absolute paths and `..`
//! components only when the writer's options carry
//! `ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS` and
//! `ARCHIVE_EXTRACT_SECURE_NODOTDOT`; its default accepts both.
//!
//! This module proves, inside one function, that an extraction call runs
//! with options that lack one of those two bits.  The options are evaluated
//! as the set of bits that may be present: through `|` and carry-free `+` of
//! `ARCHIVE_EXTRACT_*` constants and integer literals, a local variable
//! (every definition of it in the function, `|=` included), a same-file
//! `#define` or `const` object, and a same-file zero-argument helper whose
//! every `return` evaluates.  Anything else (a formal, a member, a call with
//! arguments, an address taken) leaves the options unknown, and an unknown
//! option set is never reported.
//!
//! A writer counts as a disk writer only when the function configures it
//! with `archive_write_disk_set_options` or creates it with
//! `archive_write_disk_new`; `archive_write_header` on an archive writer
//! (`archive_write_new`) encodes an entry into another archive and creates
//! no file.
//!
//! The reading side lives here too: a reader the function creates with
//! `archive_read_disk_new` walks the local file system, so its entries are
//! not archive input.

use crate::cfg::fast_kind::FastKind;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use tree_sitter::Node;

/// `ARCHIVE_EXTRACT_SECURE_NODOTDOT` in `archive.h`.
const SECURE_NODOTDOT: u64 = 0x0200;
/// `ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS` in `archive.h`.
const SECURE_NOABSOLUTEPATHS: u64 = 0x10000;
/// Both bits a disk extraction needs to keep entry paths below the
/// destination directory.
const PATH_CHECKS: u64 = SECURE_NODOTDOT | SECURE_NOABSOLUTEPATHS;

/// Resolution steps through locals, macros and helpers before the
/// evaluation gives up.
const MAX_DEPTH: u8 = 6;

/// Work one extraction call may spend on its options: one unit per
/// expression node evaluated, per syntax node a local or file-level lookup
/// walks and per function definition a helper lookup inspects.  Lookups are
/// memoised per (name, scope, depth), so the cost grows with the number of
/// distinct names rather than with how often they are referenced, and real
/// option code stays far below this.  When the budget runs out the options
/// are treated as unprotected and the call is reported: running out never
/// hides an alert.
const STEP_BUDGET: u32 = 1_000_000;

/// The `ARCHIVE_EXTRACT_*` option bits from `archive.h`.
const EXTRACT_FLAGS: &[(&str, u64)] = &[
    ("ARCHIVE_EXTRACT_OWNER", 0x0001),
    ("ARCHIVE_EXTRACT_PERM", 0x0002),
    ("ARCHIVE_EXTRACT_TIME", 0x0004),
    ("ARCHIVE_EXTRACT_NO_OVERWRITE", 0x0008),
    ("ARCHIVE_EXTRACT_UNLINK", 0x0010),
    ("ARCHIVE_EXTRACT_ACL", 0x0020),
    ("ARCHIVE_EXTRACT_FFLAGS", 0x0040),
    ("ARCHIVE_EXTRACT_XATTR", 0x0080),
    ("ARCHIVE_EXTRACT_SECURE_SYMLINKS", 0x0100),
    ("ARCHIVE_EXTRACT_SECURE_NODOTDOT", SECURE_NODOTDOT),
    ("ARCHIVE_EXTRACT_NO_AUTODIR", 0x0400),
    ("ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER", 0x0800),
    ("ARCHIVE_EXTRACT_SPARSE", 0x1000),
    ("ARCHIVE_EXTRACT_MAC_METADATA", 0x2000),
    ("ARCHIVE_EXTRACT_NO_HFS_COMPRESSION", 0x4000),
    ("ARCHIVE_EXTRACT_HFS_COMPRESSION_FORCED", 0x8000),
    (
        "ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS",
        SECURE_NOABSOLUTEPATHS,
    ),
    ("ARCHIVE_EXTRACT_CLEAR_NOCHANGE_FFLAGS", 0x20000),
    ("ARCHIVE_EXTRACT_SAFE_WRITES", 0x40000),
];

/// The libarchive calls this module looks at.  The CFG builder consults
/// [`unprotected_extraction_entry_arg`] only for these names, so the
/// per-function walk never runs for any other call.
pub(super) fn is_extraction_callee(name: &str) -> bool {
    matches!(
        name,
        "archive_write_header" | "archive_read_extract" | "archive_read_extract2"
    )
}

/// Readers whose entries are archive input.
pub(super) fn is_entry_reader_callee(name: &str) -> bool {
    matches!(
        name,
        "archive_read_next_header" | "archive_read_next_header2"
    )
}

/// The plain function name a call names: `f(..)` or `::f(..)`.
pub(super) fn plain_callee<'a>(call: Node<'a>, code: &'a [u8]) -> Option<&'a str> {
    let f = call.child_by_field_name("function")?;
    let text = match f.fkind() {
        "identifier" => f.utf8_text(code).ok()?,
        "qualified_identifier" => {
            let t = f.utf8_text(code).ok()?;
            t.strip_prefix("::")?
        }
        _ => return None,
    };
    if text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some(text)
    } else {
        None
    }
}

/// The entry argument of an extraction call that writes the entry to disk
/// under options proven to lack `SECURE_NODOTDOT` or
/// `SECURE_NOABSOLUTEPATHS`.  `None` when the call is not such an
/// extraction or its options are not known.
pub(super) fn unprotected_extraction_entry_arg(call: Node<'_>, code: &[u8]) -> Option<usize> {
    unprotected_extraction_entry_arg_within(call, code, STEP_BUDGET)
}

/// [`unprotected_extraction_entry_arg`] with an explicit work budget.
fn unprotected_extraction_entry_arg_within(
    call: Node<'_>,
    code: &[u8],
    budget: u32,
) -> Option<usize> {
    let name = plain_callee(call, code)?;
    let args = call_args(call);
    let func = enclosing_function(call)?;
    let root = root_of(call);
    let ev = Evaluator::new(code, root, budget);
    let options = match name {
        // archive_write_header(writer, entry)
        "archive_write_header" if args.len() == 2 => ev.writer_options(func, args[0]),
        // archive_read_extract2(reader, entry, writer)
        "archive_read_extract2" if args.len() == 3 => ev.writer_options(func, args[2]),
        // archive_read_extract(reader, entry, flags)
        "archive_read_extract" if args.len() == 3 => ev.eval(args[2], Some(func), 0),
        _ => return None,
    };
    if ev.exhausted.get() {
        return Some(1);
    }
    (options? & PATH_CHECKS != PATH_CHECKS).then_some(1)
}

/// True when the reader passed to `archive_read_next_header*` is created in
/// the same function by `archive_read_disk_new`: its entries name files of
/// the local file system that the program chose to walk.  The handle is
/// matched by name, so a name that any other call result is also bound to
/// in the function (`a = archive_read_new()` after a disk walk, or a second
/// block declaring its own `a`) may hold an archive reader and keeps the
/// source.
pub(super) fn reader_is_local_disk_walk(call: Node<'_>, code: &[u8]) -> bool {
    let Some(reader) = call_args(call).first().copied() else {
        return false;
    };
    let Some(func) = enclosing_function(call) else {
        return false;
    };
    let Some(handle) = handle_root(reader, code) else {
        return false;
    };
    created_only_by(func, handle, "archive_read_disk_new", code)
}

/// [`created_by`], and no call other than `ctor` is bound to `name`.
fn created_only_by(func: Node<'_>, name: &str, ctor: &str, code: &[u8]) -> bool {
    let mut seen = false;
    for n in descendants(func) {
        if n.fkind() == "call_expression" && binds_call_to(n, name, code) {
            if plain_callee(n, code) != Some(ctor) {
                return false;
            }
            seen = true;
        }
    }
    seen
}

/// Named arguments of a call, comments skipped.
fn call_args(call: Node<'_>) -> Vec<Node<'_>> {
    let Some(list) = call.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cur = list.walk();
    list.named_children(&mut cur)
        .filter(|n| n.fkind() != "comment")
        .collect()
}

fn enclosing_function(n: Node<'_>) -> Option<Node<'_>> {
    let mut cur = n.parent();
    while let Some(p) = cur {
        if p.fkind() == "function_definition" {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

fn root_of(n: Node<'_>) -> Node<'_> {
    let mut cur = n;
    while let Some(p) = cur.parent() {
        cur = p;
    }
    cur
}

/// Whitespace-free text, so `writer . data ()` and `writer.data()` compare
/// equal.
fn compact(n: Node<'_>, code: &[u8]) -> Option<String> {
    let t = n.utf8_text(code).ok()?;
    Some(t.chars().filter(|c| !c.is_whitespace()).collect())
}

/// The local that holds a libarchive handle: `ext` itself, or the smart
/// pointer behind `writer.data()` / `writer.get()`.
fn handle_root<'a>(expr: Node<'a>, code: &'a [u8]) -> Option<&'a str> {
    match expr.fkind() {
        "identifier" => expr.utf8_text(code).ok(),
        "call_expression" => {
            let f = expr.child_by_field_name("function")?;
            if f.fkind() != "field_expression" || !call_args(expr).is_empty() {
                return None;
            }
            let field = f.child_by_field_name("field")?.utf8_text(code).ok()?;
            if !matches!(field, "data" | "get") {
                return None;
            }
            let obj = f.child_by_field_name("argument")?;
            (obj.fkind() == "identifier")
                .then(|| obj.utf8_text(code).ok())
                .flatten()
        }
        _ => None,
    }
}

/// The identifier a declarator declares, through pointer declarators.
/// Reference declarators are not unwrapped: a reference is an alias, not a
/// new object.
fn declared_name<'a>(decl: Node<'a>, code: &'a [u8]) -> Option<&'a str> {
    let mut cur = decl;
    loop {
        match cur.fkind() {
            "identifier" => return cur.utf8_text(code).ok(),
            "pointer_declarator" => cur = cur.child_by_field_name("declarator")?,
            _ => return None,
        }
    }
}

/// Every node below `n`, `n` included, in document order.
fn descendants(n: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(x) = stack.pop() {
        out.push(x);
        let mut cur = x.walk();
        let kids: Vec<_> = x.named_children(&mut cur).collect();
        stack.extend(kids.into_iter().rev());
    }
    out
}

/// True when `func` binds `name` to the result of a call to `ctor`
/// (`x = ctor()`, `T *x = ctor();`, `Ptr x(ctor());`, `x.reset(ctor())`).
fn created_by(func: Node<'_>, name: &str, ctor: &str, code: &[u8]) -> bool {
    descendants(func).into_iter().any(|n| {
        n.fkind() == "call_expression"
            && plain_callee(n, code) == Some(ctor)
            && binds_call_to(n, name, code)
    })
}

fn binds_call_to(call: Node<'_>, name: &str, code: &[u8]) -> bool {
    let Some(mut p) = call.parent() else {
        return false;
    };
    if p.fkind() == "argument_list" {
        let Some(owner) = p.parent() else {
            return false;
        };
        // `writer.reset(archive_write_disk_new())`
        if owner.fkind() == "call_expression" {
            return owner
                .child_by_field_name("function")
                .filter(|f| f.fkind() == "field_expression")
                .is_some_and(|f| {
                    f.child_by_field_name("field")
                        .and_then(|x| x.utf8_text(code).ok())
                        == Some("reset")
                        && f.child_by_field_name("argument")
                            .and_then(|x| x.utf8_text(code).ok())
                            == Some(name)
                });
        }
        p = owner;
    }
    match p.fkind() {
        "init_declarator" => {
            p.child_by_field_name("declarator")
                .and_then(|d| declared_name(d, code))
                == Some(name)
        }
        "assignment_expression" => {
            p.child_by_field_name("left")
                .and_then(|l| l.utf8_text(code).ok())
                == Some(name)
        }
        _ => false,
    }
}

/// Memo key of [`Evaluator::resolve_name`]: name, scope node id, depth.
type NameKey = (String, Option<usize>, u8);

struct Evaluator<'a> {
    code: &'a [u8],
    root: Node<'a>,
    /// Work left (see [`STEP_BUDGET`]).
    steps: Cell<u32>,
    /// Set once `steps` ran out; every later result is `None`.
    exhausted: Cell<bool>,
    /// [`Evaluator::resolve_name`] results.
    names: RefCell<HashMap<NameKey, Option<u64>>>,
    /// [`Evaluator::eval_helper`] results by (name, depth).
    helpers: RefCell<HashMap<(String, u8), Option<u64>>>,
    /// Function definitions of the file, collected on the first helper
    /// lookup.
    functions: OnceCell<Vec<Node<'a>>>,
}

/// What a function body says about one name.
enum LocalDefs {
    /// The function neither declares the name nor takes it as a formal.
    NotLocal,
    /// A definition the evaluator cannot follow.
    Unknown,
    /// Union of the bits every definition may store.
    Bits(u64),
}

impl<'a> Evaluator<'a> {
    fn new(code: &'a [u8], root: Node<'a>, budget: u32) -> Self {
        Evaluator {
            code,
            root,
            steps: Cell::new(budget),
            exhausted: Cell::new(false),
            names: RefCell::new(HashMap::new()),
            helpers: RefCell::new(HashMap::new()),
            functions: OnceCell::new(),
        }
    }

    /// Spend `n` units of work; false (and `exhausted` set) when the budget
    /// cannot cover them.
    fn charge(&self, n: usize) -> bool {
        let left = self.steps.get();
        match u32::try_from(n).ok().filter(|&n| n <= left) {
            Some(n) if !self.exhausted.get() => {
                self.steps.set(left - n);
                true
            }
            _ => {
                self.steps.set(0);
                self.exhausted.set(true);
                false
            }
        }
    }

    /// Option bits a disk writer handle may carry at an extraction call in
    /// `func`, or `None` when the handle is not proven a disk writer or its
    /// options are not known.
    fn writer_options(&self, func: Node<'a>, writer: Node<'a>) -> Option<u64> {
        let key = compact(writer, self.code)?;
        let nodes = descendants(func);
        if !self.charge(nodes.len()) {
            return None;
        }
        let mut configured = false;
        let mut bits = 0u64;
        for n in &nodes {
            if n.fkind() != "call_expression"
                || plain_callee(*n, self.code) != Some("archive_write_disk_set_options")
            {
                continue;
            }
            let args = call_args(*n);
            if args.len() != 2 {
                return None;
            }
            if compact(args[0], self.code).as_deref() != Some(key.as_str()) {
                continue;
            }
            configured = true;
            bits |= self.eval(args[1], Some(func), 0)?;
        }
        if configured {
            return Some(bits);
        }
        // Not configured here: the libarchive default (no checks) applies
        // only to a writer this function creates and hands to nothing that
        // could configure it.
        let handle = handle_root(writer, self.code)?;
        if !created_by(func, handle, "archive_write_disk_new", self.code) {
            return None;
        }
        let escapes = nodes.iter().any(|n| {
            n.fkind() == "call_expression"
                && !plain_callee(*n, self.code).is_some_and(|c| c.starts_with("archive_"))
                && call_args(*n)
                    .iter()
                    .any(|a| mentions(*a, handle, self.code))
        });
        (!escapes).then_some(0)
    }

    /// Bits `expr` may hold, evaluated in `scope` (a function definition,
    /// or `None` at file level).
    fn eval(&self, expr: Node<'a>, scope: Option<Node<'a>>, depth: u8) -> Option<u64> {
        if depth > MAX_DEPTH || !self.charge(1) {
            return None;
        }
        match expr.fkind() {
            "parenthesized_expression" => {
                let mut cur = expr.walk();
                let inner: Vec<_> = expr
                    .named_children(&mut cur)
                    .filter(|n| n.fkind() != "comment")
                    .collect();
                match inner.as_slice() {
                    [one] => self.eval(*one, scope, depth),
                    _ => None,
                }
            }
            "cast_expression" => self.eval(expr.child_by_field_name("value")?, scope, depth),
            "number_literal" => parse_int(expr.utf8_text(self.code).ok()?),
            "binary_expression" => {
                let op = expr.child_by_field_name("operator")?.fkind();
                if !matches!(op, "|" | "+") {
                    return None;
                }
                let l = self.eval(expr.child_by_field_name("left")?, scope, depth)?;
                let r = self.eval(expr.child_by_field_name("right")?, scope, depth)?;
                // These are upper bounds on possible bits. A carry could set
                // a bit absent from both operands.
                (op == "|" || l & r == 0).then_some(l | r)
            }
            "conditional_expression" => {
                let a = self.eval(expr.child_by_field_name("consequence")?, scope, depth)?;
                let b = self.eval(expr.child_by_field_name("alternative")?, scope, depth)?;
                Some(a | b)
            }
            "identifier" => self.resolve_name(expr.utf8_text(self.code).ok()?, scope, depth + 1),
            "call_expression" => {
                if !call_args(expr).is_empty() {
                    return None;
                }
                let f = expr.child_by_field_name("function")?;
                let name = match f.fkind() {
                    "identifier" => f.utf8_text(self.code).ok()?,
                    // `this->flags()`
                    "field_expression"
                        if f.child_by_field_name("argument")
                            .is_some_and(|a| a.fkind() == "this") =>
                    {
                        f.child_by_field_name("field")?.utf8_text(self.code).ok()?
                    }
                    _ => return None,
                };
                self.eval_helper(name, depth + 1)
            }
            _ => None,
        }
    }

    /// Memoised: the result depends only on the name, the scope and the
    /// depth, and a lookup never reaches its own key again (every step to
    /// another name raises the depth).
    fn resolve_name(&self, name: &str, scope: Option<Node<'a>>, depth: u8) -> Option<u64> {
        if let Some((_, v)) = EXTRACT_FLAGS.iter().find(|(n, _)| *n == name) {
            return Some(*v);
        }
        if name.starts_with("ARCHIVE_EXTRACT_") {
            return None;
        }
        let key = (name.to_string(), scope.map(|s| s.id()), depth);
        if let Some(v) = self.names.borrow().get(&key) {
            return *v;
        }
        let v = self.resolve_name_uncached(name, scope, depth);
        self.names.borrow_mut().insert(key, v);
        v
    }

    fn resolve_name_uncached(&self, name: &str, scope: Option<Node<'a>>, depth: u8) -> Option<u64> {
        if let Some(func) = scope {
            match self.local_defs(func, name, depth) {
                LocalDefs::Bits(b) => return Some(b),
                LocalDefs::Unknown => return None,
                LocalDefs::NotLocal => {}
            }
        }
        self.file_level(name, depth)
    }

    /// Every definition of `name` in `func`.
    fn local_defs(&self, func: Node<'a>, name: &str, depth: u8) -> LocalDefs {
        if let Some(decl) = func.child_by_field_name("declarator")
            && let Some(params) = function_params(decl)
            && descendants(params)
                .iter()
                .any(|n| n.fkind() == "identifier" && n.utf8_text(self.code).ok() == Some(name))
        {
            return LocalDefs::Unknown;
        }
        let Some(body) = func.child_by_field_name("body") else {
            return LocalDefs::NotLocal;
        };
        let nodes = descendants(body);
        if !self.charge(nodes.len()) {
            return LocalDefs::Unknown;
        }
        let mut declared = false;
        let mut defined = false;
        let mut bits = 0u64;
        for n in nodes {
            match n.fkind() {
                "init_declarator" => {
                    let Some(d) = n.child_by_field_name("declarator") else {
                        continue;
                    };
                    let value = n.child_by_field_name("value");
                    // `int &alias = flags;` makes later writes invisible.
                    if d.fkind() == "reference_declarator"
                        && value.is_some_and(|v| v.utf8_text(self.code).ok() == Some(name))
                    {
                        return LocalDefs::Unknown;
                    }
                    if declared_name(d, self.code) != Some(name) {
                        continue;
                    }
                    declared = true;
                    let Some(v) = value else {
                        continue;
                    };
                    // `int flags(x);` / `int flags{x};`
                    let v = if matches!(v.fkind(), "argument_list" | "initializer_list") {
                        let mut cur = v.walk();
                        let inner: Vec<_> = v
                            .named_children(&mut cur)
                            .filter(|x| x.fkind() != "comment")
                            .collect();
                        match inner.as_slice() {
                            [one] => *one,
                            _ => return LocalDefs::Unknown,
                        }
                    } else {
                        v
                    };
                    match self.eval(v, Some(func), depth) {
                        Some(b) => {
                            defined = true;
                            bits |= b;
                        }
                        None => return LocalDefs::Unknown,
                    }
                }
                "declaration" => {
                    let mut cur = n.walk();
                    for d in n.children_by_field_name("declarator", &mut cur) {
                        if declared_name(d, self.code) == Some(name) {
                            declared = true;
                        }
                    }
                }
                "assignment_expression" => {
                    let Some(left) = n.child_by_field_name("left") else {
                        continue;
                    };
                    if left.fkind() != "identifier" || left.utf8_text(self.code).ok() != Some(name)
                    {
                        continue;
                    }
                    let Some(op) = n.child_by_field_name("operator") else {
                        return LocalDefs::Unknown;
                    };
                    match op.fkind() {
                        // A mask can only drop bits from the may-set.
                        "&=" => {}
                        // A compound sum may execute more than once in a loop.
                        "=" | "|=" => {
                            let Some(right) = n.child_by_field_name("right") else {
                                return LocalDefs::Unknown;
                            };
                            match self.eval(right, Some(func), depth) {
                                Some(b) => {
                                    defined = true;
                                    bits |= b;
                                }
                                None => return LocalDefs::Unknown,
                            }
                        }
                        _ => return LocalDefs::Unknown,
                    }
                }
                // `&flags` passed anywhere, `flags++`.
                "pointer_expression" | "update_expression"
                    if n.child_by_field_name("argument")
                        .is_some_and(|a| a.utf8_text(self.code).ok() == Some(name))
                        && (n.fkind() == "update_expression"
                            || n.child_by_field_name("operator")
                                .is_some_and(|o| o.fkind() == "&")) =>
                {
                    return LocalDefs::Unknown;
                }
                _ => {}
            }
        }
        match (declared, defined) {
            (false, _) => LocalDefs::NotLocal,
            (true, false) => LocalDefs::Unknown,
            (true, true) => LocalDefs::Bits(bits),
        }
    }

    /// A same-file `#define NAME value` or `const` object with an
    /// initializer.  Several definitions (one per `#if` branch) are joined.
    fn file_level(&self, name: &str, depth: u8) -> Option<u64> {
        let mut found = false;
        let mut bits = 0u64;
        let mut stack = vec![self.root];
        while let Some(n) = stack.pop() {
            if !self.charge(1) {
                return None;
            }
            match n.fkind() {
                "function_definition" => continue,
                "preproc_def" => {
                    if n.child_by_field_name("name")
                        .and_then(|x| x.utf8_text(self.code).ok())
                        == Some(name)
                    {
                        let value = n.child_by_field_name("value")?;
                        bits |= self.eval_macro_text(value.utf8_text(self.code).ok()?, depth)?;
                        found = true;
                    }
                    continue;
                }
                "declaration" => {
                    let is_const = {
                        let mut cur = n.walk();
                        n.children(&mut cur).any(|c| {
                            c.fkind() == "type_qualifier"
                                && matches!(
                                    c.utf8_text(self.code).ok(),
                                    Some("const" | "constexpr")
                                )
                        })
                    };
                    let mut cur = n.walk();
                    for d in n.children_by_field_name("declarator", &mut cur) {
                        if d.fkind() != "init_declarator"
                            || d.child_by_field_name("declarator")
                                .and_then(|x| declared_name(x, self.code))
                                != Some(name)
                        {
                            continue;
                        }
                        if !is_const {
                            return None;
                        }
                        let v = d.child_by_field_name("value")?;
                        bits |= self.eval(v, None, depth)?;
                        found = true;
                    }
                    continue;
                }
                _ => {}
            }
            let mut cur = n.walk();
            stack.extend(n.named_children(&mut cur));
        }
        found.then_some(bits)
    }

    /// A macro body made of `ARCHIVE_EXTRACT_*` names, other such macros
    /// and integer literals joined by `|`.
    fn eval_macro_text(&self, text: &str, depth: u8) -> Option<u64> {
        if depth > MAX_DEPTH {
            return None;
        }
        let text = text.replace("\\\n", " ").replace("\\\r\n", " ");
        let mut bits = 0u64;
        let mut any = false;
        for tok in text.split('|') {
            let tok = tok.trim_matches(|c: char| c.is_whitespace() || c == '(' || c == ')');
            if tok.is_empty() {
                return None;
            }
            let v = if tok.as_bytes()[0].is_ascii_digit() {
                parse_int(tok)?
            } else if tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                self.resolve_name(tok, None, depth + 1)?
            } else {
                return None;
            };
            bits |= v;
            any = true;
        }
        any.then_some(bits)
    }

    /// A same-file zero-argument function (or method) whose every `return`
    /// evaluates.  Several same-named definitions are joined.
    fn eval_helper(&self, name: &str, depth: u8) -> Option<u64> {
        if depth > MAX_DEPTH {
            return None;
        }
        let key = (name.to_string(), depth);
        if let Some(v) = self.helpers.borrow().get(&key) {
            return *v;
        }
        let v = self.eval_helper_uncached(name, depth);
        self.helpers.borrow_mut().insert(key, v);
        v
    }

    fn eval_helper_uncached(&self, name: &str, depth: u8) -> Option<u64> {
        let functions = self.functions.get_or_init(|| {
            descendants(self.root)
                .into_iter()
                .filter(|n| n.fkind() == "function_definition")
                .collect()
        });
        if !self.charge(functions.len()) {
            return None;
        }
        let mut found = false;
        let mut bits = 0u64;
        for &f in functions {
            let Some(decl) = f.child_by_field_name("declarator") else {
                continue;
            };
            let Some(fd) = function_declarator(decl) else {
                continue;
            };
            let Some(fname) = fd
                .child_by_field_name("declarator")
                .and_then(|d| d.utf8_text(self.code).ok())
            else {
                continue;
            };
            if fname.rsplit("::").next() != Some(name) {
                continue;
            }
            let takes_args = fd.child_by_field_name("parameters").is_some_and(|p| {
                let mut cur = p.walk();
                p.named_children(&mut cur).any(|x| {
                    x.fkind() != "comment"
                        && !(x.fkind() == "parameter_declaration"
                            && x.utf8_text(self.code).ok() == Some("void"))
                })
            });
            if takes_args {
                continue;
            }
            let body = f.child_by_field_name("body")?;
            let mut returns = 0usize;
            for r in returns_of(body) {
                let mut cur = r.walk();
                let value = r
                    .named_children(&mut cur)
                    .find(|x| x.fkind() != "comment")?;
                bits |= self.eval(value, Some(f), depth)?;
                returns += 1;
            }
            if returns == 0 {
                return None;
            }
            found = true;
        }
        found.then_some(bits)
    }
}

/// `return` statements of a body, without those of nested lambdas.
fn returns_of(body: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "return_statement" => {
                out.push(n);
                continue;
            }
            "lambda_expression" => continue,
            _ => {}
        }
        let mut cur = n.walk();
        stack.extend(n.named_children(&mut cur));
    }
    out
}

/// The `function_declarator` under a definition's declarator (through the
/// pointer or reference declarators of the return type).
fn function_declarator(decl: Node<'_>) -> Option<Node<'_>> {
    let mut cur = decl;
    loop {
        match cur.fkind() {
            "function_declarator" => return Some(cur),
            "pointer_declarator" | "reference_declarator" => {
                let mut c = cur.walk();
                cur = cur
                    .child_by_field_name("declarator")
                    .or_else(|| cur.named_children(&mut c).last())?;
            }
            _ => return None,
        }
    }
}

fn function_params(decl: Node<'_>) -> Option<Node<'_>> {
    function_declarator(decl)?.child_by_field_name("parameters")
}

/// True when `expr` reads `name` (`ext`, `writer.data()`, `&ext`).
fn mentions(expr: Node<'_>, name: &str, code: &[u8]) -> bool {
    descendants(expr)
        .iter()
        .any(|n| n.fkind() == "identifier" && n.utf8_text(code).ok() == Some(name))
}

/// A C integer literal: decimal, octal or hex, with `u`/`l` suffixes.
fn parse_int(text: &str) -> Option<u64> {
    let t = text.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if t.len() > 1 && t.starts_with('0') {
        u64::from_str_radix(&t[1..], 8).ok()
    } else {
        t.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(src: &str, cpp: bool) -> tree_sitter::Tree {
        let lang = if cpp {
            tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE)
        } else {
            tree_sitter::Language::from(tree_sitter_c::LANGUAGE)
        };
        let mut p = tree_sitter::Parser::new();
        p.set_language(&lang).unwrap();
        p.parse(src, None).unwrap()
    }

    #[test]
    fn flag_additions_bound_every_possible_carry() {
        let src = "int a(void) {return 1+1;} int b(void) {return 1+2;} int c(void) {int x=1; x+=1; return x;}";
        let tree = parse(src, false);
        let eval = Evaluator::new(src.as_bytes(), tree.root_node(), STEP_BUDGET);
        assert_eq!(eval.eval_helper("a", 0), None);
        assert_eq!(eval.eval_helper("b", 0), Some(3));
        assert_eq!(eval.eval_helper("c", 0), None);
        assert_eq!(eval.eval_macro_text("(1 + 1)", 0), None);
        assert_eq!(eval.eval_macro_text("(1 | 1)", 0), Some(1));
    }

    /// Verdict for every extraction call in `src`, in document order.
    fn verdicts(src: &str, cpp: bool) -> Vec<Option<usize>> {
        let tree = parse(src, cpp);
        descendants(tree.root_node())
            .into_iter()
            .filter(|n| {
                n.kind() == "call_expression"
                    && plain_callee(*n, src.as_bytes()).is_some_and(is_extraction_callee)
            })
            .map(|n| unprotected_extraction_entry_arg(n, src.as_bytes()))
            .collect()
    }

    #[test]
    fn helper_return_without_absolute_path_check_is_unprotected() {
        let src = r#"
int Plugin::extractionFlags() const
{
    return ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS;
}
bool Plugin::extract() {
    ArchiveWrite writer(archive_write_disk_new());
    struct archive_entry *entry;
    while (archive_read_next_header(m_reader.data(), &entry) == ARCHIVE_OK) {
        int flags = extractionFlags();
        if (archive_entry_sparse_count(entry) > 0) {
            flags |= ARCHIVE_EXTRACT_SPARSE;
        }
        archive_write_disk_set_options(writer.data(), flags);
        const int rc = archive_write_header(writer.data(), entry);
    }
    return true;
}
"#;
        assert_eq!(verdicts(src, true), vec![Some(1)]);
        let fixed = src.replace(
            "ARCHIVE_EXTRACT_SECURE_SYMLINKS;",
            "ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;",
        );
        assert_eq!(verdicts(&fixed, true), vec![None]);
    }

    #[test]
    fn default_options_of_a_local_disk_writer_are_unprotected() {
        let src = r#"
void untar(struct archive *a) {
    struct archive *ext = archive_write_disk_new();
    struct archive_entry *entry;
    archive_write_disk_set_standard_lookup(ext);
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        archive_write_header(ext, entry);
    }
}
"#;
        assert_eq!(verdicts(src, false), vec![Some(1)]);
        // Handed to a helper that may configure it: unknown.
        let escaped = src.replace(
            "archive_write_disk_set_standard_lookup(ext);",
            "configure_writer(ext);",
        );
        assert_eq!(verdicts(&escaped, false), vec![None]);
    }

    #[test]
    fn archive_writer_and_unknown_options_are_not_reported() {
        let src = r#"
void convert(struct archive *in, struct archive *out) {
    struct archive_entry *entry;
    while (archive_read_next_header(in, &entry) == ARCHIVE_OK) {
        archive_write_header(out, entry);
    }
}
void extract(struct archive *a, struct archive *ext, int flags) {
    struct archive_entry *entry;
    archive_write_disk_set_options(ext, flags);
    archive_read_next_header(a, &entry);
    archive_write_header(ext, entry);
    archive_read_extract(a, entry, flags);
}
"#;
        assert_eq!(verdicts(src, false), vec![None, None, None]);
    }

    #[test]
    fn macros_locals_and_conditional_bits() {
        let src = r#"
#define SAFE_FLAGS (ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_SECURE_NODOTDOT \
                    | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS)
#define UNSAFE_FLAGS (ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM)
void a(struct archive *r, struct archive_entry *e) {
    archive_read_extract(r, e, SAFE_FLAGS);
}
void b(struct archive *r, struct archive_entry *e) {
    archive_read_extract(r, e, UNSAFE_FLAGS);
}
void c(struct archive *r, struct archive_entry *e, int p) {
    int flags = ARCHIVE_EXTRACT_TIME;
    if (!p)
        flags |= ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
    archive_read_extract(r, e, flags);
}
void d(struct archive *r, struct archive_entry *e) {
    int flags = 0;
    set_flags(&flags);
    archive_read_extract(r, e, flags);
}
void f(struct archive *r, struct archive_entry *e) {
    archive_read_extract(r, e, 0x0204);
}
"#;
        assert_eq!(
            verdicts(src, false),
            vec![None, Some(1), None, None, Some(1)]
        );
    }

    /// `int f0 = <base>; int f1 = f0 | f0 | ...;` up to `f5`, each local
    /// naming the previous one `k` times, then `archive_read_extract(.., f5)`.
    /// Without memoisation every reference re-walks the body and re-evaluates
    /// the previous local, about k^5 walks (k = 16 took over 6 minutes).
    fn chained_locals(base: &str, k: usize) -> String {
        let mut src = String::from(
            "void extract(const char *fn) {\n    struct archive *a = archive_read_new();\n    struct archive_entry *e;\n",
        );
        src.push_str(&format!("    int f0 = {base};\n"));
        for i in 1..=5 {
            let prev = format!("f{}", i - 1);
            let terms = vec![prev.as_str(); k].join(" | ");
            src.push_str(&format!("    int f{i} = {terms};\n"));
        }
        src.push_str("    archive_read_open_filename(a, fn, 10240);\n    while (archive_read_next_header(a, &e) == ARCHIVE_OK) {\n        archive_read_extract(a, e, f5);\n    }\n}\n");
        src
    }

    /// Verdicts on a worker thread, failing the test if they take longer
    /// than `limit`.
    fn verdicts_within(src: String, limit: std::time::Duration) -> Vec<Option<usize>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(verdicts(&src, false));
        });
        rx.recv_timeout(limit)
            .expect("option evaluation did not finish in time")
    }

    #[test]
    fn chained_local_options_evaluate_without_blowup() {
        let limit = std::time::Duration::from_secs(30);
        // Exact results, not a budget fallback: the unsafe chain is
        // reported and the secure one is not.
        let unsafe_src = chained_locals("ARCHIVE_EXTRACT_TIME", 16);
        assert_eq!(verdicts_within(unsafe_src, limit), vec![Some(1)]);
        let safe_src = chained_locals(
            "ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS",
            16,
        );
        assert_eq!(verdicts_within(safe_src.clone(), limit), vec![None]);
        // The work stays far below the budget.
        let tree = parse(&safe_src, false);
        let call = descendants(tree.root_node())
            .into_iter()
            .find(|n| {
                n.kind() == "call_expression"
                    && plain_callee(*n, safe_src.as_bytes()) == Some("archive_read_extract")
            })
            .unwrap();
        let ev = Evaluator::new(safe_src.as_bytes(), tree.root_node(), STEP_BUDGET);
        let func = enclosing_function(call).unwrap();
        assert!(ev.eval(call_args(call)[2], Some(func), 0).is_some());
        assert!(STEP_BUDGET - ev.steps.get() < 5_000);
    }

    #[test]
    fn exhausted_budget_keeps_the_alert() {
        let src = r#"
#define SAFE_FLAGS (ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_SECURE_NODOTDOT \
                    | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS)
void a(struct archive *r, struct archive_entry *e) {
    int flags = SAFE_FLAGS;
    archive_read_extract(r, e, flags);
}
"#;
        let tree = parse(src, false);
        let call = descendants(tree.root_node())
            .into_iter()
            .find(|n| {
                n.kind() == "call_expression"
                    && plain_callee(*n, src.as_bytes()) == Some("archive_read_extract")
            })
            .unwrap();
        assert_eq!(unprotected_extraction_entry_arg(call, src.as_bytes()), None);
        for budget in [0, 1, 3, 10] {
            assert_eq!(
                unprotected_extraction_entry_arg_within(call, src.as_bytes(), budget),
                Some(1),
                "budget {budget}"
            );
        }
    }

    #[test]
    fn local_disk_walk_reader_is_recognised() {
        let src = r#"
void copy_tree(const char *path) {
    struct archive *disk = archive_read_disk_new();
    struct archive_entry *entry;
    archive_read_disk_open(disk, path);
    while (archive_read_next_header(disk, &entry) == ARCHIVE_OK) { }
}
void read_input(struct archive *a) {
    struct archive_entry *entry;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) { }
}
void reuse(const char *dir, const char *pkg) {
    struct archive *a = archive_read_disk_new();
    struct archive_entry *entry;
    archive_read_disk_open(a, dir);
    archive_read_free(a);
    a = archive_read_new();
    archive_read_open_filename(a, pkg, 10240);
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) { }
}
void shadow(const char *dir, const char *pkg) {
    {
        struct archive *a = archive_read_disk_new();
        archive_read_disk_open(a, dir);
    }
    {
        struct archive *a = archive_read_new();
        struct archive_entry *entry;
        archive_read_open_filename(a, pkg, 10240);
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) { }
    }
}
"#;
        let tree = parse(src, false);
        let got: Vec<bool> = descendants(tree.root_node())
            .into_iter()
            .filter(|n| {
                n.kind() == "call_expression"
                    && plain_callee(*n, src.as_bytes()).is_some_and(is_entry_reader_callee)
            })
            .map(|n| reader_is_local_disk_walk(n, src.as_bytes()))
            .collect();
        // A handle name also bound to an archive reader keeps the source.
        assert_eq!(got, vec![true, false, false, false]);
    }
}
