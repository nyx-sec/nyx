//! Purpose check for the weak-hash and insecure-random pattern rules.
//!
//! `md5`, `sha1`, `Math.random()`, `new Random()` and `mt_rand()` are a
//! weakness only when the value they produce protects something.  The same
//! calls build ETags, in-memory cache keys, scheduling jitter, sampling
//! decisions and layout values, where collisions or predictability do not
//! matter.
//!
//! [`has_security_purpose`] follows the produced value through the file's
//! tree: the expressions that carry it, the variables and fields it is
//! stored in and their later uses, the functions it is returned from and
//! their in-file callers, and the parameters of in-file functions it is
//! passed to.  Every place the value reaches must be one of the following
//! for the finding to be dropped:
//!
//! * the value is discarded, overwritten, or only decides a branch,
//! * an insecure random number is compared by order (`Math.random() < 0.3`)
//!   or is a timer delay (`setTimeout`, `time.Sleep`).  A sort comparator
//!   that shuffles (`sort(() => Math.random() - 0.5)`) puts the randomness
//!   in the array order, so the shuffled array is followed in turn,
//! * a digest is an HTTP cache validator (`ETag`, `Last-Modified`), is fed
//!   more data (`io.Copy(h, r)`), or is the key of a memo table: a
//!   collection the file creates empty, used only by key or size, whose
//!   every key write uses the same key expression (`$loaded[$sig]`,
//!   `seen.add(h)` after `h in seen`).  A table filled with keys from
//!   anywhere else, or one that leaves its scope, is not a memo table,
//! * a layout value: a React `key`, an inline `style` or a `.style.*` write,
//! * a pure conversion whose result is followed in turn (`Math.floor`,
//!   `toString(36)`, `fmt.Sprintf`, `hex.EncodeToString`, `bin2hex`), or a
//!   store into an in-memory collection the file creates whose own uses
//!   are followed in turn.
//!
//! Anything else keeps the finding: a call to a function that is not a
//! known conversion or defined in the file, a return from a function other
//! files can call, a store into a field or variable other files can read,
//! an exported binding, a response, a comparison by operator or by method
//! (`==`, a digest compared by order, `in`, `equals`, `compareTo`, `eql?`,
//! `Buffer#equals`, `startsWith`, `includes`), a value thrown
//! or yielded, a construct the check does not model, or running out of
//! budget.  A security word met on the way (`password`, `token`, `secret`,
//! `resetCode`, ...) or in a digest's input also keeps it; a security name
//! is set aside only when every use of the variable is a memo-table key.  No
//! name is a reason to drop a finding.  Broken ciphers (`DES/..`, `RC4`)
//! always report.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

/// Which weakness a crypto pattern rule reports.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum WeakCryptoKind {
    /// A broken digest (MD5, SHA-1).
    Hash,
    /// A non-cryptographic random number generator.
    Random,
}

/// The weakness kind of a pattern rule id, or `None` for rules this check
/// does not cover.
pub(crate) fn weak_crypto_rule_kind(rule_id: &str) -> Option<WeakCryptoKind> {
    match rule_id {
        "java.crypto.math_random" | "py.crypto.insecure_random" => Some(WeakCryptoKind::Random),
        "py.crypto.weak_digest" => Some(WeakCryptoKind::Hash),
        #[cfg(not(feature = "dynamic"))]
        "go.crypto.md5"
        | "go.crypto.sha1"
        | "java.crypto.weak_algorithm"
        | "js.crypto.weak_hash"
        | "js.crypto.weak_hash_import"
        | "ts.crypto.weak_hash"
        | "ts.crypto.weak_hash_import"
        | "php.crypto.md5"
        | "php.crypto.sha1"
        | "py.crypto.md5"
        | "py.crypto.sha1"
        | "py.crypto.md5_bare"
        | "py.crypto.sha1_bare"
        | "rb.crypto.md5" => Some(WeakCryptoKind::Hash),
        #[cfg(not(feature = "dynamic"))]
        "java.crypto.insecure_random"
        | "js.crypto.math_random"
        | "ts.crypto.math_random"
        | "php.crypto.rand" => Some(WeakCryptoKind::Random),
        _ => None,
    }
}

/// Language family of the file, for the visibility rules.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lang {
    Js,
    Go,
    Java,
    Php,
    Python,
    Ruby,
    Other,
}

impl Lang {
    pub(crate) fn from_slug(slug: &str) -> Self {
        match slug {
            "javascript" | "typescript" | "tsx" | "jsx" => Lang::Js,
            "go" => Lang::Go,
            "java" => Lang::Java,
            "php" => Lang::Php,
            "python" => Lang::Python,
            "ruby" => Lang::Ruby,
            _ => Lang::Other,
        }
    }
}

/// Per-file facts the check reads for every finding: identifier positions by
/// name, and which names a JS/TS module exports.  Built once per file, on the
/// first weak-crypto finding.
pub(crate) struct NameIndex {
    names: HashMap<Vec<u8>, Vec<(usize, usize)>>,
    exports: HashSet<Vec<u8>>,
    /// The file uses `import` / `export` / `require` / `module.exports`.
    /// Without any of them a JS file is a classic script whose top-level
    /// declarations are globals.
    js_module: bool,
}

impl NameIndex {
    pub(crate) fn build(root: Node<'_>, bytes: &[u8]) -> Self {
        let mut idx = NameIndex {
            names: HashMap::new(),
            exports: HashSet::new(),
            js_module: false,
        };
        let mut cursor = root.walk();
        loop {
            let node = cursor.node();
            let kind = node.kind();
            let mut descend = true;
            if is_identifier(kind) {
                if let Some(t) = bytes.get(node.byte_range()) {
                    idx.names
                        .entry(t.to_vec())
                        .or_default()
                        .push((node.start_byte(), node.end_byte()));
                }
                descend = false;
            } else {
                match kind {
                    "export_statement" => {
                        idx.js_module = true;
                        idx.collect_export_statement(node, bytes);
                    }
                    "import_statement" => idx.js_module = true,
                    "assignment_expression" => {
                        if let Some(left) = node.child_by_field_name("left")
                            && is_module_export_target(left, bytes)
                        {
                            idx.js_module = true;
                            if let Some(right) = node.child_by_field_name("right") {
                                idx.collect_export_value(right, bytes);
                            }
                        }
                    }
                    "call_expression"
                        if node
                            .child_by_field_name("function")
                            .is_some_and(|f| bytes.get(f.byte_range()) == Some(b"require")) =>
                    {
                        idx.js_module = true;
                    }
                    _ => {}
                }
            }
            if descend && cursor.goto_first_child() {
                continue;
            }
            loop {
                if cursor.goto_next_sibling() {
                    break;
                }
                if !cursor.goto_parent() {
                    return idx;
                }
            }
        }
    }

    fn add_export(&mut self, node: Node<'_>, bytes: &[u8]) {
        if let Some(t) = bytes.get(node.byte_range()) {
            self.exports.insert(t.to_vec());
        }
    }

    fn collect_export_statement(&mut self, stmt: Node<'_>, bytes: &[u8]) {
        if let Some(decl) = stmt.child_by_field_name("declaration") {
            if let Some(name) = decl.child_by_field_name("name") {
                self.add_export(name, bytes);
            }
            let mut c = decl.walk();
            for d in decl.named_children(&mut c) {
                if d.kind() == "variable_declarator"
                    && let Some(name) = d.child_by_field_name("name")
                {
                    self.add_export(name, bytes);
                }
            }
        }
        if let Some(value) = stmt.child_by_field_name("value") {
            self.collect_export_value(value, bytes);
        }
        let mut c = stmt.walk();
        for child in stmt.named_children(&mut c) {
            if child.kind() == "export_clause" {
                let mut c2 = child.walk();
                for spec in child.named_children(&mut c2) {
                    if let Some(name) = spec.child_by_field_name("name") {
                        self.add_export(name, bytes);
                    }
                }
            }
        }
    }

    /// Names in `module.exports = X`, `= { a, b: c }`.
    fn collect_export_value(&mut self, value: Node<'_>, bytes: &[u8]) {
        match value.kind() {
            "identifier" => self.add_export(value, bytes),
            "object" => {
                let mut c = value.walk();
                for child in value.named_children(&mut c) {
                    match child.kind() {
                        "shorthand_property_identifier" => self.add_export(child, bytes),
                        "pair" => {
                            if let Some(v) = child.child_by_field_name("value")
                                && v.kind() == "identifier"
                            {
                                self.add_export(v, bytes);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

const MAX_HOPS: u8 = 6;
const MAX_OCCURRENCES: usize = 256;
const MAX_TARGETS: usize = 32;
const MAX_CLIMB: usize = 48;
const NODE_BUDGET: u32 = 5_000;
const MAX_WORD_TEXT: usize = 256;

pub(crate) enum ValueSource<'tree> {
    Expression(Node<'tree>),
    Collection(Node<'tree>),
    MutatedCollection(Node<'tree>),
}

/// Whether the value produced or changed by `source` may serve a security purpose. `false`
/// only when every place the value reaches is shown to be a non-security
/// use (see the module docs).
pub(crate) fn has_security_purpose(
    kind: WeakCryptoKind,
    lang: Lang,
    source: ValueSource<'_>,
    bytes: &[u8],
    index: &NameIndex,
) -> bool {
    let value = match source {
        ValueSource::Expression(node)
        | ValueSource::Collection(node)
        | ValueSource::MutatedCollection(node) => node,
    };
    if is_cipher_choice(value, bytes) {
        return true;
    }
    let mut root = value;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut walk = Walk {
        kind,
        lang,
        bytes,
        root,
        index,
        work: Vec::new(),
        visited: Vec::new(),
        budget: NODE_BUDGET,
        keep: false,
    };
    if kind == WeakCryptoKind::Hash
        && let Some(args) = call_arguments(value)
    {
        // What is hashed names the purpose (`md5(password)`,
        // `sha1(req.get('X-Api-Key'))`).
        walk.words_of(args);
        if joined_text_has_security_word(walk.text(args)) {
            walk.keep = true;
        }
    }
    match source {
        ValueSource::Expression(_) => walk.work.push((value, Track::Value, 0)),
        ValueSource::Collection(_) => walk.work.push((value, Track::OwnedCollection, 0)),
        ValueSource::MutatedCollection(_) => {
            // Python's shuffle mutates its argument and returns None.
            // A fresh list literal has no observer of the shuffled order.
            if value.kind() != "list" {
                walk.words_of(value);
                walk.follow(value, Track::Container, 0);
            }
        }
    }
    while let Some((node, track, hop)) = walk.work.pop() {
        if walk.keep {
            break;
        }
        walk.climb(node, track, hop);
    }
    walk.keep
}

/// What a followed node holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Track {
    /// The weak value itself, or something computed from it.
    Value,
    /// A new collection containing the weak value, such as a random sample.
    OwnedCollection,
    /// An in-memory collection or builder the value was written into
    /// (`sb.append(v)`, `arr[i] = v`).  Its other inputs are not followed.
    Container,
}

impl Track {
    fn is_collection(self) -> bool {
        self != Track::Value
    }
}

/// How a path continues after a call.
enum Step {
    /// The path ends here (a non-security use, or the finding is kept).
    End,
    /// The call's result carries the value.
    Go(Track),
}

struct Walk<'t, 'b> {
    kind: WeakCryptoKind,
    lang: Lang,
    bytes: &'b [u8],
    root: Node<'t>,
    index: &'b NameIndex,
    work: Vec<(Node<'t>, Track, u8)>,
    visited: Vec<(usize, String)>,
    budget: u32,
    /// The finding is kept: a use that is not shown to be harmless was met.
    keep: bool,
}

impl<'t, 'b> Walk<'t, 'b> {
    fn charge(&mut self, n: u32) -> bool {
        if self.budget < n {
            self.budget = 0;
            self.keep = true;
            return false;
        }
        self.budget -= n;
        true
    }

    fn text(&self, node: Node<'_>) -> &'b str {
        let end = node.end_byte().min(node.start_byte() + MAX_WORD_TEXT);
        let slice = &self.bytes[node.start_byte()..end];
        match std::str::from_utf8(slice) {
            Ok(t) => t,
            Err(e) => std::str::from_utf8(&slice[..e.valid_up_to()]).unwrap_or(""),
        }
    }

    /// Whole text of a short node (a name), not truncated.
    fn name_text(&self, node: Node<'_>) -> &'b str {
        self.bytes
            .get(node.byte_range())
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// Keep the finding when the identifiers or string contents of `node`
    /// name a security purpose.
    fn words_of(&mut self, node: Node<'_>) {
        if self.keep {
            return;
        }
        let text = self.text(node);
        if text_has_security_word(text, self.kind, false) {
            self.keep = true;
        }
    }

    /// Walk up from `start` through the expressions that carry its value,
    /// until a use ends the path.
    fn climb(&mut self, start: Node<'t>, mut track: Track, hop: u8) {
        let mut cur = start;
        // The node `cur` was reached from, so a call sees which argument
        // holds the value when `cur` is the argument list itself.
        let mut below = start;
        for _ in 0..MAX_CLIMB {
            if self.keep || !self.charge(1) {
                return;
            }
            let Some(parent) = cur.parent() else {
                self.keep = true;
                return;
            };
            let pk = parent.kind();
            if is_function_like(pk) {
                if is_expression_body(parent, cur) {
                    self.escape(parent, hop);
                } else {
                    // A parameter default, decorator or similar.
                    self.keep = true;
                }
                return;
            }
            if matches!(pk, "return_statement" | "return") {
                match enclosing_function(parent) {
                    Some(func) => self.escape(func, hop),
                    // A module-level return hands the value to the loader.
                    None => self.keep = true,
                }
                return;
            }
            if is_escape_kind(pk) {
                // Exported, thrown, yielded, sent on a channel, printed or
                // run in another goroutine.
                self.keep = true;
                return;
            }
            if let Some(left) = assignment_target(parent) {
                if contains(left, cur) {
                    // The variable is overwritten, or a random number only
                    // indexes the location written to: nothing reads it.
                    // Anything else inside a target (a destructuring
                    // default, a key) is not modelled.
                    let harmless = if cur == left {
                        !is_pattern(left.kind())
                    } else {
                        indexes_target_of(self.kind, left, cur)
                    };
                    if !harmless {
                        self.keep = true;
                    }
                    return;
                }
                self.on_assign(left, track, hop);
                if !is_assignment_expression(pk) {
                    // A declaration has no value of its own.
                    return;
                }
                below = cur;
                cur = parent;
                continue;
            }
            if pk == "expression_statement" {
                // Computed and discarded.
                return;
            }
            if self.lang == Lang::Ruby && is_ruby_statement_list(pk) {
                let count = parent.named_child_count();
                let last = count > 0 && parent.named_child(count as u32 - 1) == Some(cur);
                if !last {
                    return;
                }
                // The last expression is the value of the body.
                match parent.parent() {
                    Some(f) if pk == "body_statement" && is_function_like(f.kind()) => {
                        self.escape(f, hop)
                    }
                    _ => self.keep = true,
                }
                return;
            }
            if let Some(var) = loop_variable(parent, cur) {
                // `for (byte b : digest)`: each element carries the value.
                self.follow(var, track, hop + 1);
                return;
            }
            if is_condition_of(parent, cur) {
                // Only decides a branch.  A digest that selects a `switch`
                // case is compared with each case value.
                if self.kind == WeakCryptoKind::Hash
                    && (pk.contains("switch") || pk.contains("match") || pk == "case")
                {
                    self.keep = true;
                }
                return;
            }
            if is_boundary(pk) {
                self.keep = true;
                return;
            }
            if track.is_collection()
                && member_parts(parent)
                    .is_some_and(|(obj, field)| obj == cur && is_size_name(self.name_text(field)))
                && !parent.parent().is_some_and(|p| is_call(p.kind()))
            {
                // `seen.size`, `parts.length`: only the element count.
                return;
            }
            if is_call(pk) {
                let item = if call_arguments(parent) == Some(cur) {
                    below
                } else {
                    cur
                };
                match self.on_call(parent, item, track, hop) {
                    Step::End => return,
                    Step::Go(t) => track = t,
                }
            } else if is_subscript(pk) {
                let obj = parent.named_child(0);
                if obj == Some(cur) {
                    // Reading an element of the value (or of the container).
                    track = Track::Value;
                } else {
                    if let Some(obj) = obj {
                        self.words_of(obj);
                    }
                    if self.kind == WeakCryptoKind::Hash {
                        // A digest used as a key: harmless only for a memo
                        // table (see `memo_table`).
                        if !obj.is_some_and(|o| self.memo_table(o, cur)) {
                            self.keep = true;
                        }
                        return;
                    }
                    // A random index picks an element that still carries
                    // the randomness.
                    track = Track::Value;
                }
            } else if is_pair(pk) {
                let key = pair_key(parent);
                if let Some(k) = key {
                    if !contains(k, cur) && is_cache_header(self.text(k)) {
                        // An HTTP cache validator only identifies a version.
                        return;
                    }
                }
                if pk == "jsx_attribute" {
                    // React's `key` and inline `style` only lay out the
                    // element; any other attribute is rendered or used.
                    if !key.is_some_and(|k| is_layout_attribute(self.name_text(k))) {
                        self.keep = true;
                    }
                    return;
                }
                if let Some(k) = key {
                    self.words_of(k);
                }
            } else if pk == "jsx_expression"
                && parent.parent().is_some_and(|p| p.kind() != "jsx_attribute")
            {
                // Rendered as element text: shown to the user.
                self.keep = true;
                return;
            } else if is_binary(pk) {
                if is_equality(parent, self.bytes) {
                    // Compared with another value: a check of the value.  A
                    // comparison with a literal (`== null`, `!== ''`) only
                    // tests presence.
                    let mut c = parent.walk();
                    let other_literal = parent
                        .named_children(&mut c)
                        .filter(|n| !contains(*n, cur))
                        .all(|n| is_presence_literal(n, self.bytes));
                    if !other_literal {
                        self.keep = true;
                        return;
                    }
                } else if is_membership(parent, self.bytes) {
                    // `h in seen`: a key of an in-memory table, or a check
                    // against a set of known values.  Any other membership
                    // test (`x in digest`, `provided in allowed`) compares.
                    let left = parent.named_child(0);
                    let right =
                        parent.named_child(parent.named_child_count().saturating_sub(1) as u32);
                    let memo = match (left, right) {
                        (Some(l), Some(r)) if l == cur && r != cur => self.memo_table(r, cur),
                        (Some(l), Some(r)) if r == cur && l != cur && track.is_collection() => {
                            self.memo_table(cur, l)
                        }
                        _ => false,
                    };
                    if !memo {
                        self.keep = true;
                    }
                    return;
                } else if self.kind == WeakCryptoKind::Hash && is_ordering(parent, self.bytes) {
                    // A digest compared by order with another value is still
                    // compared; against a number it only tests a size.
                    let mut c = parent.walk();
                    let other_literal = parent
                        .named_children(&mut c)
                        .filter(|n| !contains(*n, cur))
                        .all(|n| is_presence_literal(n, self.bytes));
                    if !other_literal {
                        self.keep = true;
                        return;
                    }
                } else if self.kind == WeakCryptoKind::Random
                    && track == Track::Value
                    && is_ordering(parent, self.bytes)
                {
                    // `Math.random() < 0.3`: a sampling decision.
                    return;
                } else if let Some(label) = leading_text(parent, cur) {
                    self.words_of(label);
                }
            } else if is_string_literal(pk) {
                // The literal text right before the value names it
                // (`"session-" + v`, `"pw=${v}"`).
                if let Some(label) = leading_text(parent, cur) {
                    self.words_of(label);
                }
            }
            below = cur;
            cur = parent;
        }
        // Not followed to its end.
        self.keep = true;
    }

    /// The value (or a container holding it) meets `call`.
    fn on_call(&mut self, call: Node<'t>, item: Node<'t>, track: Track, hop: u8) -> Step {
        let args = call_arguments(call);
        let callee = callee_of(call);
        let receiver = receiver_of(call);
        let name = callee
            .map(|c| last_name(self.name_text(c)).to_owned())
            .unwrap_or_default();
        let receiver_name = receiver.map(|r| last_name(self.name_text(r)).to_owned());
        let Some(args) = args.filter(|a| contains(*a, item)) else {
            return self.on_method_of_value(call, args, &name, track, hop);
        };
        // The value is an argument: the callee, its receiver and the other
        // arguments are its consumers.
        if let Some(c) = callee {
            self.words_of(c);
        }
        if let Some(r) = receiver {
            self.words_of(r);
        }
        if is_comparison_method(&name) {
            // `stored.equals(hex)`, `Objects.equals(a, h)`: a check of the value.
            self.keep = true;
            return Step::End;
        }
        let list = argument_nodes(args);
        let Some(pos) = list.iter().position(|a| contains(*a, item)) else {
            self.keep = true;
            return Step::End;
        };
        let mut cache_header = false;
        for (i, s) in list.iter().enumerate() {
            if i == pos || is_function_like(s.kind()) {
                continue;
            }
            if is_string_part(s.kind()) && is_cache_header(self.text(*s)) {
                cache_header = true;
            }
            self.words_of(*s);
        }
        if self.keep {
            return Step::End;
        }
        if cache_header {
            // `res.set('ETag', v)`, `w.Header().Set("ETag", v)`.
            return Step::End;
        }
        if receiver.is_none() && self.declares_function(&name) {
            // A function of the file shadows the library name.
            if self.follow_into_file_function(callee, receiver, &list, pos, hop) {
                return Step::Go(Track::Value);
            }
            self.keep = true;
            return Step::End;
        }
        if is_timer(&name, receiver_name.as_deref()) {
            // A delay: jitter.
            return Step::End;
        }
        if track.is_collection()
            && receiver.is_none()
            && list.len() == 1
            && matches!(name.as_str(), "len" | "count" | "sizeof")
        {
            // `len(seen)`: only the element count.
            return Step::End;
        }
        if self.kind == WeakCryptoKind::Hash {
            if pos == 0 && is_digest_feed(&name, receiver_name.as_deref()) {
                // `io.Copy(h, r)`: more data goes into the digest; the
                // digest itself is followed through its variable.
                return Step::End;
            }
            if matches!(name.as_str(), "DigestInputStream" | "DigestOutputStream") {
                return Step::End;
            }
            if pos == 0
                && is_map_lookup(&name)
                && receiver.is_some_and(|r| self.memo_table(r, item))
            {
                // A key of a memo table: the result is the entry.
                return Step::End;
            }
            if pos == 0
                && matches!(name.as_str(), "array_key_exists" | "key_exists")
                && receiver.is_none()
                && list
                    .get(1)
                    .is_some_and(|c| self.memo_table(unwrap_argument(*c), item))
            {
                return Step::End;
            }
        }
        if is_store_name(&name)
            && let Some(recv) = receiver
        {
            // `sb.append(v)`, `map.set(k, v)`: the receiver now holds it.
            // Kept unless it is an in-memory collection of this file.
            self.follow(recv, Track::Container, hop + 1);
            return Step::Go(track);
        }
        if self.lang == Lang::Go
            && (name.starts_with("Fprint") || name == "WriteString")
            && pos > 0
            && let Some(w) = list.first()
        {
            // `fmt.Fprintf(w, .., v)` writes into `w`.
            self.follow(*w, Track::Container, hop + 1);
            return Step::Go(track);
        }
        if is_pass_through(&name) {
            return Step::Go(Track::Value);
        }
        if self.follow_into_file_function(callee, receiver, &list, pos, hop) {
            return Step::Go(Track::Value);
        }
        // Handed to code this check does not see.
        self.keep = true;
        Step::End
    }

    /// The followed node is the callee or the receiver of `call`.
    fn on_method_of_value(
        &mut self,
        call: Node<'t>,
        args: Option<Node<'t>>,
        name: &str,
        track: Track,
        hop: u8,
    ) -> Step {
        let list = args.map(argument_nodes).unwrap_or_default();
        if call.child_by_field_name("block").is_some() {
            // A Ruby block receives the receiver's elements.
            self.keep = true;
            return Step::End;
        }
        if track.is_collection() {
            if is_membership_method(name) {
                // `allowed.includes(v)`: the argument is compared with the
                // held values, harmless only for a memo table keyed by it.
                let memo = receiver_of(call)
                    .zip(list.first().copied())
                    .is_some_and(|(r, k)| self.memo_table(r, k));
                if !memo {
                    self.keep = true;
                }
                return Step::End;
            }
            // Reading the built value back (`sb.toString()`), or another
            // store into the same collection.
            if is_container_read(name) {
                return Step::Go(Track::Value);
            }
            if is_store_name(name) {
                return Step::Go(track);
            }
            self.keep = true;
            return Step::End;
        }
        let callee = callee_of(call).map(|c| self.name_text(c)).unwrap_or("");
        if is_comparison_method(name) || is_comparison_operator_method(callee) {
            // `hex.equals(provided)`, `d.compareToIgnoreCase(x) != 0`,
            // `h.eql?(stored)`, `buf.equals(other)`: a check of the value.
            self.keep = true;
            return Step::End;
        }
        if is_callback_method(name) || list.iter().any(|a| is_function_like(a.kind())) {
            // `values.forEach(send)`, `p.then(cb)`: a callback receives the
            // value.
            self.keep = true;
            return Step::End;
        }
        for a in &list {
            // `h.Write(data)` feeds the digest: the input names the purpose
            // but does not carry the digest.
            self.words_of(*a);
        }
        if (self.kind == WeakCryptoKind::Random && is_fill_call(name))
            || (self.kind == WeakCryptoKind::Hash && name == "digest" && list.len() == 3)
        {
            // `r.nextBytes(buf)`, `md.digest(buf, 0, n)` write into `buf`.
            for a in list.into_iter().take(1) {
                self.follow(unwrap_argument(a), Track::Container, hop + 1);
            }
        }
        Step::Go(Track::Value)
    }

    fn on_assign(&mut self, left: Node<'t>, track: Track, hop: u8) {
        let left = single_target(left);
        if matches!(
            left.kind(),
            "expression_list" | "pattern_list" | "tuple_pattern"
        ) {
            // `v, err := f(x)`, `a, b = f(x)`: each named result may hold it.
            let mut c = left.walk();
            let targets: Vec<Node<'t>> = left
                .named_children(&mut c)
                .filter(|t| self.name_text(*t) != "_")
                .collect();
            for t in targets {
                if self.keep {
                    return;
                }
                self.on_assign(t, track, hop);
            }
            return;
        }
        if self.lang == Lang::Js && is_module_export_target(left, self.bytes) {
            self.keep = true;
            return;
        }
        if self.declaration_visible(left) {
            // A field, module variable or export other files can read.
            self.keep = true;
            return;
        }
        let base = lvalue_base(left);
        let named = base.is_some_and(|b| b == left);
        if named {
            if text_has_security_word(self.text(left), self.kind, true)
                && !self.only_lookup_uses(left)
            {
                // Kept under a security name, unless every use of that
                // name is as a key of an in-memory table.
                self.keep = true;
                return;
            }
            if let Some(base) = base {
                self.follow(base, track, hop + 1);
            }
            return;
        }
        self.words_of(left);
        if self.keep {
            return;
        }
        if let Some((obj, field)) = member_parts(left) {
            if is_style_object(obj, self.bytes) {
                // `el.style.width = v`: a layout value.
                return;
            }
            if is_self_expr(obj, self.bytes) {
                // `this.f = v`: other files see the field unless it is
                // private; the class itself is followed.
                if !self.self_field_private(left, field) {
                    self.keep = true;
                    return;
                }
                let scope = enclosing_type(left).unwrap_or(self.root);
                let name = field_name_node(field);
                self.follow_in(scope, name, track, hop + 1);
                return;
            }
            // `obj.f = v`: the object now holds the value.
            self.follow(obj, Track::Container, hop + 1);
            return;
        }
        if is_subscript(left.kind()) {
            // `arr[i] = v`: the collection now holds the value.
            match left.named_child(0) {
                Some(obj) => self.follow(obj, Track::Container, hop + 1),
                None => self.keep = true,
            }
            return;
        }
        // Destructuring or another target shape.
        self.keep = true;
    }

    /// Returned from `func`: the value continues wherever the function is
    /// used.  A function other files can call takes it out of sight.
    fn escape(&mut self, func: Node<'t>, hop: u8) {
        if returns_no_value(func, self.bytes) {
            // Declared to return only an error, a flag or nothing: what is
            // returned is not the value.
            return;
        }
        if is_function_expression(func.kind()) && is_sort_callback(func, self.bytes) {
            // `arr.sort(() => Math.random() - 0.5)` shuffles the array: its
            // order now carries the randomness.  The sorted array (the call
            // result, and the receiver sorted in place) is followed as a
            // collection, so a size read is harmless and an element read
            // carries the value.
            match func.parent().and_then(|a| a.parent()) {
                Some(call) => {
                    if let Some(recv) =
                        receiver_of(call).filter(|r| plain_name(unwrap_argument(*r)).is_some())
                    {
                        self.follow(recv, Track::Container, hop + 1);
                    }
                    self.work.push((call, Track::Container, hop + 1));
                }
                None => self.keep = true,
            }
            return;
        }
        let mut followed = false;
        if let Some(name) = function_name(func) {
            self.words_of(name);
            if self.keep {
                return;
            }
            if self.function_visible(func) {
                self.keep = true;
                return;
            }
            if let Some(recv) = func.child_by_field_name("receiver") {
                self.words_of(recv);
            }
            let mut p = func.parent();
            while let Some(n) = p {
                if is_type_decl(n.kind())
                    && let Some(tn) = n.child_by_field_name("name")
                {
                    self.words_of(tn);
                }
                p = n.parent();
            }
            if self.keep {
                return;
            }
            // Every reference to the function in the file.
            self.follow_in(self.root, name, Track::Value, hop + 1);
            followed = true;
            if self.lang == Lang::Js && func.kind() == "method_definition" {
                match js_method_owner(func) {
                    Some(owner) if owner.kind() == "object" => {
                        // An object-literal method goes wherever the object goes.
                        self.work.push((owner, Track::Value, hop + 1));
                    }
                    Some(owner) if is_type_decl(owner.kind()) => {
                        // A method of a class that is not exported: instances
                        // created in the file may still leave it.
                        match owner.child_by_field_name("name") {
                            Some(cn) => self.follow_in(self.root, cn, Track::Value, hop + 1),
                            None => self.work.push((owner, Track::Value, hop + 1)),
                        }
                    }
                    _ => self.keep = true,
                }
            }
        }
        if is_function_expression(func.kind()) {
            // A function value (`const f = function g() {..}`,
            // `exports.x = () => ..`): its callers are wherever it goes.
            self.work.push((func, Track::Value, hop));
        } else if !followed {
            self.keep = true;
        }
    }

    /// Follow every other use of the variable named by `node`.
    fn follow(&mut self, node: Node<'t>, track: Track, hop: u8) {
        let node = unwrap_argument(node);
        let Some(name_node) = plain_name(node) else {
            self.follow_member(node, track, hop);
            return;
        };
        let name = self.name_text(name_node);
        if name.is_empty() || is_self_name(name) || name.starts_with('@') || name.starts_with('$') {
            // The object itself, a Ruby instance or global variable.
            self.keep = true;
            return;
        }
        let scope = match enclosing_function(name_node) {
            Some(func) if self.bound_in(func, name_node) => {
                if self.declared_nonlocal(func, name) {
                    self.keep = true;
                    return;
                }
                if track == Track::Container && !self.defs_all_collections(func, name, None) {
                    // A parameter, or a local that is not a collection this
                    // function creates: the caller or another owner sees it.
                    self.keep = true;
                    return;
                }
                func
            }
            _ => {
                // A field or module variable.
                if self.outer_visible(name_node) {
                    self.keep = true;
                    return;
                }
                if track == Track::Container && !self.defs_all_collections(self.root, name, None) {
                    self.keep = true;
                    return;
                }
                self.root
            }
        };
        self.follow_in(scope, name_node, track, hop);
    }

    /// Follow a container written through a member: `this.items.push(v)`.
    fn follow_member(&mut self, node: Node<'t>, track: Track, hop: u8) {
        if track == Track::Container
            && let Some((obj, field)) = member_or_scoped_parts(node)
            && is_self_expr(obj, self.bytes)
            && self.self_field_private(node, field)
            && self.in_memory(node)
        {
            let scope = enclosing_type(node).unwrap_or(self.root);
            self.follow_in(scope, field_name_node(field), track, hop);
            return;
        }
        self.keep = true;
    }

    fn follow_in(&mut self, scope: Node<'t>, name_node: Node<'t>, track: Track, hop: u8) {
        if hop > MAX_HOPS {
            // Not followed to its end: the use is not known to be harmless.
            self.keep = true;
            return;
        }
        let name = self.name_text(name_node).to_owned();
        if name.is_empty() {
            self.keep = true;
            return;
        }
        let key = (scope.id(), name.clone());
        if self.visited.contains(&key) {
            return;
        }
        if self.visited.len() >= MAX_TARGETS {
            self.keep = true;
            return;
        }
        self.visited.push(key);
        let Some(occs) = self.occurrences(scope, &name) else {
            self.keep = true;
            return;
        };
        for occ in occs {
            if occ != name_node && !is_binding(occ) {
                self.work.push((occ, track, hop));
            }
        }
    }

    /// Identifier nodes under `scope` whose text is `name`.
    /// `None` when the name occurs more than [`MAX_OCCURRENCES`] times in
    /// `scope`: such a variable is not a small closed use.
    fn occurrences(&mut self, scope: Node<'t>, name: &str) -> Option<Vec<Node<'t>>> {
        let index = self.index;
        let Some(list) = index.names.get(name.as_bytes()) else {
            return Some(Vec::new());
        };
        let (lo, hi) = (scope.start_byte(), scope.end_byte());
        let first = list.partition_point(|&(s, _)| s < lo);
        let last = list.partition_point(|&(s, _)| s < hi);
        if last - first > MAX_OCCURRENCES {
            return None;
        }
        let mut out = Vec::new();
        for &(s, e) in &list[first..last] {
            if e > hi || !self.charge(1) {
                continue;
            }
            if let Some(n) = scope.descendant_for_byte_range(s, e)
                && n.start_byte() == s
                && n.end_byte() == e
                && is_identifier(n.kind())
            {
                out.push(n);
            }
        }
        Some(out)
    }

    /// `name_node` is declared inside `func` (a local, parameter, loop or
    /// catch variable).  Python, PHP and Ruby bind on assignment.
    fn bound_in(&mut self, func: Node<'t>, name_node: Node<'t>) -> bool {
        if matches!(
            self.lang,
            Lang::Python | Lang::Php | Lang::Ruby | Lang::Other
        ) {
            return true;
        }
        let name = self.name_text(name_node).to_owned();
        self.occurrences(func, &name).is_none_or(|occs| {
            occs.into_iter()
                .any(|occ| is_binding(occ) && enclosing_function(occ) == Some(func))
        })
    }

    /// `global $x`, `global x`, `nonlocal x`, or a closure capturing `$x`
    /// by reference: the name is not local to `func`.
    fn declared_nonlocal(&mut self, func: Node<'t>, name: &str) -> bool {
        if !matches!(self.lang, Lang::Python | Lang::Php) {
            return false;
        }
        let name = name.to_owned();
        let Some(occs) = self.occurrences(func, &name) else {
            return true;
        };
        occs.into_iter().any(|occ| {
            let mut p = occ.parent();
            for _ in 0..3 {
                let Some(n) = p else { break };
                if matches!(
                    n.kind(),
                    "global_statement"
                        | "nonlocal_statement"
                        | "global_declaration"
                        | "anonymous_function_use_clause"
                        | "static_variable_declaration"
                ) {
                    return true;
                }
                p = n.parent();
            }
            false
        })
    }

    /// A name used in a function but declared outside it can be read by
    /// other files: a non-private Java field, a JS export or classic-script
    /// global, a Go package variable, a Python module or class attribute, a
    /// PHP global, a Ruby constant.
    fn outer_visible(&mut self, name_node: Node<'t>) -> bool {
        let name = self.name_text(name_node).to_owned();
        match self.lang {
            Lang::Java => match java_field_decl(name_node, &name, self.bytes) {
                Some(decl) => !has_private_modifier(decl, self.bytes),
                // Inherited or statically imported.
                None => true,
            },
            Lang::Js => {
                self.index.exports.contains(name.as_bytes())
                    || (!self.index.js_module && self.top_level_binding(&name))
            }
            Lang::Go => self.top_level_binding(&name),
            Lang::Ruby => name.starts_with(|c: char| c.is_ascii_uppercase()),
            Lang::Python | Lang::Php | Lang::Other => true,
        }
    }

    /// `name` is declared directly at the top level of the file.
    fn top_level_binding(&mut self, name: &str) -> bool {
        let root = self.root;
        self.occurrences(root, name).is_none_or(|occs| {
            occs.into_iter().any(|occ| {
                is_binding(occ)
                    && enclosing_function(occ).is_none()
                    && enclosing_type(occ).is_none()
            })
        })
    }

    /// `left` is the name in a declaration that other files can read.
    fn declaration_visible(&self, left: Node<'t>) -> bool {
        let Some(parent) = left.parent() else {
            return false;
        };
        match parent.kind() {
            "variable_declarator" => {
                let Some(decl) = parent.parent() else {
                    return false;
                };
                match decl.kind() {
                    "field_declaration" | "constant_declaration" => {
                        !has_private_modifier(decl, self.bytes)
                    }
                    "lexical_declaration" | "variable_declaration" => {
                        decl.parent()
                            .is_some_and(|p| p.kind() == "export_statement")
                            || self.index.exports.contains(self.name_text(left).as_bytes())
                            || (self.lang == Lang::Js
                                && !self.index.js_module
                                && decl.parent().is_some_and(|p| p.kind() == "program"))
                    }
                    _ => false,
                }
            }
            "public_field_definition" | "field_definition" => {
                left.kind() != "private_property_identifier"
                    && !has_private_modifier(parent, self.bytes)
            }
            "property_element" => parent
                .parent()
                .is_some_and(|decl| !has_private_modifier(decl, self.bytes)),
            "var_spec" | "const_spec" => {
                self.lang == Lang::Go && enclosing_function(left).is_none()
            }
            // Module and class attributes are importable.
            "assignment" if self.lang == Lang::Python => enclosing_function(left).is_none(),
            _ => false,
        }
    }

    /// The function can be called from another file.
    fn function_visible(&self, func: Node<'t>) -> bool {
        match self.lang {
            Lang::Java => !has_private_modifier(func, self.bytes),
            Lang::Go => true,
            Lang::Php => {
                func.kind() != "method_declaration" || !has_private_modifier(func, self.bytes)
            }
            // Leading underscores are a convention, not a restriction.
            Lang::Python => enclosing_function(func).is_none(),
            Lang::Ruby => !ruby_private_method(func, self.bytes),
            Lang::Js => {
                if func.kind() == "method_definition" {
                    if func
                        .child_by_field_name("name")
                        .is_some_and(|n| n.kind() == "private_property_identifier")
                        || has_private_modifier(func, self.bytes)
                    {
                        return false;
                    }
                    // A method is as visible as its class.
                    return match js_method_owner(func) {
                        Some(class) if is_type_decl(class.kind()) => {
                            self.js_declaration_visible(class)
                        }
                        // Object-literal method: followed through the object.
                        Some(owner) if owner.kind() == "object" => false,
                        _ => true,
                    };
                }
                self.js_declaration_visible(func)
            }
            Lang::Other => true,
        }
    }

    fn js_declaration_visible(&self, decl: Node<'t>) -> bool {
        let mut p = decl.parent();
        while let Some(n) = p {
            match n.kind() {
                "export_statement" => return true,
                "assignment_expression"
                    if n.child_by_field_name("left")
                        .is_some_and(|l| is_module_export_target(l, self.bytes)) =>
                {
                    return true;
                }
                _ => {}
            }
            p = n.parent();
        }
        if let Some(name) = decl.child_by_field_name("name")
            && self.index.exports.contains(self.name_text(name).as_bytes())
        {
            return true;
        }
        !self.index.js_module && decl.parent().is_some_and(|p| p.kind() == "program")
    }

    /// `this.f` / `$this->f` / `self.__f` / `static::$f` names a field only
    /// its class reads.
    fn self_field_private(&self, node: Node<'t>, field: Node<'t>) -> bool {
        let name = self.name_text(field_name_node(field));
        match self.lang {
            Lang::Js => {
                field.kind() == "private_property_identifier"
                    || js_class_field_decl(node, name, self.bytes)
                        .is_some_and(|d| has_private_modifier(d, self.bytes))
            }
            // Name mangling hides `__f`; a single underscore is a convention.
            Lang::Python => name.starts_with("__") && !name.ends_with("__"),
            Lang::Java => java_field_decl(node, name, self.bytes)
                .is_some_and(|d| has_private_modifier(d, self.bytes)),
            Lang::Php => php_property_decl(node, name, self.bytes)
                .is_some_and(|d| has_private_modifier(d, self.bytes)),
            _ => false,
        }
    }

    /// `expr` (after indexing) is an in-memory collection the file creates:
    /// every definition of the variable or field it names in its scope is an
    /// empty collection literal or constructor.
    fn in_memory(&mut self, expr: Node<'t>) -> bool {
        self.table_ok(expr, None)
    }

    /// `expr` is a memo table for the digest at `key`: an in-memory
    /// collection the file creates empty, used only through key access
    /// (`t[k]`, `t.get(k)`, `k in t`, `len(t)`), whose every key write
    /// (`t[k] = ..`, `t.set(k, ..)`, `s.add(k)`) uses the same key expression
    /// as this lookup.  Its keys are then only digests computed here, so the
    /// lookup is not a check against digests from elsewhere (an allowlist,
    /// rows loaded from a store).
    fn memo_table(&mut self, expr: Node<'t>, key: Node<'t>) -> bool {
        let key = normalized_text(unwrap_argument(key), self.bytes);
        !key.is_empty() && self.table_ok(expr, Some(&key))
    }

    fn table_ok(&mut self, expr: Node<'t>, key: Option<&str>) -> bool {
        let mut e = unwrap_argument(expr);
        for _ in 0..8 {
            if is_subscript(e.kind()) || e.kind() == "parenthesized_expression" {
                match e.named_child(0) {
                    Some(n) => e = n,
                    None => return false,
                }
            } else {
                break;
            }
        }
        if let Some(n) = plain_name(e) {
            let name = self.name_text(n);
            if name.is_empty() || is_self_name(name) || name.starts_with('$') {
                return false;
            }
            let scope = match enclosing_function(n) {
                Some(f) if self.bound_in(f, n) => {
                    if self.declared_nonlocal(f, name) {
                        return false;
                    }
                    f
                }
                _ => self.root,
            };
            return self.defs_all_collections(scope, name, key);
        }
        if let Some((obj, field)) = member_or_scoped_parts(e)
            && is_self_expr(obj, self.bytes)
        {
            let scope = enclosing_type(e).unwrap_or(self.root);
            let name = self.name_text(field_name_node(field));
            return self.defs_all_collections(scope, name, key);
        }
        false
    }

    /// Every write to `name` in `scope` (declaration, assignment, field or
    /// property initializer) stores a collection literal or a collection
    /// constructor, and there is at least one.  Parameters do not qualify.
    /// With `key`, every other use must also be a key access of a memo
    /// table for that key (see [`Walk::memo_table`]).
    fn defs_all_collections(&mut self, scope: Node<'t>, name: &str, key: Option<&str>) -> bool {
        if name.is_empty() {
            return false;
        }
        let name = name.to_owned();
        let Some(occs) = self.occurrences(scope, &name) else {
            return false;
        };
        let mut defs = 0usize;
        for occ in occs {
            match definition_value(occ) {
                Def::Read => {
                    if let Some(key) = key
                        && !table_use_ok(written_lvalue(occ), key, self.bytes)
                    {
                        return false;
                    }
                }
                Def::Init(Some(v))
                    if is_collection_init(v, self.bytes)
                        || (self.lang == Lang::Python
                            && self.kind == WeakCryptoKind::Random
                            && v.kind() == "list") =>
                {
                    defs += 1;
                }
                Def::Init(None) if go_builder_var(occ, self.bytes) => defs += 1,
                Def::Init(_) | Def::Binding => return false,
            }
        }
        defs > 0
    }

    /// The value is passed to a function defined in this file that cannot
    /// be replaced from outside: follow the matching parameter there.
    fn follow_into_file_function(
        &mut self,
        callee: Option<Node<'t>>,
        receiver: Option<Node<'t>>,
        list: &[Node<'t>],
        pos: usize,
        hop: u8,
    ) -> bool {
        let Some(callee) = callee else {
            return false;
        };
        if list.iter().any(|a| {
            is_spread_or_named_argument(a.kind())
                || (a.kind() == "argument" && a.child_by_field_name("name").is_some())
        }) {
            return false;
        }
        let self_call = match receiver {
            None => false,
            Some(r) if is_self_expr(r, self.bytes) => true,
            Some(_) => return false,
        };
        let name_node = callee_name_node(callee);
        if !is_identifier(name_node.kind()) {
            return false;
        }
        let name = self.name_text(name_node).to_owned();
        if name.is_empty() {
            return false;
        }
        let root = self.root;
        let Some(occs) = self.occurrences(root, &name) else {
            return false;
        };
        let mut decls = Vec::new();
        for occ in occs {
            match occ.parent() {
                Some(f) if is_function_like(f.kind()) && function_name(f) == Some(occ) => {
                    decls.push(f)
                }
                // Another binding of the same name could be what is called.
                _ if is_binding(occ) => return false,
                // The name is reassigned.
                Some(p) if assignment_target(p).is_some_and(|l| contains(l, occ)) => return false,
                _ => {}
            }
        }
        let [func] = decls[..] else {
            return false;
        };
        if self.lang == Lang::Js
            && !self.index.js_module
            && func.parent().is_some_and(|p| p.kind() == "program")
        {
            // A classic-script global: other scripts can replace it.
            return false;
        }
        let method = enclosing_type(func).is_some() && enclosing_function(func).is_none();
        if method {
            if !self_call && matches!(self.lang, Lang::Js | Lang::Python | Lang::Go) {
                return false;
            }
            if !self.method_not_overridable(func) {
                return false;
            }
        } else if self_call {
            return false;
        }
        let Some(params) = parameter_names(func, self.bytes) else {
            return false;
        };
        let offset = usize::from(
            self.lang == Lang::Python
                && params
                    .first()
                    .is_some_and(|p| matches!(self.name_text(*p), "self" | "cls")),
        );
        let Some(param) = params.get(pos + offset).copied() else {
            return false;
        };
        if !is_identifier(param.kind()) {
            return false;
        }
        self.follow_in(func, param, Track::Value, hop + 1);
        true
    }

    /// The file declares a function or method named `name`.
    fn declares_function(&mut self, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        let root = self.root;
        let name = name.to_owned();
        match self.occurrences(root, &name) {
            None => true,
            Some(occs) => occs.into_iter().any(|occ| {
                occ.parent()
                    .is_some_and(|f| is_function_like(f.kind()) && function_name(f) == Some(occ))
            }),
        }
    }

    /// A method a subclass in another file cannot replace.
    fn method_not_overridable(&self, func: Node<'t>) -> bool {
        match self.lang {
            // A static Java method is bound at compile time; a static PHP
            // method is not (`static::m()`).
            Lang::Java => {
                has_private_modifier(func, self.bytes)
                    || has_modifier(func, self.bytes, b"final")
                    || has_modifier(func, self.bytes, b"static")
            }
            Lang::Php => {
                has_private_modifier(func, self.bytes) || has_modifier(func, self.bytes, b"final")
            }
            Lang::Js => func
                .child_by_field_name("name")
                .is_some_and(|n| n.kind() == "private_property_identifier"),
            _ => false,
        }
    }

    /// Every read of the variable defined at `left` is a key of an
    /// in-memory table (`$loaded[$sig]`, `isset($cache[$sig])`).
    fn only_lookup_uses(&mut self, left: Node<'t>) -> bool {
        let Some(name_node) = plain_name(left) else {
            return false;
        };
        let name = self.name_text(name_node).to_owned();
        let scope = enclosing_function(name_node).unwrap_or(self.root);
        let mut reads = 0usize;
        let Some(occs) = self.occurrences(scope, &name) else {
            return false;
        };
        for occ in occs {
            if occ == name_node {
                continue;
            }
            let mut cur = occ;
            while let Some(p) = cur.parent().filter(|p| p.kind() == "variable_name") {
                cur = p;
            }
            let Some(parent) = cur.parent() else {
                return false;
            };
            if assignment_target(parent).is_some_and(|l| l == cur) {
                continue;
            }
            reads += 1;
            let lookup = if is_subscript(parent.kind()) && parent.named_child(0) != Some(cur) {
                parent
                    .named_child(0)
                    .is_some_and(|o| self.memo_table(o, cur))
            } else {
                false
            };
            if !lookup {
                return false;
            }
        }
        reads > 0
    }
}

/// How an identifier occurrence relates to the variable or field it names.
enum Def<'t> {
    /// A read (or a use this check does not count as a definition).
    Read,
    /// A write: the stored expression, `None` for a declaration without one.
    Init(Option<Node<'t>>),
    /// A parameter, loop or catch variable: bound to an unknown value.
    Binding,
}

/// Classify one occurrence of a name as a write (with its value), a binding
/// of an unknown value, or a read.
fn definition_value(occ: Node<'_>) -> Def<'_> {
    let lv = written_lvalue(occ);
    definition_of(occ, lv)
}

/// Climb from a name to the whole expression it names: `$x`, `this.x`,
/// `static::$x`.
fn written_lvalue(occ: Node<'_>) -> Node<'_> {
    let mut lv = occ;
    while let Some(p) = lv.parent() {
        let member_field = match p.kind() {
            "variable_name" => true,
            "member_expression" => p.child_by_field_name("property") == Some(lv),
            "field_access" | "selector_expression" => p.child_by_field_name("field") == Some(lv),
            "member_access_expression"
            | "nullsafe_member_access_expression"
            | "scoped_property_access_expression" => p.child_by_field_name("name") == Some(lv),
            "attribute" => p.child_by_field_name("attribute") == Some(lv),
            _ => false,
        };
        if !member_field {
            break;
        }
        lv = p;
    }
    lv
}

fn definition_of<'t>(occ: Node<'t>, lv: Node<'t>) -> Def<'t> {
    let Some(mut parent) = lv.parent() else {
        return Def::Read;
    };
    if matches!(
        parent.kind(),
        "expression_list" | "pattern_list" | "tuple_pattern"
    ) && let Some(gp) = parent.parent()
        && gp.child_by_field_name("left") == Some(parent)
    {
        // `x := ..`, `a, b = ..`: the list is the written side.
        parent = gp;
    }
    match parent.kind() {
        "variable_declarator"
        | "var_spec"
        | "const_spec"
        | "public_field_definition"
        | "field_definition"
        | "property_element" => {
            let name_field = if parent.kind() == "field_definition" {
                "property"
            } else {
                "name"
            };
            if parent.child_by_field_name(name_field) != Some(lv) {
                return Def::Read;
            }
            let value = parent
                .child_by_field_name("value")
                .or_else(|| parent.child_by_field_name("default_value"));
            Def::Init(value)
        }
        k if is_assignment_expression(k)
            || matches!(k, "assignment_statement" | "short_var_declaration") =>
        {
            let left = parent.child_by_field_name("left");
            let right = parent.child_by_field_name("right");
            if left == Some(lv) {
                if matches!(
                    k,
                    "augmented_assignment_expression"
                        | "augmented_assignment"
                        | "operator_assignment"
                ) {
                    return Def::Init(None);
                }
                return Def::Init(right);
            }
            if let Some(l) = left
                && contains(l, lv)
                && matches!(
                    l.kind(),
                    "expression_list" | "pattern_list" | "tuple_pattern"
                )
            {
                // `a, b := f()`: the element written to this name is not
                // known to be a collection.
                let single = right
                    .filter(|r| r.kind() != "expression_list" || r.named_child_count() == 1)
                    .and_then(|r| {
                        if r.kind() == "expression_list" {
                            r.named_child(0)
                        } else {
                            Some(r)
                        }
                    });
                if l.named_child_count() == 1 {
                    return Def::Init(single);
                }
                return Def::Init(None);
            }
            Def::Read
        }
        _ if is_binding(occ) => Def::Binding,
        _ => Def::Read,
    }
}

/// A Go `var b strings.Builder` / `var buf bytes.Buffer` declaration.
fn go_builder_var(occ: Node<'_>, bytes: &[u8]) -> bool {
    let Some(spec) = occ.parent().filter(|p| p.kind() == "var_spec") else {
        return false;
    };
    spec.child_by_field_name("value").is_none()
        && spec
            .child_by_field_name("type")
            .and_then(|t| bytes.get(t.byte_range()))
            .is_some_and(|t| matches!(t, b"strings.Builder" | b"bytes.Buffer"))
}

/// A literal or constructor that creates an empty in-memory collection or
/// string builder (`{}`, `[]`, `new Map()`, `new StringBuilder()`,
/// `set()`, `make(map[string]bool)`).  A literal with entries is not
/// counted: a table of fixed digests is an allowlist, not a cache.
fn is_collection_init(node: Node<'_>, bytes: &[u8]) -> bool {
    let text = |n: Node<'_>| bytes.get(n.byte_range()).unwrap_or(b"");
    let literal_args = |call: Node<'_>| {
        call_arguments(call).is_none_or(|a| {
            let mut c = a.walk();
            a.named_children(&mut c).all(|n| {
                matches!(
                    n.kind(),
                    "number" | "integer" | "decimal_integer_literal" | "int_literal"
                )
            })
        })
    };
    match node.kind() {
        "parenthesized_expression" | "expression_list" if node.named_child_count() == 1 => node
            .named_child(0)
            .is_some_and(|n| is_collection_init(n, bytes)),
        "object" | "array" | "array_initializer" | "dictionary" | "list" | "hash" => {
            node.named_child_count() == 0
        }
        // PHP `[]` / Java `new byte[16]` (a fresh zeroed array).
        "array_creation_expression" => {
            node.named_child_count() == 0
                || (node.child_by_field_name("value").is_none() && {
                    let mut c = node.walk();
                    node.named_children(&mut c)
                        .any(|n| n.kind() == "dimensions_expr")
                })
        }
        "composite_literal" => node
            .child_by_field_name("body")
            .is_some_and(|b| b.named_child_count() == 0),
        "new_expression" => {
            literal_args(node)
                && node.child_by_field_name("constructor").is_some_and(|c| {
                    matches!(
                        text(c),
                        b"Map" | b"Set" | b"WeakMap" | b"WeakSet" | b"Array" | b"Object"
                    )
                })
        }
        "object_creation_expression" => {
            // Java `type` field (maybe generic); PHP name child.
            let ty = node.child_by_field_name("type").or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|n| matches!(n.kind(), "name" | "qualified_name"))
            });
            literal_args(node)
                && ty.is_some_and(|t| {
                    let t = if t.kind() == "generic_type" {
                        t.named_child(0).unwrap_or(t)
                    } else {
                        t
                    };
                    let raw = std::str::from_utf8(text(t)).unwrap_or("");
                    is_collection_class(last_name(raw))
                })
        }
        "call" => {
            if !literal_args(node) {
                return false;
            }
            // Python `dict()`, Ruby `Hash.new`.
            if let Some(f) = node.child_by_field_name("function") {
                return matches!(
                    text(f),
                    b"dict"
                        | b"list"
                        | b"set"
                        | b"OrderedDict"
                        | b"defaultdict"
                        | b"deque"
                        | b"collections.OrderedDict"
                );
            }
            node.child_by_field_name("method")
                .is_some_and(|m| text(m) == b"new")
                && node
                    .child_by_field_name("receiver")
                    .is_some_and(|r| matches!(text(r), b"Hash" | b"Array" | b"Set"))
        }
        "call_expression" => node
            .child_by_field_name("function")
            .is_some_and(|f| text(f) == b"make"),
        "function_call_expression" => {
            node.child_by_field_name("function")
                .is_some_and(|f| text(f) == b"array")
                && call_arguments(node).is_some_and(|a| a.named_child_count() == 0)
        }
        _ => false,
    }
}

fn is_collection_class(name: &str) -> bool {
    matches!(
        name,
        "HashMap"
            | "LinkedHashMap"
            | "TreeMap"
            | "ConcurrentHashMap"
            | "Hashtable"
            | "HashSet"
            | "LinkedHashSet"
            | "TreeSet"
            | "ArrayList"
            | "LinkedList"
            | "ArrayDeque"
            | "Vector"
            | "EnumMap"
            | "IdentityHashMap"
            | "WeakHashMap"
            | "StringBuilder"
            | "StringBuffer"
            | "ArrayObject"
    )
}

/// A broken cipher passed to `getInstance` (`DES/..`, `RC4`, `Blowfish`).
fn is_cipher_choice(value: Node<'_>, bytes: &[u8]) -> bool {
    if value.kind() != "method_invocation" {
        return false;
    }
    let Some(args) = value.child_by_field_name("arguments") else {
        return false;
    };
    let mut c = args.walk();
    args.named_children(&mut c).any(|a| {
        a.kind() == "string_literal"
            && a.utf8_text(bytes).is_ok_and(|t| {
                let alg = t.trim_matches('"').to_ascii_lowercase();
                alg.starts_with("des/")
                    || alg.starts_with("rc2")
                    || alg.starts_with("rc4")
                    || alg.starts_with("blowfish")
            })
    })
}

// ── Consumer APIs ───────────────────────────────────────────────────────

/// The last identifier of a dotted / scoped callee text.
fn last_name(text: &str) -> &str {
    text.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .find(|s| !s.is_empty())
        .unwrap_or("")
}

/// A call that stores its argument into the receiver.
fn is_store_name(name: &str) -> bool {
    matches!(
        name,
        "set"
            | "put"
            | "add"
            | "append"
            | "push"
            | "unshift"
            | "Set"
            | "Add"
            | "Store"
            | "WriteString"
            | "WriteByte"
            | "WriteRune"
            | "Write"
            | "write"
            | "insert"
            | "putIfAbsent"
            | "offer"
            | "addLast"
            | "addFirst"
            | "extend"
            | "update"
    )
}

/// A read of a built value, an element or a size back out of a container.
fn is_container_read(name: &str) -> bool {
    matches!(
        name,
        "containsKey"
            | "has"
            | "contains"
            | "includes"
            | "size"
            | "isEmpty"
            | "length"
            | "count"
            | "Len"
            | "toString"
            | "String"
            | "Bytes"
            | "join"
            | "toByteArray"
            | "toArray"
            | "get"
            | "getOrDefault"
            | "slice"
            | "substring"
            | "values"
            | "getvalue"
    )
}

/// A map lookup by key (the key is the first argument).
fn is_map_lookup(name: &str) -> bool {
    matches!(
        name,
        "get" | "has" | "getItem" | "containsKey" | "has_key" | "delete" | "remove" | "Get"
    )
}

/// A method or function that compares its receiver with its arguments, or
/// its arguments with each other.
fn is_comparison_method(name: &str) -> bool {
    // Names are as `last_name` leaves them: Ruby `eql?` is `eql`.
    matches!(
        name,
        "equals"
            | "equalsIgnoreCase"
            | "contentEquals"
            | "compareTo"
            | "compareToIgnoreCase"
            | "compare"
            | "localeCompare"
            | "regionMatches"
            | "matches"
            | "match"
            | "startsWith"
            | "endsWith"
            | "startswith"
            | "endswith"
            | "start_with"
            | "end_with"
            | "includes"
            | "contains"
            | "include"
            | "indexOf"
            | "lastIndexOf"
            | "eql"
            | "equal"
            | "casecmp"
            | "eq"
            | "ne"
            | "cmp"
            | "Equal"
            | "EqualFold"
            | "Compare"
            | "isEqual"
            | "__eq__"
            | "__ne__"
    )
}

/// An operator sent as a method (Ruby `a.==(b)`, `a.<=>(b)`).
fn is_comparison_operator_method(callee: &str) -> bool {
    matches!(callee, "==" | "===" | "!=" | "=~" | "!~" | "<=>")
}

/// A membership test on a collection (the tested value is the first
/// argument).
fn is_membership_method(name: &str) -> bool {
    matches!(
        name,
        "has"
            | "contains"
            | "includes"
            | "containsKey"
            | "containsValue"
            | "has_key"
            | "include"
            | "key"
            | "member"
            | "indexOf"
            | "lastIndexOf"
    )
}

/// A call whose result is a conversion of its arguments and which has no
/// other effect.
fn is_pass_through(name: &str) -> bool {
    matches!(
        name,
        // JS / TS
        "floor" | "ceil" | "round" | "trunc" | "abs" | "min" | "max" | "pow" | "sqrt"
            | "parseInt" | "parseFloat" | "Number" | "String" | "BigInt" | "encodeURIComponent"
            | "btoa" | "from" | "stringify" | "fromCharCode" | "Date" | "useMemo" | "join" | "Join"
            // Go
            | "Sprintf" | "Sprint" | "Sprintln" | "EncodeToString" | "Itoa" | "FormatInt"
            | "FormatUint" | "Duration" | "string" | "int" | "int64" | "int32" | "uint"
            | "uint32" | "uint64" | "float64" | "byte"
            // Java
            | "valueOf" | "toHexString" | "format" | "encodeHex" | "encodeHexString"
            | "printHexBinary" | "encodeToString" | "BigInteger"
            // PHP
            | "dechex" | "bin2hex" | "base64_encode" | "substr" | "str_pad" | "strtoupper"
            | "strtolower" | "sprintf" | "intval" | "strval" | "uniqid" | "md5" | "sha1"
            | "number_format" | "str_repeat" | "chr" | "implode"
            // Python
            | "str" | "hex" | "float" | "b64encode" | "urlsafe_b64encode" | "hexlify"
            // Ruby
            | "Integer" | "Float"
    )
}

/// Methods that call a function argument with the receiver or its elements
/// (arrays, iterators, streams, promises, observables, Ruby enumerables).
fn is_callback_method(name: &str) -> bool {
    matches!(
        name,
        "forEach"
            | "map"
            | "flatMap"
            | "filter"
            | "reduce"
            | "reduceRight"
            | "some"
            | "every"
            | "find"
            | "findIndex"
            | "findLast"
            | "then"
            | "catch"
            | "finally"
            | "each"
            | "each_with_index"
            | "each_with_object"
            | "collect"
            | "select"
            | "reject"
            | "tap"
            | "then_apply"
            | "apply"
            | "call"
            | "bind"
            | "subscribe"
            | "pipe"
            | "on"
            | "once"
            | "addEventListener"
            | "ifPresent"
            | "accept"
            | "andThen"
            | "thenAccept"
            | "thenApply"
            | "compute"
            | "computeIfAbsent"
            | "replace"
            | "replaceAll"
            | "sort"
    )
}

/// Properties that hold only the element count of a collection.
fn is_size_name(name: &str) -> bool {
    matches!(name, "length" | "size" | "Count" | "count")
}

/// A generator method that fills its argument (`nextBytes(buf)`).
fn is_fill_call(name: &str) -> bool {
    matches!(name, "nextBytes" | "fill" | "Read" | "read")
}

/// A timer or sleep whose argument is a delay.
fn is_timer(name: &str, receiver: Option<&str>) -> bool {
    match name {
        "setTimeout" | "setInterval" => {
            receiver.is_none_or(|r| matches!(r, "window" | "globalThis" | "global" | "self"))
        }
        "sleep" | "usleep" => true,
        "Sleep" | "After" | "AfterFunc" | "NewTimer" | "NewTicker" | "Tick" => {
            receiver == Some("time")
        }
        _ => false,
    }
}

/// A Go call that writes its other arguments into its first one.
fn is_digest_feed(name: &str, receiver: Option<&str>) -> bool {
    match receiver {
        Some("io") => matches!(name, "Copy" | "CopyN" | "CopyBuffer" | "WriteString"),
        Some("fmt") => matches!(name, "Fprint" | "Fprintf" | "Fprintln"),
        _ => false,
    }
}

/// HTTP cache validator header names.
fn is_cache_header(text: &str) -> bool {
    let t = text.trim_matches(|c: char| c == '"' || c == '\'' || c == '`');
    t.eq_ignore_ascii_case("etag")
        || t.eq_ignore_ascii_case("if-none-match")
        || t.eq_ignore_ascii_case("last-modified")
}

/// JSX attributes that only lay out the element.
fn is_layout_attribute(name: &str) -> bool {
    matches!(name, "key" | "style")
}

/// `module.exports`, `module.exports.x`, `exports.x`.
fn is_module_export_target(left: Node<'_>, bytes: &[u8]) -> bool {
    let Some(t) = bytes.get(left.byte_range()) else {
        return false;
    };
    t.starts_with(b"module.exports") || t.starts_with(b"exports.")
}

/// The class or object literal a JS `method_definition` belongs to.
fn js_method_owner(func: Node<'_>) -> Option<Node<'_>> {
    let parent = func.parent()?;
    match parent.kind() {
        "object" => Some(parent),
        "class_body" => parent.parent(),
        _ => None,
    }
}

// ── Word classification ─────────────────────────────────────────────────

/// Whole identifiers (lowercased) that are CSPRNG APIs.  A weak random value
/// standing in for one of them has a security purpose.
const CSPRNG_NAMES: &[&str] = &[
    "getrandomvalues",
    "randombytes",
    "randombytessync",
    "randomuuid",
    "securerandom",
    "urandom",
    "random_bytes",
    "random_int",
    "openssl_random_pseudo_bytes",
];

/// Lowercased substrings that mark a security purpose even inside a run-on
/// identifier (`passwordlength`, `mysecret`, `apikey`).
const SECURITY_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "csrf",
    "xsrf",
    "hmac",
    "nonce",
    "credential",
    "signature",
    "crypt",
    "apikey",
    "privatekey",
    "secretkey",
    "accesskey",
    "authtoken",
    "sessionid",
    "sessionkey",
    "passcode",
    "twofactor",
];

/// Segments naming what a one-time code is for.  Together with a following
/// credential noun (`resetCode`, `activation_key`, `inviteCode`,
/// `magicLink`) they name a code that grants access.
pub(crate) const PURPOSE_SEGMENTS: &[&str] = &[
    "reset",
    "recover",
    "recovery",
    "activation",
    "activate",
    "confirmation",
    "confirm",
    "invite",
    "invitation",
    "login",
    "logon",
    "signin",
    "signup",
    "magic",
    "unlock",
    "verification",
    "enrollment",
];

/// Credential nouns that follow a [`PURPOSE_SEGMENTS`] word.
const CREDENTIAL_NOUNS: &[&str] = &["code", "codes", "hash", "key", "link", "url", "digest"];

/// Whole variable names that hold a one-time code.
const BARE_CODE_NAMES: &[&str] = &[
    "code",
    "otp",
    "pin",
    "activation",
    "confirmation",
    "invitation",
];

/// Whole identifier segments that mark a security purpose.
const SECURITY_SEGMENTS: &[&str] = &[
    "token",
    "tokens",
    "pwd",
    "pw",
    "pass",
    "salt",
    "salted",
    "session",
    "sessions",
    "sessid",
    "cookie",
    "cookies",
    "otp",
    "totp",
    "hotp",
    "mfa",
    "cred",
    "creds",
    "sign",
    "signed",
    "signer",
    "signing",
    "sig",
    "sigs",
    "mac",
    "cipher",
    "iv",
    "verifier",
    "verify",
    "verified",
    "verifies",
    "verification",
    "challenge",
    "jwt",
    "pkce",
    "oauth",
    "pin",
    "pins",
];

/// Segments that make a following `key` a secret key (`apiKey`,
/// `signing_key`).  A bare `key` counts only as the variable a random value
/// is stored in: a random string called `key` is a generated key, while a
/// hash called `key` is a lookup key.
const KEY_QUALIFIERS: &[&str] = &[
    "api",
    "private",
    "priv",
    "signing",
    "encryption",
    "decryption",
    "session",
    "access",
    "master",
    "auth",
    "aes",
    "rsa",
    "jwt",
    "license",
    "shared",
    "derived",
];

fn text_has_security_word(text: &str, kind: WeakCryptoKind, bare_key: bool) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| !tok.is_empty() && identifier_has_security_word(tok, kind, bare_key))
}

fn identifier_has_security_word(ident: &str, kind: WeakCryptoKind, bare_key: bool) -> bool {
    let lower = ident.to_ascii_lowercase();
    if kind == WeakCryptoKind::Random && CSPRNG_NAMES.contains(&lower.as_str()) {
        return true;
    }
    if SECURITY_SUBSTRINGS.iter().any(|s| lower.contains(s)) {
        return true;
    }
    let segs = segments(ident);
    if bare_key && segs.len() == 1 && BARE_CODE_NAMES.contains(&segs[0].as_str()) {
        return true;
    }
    for (i, seg) in segs.iter().enumerate() {
        let s = seg.as_str();
        if SECURITY_SEGMENTS.contains(&s) {
            return true;
        }
        if PURPOSE_SEGMENTS.contains(&s)
            && segs
                .get(i + 1)
                .is_some_and(|n| CREDENTIAL_NOUNS.contains(&n.as_str()))
        {
            return true;
        }
        if s.starts_with("auth") && !s.starts_with("author") {
            return true;
        }
        if s == "key" || s == "keys" {
            if bare_key && kind == WeakCryptoKind::Random && segs.len() == 1 && s == "key" {
                return true;
            }
            if i > 0 && KEY_QUALIFIERS.contains(&segs[i - 1].as_str()) {
                return true;
            }
        }
    }
    false
}

/// Split an identifier into lowercase words at `_`, digits and case changes
/// (`getHTTPSessionId` -> get, http, session, id).
pub(crate) fn segments(ident: &str) -> Vec<String> {
    let chars: Vec<char> = ident.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphabetic() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if c.is_ascii_uppercase() && !cur.is_empty() {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_lower) {
                out.push(std::mem::take(&mut cur));
            }
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

// ── Tree shapes (all supported grammars) ────────────────────────────────

fn contains(outer: Node<'_>, inner: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

fn is_function_like(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_definition"
            | "function_expression"
            | "function"
            | "generator_function"
            | "generator_function_declaration"
            | "arrow_function"
            | "method_definition"
            | "method_declaration"
            | "constructor_declaration"
            | "lambda_expression"
            | "lambda"
            | "func_literal"
            | "anonymous_function"
            | "anonymous_function_creation_expression"
            | "method"
            | "singleton_method"
    )
}

/// Function forms that are expressions, so the function itself is a value.
fn is_function_expression(kind: &str) -> bool {
    matches!(
        kind,
        "function_expression"
            | "function"
            | "generator_function"
            | "arrow_function"
            | "lambda_expression"
            | "lambda"
            | "func_literal"
            | "anonymous_function"
            | "anonymous_function_creation_expression"
    )
}

fn is_type_decl(kind: &str) -> bool {
    matches!(
        kind,
        "class_declaration"
            | "class_definition"
            | "class"
            | "module"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "trait_declaration"
            | "abstract_class_declaration"
    )
}

fn is_boundary(kind: &str) -> bool {
    kind.ends_with("_statement")
        || kind.ends_with("_declaration")
        || kind.ends_with("_definition")
        || matches!(
            kind,
            "statement_block"
                | "block"
                | "compound_statement"
                | "program"
                | "source_file"
                | "module"
                | "class_body"
                | "declaration_list"
                | "formal_parameters"
                | "parameters"
                | "parameter_list"
                | "then"
                | "else"
                | "elsif"
                | "do_block"
                | "if"
                | "unless"
                | "while"
                | "until"
                | "for"
                | "case"
                | "when"
                | "begin"
                | "rescue"
                | "ensure"
                | "class"
                | "switch_body"
                | "switch_case"
                | "case_clause"
                | "expression_case"
                | "communication_case"
                | "default_case"
                | "enum_body"
                | "interface_body"
        )
}

fn is_call(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression"
            | "call"
            | "method_invocation"
            | "function_call_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression"
            | "new_expression"
            | "object_creation_expression"
    )
}

fn is_subscript(kind: &str) -> bool {
    matches!(
        kind,
        "subscript_expression"
            | "subscript"
            | "index_expression"
            | "array_access"
            | "element_reference"
    )
}

fn is_pair(kind: &str) -> bool {
    matches!(
        kind,
        "pair"
            | "keyed_element"
            | "array_element_initializer"
            | "keyword_argument"
            | "jsx_attribute"
            | "element_value_pair"
            | "named_argument"
    )
}

fn is_binary(kind: &str) -> bool {
    matches!(
        kind,
        "binary_expression" | "binary_operator" | "comparison_operator" | "binary"
    )
}

/// The literal text directly in front of `cur` inside `parent`: the left
/// operand (or its last operand) of a concatenation whose right operand is
/// `cur`, or the fixed text just before an interpolation.
fn leading_text<'t>(parent: Node<'t>, cur: Node<'t>) -> Option<Node<'t>> {
    let prev = if is_string_literal(parent.kind()) {
        cur.prev_named_sibling()?
    } else {
        let count = parent.named_child_count();
        if count < 2 || parent.named_child(count as u32 - 1) != Some(cur) {
            return None;
        }
        let left = parent.named_child(0)?;
        if is_binary(left.kind()) {
            left.named_child(left.named_child_count().checked_sub(1)? as u32)?
        } else {
            left
        }
    };
    is_string_part(prev.kind()).then_some(prev)
}

/// A string node that can hold an interpolated value.
fn is_string_literal(kind: &str) -> bool {
    matches!(
        kind,
        "string" | "template_string" | "encapsed_string" | "heredoc_body"
    )
}

/// A literal piece of text: a whole string operand of a concatenation, or
/// the fixed text inside an interpolated string.
fn is_string_part(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "template_string"
            | "encapsed_string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "string_fragment"
            | "string_content"
            | "string_value"
    )
}

fn is_identifier(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
            | "field_identifier"
            | "private_property_identifier"
            | "name"
            | "constant"
            | "instance_variable"
            | "simple_identifier"
    )
}

fn is_self_name(name: &str) -> bool {
    matches!(
        name,
        "this" | "self" | "super" | "parent" | "static" | "cls" | "$this" | "window" | "document"
    )
}

/// Equality comparisons (`==`, `===`, `!=`, `!==`, `.eql?`-free).
fn is_equality(node: Node<'_>, bytes: &[u8]) -> bool {
    let op = node
        .child_by_field_name("operator")
        .or_else(|| node.child_by_field_name("operators"));
    let Some(op) = op else {
        return false;
    };
    matches!(
        op.utf8_text(bytes).unwrap_or(""),
        "==" | "===" | "!=" | "!==" | "<=>" | "<>" | "=~" | "!~"
    )
}

/// The argument list of a call node.
fn call_arguments(call: Node<'_>) -> Option<Node<'_>> {
    if let Some(a) = call.child_by_field_name("arguments") {
        return Some(a);
    }
    if !is_call(call.kind()) {
        return None;
    }
    let mut c = call.walk();
    call.named_children(&mut c)
        .find(|n| matches!(n.kind(), "arguments" | "argument_list"))
}

/// The callee expression (function, method name or constructed type).
fn callee_of(call: Node<'_>) -> Option<Node<'_>> {
    ["function", "name", "method", "constructor", "type"]
        .iter()
        .find_map(|f| call.child_by_field_name(f))
}

/// The receiver object of a method call, when the call has one.
fn receiver_of(call: Node<'_>) -> Option<Node<'_>> {
    for f in ["object", "receiver", "scope"] {
        if let Some(r) = call.child_by_field_name(f) {
            return Some(r);
        }
    }
    let func = call.child_by_field_name("function")?;
    match func.kind() {
        "member_expression" => func.child_by_field_name("object"),
        "selector_expression" => func.child_by_field_name("operand"),
        "attribute" => func.child_by_field_name("object"),
        _ => None,
    }
}

/// The assigned-to side of an assignment or declaration node.
fn assignment_target(node: Node<'_>) -> Option<Node<'_>> {
    let field = match node.kind() {
        "assignment_expression"
        | "augmented_assignment_expression"
        | "assignment"
        | "augmented_assignment"
        | "operator_assignment"
        | "assignment_statement"
        | "short_var_declaration" => "left",
        "variable_declarator"
        | "var_spec"
        | "const_spec"
        | "named_expression"
        | "public_field_definition" => "name",
        // JS destructuring defaults: `{ t = v }`, `[a = v]`.
        "assignment_pattern" | "object_assignment_pattern" => "left",
        "field_definition" => "property",
        "property_element" | "static_variable_declaration" => {
            return node.named_child(0);
        }
        _ => return None,
    };
    node.child_by_field_name(field)
}

/// The key of a key/value node.
fn pair_key(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("key")
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| {
            matches!(
                node.kind(),
                "keyed_element" | "array_element_initializer" | "jsx_attribute"
            )
            .then(|| node.named_child(0))
            .flatten()
            .filter(|_| node.named_child_count() >= 2 || node.kind() == "jsx_attribute")
        })
}

/// The one target of `x := ..` (Go) or `x, = ..` (Python) lists.
fn single_target(left: Node<'_>) -> Node<'_> {
    if matches!(left.kind(), "expression_list" | "pattern_list")
        && left.named_child_count() == 1
        && let Some(only) = left.named_child(0)
    {
        return only;
    }
    left
}

/// The variable an lvalue writes into: itself for a plain name, the base
/// object for `x.f` / `x[i]`.
fn lvalue_base(left: Node<'_>) -> Option<Node<'_>> {
    let cur = single_target(left);
    if plain_name(cur).is_some() {
        return Some(cur);
    }
    let mut base = cur;
    for _ in 0..4 {
        let next = match base.kind() {
            "member_expression" | "field_access" | "member_access_expression" => {
                base.child_by_field_name("object")
            }
            "selector_expression" => base.child_by_field_name("operand"),
            "attribute" => base.child_by_field_name("object"),
            // Ruby `obj.f = v` parses as a call on `obj`.
            "call" => base.child_by_field_name("receiver"),
            k if is_subscript(k) => base.named_child(0),
            _ => None,
        };
        match next {
            Some(n) if plain_name(n).is_some() => return Some(n),
            Some(n) => base = n,
            None => return None,
        }
    }
    None
}

/// The identifier node of a plain variable reference (`x`, `$x`, `@x`).
fn plain_name(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "identifier" | "constant" | "instance_variable" | "simple_identifier" => Some(node),
        "variable_name" => node.named_child(0).filter(|n| n.kind() == "name"),
        _ => None,
    }
}

fn function_name(func: Node<'_>) -> Option<Node<'_>> {
    func.child_by_field_name("name")
        .filter(|n| is_identifier(n.kind()) || n.kind() == "property_identifier")
}

fn enclosing_function(node: Node<'_>) -> Option<Node<'_>> {
    let mut p = node.parent();
    while let Some(n) = p {
        if is_function_like(n.kind()) {
            return Some(n);
        }
        p = n.parent();
    }
    None
}

fn enclosing_type(node: Node<'_>) -> Option<Node<'_>> {
    let mut p = node.parent();
    while let Some(n) = p {
        if is_type_decl(n.kind()) {
            return Some(n);
        }
        p = n.parent();
    }
    None
}

/// A function body that is a bare expression (`x => expr`, `lambda: expr`).
fn is_expression_body(func: Node<'_>, cur: Node<'_>) -> bool {
    func.child_by_field_name("body") == Some(cur)
        && !matches!(
            cur.kind(),
            "statement_block"
                | "block"
                | "compound_statement"
                | "body_statement"
                | "constructor_body"
        )
}

/// The function's declared result is `error`, a boolean or nothing.
fn returns_no_value(func: Node<'_>, bytes: &[u8]) -> bool {
    let Some(ty) = ["result", "return_type", "type"]
        .iter()
        .find_map(|f| func.child_by_field_name(f))
    else {
        return false;
    };
    let Some(text) = bytes.get(ty.byte_range()) else {
        return false;
    };
    let text = std::str::from_utf8(text).unwrap_or("");
    let t = text
        .trim_start_matches(|c: char| c == ':' || c == '-' || c == '>' || c.is_whitespace())
        .trim();
    matches!(
        t,
        "error" | "bool" | "boolean" | "void" | "None" | "Promise<void>" | "Promise<boolean>"
    )
}

/// The loop variable bound to the elements of `cur` when `cur` is the
/// collection a `for` loop iterates (Java, JS/TS, Python, Go).
fn loop_variable<'t>(parent: Node<'t>, cur: Node<'t>) -> Option<Node<'t>> {
    let (coll, var) = match parent.kind() {
        "enhanced_for_statement" => ("value", "name"),
        "for_in_statement" | "for_statement" | "range_clause" => ("right", "left"),
        "for" => ("value", "pattern"),
        "foreach_statement" => {
            // PHP `foreach ($coll as $v)` / `as $k => $v`.
            if parent.named_child(0) != Some(cur) {
                return None;
            }
            let var = parent.named_child(1)?;
            return if var.kind() == "pair" {
                var.named_child(1)
            } else {
                Some(var)
            };
        }
        _ => return None,
    };
    if parent.child_by_field_name(coll) != Some(cur) {
        return None;
    }
    let var = parent.child_by_field_name(var)?;
    if matches!(var.kind(), "expression_list" | "pattern_list") {
        // `for i, b := range data`, `for i, b in enumerate(..)`: the value.
        return var.named_child(var.named_child_count().checked_sub(1)? as u32);
    }
    Some(var)
}

/// The object and field of a member lvalue (`o.f`, `$o->f`, `o.f` in Go,
/// Python and Ruby).
fn member_parts(left: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let (obj, field) = match left.kind() {
        "member_expression" => ("object", "property"),
        "field_access" => ("object", "field"),
        "member_access_expression" | "nullsafe_member_access_expression" => ("object", "name"),
        "attribute" => ("object", "attribute"),
        "selector_expression" => ("operand", "field"),
        "call" => ("receiver", "method"),
        _ => return None,
    };
    Some((
        left.child_by_field_name(obj)?,
        left.child_by_field_name(field)?,
    ))
}

/// `this`, `$this`, `self`, PHP `static::` / `self::`.
fn is_self_expr(node: Node<'_>, bytes: &[u8]) -> bool {
    matches!(node.kind(), "this" | "self")
        || matches!(bytes.get(node.byte_range()), Some(b"$this") | Some(b"self"))
        || (node.kind() == "relative_scope"
            && matches!(
                bytes.get(node.byte_range()),
                Some(b"static") | Some(b"self")
            ))
}

/// A Java / PHP / TS declaration carries a `private` modifier.
fn has_private_modifier(decl: Node<'_>, bytes: &[u8]) -> bool {
    has_modifier(decl, bytes, b"private")
}

/// A Java / PHP / TS declaration carries the modifier `word`.
fn has_modifier(decl: Node<'_>, bytes: &[u8], word: &[u8]) -> bool {
    let mut c = decl.walk();
    decl.children(&mut c).any(|ch| {
        matches!(
            ch.kind(),
            "modifiers"
                | "visibility_modifier"
                | "accessibility_modifier"
                | "final_modifier"
                | "static_modifier"
        ) && bytes
            .get(ch.byte_range())
            .is_some_and(|t| t.split(|b| !b.is_ascii_alphabetic()).any(|w| w == word))
    })
}

/// The JS / TS class field declaration named `name` in the class around
/// `node`.
fn js_class_field_decl<'t>(node: Node<'t>, name: &str, bytes: &[u8]) -> Option<Node<'t>> {
    let class = enclosing_type(node)?;
    let body = class.child_by_field_name("body")?;
    let mut c = body.walk();
    body.named_children(&mut c).find(|m| {
        matches!(m.kind(), "field_definition" | "public_field_definition")
            && m.child_by_field_name("name")
                .or_else(|| m.child_by_field_name("property"))
                .is_some_and(|n| bytes.get(n.byte_range()) == Some(name.as_bytes()))
    })
}

/// The Java field declaration named `name` in the class around `node`.
fn java_field_decl<'t>(node: Node<'t>, name: &str, bytes: &[u8]) -> Option<Node<'t>> {
    let mut ty = enclosing_type(node);
    while let Some(t) = ty {
        if let Some(body) = t.child_by_field_name("body") {
            let mut c = body.walk();
            for member in body.named_children(&mut c) {
                if !matches!(member.kind(), "field_declaration" | "constant_declaration") {
                    continue;
                }
                let mut c2 = member.walk();
                let hit = member.named_children(&mut c2).any(|d| {
                    d.kind() == "variable_declarator"
                        && d.child_by_field_name("name")
                            .is_some_and(|n| bytes.get(n.byte_range()) == Some(name.as_bytes()))
                });
                if hit {
                    return Some(member);
                }
            }
        }
        ty = enclosing_type(t);
    }
    None
}

/// The PHP property declaration of `$name` in the class around `node`.
fn php_property_decl<'t>(node: Node<'t>, name: &str, bytes: &[u8]) -> Option<Node<'t>> {
    let class = enclosing_type(node)?;
    let body = class.child_by_field_name("body")?;
    let mut c = body.walk();
    for member in body.named_children(&mut c) {
        if member.kind() != "property_declaration" {
            continue;
        }
        let mut c2 = member.walk();
        let hit = member.named_children(&mut c2).any(|el| {
            el.kind() == "property_element"
                && el.named_child(0).is_some_and(|v| {
                    bytes
                        .get(v.byte_range())
                        .is_some_and(|t| t.strip_prefix(b"$") == Some(name.as_bytes()))
                })
        });
        if hit {
            return Some(member);
        }
    }
    None
}

/// A Ruby method under a bare `private` line, or wrapped in `private def`.
fn ruby_private_method(func: Node<'_>, bytes: &[u8]) -> bool {
    let mut p = func.parent();
    // `private def name ... end`
    for _ in 0..2 {
        let Some(n) = p else { break };
        if n.kind() == "call" || n.kind() == "argument_list" {
            let call = if n.kind() == "argument_list" {
                n.parent()
            } else {
                Some(n)
            };
            if call
                .and_then(|c| c.child_by_field_name("method"))
                .is_some_and(|m| {
                    matches!(
                        bytes.get(m.byte_range()),
                        Some(b"private") | Some(b"private_class_method")
                    )
                })
            {
                return true;
            }
        }
        p = n.parent();
    }
    let mut sib = func.prev_named_sibling();
    while let Some(s) = sib {
        if s.kind() == "identifier" && bytes.get(s.byte_range()) == Some(b"private") {
            return true;
        }
        sib = s.prev_named_sibling();
    }
    false
}

/// An identifier occurrence that declares its name (local, parameter, loop
/// or catch variable, destructuring target).
fn is_binding(occ: Node<'_>) -> bool {
    if occ.kind() == "shorthand_property_identifier_pattern" {
        return true;
    }
    let Some(mut p) = occ.parent() else {
        return false;
    };
    let mut occ = occ;
    if p.kind() == "variable_name" {
        // PHP `$x`: the binding site holds the `variable_name`.
        occ = p;
        match p.parent() {
            Some(gp) => p = gp,
            None => return false,
        }
    }
    match p.kind() {
        "parameters" | "lambda_parameters" | "method_parameters" | "block_parameters" => true,
        "default_parameter"
        | "typed_default_parameter"
        | "keyword_parameter"
        | "simple_parameter"
        | "variadic_parameter"
        | "property_promotion_parameter" => p.child_by_field_name("name") == Some(occ),
        "typed_parameter"
        | "list_splat_pattern"
        | "dictionary_splat_pattern"
        | "splat_parameter"
        | "hash_splat_parameter"
        | "block_parameter" => true,
        "foreach_statement" => p.named_child(0) != Some(occ),
        "pair"
            if p.parent()
                .is_some_and(|gp| gp.kind() == "foreach_statement") =>
        {
            true
        }
        "variable_declarator"
        | "var_spec"
        | "const_spec"
        | "formal_parameter"
        | "catch_formal_parameter"
        | "spread_parameter"
        | "enhanced_for_statement"
        | "required_parameter"
        | "optional_parameter"
        | "parameter_declaration"
        | "variadic_parameter_declaration"
        | "resource"
        | "catch_clause" => ["name", "pattern", "parameter"]
            .iter()
            .any(|f| p.child_by_field_name(f) == Some(occ)),
        "formal_parameters"
        | "inferred_parameters"
        | "array_pattern"
        | "object_pattern"
        | "rest_pattern" => true,
        "assignment_pattern" => p.child_by_field_name("left") == Some(occ),
        "arrow_function" | "lambda_expression" => {
            p.child_by_field_name("parameter") == Some(occ)
                || p.child_by_field_name("parameters") == Some(occ)
        }
        "for_in_statement" | "for_statement" => p.child_by_field_name("left") == Some(occ),
        "for" => p.child_by_field_name("pattern") == Some(occ),
        "expression_list" => p.parent().is_some_and(|gp| {
            matches!(gp.kind(), "short_var_declaration" | "range_clause")
                && gp.child_by_field_name("left") == Some(p)
        }),
        _ => false,
    }
}

/// Nodes that hand the value to code outside the function or the program:
/// exports, throws, yields, channel sends, goroutines, output.
fn is_escape_kind(kind: &str) -> bool {
    matches!(
        kind,
        "export_statement"
            | "throw_statement"
            | "throw_expression"
            | "yield_expression"
            | "yield"
            | "yield_statement"
            | "send_statement"
            | "go_statement"
            | "defer_statement"
            | "echo_statement"
            | "print_intrinsic"
            | "exit_statement"
    )
}

/// Assignments that are expressions with a value of their own.
fn is_assignment_expression(kind: &str) -> bool {
    matches!(
        kind,
        "assignment_expression"
            | "augmented_assignment_expression"
            | "assignment"
            | "augmented_assignment"
            | "operator_assignment"
            | "named_expression"
    )
}

/// Ruby nodes whose children are statements; the last one is the value.
fn is_ruby_statement_list(kind: &str) -> bool {
    matches!(
        kind,
        "body_statement"
            | "block_body"
            | "program"
            | "then"
            | "else"
            | "elsif"
            | "do"
            | "begin"
            | "ensure"
            | "rescue"
            | "when"
            | "in_clause"
            | "parenthesized_statements"
    )
}

/// `cur` is the condition of an `if`, loop or ternary, or the subject of a
/// `switch` / `case`.
fn is_condition_of(parent: Node<'_>, cur: Node<'_>) -> bool {
    if parent.child_by_field_name("condition") == Some(cur) {
        return true;
    }
    let k = parent.kind();
    (k.contains("switch") || k == "case" || k == "match_statement")
        && (parent.child_by_field_name("value") == Some(cur)
            || parent.child_by_field_name("subject") == Some(cur))
}

/// Ordering comparisons (`<`, `>`, `<=`, `>=`).
fn is_ordering(node: Node<'_>, bytes: &[u8]) -> bool {
    let op = node
        .child_by_field_name("operator")
        .or_else(|| node.child_by_field_name("operators"));
    op.is_some_and(|op| matches!(op.utf8_text(bytes).unwrap_or(""), "<" | ">" | "<=" | ">="))
}

/// `in` / `not in` membership tests.
fn is_membership(node: Node<'_>, bytes: &[u8]) -> bool {
    let op = node
        .child_by_field_name("operator")
        .or_else(|| node.child_by_field_name("operators"));
    op.is_some_and(|op| {
        let t = op.utf8_text(bytes).unwrap_or("");
        t == "in" || (t.starts_with("not") && t.ends_with("in")) || t == "not"
    })
}

/// A literal that only tests presence or emptiness when compared:
/// `null`, `nil`, `None`, `undefined`, booleans, numbers, the empty string.
fn is_presence_literal(node: Node<'_>, bytes: &[u8]) -> bool {
    match node.kind() {
        "null"
        | "nil"
        | "none"
        | "None"
        | "undefined"
        | "true"
        | "false"
        | "number"
        | "integer"
        | "float"
        | "int_literal"
        | "float_literal"
        | "decimal_integer_literal"
        | "null_literal"
        | "boolean" => true,
        "string"
        | "string_literal"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "encapsed_string"
        | "template_string" => bytes
            .get(node.byte_range())
            .is_some_and(|t| matches!(t, b"\"\"" | b"''" | b"``")),
        "identifier" => matches!(bytes.get(node.byte_range()), Some(b"undefined" | b"nil")),
        _ => false,
    }
}

/// `el.style` in `el.style.width = v`.
fn is_style_object(obj: Node<'_>, bytes: &[u8]) -> bool {
    obj.kind() == "member_expression"
        && obj
            .child_by_field_name("property")
            .is_some_and(|p| bytes.get(p.byte_range()) == Some(b"style"))
}

/// The object and field of a member or static property expression.
fn member_or_scoped_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() == "scoped_property_access_expression" {
        return Some((
            node.child_by_field_name("scope")?,
            node.child_by_field_name("name")?,
        ));
    }
    member_parts(node)
}

/// The name node of a field: `x` in `$x`, the node itself otherwise.
fn field_name_node(field: Node<'_>) -> Node<'_> {
    if field.kind() == "variable_name"
        && let Some(n) = field.named_child(0)
    {
        return n;
    }
    field
}

/// The expression inside a PHP `argument` wrapper.
fn unwrap_argument(node: Node<'_>) -> Node<'_> {
    if node.kind() == "argument"
        && let Some(n) = node.named_child(node.named_child_count().saturating_sub(1) as u32)
    {
        return n;
    }
    node
}

/// The arguments of an argument list, without comments.
fn argument_nodes(args: Node<'_>) -> Vec<Node<'_>> {
    let mut c = args.walk();
    args.named_children(&mut c)
        .filter(|n| n.kind() != "comment")
        .collect()
}

/// Spread, splat or named arguments: positions do not map to parameters.
fn is_spread_or_named_argument(kind: &str) -> bool {
    matches!(
        kind,
        "spread_element"
            | "list_splat"
            | "dictionary_splat"
            | "keyword_argument"
            | "splat_argument"
            | "hash_splat_argument"
            | "block_argument"
            | "pair"
            | "variadic_unpacking"
            | "named_argument"
    )
}

/// The parameter name nodes of `func`, in order.  `None` when a parameter
/// is a pattern, rest or variadic parameter, so positions are not known.
fn parameter_names<'t>(func: Node<'t>, bytes: &[u8]) -> Option<Vec<Node<'t>>> {
    let _ = bytes;
    let params = func.child_by_field_name("parameters")?;
    let mut out = Vec::new();
    let mut c = params.walk();
    for p in params.named_children(&mut c) {
        let name = match p.kind() {
            "comment" => continue,
            "identifier" => Some(p),
            "assignment_pattern" => p
                .child_by_field_name("left")
                .filter(|l| l.kind() == "identifier"),
            "required_parameter" | "optional_parameter" => p
                .child_by_field_name("pattern")
                .or_else(|| p.child_by_field_name("name"))
                .filter(|n| n.kind() == "identifier"),
            "formal_parameter" => p.child_by_field_name("name"),
            "simple_parameter" => p.child_by_field_name("name").and_then(|v| v.named_child(0)),
            "default_parameter" | "typed_default_parameter" => p
                .child_by_field_name("name")
                .filter(|n| n.kind() == "identifier"),
            "typed_parameter" => {
                let mut c2 = p.walk();
                let first = p.named_children(&mut c2).next();
                first.filter(|n| n.kind() == "identifier")
            }
            "parameter_declaration" => {
                let mut c2 = p.walk();
                let names: Vec<Node<'t>> = p.children_by_field_name("name", &mut c2).collect();
                if names.is_empty() {
                    // `func(int)`: an unnamed parameter still takes a position.
                    out.push(p);
                    continue;
                }
                out.extend(names);
                continue;
            }
            _ => None,
        };
        out.push(name?);
    }
    Some(out)
}

/// A comparator callback: `arr.sort(() => Math.random() - 0.5)`.
fn is_sort_callback(func: Node<'_>, bytes: &[u8]) -> bool {
    let Some(args) = func.parent() else {
        return false;
    };
    let Some(call) = args.parent().filter(|c| is_call(c.kind())) else {
        return false;
    };
    if call_arguments(call) != Some(args) {
        return false;
    }
    callee_of(call)
        .and_then(|c| bytes.get(c.byte_range()))
        .and_then(|t| std::str::from_utf8(t).ok())
        .is_some_and(|t| matches!(last_name(t), "sort" | "toSorted"))
}

/// The method name node of a call's callee (`m` in `this.m`).
fn callee_name_node(callee: Node<'_>) -> Node<'_> {
    let field = match callee.kind() {
        "member_expression" => "property",
        "attribute" => "attribute",
        "selector_expression" | "field_access" => "field",
        "member_access_expression" => "name",
        _ => return callee,
    };
    callee.child_by_field_name(field).unwrap_or(callee)
}

/// Destructuring targets.
fn is_pattern(kind: &str) -> bool {
    matches!(
        kind,
        "object_pattern" | "array_pattern" | "pattern_list" | "tuple_pattern" | "list_pattern"
    )
}

/// The text of `node` without whitespace, for comparing key expressions.
fn normalized_text(node: Node<'_>, bytes: &[u8]) -> String {
    bytes
        .get(node.byte_range())
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// `text` with separators removed (`x-api-key` -> `xapikey`) contains a
/// security word.
fn joined_text_has_security_word(text: &str) -> bool {
    let joined: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    SECURITY_SUBSTRINGS.iter().any(|s| joined.contains(s))
}

/// One use `lv` of a memo table is a key access for `key`: a read by key or
/// size, or a write whose key is `key` itself.
fn table_use_ok(lv: Node<'_>, key: &str, bytes: &[u8]) -> bool {
    let text = |n: Node<'_>| normalized_text(unwrap_argument(n), bytes);
    let Some(parent) = lv.parent() else {
        return false;
    };
    let pk = parent.kind();
    if is_subscript(pk) && parent.named_child(0) == Some(lv) {
        // `t[k]`, `t[a][k]`; a write must use the key somewhere in the chain.
        let mut top = parent;
        let mut keys = vec![parent.named_child(1).map(text)];
        while let Some(p) = top.parent() {
            if !(is_subscript(p.kind()) && p.named_child(0) == Some(top)) {
                break;
            }
            keys.push(p.named_child(1).map(text));
            top = p;
        }
        let written = top
            .parent()
            .is_some_and(|p| assignment_target(p).is_some_and(|l| contains(l, top)));
        return !written || keys.iter().any(|k| k.as_deref() == Some(key));
    }
    if member_parts(parent).is_some_and(|(o, f)| {
        o == lv
            && !parent
                .parent()
                .is_some_and(|g| is_call(g.kind()) && callee_of(g) == Some(parent))
            && bytes
                .get(f.byte_range())
                .and_then(|b| std::str::from_utf8(b).ok())
                .is_some_and(is_size_name)
    }) && parent.kind() != "call"
    {
        // `t.size`, `t.length`.
        return true;
    }
    let call = if is_call(pk) && receiver_of(parent) == Some(lv) {
        Some(parent)
    } else if member_parts(parent).is_some_and(|(o, _)| o == lv) {
        parent
            .parent()
            .filter(|g| is_call(g.kind()) && callee_of(*g) == Some(parent))
    } else {
        None
    };
    if let Some(call) = call {
        let name = callee_of(call)
            .map(|c| {
                last_name(
                    std::str::from_utf8(bytes.get(c.byte_range()).unwrap_or(b"")).unwrap_or(""),
                )
                .to_owned()
            })
            .unwrap_or_default();
        if is_table_read(&name) {
            return true;
        }
        if is_table_write(&name) {
            let first = call_arguments(call).and_then(|a| argument_nodes(a).into_iter().next());
            return first.is_some_and(|f| text(f) == key);
        }
        return false;
    }
    if is_binary(pk) && is_membership(parent, bytes) {
        // `k in t`
        return parent.named_child(0) != Some(lv);
    }
    // `len(t)`, `count($t)`, `isset($t)`, `array_key_exists($k, $t)`.
    let mut arg = lv;
    if parent.kind() == "argument" {
        arg = parent;
    }
    let Some(args) = arg
        .parent()
        .filter(|a| matches!(a.kind(), "arguments" | "argument_list"))
    else {
        return false;
    };
    let Some(call) = args.parent().filter(|c| is_call(c.kind())) else {
        return false;
    };
    let list = argument_nodes(args);
    let name = callee_of(call)
        .and_then(|c| bytes.get(c.byte_range()))
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(last_name)
        .unwrap_or("");
    match name {
        "len" | "count" | "sizeof" | "isset" | "empty" => list.len() == 1,
        "array_key_exists" | "key_exists" => list.get(1) == Some(&arg),
        _ => false,
    }
}

/// Methods that read a table by key or size.
fn is_table_read(name: &str) -> bool {
    matches!(
        name,
        "get"
            | "has"
            | "containsKey"
            | "has_key"
            | "getItem"
            | "getOrDefault"
            | "key"
            | "include"
            | "fetch"
            | "delete"
            | "remove"
            | "Delete"
            | "Load"
            | "Get"
            | "size"
            | "length"
            | "count"
            | "isEmpty"
            | "Len"
            | "clear"
    )
}

/// Methods that write a key (or a set element) into a table.
fn is_table_write(name: &str) -> bool {
    matches!(
        name,
        "set" | "put" | "add" | "Store" | "setItem" | "putIfAbsent" | "Set" | "Add" | "store"
    )
}

/// The target being written is the value's own object, or a random
/// number only indexes it (`arr[Math.floor(..)] = x`).
fn indexes_target_of(kind: WeakCryptoKind, left: Node<'_>, cur: Node<'_>) -> bool {
    let mut c = cur;
    while c != left {
        let Some(p) = c.parent() else {
            return false;
        };
        if is_subscript(p.kind()) {
            if p.named_child(0) != Some(c) {
                return kind == WeakCryptoKind::Random;
            }
        } else if !(member_parts(p).is_some_and(|(o, _)| o == c)
            || matches!(p.kind(), "variable_name" | "parenthesized_expression"))
        {
            return false;
        }
        c = p;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lang(slug: &str) -> tree_sitter::Language {
        match slug {
            "javascript" => tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
            "typescript" => tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TSX),
            "go" => tree_sitter::Language::from(tree_sitter_go::LANGUAGE),
            "java" => tree_sitter::Language::from(tree_sitter_java::LANGUAGE),
            "php" => tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP),
            "python" => tree_sitter::Language::from(tree_sitter_python::LANGUAGE),
            "ruby" => tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE),
            _ => unreachable!(),
        }
    }

    /// Run the purpose check on the first node whose text starts with
    /// `needle` and whose kind is one of the matched rule anchors.
    fn purpose(slug: &str, kind: WeakCryptoKind, src: &str, needle: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&lang(slug)).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let offset = src.find(needle).expect("needle present");
        let mut node = tree
            .root_node()
            .descendant_for_byte_range(offset, offset + needle.len())
            .unwrap();
        while !(node.start_byte() == offset
            && (is_call(node.kind()) || node.kind() == "scope_resolution"))
        {
            node = node.parent().expect("anchor node");
        }
        let index = NameIndex::build(tree.root_node(), src.as_bytes());
        has_security_purpose(
            kind,
            Lang::from_slug(slug),
            ValueSource::Expression(node),
            src.as_bytes(),
            &index,
        )
    }

    use WeakCryptoKind::{Hash, Random};

    #[test]
    fn segments_split_identifiers() {
        assert_eq!(
            segments("getHTTPSessionId"),
            ["get", "http", "session", "id"]
        );
        assert_eq!(segments("resetFileKey"), ["reset", "file", "key"]);
        assert_eq!(segments("$pw_hash"), ["pw", "hash"]);
        assert_eq!(segments("SHA1withRSA"), ["sha", "with", "rsa"]);
    }

    #[test]
    fn security_words() {
        for w in [
            "password",
            "connectionPassword",
            "csrf_token",
            "apiKey",
            "nonce",
            "jwtSecret",
            "resetCode",
            "reset_hash",
            "activation_key",
            "confirmation_code",
            "inviteCode",
            "magicLink",
            "login_pin",
        ] {
            assert!(identifier_has_security_word(w, Hash, false), "{w}");
        }
        for w in [
            "author",
            "cacheKey",
            "etag",
            "tokenizerState",
            "statusCode",
            "pinned",
        ] {
            assert!(!identifier_has_security_word(w, Hash, true), "{w}");
        }
        assert!(identifier_has_security_word("key", Random, true));
        assert!(identifier_has_security_word("code", Random, true));
        assert!(identifier_has_security_word(
            "getRandomValues",
            Random,
            false
        ));
    }

    // ── Kept: the value reaches a use not shown to be harmless ──────────

    #[test]
    fn js_random_key_and_shim() {
        let vuln = "function randomKey(size) {\n  var key = '';\n  for (var i = 0; i < size; i++) {\n    key += chars.charAt(Math.floor(Math.random() * chars.length));\n  }\n  return key;\n}\n";
        assert!(purpose("javascript", Random, vuln, "Math.random()"));
        let shim = "Object.defineProperty(crypto, \"getRandomValues\", {\n  value: (array) => {\n    for (let i = 0; i < array.length; i++) {\n      array[i] = Math.floor(Math.random() * 256);\n    }\n    return array;\n  }\n});\n";
        assert!(purpose("javascript", Random, shim, "Math.random()"));
    }

    /// A code handed to a function this file does not define keeps the
    /// finding whatever the names say.
    #[test]
    fn unknown_consumers_keep() {
        let notify = "const { notify } = require('./notify');\nasync function start(user) {\n  const c = Math.floor(100000 + Math.random() * 900000);\n  await notify(user.phone, c);\n}\n";
        assert!(purpose("javascript", Random, notify, "Math.random()"));
        let cookie =
            "<?php\nfunction remember($uid) {\n  $r = md5(uniqid());\n  setcookie('r', $r);\n}\n";
        assert!(purpose("php", Hash, cookie, "md5("));
        let iv = "const crypto = require('crypto');\nfunction enc(k, d) {\n  const iv = Buffer.from(String(Math.random()).slice(2, 18));\n  return crypto.createCipheriv('aes-128-cbc', k, iv).update(d);\n}\n";
        assert!(purpose("javascript", Random, iv, "Math.random()"));
        let jobs = "const jobs = require('./jobs');\nfunction schedule() {\n  const s = Math.floor(Math.random() * 60);\n  jobs.addJob({ at: `${s} * * * * *`, name: 'fetch' });\n}\nmodule.exports = { schedule };\n";
        assert!(purpose("javascript", Random, jobs, "Math.random()"));
        let each = "const x = require('x');\nfunction f(send) {\n  const codes = [Math.random()];\n  codes.forEach(send);\n}\n";
        assert!(purpose("javascript", Random, each, "Math.random()"));
        // A file function named like a library conversion is that function.
        let shadow = "import x from 'x';\nfunction floor(c) {\n  sms.send(c);\n  return c;\n}\nexport function go() {\n  floor(Math.random() * 1e6);\n}\n";
        assert!(purpose("javascript", Random, shadow, "Math.random()"));
    }

    #[test]
    fn js_rendered_or_compared_keeps() {
        let hidden = "import React from 'react';\nfunction Form() {\n  const v = Math.random().toString(36);\n  return <input type=\"hidden\" name=\"t\" value={v} />;\n}\n";
        assert!(purpose("typescript", Random, hidden, "Math.random()"));
        let shown = "import React from 'react';\nfunction Codes() {\n  const c = Math.random().toString(36).slice(2);\n  return <code>{c}</code>;\n}\n";
        assert!(purpose("typescript", Random, shown, "Math.random()"));
        let compared = "const x = require('x');\nfunction check(a) {\n  const v = Math.random().toString(36);\n  return v === a;\n}\n";
        assert!(purpose("javascript", Random, compared, "Math.random()"));
    }

    #[test]
    fn java_digest_and_random() {
        let sig = "class V { void f() throws Exception {\n  MessageDigest digest = MessageDigest.getInstance(\"SHA1\");\n  checkSpecificSignature(o, signature, digest);\n} }\n";
        assert!(purpose("java", Hash, sig, "MessageDigest.getInstance"));
        let cipher = "class V { void f() throws Exception { Cipher c = Cipher.getInstance(\"DES/CBC/PKCS5Padding\"); } }\n";
        assert!(purpose("java", Hash, cipher, "Cipher.getInstance"));
        let log = "class V { private void f(byte[] data) throws Exception {\n  MessageDigest md = MessageDigest.getInstance(\"MD5\");\n  LOG.info(hex(md.digest(data)));\n} }\n";
        assert!(purpose("java", Hash, log, "MessageDigest.getInstance"));
        let field = "class A { public static final Random RANDOM = new Random(); }\n";
        assert!(purpose("java", Random, field, "new Random()"));
        let pw = "class A { void f(StringBuilder connectionPassword) {\n  Random r = new Random();\n  StringBuilder s = new StringBuilder();\n  for (int x = 0; x < 12; x++) { s.append(chars.charAt(r.nextInt(chars.length()))); }\n  connectionPassword.append(s);\n} }\n";
        assert!(purpose("java", Random, pw, "new Random()"));
    }

    /// A private factory used by a public digest helper, a public encode
    /// helper, and a digest stored on a parameter's field.
    #[test]
    fn java_digest_leaves_the_file() {
        let factory = "class Util {\n  public static String getDigestOf(InputStream source) throws IOException {\n    MessageDigest md5 = getMd5();\n    try (InputStream in = new DigestInputStream(source, md5)) { copy(in); }\n    return toHexString(md5.digest());\n  }\n  private static MessageDigest getMd5() throws NoSuchAlgorithmException {\n    return MessageDigest.getInstance(\"MD5\");\n  }\n}\n";
        assert!(purpose("java", Hash, factory, "MessageDigest.getInstance"));
        let encode = "public class MD5Util {\n  public static String encode(String str) {\n    MessageDigest md = MessageDigest.getInstance(\"MD5\");\n    byte[] bytes = md.digest(str.getBytes());\n    StringBuilder sb = new StringBuilder();\n    for (byte b : bytes) {\n      sb.append(String.format(\"%02x\", b));\n    }\n    return sb.toString();\n  }\n}\n";
        assert!(purpose("java", Hash, encode, "MessageDigest.getInstance"));
        let job = "class C {\n  static class Job { private String computedSHA1; public String getComputedSHA1() { return computedSHA1; } }\n  private void download(Job job) throws Exception {\n    MessageDigest sha1 = MessageDigest.getInstance(\"SHA-1\");\n    byte[] digest = sha1.digest();\n    job.computedSHA1 = encode(digest);\n  }\n}\n";
        assert!(purpose("java", Hash, job, "MessageDigest.getInstance"));
    }

    #[test]
    fn go_returned_or_written() {
        let exported = "package util\n\nfunc mD5(s string) string {\n\tsum := md5.Sum([]byte(s))\n\treturn hex.EncodeToString(sum[:])\n}\n";
        assert!(purpose("go", Hash, exported, "md5.Sum("));
        let writer = "package debian\n\nfunc write(w io.Writer, data []byte) {\n\tfmt.Fprintf(w, \"%x\", md5.Sum(data))\n}\n";
        assert!(purpose("go", Hash, writer, "md5.Sum("));
        let compare = "package npm\n\nfunc check(data []byte, want string) bool {\n\ttmp := sha1.Sum(data)\n\treturn hex.EncodeToString(tmp[:]) == want\n}\n";
        assert!(purpose("go", Hash, compare, "sha1.Sum("));
    }

    #[test]
    fn php_kept_shapes() {
        let mailed = "<?php\n$email = $_POST['email'];\n$hash = md5(uniqid(mt_rand(), true));\n$upd = $pdo->prepare('UPDATE users SET h = ? WHERE id = ?');\n$upd->execute([$hash, $id]);\nmail($email, 'Account', \"Open: https://x/r?h=$hash\");\n";
        assert!(purpose("php", Hash, mailed, "md5("));
        assert!(purpose("php", Random, mailed, "mt_rand("));
        let state = "<?php\nclass PasswordHash {\n  var $random_state;\n  function get_random_bytes($count) {\n    $this->random_state = md5(microtime() . $this->random_state);\n  }\n}\n";
        assert!(purpose("php", Hash, state, "md5("));
        // A key of a table passed in from outside: not shown to be a cache.
        let users = "<?php\nfunction find($users, $k) {\n  return $users[md5($k)] ?? null;\n}\n";
        assert!(purpose("php", Hash, users, "md5("));
        // An allowlist of digests is a check, not a cache.
        let allow = "<?php\nclass V {\n  private static $known = ['5d41402abc4b2a76b9719d911017c592'];\n  private function ok($f) {\n    if (isset(self::$known[md5($f)])) { return; }\n    throw new Exception('bad');\n  }\n}\n";
        assert!(purpose("php", Hash, allow, "md5("));
        let echo = "<?php\nfunction pick($images) {\n  $random = mt_rand(0, count($images) - 1);\n  echo $images[$random];\n}\n";
        assert!(purpose("php", Random, echo, "mt_rand("));
    }

    #[test]
    fn python_and_ruby_kept() {
        let returned = "def label(document):\n    h = hashlib.md5(document.text.encode('utf-8')).hexdigest()\n    return f'q:{h}'\n";
        assert!(purpose("python", Hash, returned, "hashlib.md5"));
        let allow = "TRUSTED = {'5d41402abc4b2a76b9719d911017c592'}\ndef _check(blob):\n    def inner():\n        if hashlib.md5(blob).hexdigest() not in TRUSTED:\n            raise ValueError('bad')\n    inner()\n";
        assert!(purpose("python", Hash, allow, "hashlib.md5"));
        let rb_mail = "class UsersController\n  def create\n    @user = User.new(user_params)\n    @user.code = Digest::MD5.hexdigest(\"#{@user.email}#{Time.now.to_i}\")\n    UserMailer.confirm(@user).deliver_later\n    nil\n  end\nend\n";
        assert!(purpose("ruby", Hash, rb_mail, "Digest::MD5"));
        let rb_refresh = "def search(q)\n  refresh_key = \"fasp:search:#{Digest::MD5.base64digest(q)}\"\n  AsyncRefresh.new(refresh_key).running?\n  nil\nend\n";
        assert!(purpose("ruby", Hash, rb_refresh, "Digest::MD5"));
    }

    // ── Dropped: every use is shown to be harmless ──────────────────────

    #[test]
    fn js_jitter_sampling_and_layout() {
        let timer = "const x = require('x');\nfunction later(fn) {\n  setTimeout(fn, 15 * 1000 + Math.random() * 5 * 60 * 1000);\n}\nmodule.exports = { later };\n";
        assert!(!purpose("javascript", Random, timer, "Math.random()"));
        let sample = "const x = require('x');\nfunction emit(ev) {\n  if (Math.random() < 0.4) {\n    ev.push(1);\n  }\n}\n";
        assert!(!purpose("javascript", Random, sample, "Math.random()"));
        let shuffle = "export function show(posts) {\n  render([...posts].sort(() => Math.random() - 0.5).length);\n}\n";
        assert!(!purpose("javascript", Random, shuffle, "Math.random()"));
        let in_place = "export function show() {\n  const a = [];\n  a.push(1, 2, 3);\n  a.sort(() => Math.random() - 0.5);\n  render(a.length);\n}\n";
        assert!(!purpose("javascript", Random, in_place, "Math.random()"));
        let key = "import React from 'react';\nfunction Row() {\n  const sepKey = `sep-${Math.random().toString(36)}`;\n  return <Sep key={sepKey} />;\n}\n";
        assert!(!purpose("typescript", Random, key, "Math.random()"));
        let width = "import React from 'react';\nexport function Bar() {\n  const w = `${Math.floor(Math.random() * 40) + 50}%`;\n  return <div style={{ width: w }} />;\n}\n";
        assert!(!purpose("typescript", Random, width, "Math.random()"));
        let style = "import x from 'x';\nconst pick = (a) => a[Math.floor(Math.random() * a.length)];\nexport function color(el) { el.style.color = pick(COLORS); }\n";
        assert!(!purpose("typescript", Random, style, "Math.random()"));
    }

    #[test]
    fn js_etag() {
        let pair = "const crypto = require('crypto');\nfunction cached(str) {\n  return { headers: { ETag: `\"${crypto.createHash('md5').update(str, 'utf8').digest('hex')}\"` } };\n}\nmodule.exports = { cached };\n";
        assert!(!purpose("javascript", Hash, pair, "crypto.createHash"));
        let set = "const crypto = require('crypto');\nmodule.exports = function (req, res) {\n  res.set('ETag', crypto.createHash('md5').update(req.url).digest('hex'));\n};\n";
        assert!(!purpose("javascript", Hash, set, "crypto.createHash"));
        let vuln = "function store(user, password) {\n  user.hash = crypto.createHash('md5').update(password).digest('hex');\n}\n";
        assert!(purpose("javascript", Hash, vuln, "crypto.createHash"));
    }

    #[test]
    fn go_etag_and_memo() {
        let etag = "package deploy\n\nfunc (lf *localFile) serve(w http.ResponseWriter) {\n\th := md5.New()\n\tio.Copy(h, lf.r)\n\tw.Header().Set(\"ETag\", hex.EncodeToString(h.Sum(nil)))\n}\n";
        assert!(!purpose("go", Hash, etag, "md5.New()"));
        let memo = "package p\n\nfunc dedupe(items [][]byte) {\n\tseen := map[[16]byte]bool{}\n\tfor _, it := range items {\n\t\tk := md5.Sum(it)\n\t\tif seen[k] {\n\t\t\tcontinue\n\t\t}\n\t\tseen[k] = true\n\t}\n}\n";
        assert!(!purpose("go", Hash, memo, "md5.Sum("));
    }

    #[test]
    fn java_memo_and_sleep() {
        let memo = "class Cache {\n  private final Map<String, Object> seen = new HashMap<>();\n  public void note(byte[] data) throws Exception {\n    String k = hex(MessageDigest.getInstance(\"MD5\").digest(data));\n    if (seen.containsKey(k)) { return; }\n    seen.put(k, Boolean.TRUE);\n  }\n  private static String hex(byte[] b) { return String.valueOf(b.length); }\n}\n";
        assert!(!purpose("java", Hash, memo, "MessageDigest.getInstance"));
        let sleep = "class A {\n  private static final Random RANDOM = new Random();\n  void backoff() throws InterruptedException {\n    long delay = 1000L + RANDOM.nextInt(500);\n    Thread.sleep(delay);\n  }\n}\n";
        assert!(!purpose("java", Random, sleep, "new Random()"));
    }

    #[test]
    fn php_memo_tables() {
        let loaded = "<?php\nclass Behavior {\n  protected static $loaded = [];\n  public static function polyfill($types) {\n    $sig = md5(serialize([$types]));\n    if (isset(static::$loaded[__METHOD__][$sig])) { return; }\n    static::$loaded[__METHOD__][$sig] = true;\n  }\n}\n";
        assert!(!purpose("php", Hash, loaded, "md5("));
        let private = "<?php\nclass Cache {\n  private $seen = [];\n  public function f($id) {\n    $this->seen[md5($id)] = true;\n  }\n}\n";
        assert!(!purpose("php", Hash, private, "md5("));
        let sleep = "<?php\nfunction retry() {\n  usleep(mt_rand(1000, 5000));\n}\n";
        assert!(!purpose("php", Random, sleep, "mt_rand("));
    }

    #[test]
    fn python_and_ruby_memo() {
        let py = "def dedupe(docs):\n    seen = set()\n    for d in docs:\n        h = hashlib.md5(d.encode()).hexdigest()\n        if h in seen:\n            continue\n        seen.add(h)\n";
        assert!(!purpose("python", Hash, py, "hashlib.md5"));
        let rb = "def dedupe(items)\n  seen = {}\n  items.each do |i|\n    seen[Digest::MD5.hexdigest(i)] = true\n  end\n  nil\nend\n";
        assert!(!purpose("ruby", Hash, rb, "Digest::MD5"));
    }

    /// Conditions a memo proof or a branch use must not cover.
    #[test]
    fn lookups_and_branches_that_check() {
        // An in-memory map filled from elsewhere is an allowlist.
        let loaded = "const crypto = require('crypto');\nfunction auth(rows, req) {\n  const allowed = new Map();\n  for (const r of rows) { allowed.set(r.h, r.user); }\n  return allowed.get(crypto.createHash('md5').update(req.get('X-Client')).digest('hex'));\n}\n";
        assert!(purpose("javascript", Hash, loaded, "crypto.createHash"));
        let loaded_local = "import x from 'x';\nfunction gate(rows, v) {\n  const allowed = new Map();\n  rows.forEach((r) => allowed.set(r.h, true));\n  if (allowed.has(md5(v))) { open(); }\n}\n";
        assert!(purpose("typescript", Hash, loaded_local, "md5("));
        // A table that leaves the function.
        let escapes = "import x from 'x';\nexport function index(items) {\n  const byHash = {};\n  for (const i of items) { byHash[md5(i)] = i; }\n  return byHash;\n}\n";
        assert!(purpose("typescript", Hash, escapes, "md5("));
        let switched = "<?php\nfunction route($f) {\n  switch (md5($f)) {\n    case '5d41402abc4b2a76b9719d911017c592': return true;\n  }\n  return false;\n}\n";
        assert!(purpose("php", Hash, switched, "md5("));
        let header = "const crypto = require('crypto');\nfunction key(req) {\n  return lookup(crypto.createHash('sha1').update(req.get('X-Api-Key')).digest('hex'));\n}\n";
        assert!(purpose("javascript", Hash, header, "crypto.createHash"));
        let default = "import x from 'x';\nexport function start(opts, res) {\n  const { t = Math.random().toString(36) } = opts;\n  res.cookie('t', t);\n}\n";
        assert!(purpose("javascript", Random, default, "Math.random()"));
        let java_buf = "class D { private void f(byte[] out) throws Exception {\n  MessageDigest md = MessageDigest.getInstance(\"MD5\");\n  md.digest(out, 0, 16);\n} }\n";
        assert!(purpose("java", Hash, java_buf, "MessageDigest.getInstance"));
    }

    /// A value passed to a private in-file helper is followed into it.
    #[test]
    fn follows_follow_into_file_functions() {
        let helper = "class Gen {\n  private void wait(long ms) throws InterruptedException { Thread.sleep(ms); }\n  public void run() throws Exception {\n    wait(new Random().nextInt(100));\n  }\n}\n";
        assert!(!purpose("java", Random, helper, "new Random()"));
        let overridable = "class Gen {\n  protected void wait2(long ms) throws InterruptedException { Thread.sleep(ms); }\n  public void run() throws Exception {\n    wait2(new Random().nextInt(100));\n  }\n}\n";
        assert!(purpose("java", Random, overridable, "new Random()"));
        let js = "import x from 'x';\nfunction delay(ms) { return new Promise((r) => setTimeout(r, ms)); }\nexport async function poll() {\n  await delay(Math.random() * 1000);\n}\n";
        assert!(!purpose("javascript", Random, js, "Math.random()"));
    }

    /// A digest or random value compared through a method, an ordering, a
    /// membership test or a shuffle keeps the finding without any security
    /// word nearby.
    #[test]
    fn comparisons_by_method_keep() {
        let login = "public class LegacyLogin {\n  public User login(String username, String input) throws Exception {\n    User u = dao.findByName(username);\n    if (matches(input, u.getDigest())) { return u; }\n    return null;\n  }\n  private boolean matches(String input, String stored) throws Exception {\n    MessageDigest md = MessageDigest.getInstance(\"MD5\");\n    byte[] d = md.digest(input.getBytes(StandardCharsets.UTF_8));\n    StringBuilder sb = new StringBuilder();\n    for (byte b : d) sb.append(String.format(\"%02x\", b));\n    return sb.toString().equals(stored);\n  }\n}\n";
        assert!(purpose("java", Hash, login, "MessageDigest.getInstance"));
        let reversed = login.replace(
            "sb.toString().equals(stored)",
            "stored.equals(sb.toString())",
        );
        assert!(purpose(
            "java",
            Hash,
            &reversed,
            "MessageDigest.getInstance"
        ));
        let sign = "public class ApiSignCheck {\n  public boolean accept(Map<String, String> params, String appKey, String provided) throws Exception {\n    TreeMap<String, String> sorted = new TreeMap<>(params);\n    StringBuilder base = new StringBuilder();\n    for (Map.Entry<String, String> e : sorted.entrySet()) {\n      base.append(e.getKey()).append('=').append(e.getValue()).append('&');\n    }\n    base.append(\"key=\").append(appKey);\n    MessageDigest md = MessageDigest.getInstance(\"MD5\");\n    byte[] d = md.digest(base.toString().getBytes(\"UTF-8\"));\n    StringBuilder hex = new StringBuilder();\n    for (byte b : d) hex.append(String.format(\"%02X\", b));\n    if (hex.toString().equals(provided)) { return true; }\n    return false;\n  }\n}\n";
        assert!(purpose("java", Hash, sign, "MessageDigest.getInstance"));
        let compare = "public class CompareToCheck {\n  public void handle(Request req) throws Exception {\n    MessageDigest md = MessageDigest.getInstance(\"SHA-1\");\n    String expected = Hex.encodeHexString(md.digest((req.body() + req.partnerKey()).getBytes()));\n    if (expected.compareToIgnoreCase(req.header(\"X-Checksum\")) != 0) {\n      throw new IllegalStateException(\"rejected\");\n    }\n    process(req);\n  }\n}\n";
        assert!(purpose("java", Hash, compare, "MessageDigest.getInstance"));
        let rb = "require 'digest/md5'\nclass LegacyAuthenticator\n  def authenticate(login, given)\n    user = @store.find(login)\n    return nil unless user\n    return user if Digest::MD5.hexdigest(given).eql?(user.digest)\n    nil\n  end\nend\n";
        assert!(purpose("ruby", Hash, rb, "Digest::MD5"));
        let js = "const crypto = require('crypto');\nfunction checkCallback(body, partnerKey, provided) {\n  const expected = crypto.createHash('md5').update(body + partnerKey).digest();\n  if (!expected.equals(Buffer.from(provided, 'hex'))) {\n    throw new Error('rejected');\n  }\n}\nrouter.post('/cb', (req, res) => { checkCallback(req.rawBody, k, req.get('X-Checksum')); res.sendStatus(204); });\n";
        assert!(purpose("javascript", Hash, js, "crypto.createHash"));
        let js_rev = js.replace(
            "!expected.equals(Buffer.from(provided, 'hex'))",
            "!Buffer.from(provided, 'hex').equals(expected)",
        );
        assert!(purpose("javascript", Hash, &js_rev, "crypto.createHash"));
        // Membership on either side, an ordering, a set of known digests.
        let py = "import hashlib\ndef check(body, provided):\n    if provided in hashlib.md5(body).hexdigest():\n        return\n    raise ValueError('x')\n";
        assert!(purpose("python", Hash, py, "hashlib.md5"));
        let ordered = "import x from 'x';\nfunction check(body, provided) {\n  if (md5(body) < provided) { throw new Error('x'); }\n}\n";
        assert!(purpose("javascript", Hash, ordered, "md5("));
        let known = "import x from 'x';\nfunction gate(a, provided) {\n  const known = new Set();\n  known.add(md5(a));\n  if (known.has(provided)) { open(); }\n}\n";
        assert!(purpose("javascript", Hash, known, "md5("));
        // A shuffle that decides a draw or builds a password.
        let raffle = "const express = require('express');\nfunction drawShuffle(entries) {\n  return [...entries].sort(() => Math.random() - 0.5)[0];\n}\nrouter.post('/draw', async (req, res) => {\n  const a = drawShuffle(await loadEntries(req.params.id));\n  await awardPrize(req.params.id, a);\n  res.json({ winner: a.userId });\n});\n";
        assert!(purpose("javascript", Random, raffle, "Math.random()"));
        let shuffled_pw = "const crypto = require('crypto');\nfunction pick(set) { return set[crypto.randomInt(set.length)]; }\nfunction generate(len) {\n  const chars = [pick(LOWER), pick(UPPER)];\n  while (chars.length < len) chars.push(pick(LOWER));\n  return chars.sort(() => Math.random() - 0.5).join('');\n}\nmodule.exports = { generate };\n";
        assert!(purpose("javascript", Random, shuffled_pw, "Math.random()"));
    }
}
