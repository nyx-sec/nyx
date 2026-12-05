//! Evidence that keeps a parameter-based `cfg-unguarded-sink` finding in the
//! security category.
//!
//! When taint finds nothing and the sink's function holds no Source node, the
//! structural rule still reports a high-risk sink because the function has
//! parameters in scope.  Such a finding rests on the parameters alone and is
//! reported as Quality, unless one of these holds:
//!
//! - caller input ([`input_reachable_bodies`]): the function is a recognised
//!   request handler, or a function of the same file that reads attacker input
//!   (or is a handler) calls it, directly or through one more same-file
//!   function.  Taint does not follow every such call (a helper call nested in
//!   another call's argument, `res.json(find(req.query.q))`), so the structural
//!   finding is the backup for that flow and keeps its category.
//! - splice: an argument of the sink call (or of a call in its receiver chain)
//!   is a string the function builds by placing a non-literal value into
//!   literal text (`"rm " + p`, `` `find "${d}"` ``, `"#{f} = #{v}"`,
//!   `fmt.Sprintf("ls %s", d)`, `sb.append("..").append(p)`,
//!   `[..].join(' ')`), directly or through a local, a named constant
//!   (`TEMPLATE.format(v)`, `String.format(SQL, v)`) or the return value of a
//!   function of the same file.  The function itself creates the command or
//!   query text, which is the shape of an injection.  For a shell sink a
//!   blank separator is command text too (`` `${tool} ${arg}` ``).  A value
//!   passed whole (`exec(cmd)`, a plain argv element, a query-builder
//!   argument) leaves the decision to the caller.
//! - external read: a deserialiser or code-eval sink reads a value the
//!   function obtained from a file or network call, not one its caller passed.

use super::AnalysisContext;
use crate::cfg::{BodyCfg, BodyId, BodyKind};
use crate::labels::{Cap, DataLabel};
use crate::symbol::Lang;
use petgraph::graph::NodeIndex;
use smallvec::SmallVec;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// How many identifier or helper hops the splice check follows from a
/// payload argument to the expressions that produced it.
const MAX_NAME_HOPS: u8 = 3;

/// Upper bound on tree nodes visited while looking for the assignments of one
/// name.  Past it the search gives up and reports a splice, which keeps the
/// finding in the security category.
const SCOPE_VISIT_BUDGET: usize = 20_000;

/// Upper bound on tree nodes visited by all lookups for one finding.  Past it
/// every open question is answered "splice".
const FINDING_VISIT_BUDGET: usize = 200_000;

/// How many same-file call steps a body may be away from a body that reads
/// attacker input and still count as receiving it.
const MAX_CALLER_DEPTH: u8 = 2;

/// How many caller steps, across files, the search for attacker input above
/// a sink function follows (see [`caller_chain_has_input`]).  A chain still
/// open past it keeps the finding in the security category.
const MAX_ACCOUNT_DEPTH: usize = 4;

/// Upper bound on distinct function names that search visits.  Past it the
/// finding keeps its security category.
const MAX_ACCOUNT_NAMES: usize = 64;

/// Upper bound on tree nodes visited while collecting the calls of a file's
/// input-reading bodies.  Past it every body of the file counts as receiving
/// input, which keeps every finding in the security category.
const CALLER_VISIT_BUDGET: usize = 500_000;

/// Sink capabilities whose structural backup the reclassification concerns.
fn high_risk_caps() -> Cap {
    Cap::SHELL_ESCAPE | Cap::CODE_EXEC | Cap::SQL_QUERY | Cap::DESERIALIZE
}

/// Shared state of one splice question.
struct Cx<'s, 't> {
    src: &'s [u8],
    root: Node<'t>,
    lang: Lang,
    /// The sink runs its payload through a shell: blank literal text between
    /// values separates words of the command line.
    shell: bool,
    budget: Cell<usize>,
    /// Lookups shared by every finding of the file.
    facts: &'s FileFacts,
    /// Whether this finding was charged for building `facts.functions`.
    functions_charged: Cell<Option<bool>>,
}

/// Function definitions by name, the tree nodes visited to collect them, and
/// whether the walk finished within its budget.
type FunctionsByName = (HashMap<String, SmallVec<[NodeAt; 2]>>, usize, bool);

/// Per-file lookups the splice questions of all findings in a file share,
/// built on first use.  Each finding is still charged the visits the lookup
/// cost, so a finding's answers match those of a fresh walk; only the walk
/// itself is not repeated.  Held in `AnalysisContext::param_facts`.  Nodes
/// are kept as `NodeAt` so the cache does not borrow the tree.
#[derive(Default)]
pub struct FileFacts {
    /// Function definitions of the file by name, the tree nodes visited to
    /// collect them, and whether the walk finished within its budget.
    functions: OnceCell<FunctionsByName>,
    /// Assignments of a name at file scope (see [`collect_assignments`]),
    /// by name.
    root_assignments: RefCell<HashMap<String, RootAssignments>>,
}

/// A tree node by byte range and kind.
#[derive(Clone, Copy)]
struct NodeAt {
    start: usize,
    end: usize,
    kind: u16,
}

impl NodeAt {
    fn of(n: Node<'_>) -> Self {
        NodeAt {
            start: n.start_byte(),
            end: n.end_byte(),
            kind: n.kind_id(),
        }
    }

    /// The node again, found from the file root.
    fn find<'t>(self, root: Node<'t>) -> Option<Node<'t>> {
        let mut n = root.descendant_for_byte_range(self.start, self.end)?;
        loop {
            if n.start_byte() == self.start && n.end_byte() == self.end && n.kind_id() == self.kind
            {
                return Some(n);
            }
            if n.start_byte() < self.start || n.end_byte() > self.end {
                return None;
            }
            n = n.parent()?;
        }
    }
}

/// One cached file-scope [`collect_assignments`] walk.
struct RootAssignments {
    /// Tree nodes the walk visited.
    visited: usize,
    /// It finished within [`SCOPE_VISIT_BUDGET`].
    complete: bool,
    found: SmallVec<[(NodeAt, bool); 4]>,
}

impl<'s, 't> Cx<'s, 't> {
    fn new(src: &'s [u8], root: Node<'t>, lang: Lang, shell: bool, facts: &'s FileFacts) -> Self {
        Cx {
            src,
            root,
            lang,
            shell,
            budget: Cell::new(FINDING_VISIT_BUDGET),
            facts,
            functions_charged: Cell::new(None),
        }
    }

    /// Charge `n` visited nodes at once.  `false`, with the budget spent,
    /// when fewer than `n` are left.
    fn spend_many(&self, n: usize) -> bool {
        let left = self.budget.get();
        self.budget.set(left.saturating_sub(n));
        left >= n
    }

    fn text(&self, n: Node<'_>) -> &'s str {
        node_text(n, self.src)
    }

    /// Charge one visited node.  `false` once the finding's budget is spent.
    fn spend(&self) -> bool {
        let left = self.budget.get();
        if left == 0 {
            return false;
        }
        self.budget.set(left - 1);
        true
    }

    fn c_like(&self) -> bool {
        matches!(self.lang, Lang::C | Lang::Cpp)
    }
}

/// Whether an argument of `sink` is a string spliced from literal text and a
/// non-literal value.  Without a syntax tree the answer is `true`, so the
/// finding keeps its category.
pub(super) fn payload_splices_value(
    ctx: &AnalysisContext,
    sink: NodeIndex,
    sink_caps: Cap,
) -> bool {
    let Some(tree) = ctx.tree else {
        return true;
    };
    let info = &ctx.cfg[sink];
    let src = ctx.source_bytes;
    let root = tree.root_node();
    let (s, e) = info.classification_span();
    if s >= e || e > src.len() {
        return true;
    }
    let Some(stmt) = root.descendant_for_byte_range(s, e) else {
        return true;
    };
    let Some(facts) = ctx.param_facts else {
        return true;
    };
    let cx = Cx::new(
        src,
        root,
        ctx.lang,
        sink_caps.contains(Cap::SHELL_ESCAPE),
        facts,
    );
    let leaf = callee_leaf(info.call.callee.as_deref().unwrap_or(""));
    let calls = find_calls(stmt, leaf, src);
    if calls.iter().any(|&c| call_chain_splices(c, &cx)) {
        return true;
    }
    // When no call matches the callee, or the matches do not mention every
    // name the sink reads (an aliased callee, `const lit = Sequelize.literal;
    // lit(q)`), the sink call is not pinned down: any splice in the whole
    // statement counts.
    let pinned = !calls.is_empty()
        && info.call.arg_uses.iter().any(|a| !a.is_empty())
        && info.call.arg_uses.iter().flatten().all(|u| {
            calls.iter().any(|&c| {
                call_arguments(c).is_some_and(|a| node_text(a, src).contains(u.as_str()))
                    || chain_text_mentions(c, src, u)
            })
        });
    if pinned {
        return false;
    }
    let (ss, se) = info.ast.span;
    let whole = if ss < se && se <= src.len() {
        root.descendant_for_byte_range(ss, se).unwrap_or(stmt)
    } else {
        stmt
    };
    subtree_has_splice(whole, &cx)
}

/// Whether some argument of `call`, or of a call in its receiver chain, is a
/// spliced string.
///
/// Every argument is read, not only the label's payload positions: a gate
/// written for `db.Exec(sql, ..)` also matches a project wrapper
/// `db.Exec(ctx, sql, ..)`, and reading too many arguments only keeps a
/// finding in the security category.  The receiver chain is read because a
/// chained sink is named after its last link
/// (`em.createQuery("..." + n).executeUpdate()` is `em.executeUpdate`).
fn call_chain_splices<'t>(call: Node<'t>, cx: &Cx<'_, 't>) -> bool {
    let mut link = Some(call);
    for _ in 0..16 {
        let Some(c) = link else {
            break;
        };
        if let Some(args) = call_arguments(c) {
            let mut cursor = args.walk();
            let kids: SmallVec<[Node; 8]> = args.named_children(&mut cursor).collect();
            let found = kids.iter().any(|&child| {
                let value = match child.kind() {
                    "keyword_argument" | "named_argument" | "pair" => {
                        child.child_by_field_name("value")
                    }
                    "comment" | "block_argument" => None,
                    _ => Some(child),
                };
                value.is_some_and(|v| expr_splices(v, call, cx, MAX_NAME_HOPS))
            });
            if found {
                return true;
            }
        }
        link = method_receiver(c)
            .map(peel)
            .filter(|r| call_arguments(*r).is_some());
    }
    false
}

/// Whether the arguments of a call in the receiver chain of `call` mention
/// `name`.
fn chain_text_mentions(call: Node<'_>, src: &[u8], name: &str) -> bool {
    let mut link = method_receiver(call).map(peel);
    for _ in 0..16 {
        let Some(c) = link else {
            return false;
        };
        if call_arguments(c).is_some_and(|a| node_text(a, src).contains(name))
            || node_text(c, src) == name
        {
            return true;
        }
        link = method_receiver(c).map(peel);
    }
    false
}

/// Whether a deserialiser or code-eval sink reads a value produced by a file or
/// network call in the same function: the call is labelled as a `FILE_IO` or
/// `SSRF` sink and its result reaches the payload through locals.
pub(super) fn payload_reads_external_data(
    ctx: &AnalysisContext,
    sink: NodeIndex,
    sink_caps: Cap,
) -> bool {
    if !sink_caps.intersects(Cap::DESERIALIZE | Cap::CODE_EXEC) {
        return false;
    }
    let reads = Cap::FILE_IO | Cap::SSRF;
    let is_read = |labels: &[DataLabel]| {
        labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(reads)))
    };
    let info = &ctx.cfg[sink];
    let extra = ctx.analysis_rules.map(|r| r.extra_labels.as_slice());
    for callee in info.arg_callees.iter().flatten() {
        if is_read(&crate::labels::classify_all(
            ctx.lang.as_str(),
            callee,
            extra,
        )) {
            return true;
        }
    }
    let sink_func = info.ast.enclosing_func.as_deref();
    let mut frontier: SmallVec<[&str; 8]> = info.taint.uses.iter().map(String::as_str).collect();
    let mut seen: SmallVec<[&str; 16]> = SmallVec::new();
    for _ in 0..=MAX_NAME_HOPS {
        let mut next: SmallVec<[&str; 8]> = SmallVec::new();
        for name in frontier.drain(..) {
            if seen.contains(&name) {
                continue;
            }
            seen.push(name);
            for idx in ctx.cfg.node_indices() {
                let def = &ctx.cfg[idx];
                if idx == sink
                    || def.ast.enclosing_func.as_deref() != sink_func
                    || !(def.taint.defines.as_deref() == Some(name)
                        || def.taint.extra_defines.iter().any(|d| d == name))
                {
                    continue;
                }
                if is_read(&def.taint.labels) {
                    return true;
                }
                next.extend(def.taint.uses.iter().map(String::as_str));
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    false
}

/// Whether a caller passes attacker input into the body's parameters: the
/// body receives it within its file (`AnalysisContext::body_takes_input`),
/// or a function of another file that reads attacker input calls the body's
/// function (or a function it is nested in) by name with a value
/// ([`crate::summary::GlobalSummaries::has_input_caller`]).  JavaScript and
/// TypeScript callers count for each other.
pub(super) fn caller_passes_input(ctx: &AnalysisContext) -> bool {
    if ctx.body_takes_input {
        return true;
    }
    let Some(g) = ctx.global_summaries else {
        return false;
    };
    let langs = caller_langs(&ctx.lang);
    ctx.enclosing_names
        .iter()
        .any(|n| langs.iter().any(|&l| g.has_input_caller(l, n)))
}

/// Last name segments of the body's function and of the functions it is
/// nested in, innermost first (`AnalysisContext::enclosing_names`).
pub(crate) fn enclosing_names(bodies: &[BodyCfg], body: &BodyCfg) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = Some(body.meta.id);
    while let Some(id) = cur {
        let Some(b) = bodies.get(id.0 as usize) else {
            break;
        };
        if b.meta.kind == BodyKind::TopLevel {
            break;
        }
        if b.meta.kind == BodyKind::NamedFunction
            && let Some(name) = b.meta.name.as_deref()
        {
            let leaf = callee_leaf(name);
            if !leaf.is_empty() && !out.iter().any(|n| n == leaf) {
                out.push(leaf.to_string());
            }
        }
        cur = b.meta.parent_body_id;
    }
    out
}

/// The languages whose functions can call a function of `lang`.
fn caller_langs(lang: &Lang) -> &[Lang] {
    match lang {
        Lang::JavaScript | Lang::TypeScript => &[Lang::JavaScript, Lang::TypeScript],
        Lang::C | Lang::Cpp => &[Lang::C, Lang::Cpp],
        _ => std::slice::from_ref(lang),
    }
}

/// Whether there is evidence that a caller of the body's function, across
/// files, passes it attacker input.
///
/// Callers are found by last name segment ([`GlobalSummaries::leaf_callers`])
/// and followed up to [`MAX_ACCOUNT_DEPTH`] steps.  Evidence is a caller on
/// the way that reads attacker input or is an entry point, a closure (it may
/// be a handler passed to a framework), or a function that top-level code or
/// an input-reading body calls with a value
/// ([`GlobalSummaries::has_input_caller`]).  Reaching the bound, or more than
/// [`MAX_ACCOUNT_NAMES`] names, also counts: the chain was not followed to its
/// end.  A function with no caller in the scan has no evidence.  Same-named
/// functions share their callers, which only ever adds evidence.  Without
/// summaries or the body's name the answer is `true`.
///
/// [`GlobalSummaries::leaf_callers`]: crate::summary::GlobalSummaries::leaf_callers
/// [`GlobalSummaries::has_input_caller`]: crate::summary::GlobalSummaries::has_input_caller
pub(super) fn caller_chain_has_input(ctx: &AnalysisContext) -> bool {
    let Some(g) = ctx.global_summaries else {
        return true;
    };
    let Some(own) = ctx.enclosing_names.first() else {
        return true;
    };
    let langs = caller_langs(&ctx.lang);
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(own.clone());
    let mut frontier: Vec<String> = vec![own.clone()];
    for _ in 0..=MAX_ACCOUNT_DEPTH {
        let mut next: Vec<String> = Vec::new();
        for leaf in &frontier {
            for &l in langs {
                if g.has_input_caller(l, leaf) {
                    return true;
                }
                let Some(callers) = g.leaf_callers(l, leaf) else {
                    continue;
                };
                for (caller, flags) in callers {
                    if flags.reads_input || flags.closure {
                        return true;
                    }
                    if seen.insert(caller.clone()) {
                        if seen.len() > MAX_ACCOUNT_NAMES {
                            return true;
                        }
                        next.push(caller.clone());
                    }
                }
            }
        }
        if next.is_empty() {
            return false;
        }
        frontier = next;
    }
    true
}

/// For pass 1: attach to the file's function summaries what pass 2 needs to
/// account for the callers of a parameter-only sink: whether the function
/// reads attacker input (`FuncSummary::reads_input`) and the calls it makes
/// with a value when it does (`FuncSummary::input_call_leaves`, see
/// [`input_call_leaves`]).  Those of input-reading top-level code, which
/// has no summary of its own, are added to the first summary's
/// `input_call_leaves`.
pub(crate) fn annotate_summaries(
    bodies: &[BodyCfg],
    entry_kinds: &HashMap<(usize, usize), crate::entry_points::EntryKind>,
    tree: &tree_sitter::Tree,
    src: &[u8],
    out: &mut [crate::summary::FuncSummary],
) {
    if out.is_empty() {
        return;
    }
    let mut leaves: HashMap<BodyId, Vec<String>> =
        input_call_leaves(bodies, entry_kinds, tree, src)
            .into_iter()
            .collect();
    let mut top_level: Vec<String> = Vec::new();
    // (name, container, disambiguator) -> (reads input, input call leaves)
    type Identity<'k> = (&'k str, &'k str, Option<u32>);
    let mut by_identity: HashMap<Identity<'_>, (bool, Vec<String>)> = HashMap::new();
    for b in bodies {
        let l = leaves.remove(&b.meta.id).unwrap_or_default();
        match &b.meta.func_key {
            Some(key) => {
                let e = by_identity
                    .entry((key.name.as_str(), key.container.as_str(), key.disambig))
                    .or_default();
                e.0 |= body_reads_input(b, entry_kinds);
                e.1.extend(l);
            }
            None => top_level.extend(l),
        }
    }
    for s in out.iter_mut() {
        if let Some((reads, mut l)) =
            by_identity.remove(&(s.name.as_str(), s.container.as_str(), s.disambig))
        {
            l.sort_unstable();
            l.dedup();
            s.reads_input = reads;
            s.input_call_leaves = l;
        }
    }
    if !top_level.is_empty() {
        let first = &mut out[0].input_call_leaves;
        first.extend(top_level);
        first.sort_unstable();
        first.dedup();
    }
}

/// The bodies of a file that receive attacker input, directly or from a
/// caller in the same file.
///
/// A body reads attacker input when one of its nodes carries a Source label
/// of an attacker-controlled kind (see [`source_is_attacker_input`]), when it is a recognised request handler (an entry kind such as a Spring
/// mapping, a Flask or FastAPI route, an Express handler, a Next.js server
/// action; the same entry kinds the taint engine seeds formals for).  A
/// function called from such a body, or from a function it calls (up to
/// [`MAX_CALLER_DEPTH`] steps), receives that input too, and so do the
/// closures nested in any of them.  Calls are matched by the callee's last
/// name segment against the names of the file's functions; the match only
/// ever keeps a finding in the security category.
///
/// Returns an empty set when the file holds no high-risk sink, so files the
/// reclassification cannot touch pay nothing.
pub(crate) fn input_reachable_bodies(
    bodies: &[BodyCfg],
    entry_kinds: &HashMap<(usize, usize), crate::entry_points::EntryKind>,
    tree: &tree_sitter::Tree,
    src: &[u8],
) -> HashSet<BodyId> {
    let mut out: HashSet<BodyId> = HashSet::new();
    let high_risk = high_risk_caps();
    let has_high_risk_sink = bodies.iter().any(|b| {
        b.graph.node_weights().any(|n| {
            n.taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(high_risk)))
        })
    });
    if !has_high_risk_sink {
        return out;
    }

    let mut by_name: HashMap<&str, SmallVec<[usize; 2]>> = HashMap::new();
    let mut children: HashMap<BodyId, SmallVec<[usize; 4]>> = HashMap::new();
    for (i, b) in bodies.iter().enumerate() {
        if b.meta.kind == BodyKind::NamedFunction
            && let Some(name) = b.meta.name.as_deref()
        {
            let leaf = callee_leaf(name);
            if !leaf.is_empty() {
                by_name.entry(leaf).or_default().push(i);
            }
        }
        if let Some(p) = b.meta.parent_body_id {
            children.entry(p).or_default().push(i);
        }
    }
    let spans = nested_body_spans(bodies);

    // Breadth first from the input-reading bodies.  `depth[i]` is the fewest
    // call steps from such a body.
    let mut depth: Vec<Option<u8>> = vec![None; bodies.len()];
    let mut queue: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
    for (i, b) in bodies.iter().enumerate() {
        if body_reads_input(b, entry_kinds) {
            depth[i] = Some(0);
            queue.push_back(i);
        }
    }
    let mut budget = CALLER_VISIT_BUDGET;
    while let Some(i) = queue.pop_front() {
        let d = depth[i].unwrap_or(0);
        let b = &bodies[i];
        // Closures nested in a body that receives input see that input.
        // The top-level body is not a function: what it reads does not
        // reach the functions declared in it unless it calls them.
        if b.meta.kind != BodyKind::TopLevel {
            for &c in children.get(&b.meta.id).into_iter().flatten() {
                if depth[c].is_none_or(|old| old > d) {
                    depth[c] = Some(d);
                    queue.push_back(c);
                }
            }
        }
        if d >= MAX_CALLER_DEPTH {
            continue;
        }
        let complete = for_each_value_call(b, &spans, tree, src, &mut budget, |leaf| {
            for &callee in by_name.get(leaf).into_iter().flatten() {
                if depth[callee].is_none_or(|old| old > d + 1) {
                    depth[callee] = Some(d + 1);
                    queue.push_back(callee);
                }
            }
        });
        if !complete {
            return bodies.iter().map(|b| b.meta.id).collect();
        }
    }
    for (i, d) in depth.iter().enumerate() {
        if d.is_some() {
            out.insert(bodies[i].meta.id);
        }
    }
    out
}

/// For pass 1: the last name segments of the calls that each input-reading
/// body of the file (the bodies [`input_reachable_bodies`] starts from, and
/// top-level code that reads input) makes with a non-literal argument, keyed
/// by body.  They are stored on the function summaries so pass 2 can tell
/// that a function in another file is called with attacker input
/// ([`crate::summary::GlobalSummaries::has_input_caller`]).  Leaves are
/// sorted and unique.  A body whose walk runs out of budget records nothing.
pub(crate) fn input_call_leaves(
    bodies: &[BodyCfg],
    entry_kinds: &HashMap<(usize, usize), crate::entry_points::EntryKind>,
    tree: &tree_sitter::Tree,
    src: &[u8],
) -> Vec<(BodyId, Vec<String>)> {
    let mut out: Vec<(BodyId, Vec<String>)> = Vec::new();
    let mut spans: Option<HashSet<(usize, usize)>> = None;
    let mut budget = CALLER_VISIT_BUDGET;
    for b in bodies {
        if !body_reads_input(b, entry_kinds) {
            continue;
        }
        let spans = spans.get_or_insert_with(|| nested_body_spans(bodies));
        let mut leaves: Vec<String> = Vec::new();
        let complete = for_each_value_call(b, spans, tree, src, &mut budget, |leaf| {
            if !leaf.is_empty() && leaf.len() <= 128 {
                leaves.push(leaf.to_string());
            }
        });
        if !complete {
            break;
        }
        leaves.sort_unstable();
        leaves.dedup();
        if !leaves.is_empty() {
            out.push((b.meta.id, leaves));
        }
    }
    out
}

/// Whether a body reads attacker input: one of its nodes carries a Source
/// label of an attacker-controlled kind (see [`source_is_attacker_input`]),
/// or it is a recognised request handler (an entry kind).  A proven
/// operator-config read ([`DataLabel::is_attacker_source`]) is not input,
/// whatever its variable is called.
fn body_reads_input(
    b: &BodyCfg,
    entry_kinds: &HashMap<(usize, usize), crate::entry_points::EntryKind>,
) -> bool {
    entry_kinds.contains_key(&b.meta.span)
        || b.graph.node_weights().any(|n| {
            n.taint.labels.iter().any(|l| match l {
                DataLabel::Source(caps) => {
                    let callee = n.call.callee.as_deref().unwrap_or("");
                    l.is_attacker_source() && source_is_attacker_input(*caps, callee)
                }
                _ => false,
            })
        })
}

/// Spans of the file's function bodies (not the top level).
fn nested_body_spans(bodies: &[BodyCfg]) -> HashSet<(usize, usize)> {
    bodies
        .iter()
        .filter(|b| b.meta.kind != BodyKind::TopLevel)
        .map(|b| b.meta.span)
        .collect()
}

/// Call `f` with the callee's last name segment for every call in body `b`
/// (not in the functions nested in it) that passes a non-literal argument.
/// Returns `false` when `budget` runs out.
fn for_each_value_call(
    b: &BodyCfg,
    spans: &HashSet<(usize, usize)>,
    tree: &tree_sitter::Tree,
    src: &[u8],
    budget: &mut usize,
    mut f: impl FnMut(&str),
) -> bool {
    let root = tree.root_node();
    let (s, e) = b.meta.span;
    let region = if b.meta.kind == BodyKind::TopLevel || s >= e || e > src.len() {
        Some(root)
    } else {
        root.descendant_for_byte_range(s, e)
    };
    let Some(region) = region else {
        return true;
    };
    let mut stack: SmallVec<[Node; 32]> = SmallVec::new();
    stack.push(region);
    while let Some(n) = stack.pop() {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        // Calls inside a nested function belong to that function.
        if n.id() != region.id() && spans.contains(&(n.start_byte(), n.end_byte())) {
            continue;
        }
        if let Some(args) = call_arguments(n)
            && let Some(t) = call_target(n)
            && args_carry_value(args)
        {
            f(callee_leaf(node_text(t, src)));
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            stack.push(c);
        }
    }
    true
}

/// Whether a call's arguments pass anything but literals: a call whose
/// arguments are all constants (`system(["git", "fetch"])`) hands its callee
/// no input.  Keyword names are not values.
fn args_carry_value(args: Node<'_>) -> bool {
    let mut stack: SmallVec<[Node; 16]> = SmallVec::new();
    stack.push(args);
    let mut visited = 0usize;
    while let Some(n) = stack.pop() {
        visited += 1;
        if visited > 2048 {
            return true;
        }
        match n.kind() {
            "keyword_argument" | "named_argument" | "pair" => {
                stack.extend(n.child_by_field_name("value"));
                continue;
            }
            "comment" => continue,
            _ => {}
        }
        if n.named_child_count() == 0 && !is_plain_literal(n) && !is_text_part(n.kind()) {
            return true;
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            stack.push(c);
        }
    }
    false
}

/// Whether a Source label stands for input an attacker supplies: a request
/// value, cookie or header, command-line or stdin input, or a source of
/// unknown kind.  Environment and configuration values, file contents,
/// database rows and caught exceptions are not attacker input on their own,
/// so a body that reads only those does not make its callees receive it.
fn source_is_attacker_input(caps: Cap, callee: &str) -> bool {
    use crate::labels::SourceKind;
    matches!(
        crate::labels::infer_source_kind(caps, callee),
        SourceKind::UserInput | SourceKind::Cookie | SourceKind::Header | SourceKind::Unknown
    )
}

/// Last name segment of a callee path (`this->dbi->query` -> `query`).
pub(crate) fn callee_leaf(callee: &str) -> &str {
    let trimmed = callee.trim_end_matches([')', '(', '!']);
    trimmed
        .rsplit(['.', ':', '>', '\\', ' '])
        .find(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .trim_start_matches('$')
}

/// The call nodes inside `stmt` whose callee ends with `leaf`, `stmt` itself
/// first, then its descendants in breadth-first order.
fn find_calls<'t>(stmt: Node<'t>, leaf: &str, src: &[u8]) -> SmallVec<[Node<'t>; 2]> {
    let mut out: SmallVec<[Node<'t>; 2]> = SmallVec::new();
    if leaf.is_empty() {
        return out;
    }
    let mut queue: std::collections::VecDeque<Node<'t>> = std::collections::VecDeque::new();
    queue.push_back(stmt);
    let mut visited = 0usize;
    while let Some(n) = queue.pop_front() {
        visited += 1;
        if visited > 512 {
            break;
        }
        if call_arguments(n).is_some()
            && let Some(f) = call_target(n)
            && node_text(f, src).trim_end().ends_with(leaf)
        {
            out.push(n);
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            queue.push_back(c);
        }
    }
    out
}

/// The argument list of a call-like node.
fn call_arguments(n: Node<'_>) -> Option<Node<'_>> {
    match n.kind() {
        "macro_invocation" => {
            let mut cursor = n.walk();
            n.named_children(&mut cursor)
                .find(|c| c.kind() == "token_tree")
        }
        _ => n.child_by_field_name("arguments"),
    }
}

/// The callee expression of a call-like node.
fn call_target(n: Node<'_>) -> Option<Node<'_>> {
    ["function", "method", "name", "constructor", "type", "macro"]
        .iter()
        .find_map(|f| n.child_by_field_name(f))
}

/// The arguments of a call, without comments.
fn positional_args(n: Node<'_>) -> SmallVec<[Node<'_>; 8]> {
    let Some(args) = call_arguments(n) else {
        return SmallVec::new();
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .collect()
}

fn node_text<'s>(n: Node<'_>, src: &'s [u8]) -> &'s str {
    std::str::from_utf8(&src[n.byte_range()]).unwrap_or("")
}

/// Strip wrappers that do not change the value (`(x)`, `await x`, `x as T`,
/// PHP's `argument` node).
fn peel(mut n: Node<'_>) -> Node<'_> {
    for _ in 0..8 {
        let inner = match n.kind() {
            "parenthesized_expression"
            | "parenthesized_statements"
            | "await_expression"
            | "argument"
            | "non_null_expression"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion"
            | "expression_statement" => n.named_child(0),
            "cast_expression" => n.child_by_field_name("value"),
            _ => None,
        };
        match inner {
            Some(i) => n = i,
            None => break,
        }
    }
    n
}

/// Whether the expression `n` (an argument of the sink call, or the right-hand
/// side of an assignment that feeds one) is a spliced string.
fn expr_splices<'t>(n: Node<'t>, anchor: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    let n = peel(n);
    if is_spliced_string(n, anchor, cx, hops) {
        return true;
    }
    match n.kind() {
        // `Popen(["bash", "-c", f"pip install {deps}"])`: an element of an
        // argv or argument list.
        "list"
        | "array"
        | "tuple"
        | "array_initializer"
        | "array_creation_expression"
        | "composite_literal"
        | "literal_value"
        | "array_expression"
        | "array_element_initializer" => {
            let mut cursor = n.walk();
            let kids: SmallVec<[Node; 8]> = n.named_children(&mut cursor).collect();
            kids.iter().any(|&k| expr_splices(k, anchor, cx, hops))
        }
        "ternary_expression" | "conditional_expression" | "conditional" => {
            let mut cursor = n.walk();
            let kids: SmallVec<[Node; 4]> = n.named_children(&mut cursor).collect();
            kids.iter()
                .skip(1)
                .any(|&k| expr_splices(k, anchor, cx, hops))
        }
        "binary_expression" | "binary_operator" | "binary" | "boolean_operator" => {
            let op = n
                .child_by_field_name("operator")
                .map(|o| cx.text(o))
                .unwrap_or("");
            if matches!(op, "||" | "??" | "or" | "?:") {
                [
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ]
                .into_iter()
                .flatten()
                .any(|k| expr_splices(k, anchor, cx, hops))
            } else {
                false
            }
        }
        _ if hops > 0 && !ref_names(n, cx).is_empty() => ref_names(n, cx)
            .iter()
            .any(|name| name_assignments_splice(name, anchor, cx, hops - 1)),
        _ => {
            // A string method that takes no argument keeps the text it is
            // called on: `<<~SQL.squish`, `` `..${x}`.trim() ``,
            // `sb.toString()`.
            if let Some(r) = zero_arg_method_receiver(n) {
                return expr_splices(r, anchor, cx, hops);
            }
            hops > 0 && helper_return_splices(n, cx, hops - 1)
        }
    }
}

/// The names under which the value of `n` may have been assigned: the
/// identifier itself, or the full text of a member read (`self.cmd`,
/// `this.sql`) and, for a field of the current object or a type
/// (`this.SQL`, `Queries.BY_ID`), the field name.
fn ref_names<'s>(n: Node<'_>, cx: &Cx<'s, '_>) -> SmallVec<[&'s str; 2]> {
    let mut out: SmallVec<[&'s str; 2]> = SmallVec::new();
    match n.kind() {
        "identifier" | "variable_name" | "constant" => out.push(cx.text(n)),
        "field_access"
        | "member_expression"
        | "attribute"
        | "selector_expression"
        | "member_access_expression"
        | "class_constant_access_expression"
        | "scoped_identifier"
        | "scope_resolution" => {
            let text = cx.text(n);
            if text.len() > 128 || text.contains(['(', '[', '\n']) {
                return out;
            }
            out.push(text);
            // Java fields and constants are declared by their bare name.
            if n.kind() == "field_access"
                && let (Some(obj), Some(field)) = (
                    n.child_by_field_name("object"),
                    n.child_by_field_name("field"),
                )
            {
                let o = cx.text(obj);
                if o == "this" || o.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    out.push(cx.text(field));
                }
            }
        }
        _ => {}
    }
    out
}

/// The receiver of a method call that passes no argument.
fn zero_arg_method_receiver(n: Node<'_>) -> Option<Node<'_>> {
    if !matches!(
        n.kind(),
        "call" | "call_expression" | "method_invocation" | "member_call_expression"
    ) {
        return None;
    }
    if call_arguments(n).is_some_and(|a| {
        let mut cursor = a.walk();
        a.named_children(&mut cursor).any(|c| c.kind() != "comment")
    }) {
        return None;
    }
    method_receiver(n)
}

/// The object a method is called on (`obj` in `obj.m(..)`, `$obj->m(..)`).
fn method_receiver(n: Node<'_>) -> Option<Node<'_>> {
    if let Some(r) = n
        .child_by_field_name("receiver")
        .or_else(|| n.child_by_field_name("object"))
    {
        return Some(r);
    }
    let target = n.child_by_field_name("function")?;
    target
        .child_by_field_name("object")
        .or_else(|| target.child_by_field_name("operand"))
}

/// What the assignments of a name visible from some point say.
enum Binding<'t> {
    /// The right-hand sides (with the compound flag) found in `scope`, the
    /// innermost enclosing scope that assigns the name.
    Values(Vec<(Node<'t>, bool)>, Node<'t>),
    /// A parameter of an enclosing function, not assigned there.
    Param,
    /// No assignment in any enclosing scope.
    Unbound,
    /// The visit budget ran out.
    Unknown,
}

/// The assignments of `name` visible from `anchor`.  The innermost enclosing
/// function that assigns the name decides; a name assigned in no enclosing
/// function is looked up at file scope.
fn resolve_name<'t>(name: &str, anchor: Node<'t>, cx: &Cx<'_, 't>) -> Binding<'t> {
    let mut budget = SCOPE_VISIT_BUDGET;
    let mut scope = Some(anchor);
    while let Some(s) = scope {
        if is_function_like(s.kind()) || s.parent().is_none() {
            let mut rhs: SmallVec<[(Node, bool); 4]> = SmallVec::new();
            let complete = if s.parent().is_none() {
                root_assignments(s, name, cx, &mut rhs, &mut budget)
            } else {
                collect_assignments(s, name, cx, &mut rhs, &mut budget)
            };
            if !complete {
                return Binding::Unknown;
            }
            if rhs.is_empty() && declares_param(s, name, cx.src) {
                return Binding::Param;
            }
            if !rhs.is_empty() {
                return Binding::Values(rhs.into_vec(), s);
            }
        }
        scope = s.parent();
    }
    Binding::Unbound
}

/// Whether the assignments of `name` visible from `anchor` produce a spliced
/// string.
fn name_assignments_splice<'t>(name: &str, anchor: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    let (rhs, s) = match resolve_name(name, anchor, cx) {
        Binding::Values(rhs, s) => (rhs, s),
        Binding::Unknown => return true,
        Binding::Param | Binding::Unbound => return false,
    };
    if rhs
        .iter()
        .any(|&(r, aug)| !aug && expr_splices(r, s, cx, hops))
    {
        return true;
    }
    // `s = "SELECT .."; s += cond` or `sb.append("WHERE ").append(c)`: an
    // appended value joins literal text held by the same name.  A builder's
    // own construction is not a value.
    if rhs.iter().any(|&(_, aug)| aug) {
        let text = rhs.iter().any(|&(r, _)| text_like(r, s, cx, hops));
        let value = rhs.iter().any(|&(r, aug)| {
            let r = peel(r);
            !is_constant(r, s, cx, hops) && (aug || !is_construction(r.kind()))
        });
        return text && value;
    }
    false
}

/// Collect the right-hand sides assigned to `name` inside `scope`, with a flag
/// for compound assignments (`+=`, `.=`).  Returns `false` when the visit
/// budget runs out.
fn collect_assignments<'t>(
    scope: Node<'t>,
    name: &str,
    cx: &Cx<'_, 't>,
    out: &mut SmallVec<[(Node<'t>, bool); 4]>,
    budget: &mut usize,
) -> bool {
    let mut stack: SmallVec<[Node<'t>; 32]> = SmallVec::new();
    stack.push(scope);
    while let Some(n) = stack.pop() {
        if *budget == 0 || !cx.spend() {
            return false;
        }
        *budget -= 1;
        if let Some(found) = assignment_of(n, name, cx.src) {
            out.push(found);
        }
        append_args_of(n, name, cx, out);
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            stack.push(c);
        }
    }
    true
}

/// [`collect_assignments`] over the file root, walked once per file and
/// name.  Charges `budget` and the finding's budget as the walk would.
fn root_assignments<'t>(
    root: Node<'t>,
    name: &str,
    cx: &Cx<'_, 't>,
    out: &mut SmallVec<[(Node<'t>, bool); 4]>,
    budget: &mut usize,
) -> bool {
    if !cx.facts.root_assignments.borrow().contains_key(name) {
        // A private finding budget so the walk sees the whole scope budget;
        // the caller's budgets are charged below.
        let probe = Cx::new(cx.src, root, cx.lang, cx.shell, cx.facts);
        let mut found: SmallVec<[(Node<'t>, bool); 4]> = SmallVec::new();
        let mut left = SCOPE_VISIT_BUDGET;
        let complete = collect_assignments(root, name, &probe, &mut found, &mut left);
        let walked = RootAssignments {
            visited: SCOPE_VISIT_BUDGET - left,
            complete,
            found: found.iter().map(|&(n, c)| (NodeAt::of(n), c)).collect(),
        };
        cx.facts
            .root_assignments
            .borrow_mut()
            .insert(name.to_string(), walked);
    }
    let cache = cx.facts.root_assignments.borrow();
    let Some(entry) = cache.get(name) else {
        return false;
    };
    // The walk this replays visits `visited` nodes, or stops early when
    // either budget runs out first.
    let room = (*budget).min(cx.budget.get());
    if !entry.complete || entry.visited > room {
        *budget -= room;
        cx.spend_many(room);
        return false;
    }
    *budget -= entry.visited;
    cx.spend_many(entry.visited);
    for &(at, compound) in &entry.found {
        let Some(n) = at.find(root) else {
            return false;
        };
        out.push((n, compound));
    }
    true
}

/// Values appended to `name` by `n`: the arguments of `name.append(..)` /
/// `name.concat(..)` (also inside a chain rooted at `name`), and the right
/// operand of Ruby's `name << value`.  They are recorded as compound
/// assignments.  In C, a buffer written through the C library's string
/// functions: `sprintf(name, ..)` / `snprintf(name, ..)` assign the formatted
/// text, `strcpy(name, v)` assigns `v`, `strcat(name, v)` appends it.
fn append_args_of<'t>(
    n: Node<'t>,
    name: &str,
    cx: &Cx<'_, 't>,
    out: &mut SmallVec<[(Node<'t>, bool); 4]>,
) {
    let src = cx.src;
    if n.kind() == "binary"
        && n.child_by_field_name("operator")
            .is_some_and(|o| node_text(o, src) == "<<")
        && n.child_by_field_name("left")
            .is_some_and(|l| same_name(node_text(l, src), name))
        && let Some(r) = n.child_by_field_name("right")
    {
        out.push((r, true));
        return;
    }
    if cx.c_like() && n.kind() == "call_expression" {
        let callee = n
            .child_by_field_name("function")
            .map(|f| node_text(f, src))
            .unwrap_or("");
        let args = positional_args(n);
        let target_is_name = args
            .first()
            .is_some_and(|a| same_name(node_text(*a, src).trim_start_matches('&'), name));
        if target_is_name {
            match callee {
                "sprintf" | "snprintf" | "vsprintf" | "vsnprintf" => out.push((n, false)),
                "strcpy" | "strncpy" => out.extend(args.get(1).map(|&v| (v, false))),
                "strcat" | "strncat" => out.extend(args.get(1).map(|&v| (v, true))),
                _ => {}
            }
        }
        return;
    }
    if !matches!(n.kind(), "method_invocation" | "call" | "call_expression") {
        return;
    }
    let method = n
        .child_by_field_name("name")
        .or_else(|| n.child_by_field_name("method"))
        .or_else(|| {
            n.child_by_field_name("function")
                .and_then(|f| f.child_by_field_name("property"))
        })
        .map(|m| node_text(m, src));
    if !matches!(method, Some("append" | "concat")) {
        return;
    }
    // Root receiver of the chain: `jpql` in `jpql.append(a).append(b)`.
    let mut recv = method_receiver(n);
    for _ in 0..32 {
        match recv {
            Some(r) if matches!(r.kind(), "method_invocation" | "call" | "call_expression") => {
                recv = method_receiver(r);
            }
            _ => break,
        }
    }
    if !recv.is_some_and(|r| same_name(node_text(r, src), name)) {
        return;
    }
    for a in positional_args(n) {
        out.push((a, true));
    }
}

/// Object construction (`new StringBuilder()`, `StringBuilder::new()` is a
/// call and stays a value).
fn is_construction(kind: &str) -> bool {
    matches!(
        kind,
        "object_creation_expression"
            | "new_expression"
            | "array"
            | "list"
            | "array_creation_expression"
    )
}

/// `(rhs, compound)` when `n` assigns `name`.
fn assignment_of<'t>(n: Node<'t>, name: &str, src: &[u8]) -> Option<(Node<'t>, bool)> {
    let (target, value, compound) = match n.kind() {
        "variable_declarator" => (
            n.child_by_field_name("name")?,
            n.child_by_field_name("value")?,
            false,
        ),
        "var_spec" | "const_spec" => {
            // `const a, b = "x", y`: the value at the name's position.
            let mut cursor = n.walk();
            let pos = n
                .children_by_field_name("name", &mut cursor)
                .position(|t| same_name(node_text(t, src), name))?;
            let value = n.child_by_field_name("value")?;
            let value = if value.kind() == "expression_list" {
                let mut vc = value.walk();
                value.named_children(&mut vc).nth(pos)?
            } else {
                value
            };
            return Some((value, false));
        }
        "let_declaration" => (
            n.child_by_field_name("pattern")?,
            n.child_by_field_name("value")?,
            false,
        ),
        "const_item" | "static_item" => (
            n.child_by_field_name("name")?,
            n.child_by_field_name("value")?,
            false,
        ),
        "init_declarator" => (
            n.child_by_field_name("declarator")?,
            n.child_by_field_name("value")?,
            false,
        ),
        "const_element" => {
            let mut cursor = n.walk();
            let kids: SmallVec<[Node; 2]> = n.named_children(&mut cursor).collect();
            (*kids.first()?, *kids.get(1)?, false)
        }
        "assignment_expression" | "assignment" => (
            n.child_by_field_name("left")?,
            n.child_by_field_name("right")?,
            false,
        ),
        "augmented_assignment_expression"
        | "augmented_assignment"
        | "operator_assignment"
        | "compound_assignment_expr" => (
            n.child_by_field_name("left")?,
            n.child_by_field_name("right")?,
            true,
        ),
        "short_var_declaration" | "assignment_statement" => {
            let left = n.child_by_field_name("left")?;
            let right = n.child_by_field_name("right")?;
            let compound = n
                .child_by_field_name("operator")
                .is_some_and(|o| node_text(o, src) != "=" && node_text(o, src) != ":=");
            let mut lc = left.walk();
            let pos = left
                .named_children(&mut lc)
                .position(|t| same_name(node_text(t, src), name))?;
            let mut rc = right.walk();
            let value = right.named_children(&mut rc).nth(pos)?;
            return Some((value, compound));
        }
        _ => return None,
    };
    same_name(node_text(target, src), name).then_some((value, compound))
}

/// Whether the function-like node `f` takes `name` as a parameter.
fn declares_param(f: Node<'_>, name: &str, src: &[u8]) -> bool {
    let Some(params) = f.child_by_field_name("parameters") else {
        return false;
    };
    let mut stack: SmallVec<[Node; 16]> = SmallVec::new();
    stack.push(params);
    let mut visited = 0usize;
    while let Some(n) = stack.pop() {
        visited += 1;
        if visited > 256 {
            return false;
        }
        if matches!(n.kind(), "identifier" | "variable_name") && same_name(node_text(n, src), name)
        {
            return true;
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            stack.push(c);
        }
    }
    false
}

fn same_name(target: &str, name: &str) -> bool {
    let t = target.trim();
    t == name || t.trim_start_matches('$') == name.trim_start_matches('$')
}

fn is_function_like(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_expression"
            | "function"
            | "generator_function_declaration"
            | "generator_function"
            | "arrow_function"
            | "method_definition"
            | "function_definition"
            | "lambda"
            | "method"
            | "singleton_method"
            | "block"
            | "do_block"
            | "method_declaration"
            | "func_literal"
            | "constructor_declaration"
            | "lambda_expression"
            | "anonymous_function"
            | "anonymous_function_creation_expression"
            | "function_item"
            | "closure_expression"
    )
}

/// Whether some descendant of `n` is a spliced string.  Names are not
/// followed here (the statement-wide fallback reads literal shapes only).
fn subtree_has_splice<'t>(n: Node<'t>, cx: &Cx<'_, 't>) -> bool {
    let mut stack: SmallVec<[Node; 32]> = SmallVec::new();
    stack.push(n);
    let mut budget = SCOPE_VISIT_BUDGET;
    while let Some(c) = stack.pop() {
        if budget == 0 {
            return true;
        }
        budget -= 1;
        if is_spliced_string(c, c, cx, 0) {
            return true;
        }
        let mut cursor = c.walk();
        for k in c.named_children(&mut cursor) {
            stack.push(k);
        }
    }
    false
}

/// Kinds of a string literal node across the supported grammars.
fn is_string_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "template_string"
            | "encapsed_string"
            | "heredoc"
            | "nowdoc"
            | "heredoc_body"
            | "text_block"
            | "character_literal"
            | "char_literal"
            | "rune_literal"
            | "subshell"
            | "shell_command_expression"
    )
}

/// Child kinds that hold the literal text of a string node.
fn is_text_part(kind: &str) -> bool {
    kind.contains("content") || kind.contains("fragment") || kind == "escape_sequence"
}

/// Child kinds that are not an embedded expression in a string node.
fn is_string_delimiter(kind: &str) -> bool {
    matches!(
        kind,
        "string_start" | "string_end" | "heredoc_end" | "heredoc_start" | "format_specifier"
    )
}

/// Whether a string node embeds an expression (`${x}`, `#{x}`, `{x}`, `$x`).
fn has_embedded_value(n: Node<'_>) -> bool {
    let mut cursor = n.walk();
    n.named_children(&mut cursor)
        .any(|c| !is_text_part(c.kind()) && !is_string_delimiter(c.kind()))
}

/// Whether literal text counts as command or query text: a non-blank
/// character, or for a shell sink any character (a blank separates words).
fn counts_as_text(text: &str, cx: &Cx) -> bool {
    if cx.shell {
        !text.is_empty()
    } else {
        text.chars().any(|ch| !ch.is_whitespace())
    }
}

/// Whether a string node holds literal text (see [`counts_as_text`]).
fn string_has_text(n: Node<'_>, cx: &Cx) -> bool {
    if !is_string_kind(n.kind()) {
        return false;
    }
    let mut cursor = n.walk();
    let mut saw_part = false;
    for c in n.named_children(&mut cursor) {
        if is_text_part(c.kind()) {
            saw_part = true;
            if counts_as_text(cx.text(c), cx) {
                return true;
            }
        }
    }
    // Grammars that keep the text in the node itself (no content child).
    !saw_part && n.named_child_count() == 0 && {
        let t = cx.text(n);
        counts_as_text(
            t.trim_matches(|c: char| c == '"' || c == '\'' || c == '`'),
            cx,
        )
    }
}

/// A literal with no embedded value: a string, number, boolean or null.
fn is_plain_literal(n: Node<'_>) -> bool {
    let k = n.kind();
    if is_string_kind(k) {
        return !has_embedded_value(n);
    }
    matches!(
        k,
        "number"
            | "integer"
            | "float"
            | "int_literal"
            | "float_literal"
            | "imaginary_literal"
            | "integer_literal"
            | "number_literal"
            | "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "decimal_floating_point_literal"
            | "hex_floating_point_literal"
            | "true"
            | "false"
            | "nil"
            | "null"
            | "none"
            | "null_literal"
            | "boolean"
            | "boolean_literal"
    )
}

/// Whether `n` holds literal text: a string literal with text, a spliced
/// string, or (within `hops`) a name or field whose assignment does
/// (`SQL = "SELECT .."`).  An exhausted lookup answers `true`.
fn text_like<'t>(n: Node<'t>, anchor: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    let n = peel(n);
    if string_has_text(n, cx) || is_spliced_string(n, anchor, cx, hops) {
        return true;
    }
    if hops == 0 {
        return false;
    }
    ref_names(n, cx)
        .iter()
        .any(|name| match resolve_name(name, anchor, cx) {
            Binding::Values(rhs, s) => rhs
                .iter()
                .any(|&(r, aug)| !aug && text_like(r, s, cx, hops - 1)),
            Binding::Unknown => true,
            Binding::Param | Binding::Unbound => false,
        })
}

/// Whether `n` is a constant: a plain literal, an operation on constants, or
/// (within `hops`) a name or field assigned only constants.  A parameter, an
/// unresolved name and an exhausted lookup are not constants.
fn is_constant<'t>(n: Node<'t>, anchor: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    let n = peel(n);
    if is_plain_literal(n) {
        return true;
    }
    if matches!(n.kind(), "binary_expression" | "binary_operator" | "binary")
        && let Some(op) = n.child_by_field_name("operator").map(|o| cx.text(o))
        && matches!(op, "+" | "." | "%")
    {
        let mut leaves: SmallVec<[Node; 8]> = SmallVec::new();
        flatten_operands(n, op, cx.src, &mut leaves, 0);
        return leaves.iter().all(|&l| is_constant(l, anchor, cx, hops));
    }
    if hops == 0 {
        return false;
    }
    let names = ref_names(n, cx);
    for name in &names {
        match resolve_name(name, anchor, cx) {
            Binding::Values(rhs, s) => {
                return rhs
                    .iter()
                    .all(|&(r, aug)| !aug && is_constant(r, s, cx, hops - 1));
            }
            Binding::Unknown | Binding::Param => return false,
            Binding::Unbound => {}
        }
    }
    false
}

/// A string built from literal text and at least one non-literal value: an
/// interpolated string, a concatenation, a format call, or a joined list.
fn is_spliced_string<'t>(n: Node<'t>, anchor: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    let k = n.kind();
    if k == "heredoc" {
        return n
            .child_by_field_name("value")
            .is_some_and(|v| is_spliced_string(v, anchor, cx, hops));
    }
    if k == "heredoc_beginning" {
        return ruby_heredoc_body(n).is_some_and(|b| is_spliced_string(b, anchor, cx, hops));
    }
    if is_string_kind(k) {
        return has_embedded_value(n) && interpolated_text(n, cx);
    }
    match k {
        "binary_expression" | "binary_operator" | "binary" => {
            let op = n
                .child_by_field_name("operator")
                .map(|o| cx.text(o))
                .unwrap_or("");
            if !matches!(op, "+" | "." | "%") {
                return false;
            }
            // `%` formats only when the left operand is the format string.
            if op == "%"
                && !n
                    .child_by_field_name("left")
                    .is_some_and(|l| text_like(l, anchor, cx, hops))
            {
                return false;
            }
            let mut leaves: SmallVec<[Node; 8]> = SmallVec::new();
            flatten_operands(n, op, cx.src, &mut leaves, 0);
            let value = leaves.iter().any(|&l| !is_constant(l, anchor, cx, hops));
            value && leaves.iter().any(|&l| text_like(l, anchor, cx, hops))
        }
        "macro_invocation" => rust_format_macro_splices(n, cx),
        _ => format_call_splices(n, anchor, cx, hops) || join_splices(n, anchor, cx, hops),
    }
}

/// Whether an interpolated string node also carries literal text.
fn interpolated_text(n: Node<'_>, cx: &Cx) -> bool {
    let mut cursor = n.walk();
    n.named_children(&mut cursor).any(|c| {
        is_text_part(c.kind()) && c.kind() != "escape_sequence" && counts_as_text(cx.text(c), cx)
    })
}

fn flatten_operands<'t>(
    n: Node<'t>,
    op: &str,
    src: &[u8],
    out: &mut SmallVec<[Node<'t>; 8]>,
    depth: u8,
) {
    let n = peel(n);
    let same_op = matches!(n.kind(), "binary_expression" | "binary_operator" | "binary")
        && n.child_by_field_name("operator")
            .is_some_and(|o| node_text(o, src) == op);
    if same_op && depth < 32 {
        for f in ["left", "right"] {
            if let Some(c) = n.child_by_field_name(f) {
                flatten_operands(c, op, src, out, depth + 1);
            }
        }
    } else {
        out.push(n);
    }
}

/// `format(lit, v)`, `fmt.Sprintf(lit, v)`, `String.format(lit, v)`,
/// `"..".format(v)`, `"..".formatted(v)`, `sprintf(lit, v)`, with the format
/// string inline or held in a named constant.
fn format_call_splices<'t>(n: Node<'t>, anchor: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    if call_arguments(n).is_none() {
        return false;
    }
    let Some(target) = call_target(n) else {
        return false;
    };
    let leaf = callee_leaf(cx.text(target));
    let positional = positional_args(n);
    if matches!(leaf, "format" | "formatted")
        && receiver_of(n, target).is_some_and(|r| text_like(r, anchor, cx, hops))
    {
        return positional
            .iter()
            .any(|&a| !is_constant(a, anchor, cx, hops));
    }
    if !matches!(
        leaf,
        "format"
            | "sprintf"
            | "Sprintf"
            | "vsprintf"
            | "Format"
            | "formatted"
            | "snprintf"
            | "vsnprintf"
    ) {
        return false;
    }
    // C writes into a buffer (and a size) before the format string.
    let skip = match leaf {
        "sprintf" | "vsprintf" if cx.c_like() => 1,
        "snprintf" | "vsnprintf" if cx.c_like() => 2,
        _ => 0,
    };
    let Some(fmt_pos) = positional
        .iter()
        .skip(skip)
        .position(|&a| text_like(a, anchor, cx, hops))
    else {
        return false;
    };
    positional
        .iter()
        .skip(skip + fmt_pos + 1)
        .any(|&a| !is_constant(a, anchor, cx, hops))
}

/// A list joined into one string that mixes literal text with values:
/// `[..].join(sep)` (JS, Ruby), `sep.join([..])` (Python),
/// `String.join(sep, ..)` (Java), `strings.Join(xs, sep)` (Go).  The
/// separator is literal text too, so for a shell sink `args.join(' ')` is
/// command text built from values.
fn join_splices<'t>(n: Node<'t>, anchor: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    if call_arguments(n).is_none() {
        return false;
    }
    let Some(target) = call_target(n) else {
        return false;
    };
    let leaf = callee_leaf(cx.text(target));
    if leaf != "join" && leaf != "Join" {
        return false;
    }
    // Java keeps the type in the `object` field: `String.join` is `join`
    // called on `String`.
    let qualified = |q: &str| {
        cx.text(target) == q
            || n.kind() == "method_invocation"
                && n.child_by_field_name("object")
                    .is_some_and(|o| format!("{}.{leaf}", cx.text(o)) == q)
    };
    let args = positional_args(n);
    let receiver = receiver_of(n, target);
    let (sep, elems): (Option<Node>, SmallVec<[Node; 8]>) = if qualified("strings.Join") {
        (args.get(1).copied(), args.iter().take(1).copied().collect())
    } else if qualified("String.join") {
        (
            args.first().copied(),
            args.iter().skip(1).copied().collect(),
        )
    } else if let Some(r) = receiver {
        if is_string_kind(peel(r).kind()) || (hops > 0 && text_like(r, anchor, cx, hops)) {
            // Python: the receiver is the separator.
            (Some(r), args.iter().take(1).copied().collect())
        } else {
            (args.first().copied(), SmallVec::from_slice(&[r]))
        }
    } else {
        return false;
    };
    let mut text = sep.is_some_and(|s| text_like(s, anchor, cx, hops));
    let mut value = false;
    for &e in &elems {
        match list_elements(e, anchor, cx, hops) {
            Some(items) => {
                text |= items.iter().any(|&(i, s)| text_like(i, s, cx, hops));
                value |= items.iter().any(|&(i, s)| !is_constant(i, s, cx, hops));
            }
            // A list the function did not build: its elements are values.
            None => {
                text |= text_like(e, anchor, cx, hops);
                value |= !is_constant(e, anchor, cx, hops);
            }
        }
    }
    text && value
}

/// The elements of a list literal, or of the list literal a local name holds,
/// each with the scope to resolve it in.
fn list_elements<'t>(
    n: Node<'t>,
    anchor: Node<'t>,
    cx: &Cx<'_, 't>,
    hops: u8,
) -> Option<SmallVec<[(Node<'t>, Node<'t>); 8]>> {
    let n = peel(n);
    let is_list = |k: &str| {
        matches!(
            k,
            "list"
                | "array"
                | "array_expression"
                | "array_initializer"
                | "array_creation_expression"
                | "composite_literal"
                | "literal_value"
        )
    };
    if is_list(n.kind()) {
        let mut out: SmallVec<[(Node, Node); 8]> = SmallVec::new();
        let mut stack: SmallVec<[Node; 8]> = SmallVec::new();
        stack.push(n);
        while let Some(l) = stack.pop() {
            let mut cursor = l.walk();
            for c in l.named_children(&mut cursor) {
                if c.kind() == "comment" {
                    continue;
                }
                // `new String[] {..}` and Go `[]string{..}` hold their
                // elements one level down.
                if matches!(c.kind(), "array_initializer" | "literal_value") {
                    stack.push(c);
                } else if !matches!(c.kind(), "dimensions" | "slice_type" | "type_identifier") {
                    out.push((c, anchor));
                }
            }
        }
        return Some(out);
    }
    if hops == 0 {
        return None;
    }
    let names = ref_names(n, cx);
    let name = names.first()?;
    match resolve_name(name, anchor, cx) {
        Binding::Values(rhs, s) => {
            let mut out: SmallVec<[(Node, Node); 8]> = SmallVec::new();
            for &(r, aug) in &rhs {
                if aug {
                    return None;
                }
                out.extend(list_elements(r, s, cx, hops - 1)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// The receiver of a method-style call (`obj` in `obj.format(..)`).
fn receiver_of<'t>(call: Node<'t>, target: Node<'t>) -> Option<Node<'t>> {
    if let Some(r) = call.child_by_field_name("object") {
        return Some(r);
    }
    if let Some(r) = call.child_by_field_name("receiver") {
        return Some(r);
    }
    // Python `attribute` / JS `member_expression` callee: object field.
    target
        .child_by_field_name("object")
        .or_else(|| target.child_by_field_name("operand"))
}

/// Whether `n` calls a function of the same file whose return value is a
/// spliced string (`query(buildSql(t))` with `buildSql` returning
/// `"SELECT * FROM " + t`).  The call must name a free function or a method
/// of the current object (`this.build(..)`, `self.build(..)`).
fn helper_return_splices<'t>(n: Node<'t>, cx: &Cx<'_, 't>, hops: u8) -> bool {
    if call_arguments(n).is_none() {
        return false;
    }
    let Some(target) = call_target(n) else {
        return false;
    };
    let local = match target.kind() {
        "identifier" => true,
        _ => method_receiver(n)
            .is_some_and(|r| matches!(cx.text(r), "this" | "self" | "$this" | "static" | "cls")),
    };
    if !local {
        return false;
    }
    let leaf = callee_leaf(cx.text(target));
    if leaf.is_empty() {
        return false;
    }
    let Some(defs) = file_functions(cx, leaf) else {
        // The definitions are not all known: the helper may splice.
        return true;
    };
    defs.iter().take(4).any(|&f| {
        returned_exprs(f, cx)
            .iter()
            .any(|&r| expr_splices(r, r, cx, hops))
    })
}

/// The file's function definitions named `leaf`, from a table built once per
/// file.  The first use in a finding charges the finding the walk's visits;
/// `None` when the walk did not finish within the budget it would have had,
/// or a definition cannot be found again.
fn file_functions<'t>(cx: &Cx<'_, 't>, leaf: &str) -> Option<SmallVec<[Node<'t>; 2]>> {
    let (map, visited, complete) = cx.facts.functions.get_or_init(|| {
        let mut out: HashMap<String, SmallVec<[NodeAt; 2]>> = HashMap::new();
        let mut stack: SmallVec<[Node; 32]> = SmallVec::new();
        stack.push(cx.root);
        let mut visited = 0usize;
        let mut complete = true;
        while let Some(n) = stack.pop() {
            if visited == FINDING_VISIT_BUDGET {
                complete = false;
                break;
            }
            visited += 1;
            let def = match n.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "function_definition"
                | "method"
                | "singleton_method"
                | "method_declaration"
                | "function_item" => n.child_by_field_name("name").map(|name| (name, n)),
                // `const build = (t) => ..` / `const build = function (t) {..}`.
                "variable_declarator" => match (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("value"),
                ) {
                    (Some(name), Some(v))
                        if matches!(
                            v.kind(),
                            "arrow_function" | "function_expression" | "function"
                        ) =>
                    {
                        Some((name, v))
                    }
                    _ => None,
                },
                _ => None,
            };
            if let Some((name, f)) = def
                && matches!(
                    name.kind(),
                    "identifier" | "property_identifier" | "field_identifier" | "name"
                )
            {
                out.entry(cx.text(name).to_string())
                    .or_default()
                    .push(NodeAt::of(f));
            }
            let mut cursor = n.walk();
            for c in n.named_children(&mut cursor) {
                stack.push(c);
            }
        }
        (out, visited, complete)
    });
    let usable = match cx.functions_charged.get() {
        Some(usable) => usable,
        None => {
            let usable = cx.spend_many(*visited) && *complete;
            cx.functions_charged.set(Some(usable));
            usable
        }
    };
    if !usable {
        return None;
    }
    let Some(defs) = map.get(leaf) else {
        return Some(SmallVec::new());
    };
    defs.iter().map(|at| at.find(cx.root)).collect()
}

/// The expressions a function returns: the operands of its `return`
/// statements (not those of nested functions), the expression body of an
/// arrow function or lambda, and the last expression of a Ruby method or
/// Rust function body.
fn returned_exprs<'t>(f: Node<'t>, cx: &Cx<'_, 't>) -> SmallVec<[Node<'t>; 4]> {
    let mut out: SmallVec<[Node<'t>; 4]> = SmallVec::new();
    let body = f.child_by_field_name("body");
    if let Some(b) = body
        && matches!(f.kind(), "arrow_function" | "lambda")
        && b.kind() != "statement_block"
    {
        out.push(b);
        return out;
    }
    // Implicit result: the last expression of the body.
    let tail_body = match f.kind() {
        "method" | "singleton_method" => body.or_else(|| {
            let mut cursor = f.walk();
            f.named_children(&mut cursor)
                .find(|c| c.kind() == "body_statement")
        }),
        "function_item" => body,
        _ => None,
    };
    if let Some(b) = tail_body {
        let count = b.named_child_count();
        if count > 0
            && let Some(last) = u32::try_from(count - 1).ok().and_then(|i| b.named_child(i))
            && !matches!(last.kind(), "comment" | "let_declaration")
        {
            out.push(last);
        }
    }
    let Some(b) = body.or(tail_body) else {
        return out;
    };
    let mut stack: SmallVec<[Node<'t>; 32]> = SmallVec::new();
    stack.push(b);
    let mut visited = 0usize;
    while let Some(n) = stack.pop() {
        visited += 1;
        if visited > 4096 || !cx.spend() {
            break;
        }
        if n.id() != b.id()
            && is_function_like(n.kind())
            && !matches!(n.kind(), "block" | "do_block")
        {
            continue;
        }
        if matches!(
            n.kind(),
            "return_statement" | "return" | "return_expression"
        ) {
            if let Some(v) = n.named_child(0) {
                let v = if matches!(v.kind(), "expression_list" | "argument_list") {
                    v.named_child(0).unwrap_or(v)
                } else {
                    v
                };
                if out.len() < 8 {
                    out.push(v);
                }
            }
            continue;
        }
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            stack.push(c);
        }
    }
    out
}

/// Rust `format!("...{}", v)` and `format!("{v} ...")`.
fn rust_format_macro_splices(n: Node<'_>, cx: &Cx) -> bool {
    let Some(mac) = n.child_by_field_name("macro") else {
        return false;
    };
    if !matches!(cx.text(mac), "format" | "std::format" | "alloc::format") {
        return false;
    }
    let Some(tt) = call_arguments(n) else {
        return false;
    };
    let mut cursor = tt.walk();
    let parts: SmallVec<[Node; 8]> = tt.named_children(&mut cursor).collect();
    let Some(fmt) = parts
        .first()
        .copied()
        .filter(|p| p.kind() == "string_literal")
    else {
        return false;
    };
    let fmt_text = cx.text(fmt);
    let inline_capture = fmt_text
        .as_bytes()
        .windows(2)
        .any(|w| w[0] == b'{' && (w[1].is_ascii_alphabetic() || w[1] == b'_'));
    let literal_text = fmt_text
        .split(['{', '}'])
        .step_by(2)
        .any(|s| counts_as_text(s.trim_matches('"'), cx));
    let value = inline_capture || parts.iter().skip(1).any(|&p| !is_plain_literal(p));
    literal_text && value
}

/// The body of a Ruby heredoc whose opener is `beginning`: the first
/// `heredoc_body` that starts after it in the enclosing statement list.
fn ruby_heredoc_body(beginning: Node<'_>) -> Option<Node<'_>> {
    let mut scope = beginning.parent();
    for _ in 0..16 {
        let s = scope?;
        let mut best: Option<Node> = None;
        let mut stack: SmallVec<[Node; 32]> = SmallVec::new();
        stack.push(s);
        let mut visited = 0usize;
        while let Some(n) = stack.pop() {
            visited += 1;
            if visited > 4096 {
                break;
            }
            if n.kind() == "heredoc_body"
                && n.start_byte() >= beginning.end_byte()
                && best.is_none_or(|b| n.start_byte() < b.start_byte())
            {
                best = Some(n);
            }
            let mut cursor = n.walk();
            for c in n.named_children(&mut cursor) {
                stack.push(c);
            }
        }
        if best.is_some() {
            return best;
        }
        scope = s.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Splice verdict for the expression spanning the last occurrence of
    /// `needle` in `src`, for a sink that does (`shell`) or does not run a
    /// shell.
    fn splices_as(src: &str, lang: tree_sitter::Language, needle: &str, shell: bool) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&lang).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let at = src.rfind(needle).unwrap();
        let mut n = tree
            .root_node()
            .descendant_for_byte_range(at, at + needle.len())
            .unwrap();
        while n.byte_range() != (at..at + needle.len()) {
            n = n.parent().unwrap();
        }
        let facts = FileFacts::default();
        let cx = Cx::new(src.as_bytes(), tree.root_node(), Lang::Rust, shell, &facts);
        expr_splices(n, n, &cx, MAX_NAME_HOPS)
    }

    fn splices(src: &str, lang: tree_sitter::Language, needle: &str) -> bool {
        splices_as(src, lang, needle, false)
    }

    #[test]
    fn js_template_and_concat() {
        let js = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
        assert!(splices(
            "f(`find \"${d}\" -x`)",
            js.clone(),
            "`find \"${d}\" -x`"
        ));
        assert!(splices(
            "f('git clone ' + u)",
            js.clone(),
            "'git clone ' + u"
        ));
        assert!(!splices("f(`${a}${b}`)", js.clone(), "`${a}${b}`"));
        assert!(!splices("f('a' + 'b')", js.clone(), "'a' + 'b'"));
        assert!(!splices("f(a + b)", js.clone(), "a + b"));
        assert!(splices(
            "function g(u) { const c = 'curl ' + u; f(c) }",
            js.clone(),
            "c"
        ));
        assert!(!splices("function g(c) { f(c) }", js.clone(), "c"));
        // A parameter of the inner function shadows an outer spliced local.
        assert!(!splices(
            "function o(u) { const c = 'x ' + u; function g(c) { f(c) } }",
            js,
            "c"
        ));
    }

    #[test]
    fn ruby_interpolation() {
        let rb = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
        assert!(splices(
            "q.where \"#{f} = #{v}\"",
            rb.clone(),
            "\"#{f} = #{v}\""
        ));
        assert!(!splices("q.where \"#{f}\"", rb, "\"#{f}\""));
    }

    #[test]
    fn python_format_shapes() {
        let py = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        assert!(splices("f(f\"ls {d}\")", py.clone(), "f\"ls {d}\""));
        assert!(splices("f(\"ls %s\" % d)", py.clone(), "\"ls %s\" % d"));
        assert!(splices(
            "f(\"ls {}\".format(d))",
            py.clone(),
            "\"ls {}\".format(d)"
        ));
        assert!(!splices("f(n % 2)", py, "n % 2"));
    }

    #[test]
    fn java_builder_appends() {
        let java = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
        let src = "class A { void f(String n) { StringBuilder sb = new StringBuilder(); \
                   sb.append(\"SELECT * FROM t WHERE n='\").append(n).append(\"'\"); q(sb.toString()); } }";
        assert!(splices(src, java.clone(), "sb.toString()"));
        let consts = "class A { void f(String n) { StringBuilder sb = new StringBuilder(); \
                      sb.append(\"SELECT 1\"); q(sb.toString(), n); } }";
        assert!(!splices(consts, java, "sb.toString()"));
    }

    #[test]
    fn ruby_heredoc_through_string_method() {
        let rb = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
        let src = "def f(t)\n  c.select_all(<<~SQL.squish)\n    SELECT * FROM #{t}\n  SQL\nend\n";
        assert!(splices(src, rb.clone(), "<<~SQL.squish"));
        let fixed = "def f(t)\n  c.select_all(<<~SQL.squish, t)\n    SELECT 1\n  SQL\nend\n";
        assert!(!splices(fixed, rb, "<<~SQL.squish"));
    }

    #[test]
    fn go_sprintf_and_concat() {
        let go = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
        let src =
            "package p\nfunc f(d string) { g(fmt.Sprintf(\"ls %s\", d)); g(\"ls \" + d); g(d) }";
        assert!(splices(src, go.clone(), "fmt.Sprintf(\"ls %s\", d)"));
        assert!(splices(src, go.clone(), "\"ls \" + d"));
        assert!(!splices(src, go, "d"));
    }

    #[test]
    fn format_string_in_named_constant() {
        let py = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        let src = "SQL = \"SELECT * FROM t WHERE n = '{}'\"\n\
                   def f(n):\n    q(SQL.format(n))\n    q(SQL % n)\n    q(SQL)\n";
        assert!(splices(src, py.clone(), "SQL.format(n)"));
        assert!(splices(src, py.clone(), "SQL % n"));
        assert!(!splices(src, py, "SQL"));
        let java = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
        let src = "class A { private static final String BY = \"SELECT * FROM o WHERE s = '%s'\";\n\
                   void f(String s) { q(String.format(BY, s)); q(String.format(BY, \"x\")); } }";
        assert!(splices(src, java.clone(), "String.format(BY, s)"));
        assert!(!splices(src, java, "String.format(BY, \"x\")"));
        let go = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
        let src = "package p\nconst byOwner = \"SELECT * FROM r WHERE o = '%s'\"\n\
                   func f(o string) { g(fmt.Sprintf(byOwner, o)) }";
        assert!(splices(src, go, "fmt.Sprintf(byOwner, o)"));
    }

    #[test]
    fn constant_prefix_concatenation() {
        let js = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
        let src = "const SELECT_COUNT = 'SELECT count(*) FROM ';\n\
                   function f(t) { q(SELECT_COUNT + t); q(SELECT_COUNT + 'users'); }";
        assert!(splices(src, js.clone(), "SELECT_COUNT + t"));
        assert!(!splices(src, js, "SELECT_COUNT + 'users'"));
    }

    #[test]
    fn helper_return_value() {
        let js = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
        let src = "function build(c) { return `SELECT * FROM i WHERE c = '${c}'`; }\n\
                   function fixed() { return 'SELECT 1'; }\n\
                   function same(s) { return s; }\n\
                   function f(c) { q(build(c)); q(fixed()); q(same(c)); }";
        assert!(splices(src, js.clone(), "build(c)"));
        assert!(!splices(src, js.clone(), "fixed()"));
        assert!(!splices(src, js, "same(c)"));
        let py = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        let src = "def build(t, w):\n    return \"SELECT * FROM \" + t + \" WHERE \" + w\n\
                   def f(t, w):\n    q(build(t, w))\n";
        assert!(splices(src, py, "build(t, w)"));
    }

    #[test]
    fn joined_lists() {
        let js = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
        let src = "function f(file, args) {\n\
                   x(['convert', file, '-thumbnail'].join(' '));\n\
                   const argv = ['convert', file]; x(argv.join(' '));\n\
                   x(args.join(' '));\n\
                   x(['a', 'b'].join(' ')); }";
        assert!(splices(
            src,
            js.clone(),
            "['convert', file, '-thumbnail'].join(' ')"
        ));
        assert!(splices(src, js.clone(), "argv.join(' ')"));
        assert!(!splices(src, js.clone(), "['a', 'b'].join(' ')"));
        // A blank separator joins words of a command line only for a shell.
        assert!(!splices(src, js.clone(), "args.join(' ')"));
        assert!(splices_as(src, js, "args.join(' ')", true));
        let py = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        let src = "def f(repo, branch):\n    x(\" \".join([\"git\", \"-C\", repo, \"checkout\", branch]))\n";
        assert!(splices(
            src,
            py,
            "\" \".join([\"git\", \"-C\", repo, \"checkout\", branch])"
        ));
        let java = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
        let src =
            "class A { void f(String h) { x(String.join(\" \", \"ping\", \"-c\", \"1\", h)); } }";
        assert!(splices(
            src,
            java,
            "String.join(\" \", \"ping\", \"-c\", \"1\", h)"
        ));
    }

    #[test]
    fn blank_text_is_command_text_for_a_shell() {
        let js = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
        let src = "function f(tool, target) { x(`${tool} ${target}`); }";
        assert!(!splices(src, js.clone(), "`${tool} ${target}`"));
        assert!(splices_as(src, js, "`${tool} ${target}`", true));
        let py = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        let src = "def f(editor, path):\n    x(editor + \" \" + path)\n";
        assert!(splices_as(src, py, "editor + \" \" + path", true));
    }

    #[test]
    fn field_spliced_in_constructor() {
        let py = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        let src = "class R:\n    def __init__(self, ref):\n        self.cmd = \"git show \" + ref\n\
                   \n    def run(self):\n        x(self.cmd)\n";
        assert!(splices(src, py, "self.cmd"));
    }
}
