//! Recover direct forward jumps into otherwise disconnected C/C++ label blocks.

use super::{Cfg, EdgeKind, StmtKind, fast_kind::FastKind};
use petgraph::graph::NodeIndex;
use petgraph::visit::{Dfs, EdgeRef, VisitMap, Visitable};
use std::cell::RefCell;
use std::collections::HashMap;
use tree_sitter::Node;

/// Structured lowering leaves a block after a return disconnected. A named
/// jump can be its only entry. Both the jump and the statement label already
/// have distinct sequential CFG nodes, so resolve them within the finished
/// function graph. If a disconnected label is targeted, resolve all direct jumps
/// together: removing a fallthrough can disconnect an initially reachable label.
/// Rewire only an acyclic function whose parsed branches and local macro
/// expansions are visible. Otherwise retain the complete structured graph.
pub(super) fn connect_detached_labels(
    body: Node<'_>,
    code: &[u8],
    graph: &mut Cfg,
    entry: NodeIndex,
) {
    if !code[body.byte_range()].windows(4).any(|s| s == b"goto") {
        return;
    }
    // A function under a conditional directive is one of several possible
    // definitions, even when its own body contains no directives.
    let mut parent = body.parent();
    while let Some(node) = parent {
        if node.fkind().starts_with("preproc_") {
            return;
        }
        parent = node.parent();
    }
    let mut last_token = HashMap::new();
    let mut labels = HashMap::new();
    let mut jumps = Vec::new();
    let mut cursor = body.walk();
    loop {
        let node = cursor.node();
        // Even keywords can be replaced by a C preprocessor macro.
        if node.child_count() == 0 {
            last_token.insert(&code[node.byte_range()], node.start_byte());
        }
        match node.kind() {
            "lambda_expression" | "function_definition" => {}
            // Loops require a fixed point. Switch dispatch, exceptions,
            // assembly and preprocessing may have transfers absent from the
            // simple branch graph. Skip the entire enclosing body.
            "for_statement"
            | "for_range_loop"
            | "while_statement"
            | "do_statement"
            | "switch_statement"
            | "case_statement"
            | "try_statement"
            | "throw_statement"
            | "gnu_asm_expression"
            | "asm_statement"
            | "co_await_expression"
            | "co_yield_statement"
            | "co_return_statement" => return,
            k if k.starts_with("preproc_") || k.starts_with("seh_") => return,
            "goto_statement" => {
                // Unresolved or indirect jumps can enter arbitrary label blocks.
                let Some(label) = node.child_by_field_name("label") else {
                    return;
                };
                if node.has_error() || label.fkind() != "statement_identifier" {
                    return;
                }
                let target = &code[label.byte_range()];
                jumps.push((node.byte_range(), target));
                // Bound the number of new joins in generated dispatch functions.
                if jumps.len() > 64 {
                    return;
                }
                if cursor.goto_first_child() {
                    continue;
                }
            }
            "labeled_statement" => {
                if let Some(name) = node.child_by_field_name("label") {
                    let span = name.byte_range();
                    if labels.insert(&code[span.clone()], span).is_some() {
                        // Preprocessor alternatives or GNU block-local labels.
                        return;
                    }
                }
                if cursor.goto_first_child() {
                    continue;
                }
            }
            "ERROR" => return,
            _ if cursor.goto_first_child() => continue,
            _ => {}
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break;
            }
        }
        if cursor.node().id() == body.id() {
            break;
        }
    }
    if jumps.is_empty() || labels.is_empty() {
        return;
    }
    let mut dfs = Dfs::new(&*graph, entry);
    while dfs.next(&*graph).is_some() {}
    let positions: HashMap<_, _> = graph
        .node_indices()
        .filter(|&i| graph[i].kind == StmtKind::Seq)
        .map(|i| (graph[i].ast.span, i))
        .collect();
    let mut resolved = Vec::with_capacity(jumps.len());
    for (jump, name) in jumps {
        let Some(label) = labels.get(name) else {
            return;
        };
        if label.start <= jump.start {
            return;
        }
        let (Some(&from), Some(&to)) = (
            positions.get(&(jump.start, jump.end)),
            positions.get(&(label.start, label.end)),
        ) else {
            return;
        };
        resolved.push((from, to));
    }
    if resolved.iter().all(|(_, to)| dfs.discovered.is_visited(to)) {
        return;
    }
    if petgraph::algo::toposort(&*graph, None).is_err()
        || has_opaque_preprocessing(body, code, &last_token)
    {
        return;
    }
    // Labels may also be entered through a macro or assembly jump that the
    // parser does not expose as a direct goto. Check the complete proposed
    // graph before disconnecting any initially reachable label block.
    let redirects: HashMap<_, _> = resolved.iter().copied().collect();
    // Check the complete proposed graph, including previously disconnected
    // nodes. A forward jump by source position alone does not certify a DAG.
    let mut shape = graph.filter_map(
        |_, _| Some(()),
        |edge, _| {
            let (from, _) = graph.edge_endpoints(edge)?;
            (!redirects.contains_key(&from)).then_some(())
        },
    );
    for &(from, to) in &resolved {
        shape.add_edge(from, to, ());
    }
    if petgraph::algo::toposort(&shape, None).is_err() {
        return;
    }
    let mut seen = graph.visit_map();
    let mut pending = vec![entry];
    while let Some(node) = pending.pop() {
        if !seen.visit(node) {
            continue;
        }
        if let Some(target) = redirects.get(&node) {
            pending.push(*target);
        } else {
            pending.extend(graph.neighbors(node));
        }
    }
    for label in labels.values() {
        let Some(node) = positions.get(&(label.start, label.end)) else {
            return;
        };
        if dfs.discovered.is_visited(node) && !seen.is_visited(node) {
            return;
        }
    }
    for (from, to) in resolved {
        // Outgoing edges can have different branch roles, e.g. a jump at
        // the end of a loop body. Only the jump destination can execute.
        while let Some(edge) = graph.edges(from).next().map(|e| e.id()) {
            graph.remove_edge(edge);
        }
        graph.add_edge(from, to, EdgeKind::Seq);
    }
}

// The CFG builder runs synchronously on one worker per file. As with its
// kind and DFS-index tables, a guard keeps macro data local to that build.
#[derive(Default)]
struct MacroStarts {
    names: HashMap<Vec<u8>, usize>,
    opaque_from: Option<usize>,
}
thread_local! {
    static MACRO_STARTS: RefCell<Option<MacroStarts>> = const { RefCell::new(None) };
}

pub(super) struct MacroScope(Option<MacroStarts>);

impl MacroScope {
    pub(super) fn enter() -> Self {
        Self(MACRO_STARTS.with_borrow_mut(Option::take))
    }
}

impl Drop for MacroScope {
    fn drop(&mut self) {
        MACRO_STARTS.with_borrow_mut(|cache| *cache = self.0.take());
    }
}

/// The first eligible detached label in a file builds this index. A local
/// definition before any use of that token can hide control flow, including
/// a definition within a nested function or a conditional alternative.
/// The raw-file model assumes a conforming implementation of the standard
/// headers and no extra compiler-injected definitions. Project/unknown
/// headers, alternate preprocessing spellings and pragmas are opaque.
fn has_opaque_preprocessing(
    body: Node<'_>,
    code: &[u8],
    last_token: &HashMap<&[u8], usize>,
) -> bool {
    MACRO_STARTS.with_borrow_mut(|cache| {
        let index = cache.get_or_insert_with(|| collect_macro_starts(body, code));
        index.opaque_from.is_some_and(|at| at < body.end_byte())
            || last_token.iter().any(|(&token, pos)| {
                matches!(token, b"assert" | b"unreachable" | b"setjmp" | b"longjmp")
                    || index.names.get(token).is_some_and(|start| start < pos)
            })
    })
}

/// ISO C 7.1.2 standard headers. Other headers can change control tokens
/// through preprocessing even when included using angle brackets.
fn standard_c_header(path: Node<'_>, code: &[u8]) -> bool {
    path.fkind() == "system_lib_string"
        && matches!(
            &code[path.byte_range()],
            b"<assert.h>"
                | b"<complex.h>"
                | b"<ctype.h>"
                | b"<errno.h>"
                | b"<fenv.h>"
                | b"<float.h>"
                | b"<inttypes.h>"
                | b"<iso646.h>"
                | b"<limits.h>"
                | b"<locale.h>"
                | b"<math.h>"
                | b"<setjmp.h>"
                | b"<signal.h>"
                | b"<stdalign.h>"
                | b"<stdarg.h>"
                | b"<stdatomic.h>"
                | b"<stdbit.h>"
                | b"<stdbool.h>"
                | b"<stdckdint.h>"
                | b"<stddef.h>"
                | b"<stdint.h>"
                | b"<stdio.h>"
                | b"<stdlib.h>"
                | b"<stdnoreturn.h>"
                | b"<string.h>"
                | b"<tgmath.h>"
                | b"<threads.h>"
                | b"<time.h>"
                | b"<uchar.h>"
                | b"<wchar.h>"
                | b"<wctype.h>"
        )
}

fn collect_macro_starts(body: Node<'_>, code: &[u8]) -> MacroStarts {
    let mut root = body;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut index = MacroStarts::default();
    let mut at = 0;
    for line in code.split_inclusive(|b| *b == b'\n') {
        if line.trim_ascii_end().ends_with(b"\\")
            || line.windows(2).any(|p| matches!(p, b"??" | b"%:" | b"##"))
            || line.windows(7).any(|p| p == b"_Pragma")
            || line.windows(8).any(|p| p == b"__pragma")
        {
            index.opaque_from = Some(at);
            break;
        }
        at += line.len();
    }
    let mut cursor = root.walk();
    loop {
        let node = cursor.node();
        if node.fkind() == "preproc_call"
            || node.fkind() == "preproc_include"
                && !node
                    .child_by_field_name("path")
                    .is_some_and(|p| standard_c_header(p, code))
        {
            let from = index.opaque_from.get_or_insert(node.start_byte());
            *from = (*from).min(node.start_byte());
        }
        if matches!(node.fkind(), "preproc_def" | "preproc_function_def")
            && let Some(name) = node.child_by_field_name("name")
        {
            // Preorder follows source order; retain the earliest definition.
            let spelling = &code[name.byte_range()];
            if !index.names.contains_key(spelling) {
                index.names.insert(spelling.to_vec(), node.start_byte());
            }
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return index;
            }
        }
    }
}
