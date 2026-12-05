use crate::cfg::{Cfg, StmtKind};
use crate::labels::DataLabel;
use petgraph::algo::dominators::{Dominators, simple_fast};
use petgraph::graph::NodeIndex;
use petgraph::visit::{Bfs, Reversed};
use std::collections::HashSet;

/// Compute forward dominators from entry.
pub fn compute_dominators(cfg: &Cfg, entry: NodeIndex) -> Dominators<NodeIndex> {
    simple_fast(cfg, entry)
}

/// Compute post-dominators: dominators from the Exit node over the graph with
/// every edge reversed.  Returns None if no Exit node exists.
///
/// `Reversed` walks incoming edges in place, so this is O(N + E) with no copy
/// of the graph and node indices stay the CFG's own.
pub fn compute_post_dominators(cfg: &Cfg) -> Option<Dominators<NodeIndex>> {
    let exit = find_exit_node(cfg)?;
    Some(simple_fast(Reversed(cfg), exit))
}

#[cfg(not(feature = "dynamic"))]
/// Post-dominators where every path that leaves the function counts as
/// reaching Exit, including the paths that end in a call the CFG builder cut
/// as never returning (`exit(1)`, `os.Exit(1)`), which have no edge to Exit.
///
/// Without those edges a node whose every path ends in such a call has no
/// post-dominator at all, so an if statement in a function that always
/// ends in `exit` has no join.  Node indices are the CFG's own.  Falls back
/// to [`compute_post_dominators`] when the CFG has no dead end.
pub fn compute_post_dominators_with_dead_ends(cfg: &Cfg) -> Option<Dominators<NodeIndex>> {
    let exit = find_exit_node(cfg)?;
    let dead_ends: Vec<NodeIndex> = cfg
        .node_indices()
        .filter(|&n| n != exit && cfg.neighbors(n).next().is_none())
        .collect();
    if dead_ends.is_empty() {
        return Some(simple_fast(Reversed(cfg), exit));
    }
    let mut g = cfg.map(|_, _| (), |_, _| ());
    for n in dead_ends {
        g.add_edge(n, exit, ());
    }
    Some(simple_fast(Reversed(&g), exit))
}

/// Reachable node set via BFS from entry.
pub fn reachable_set(cfg: &Cfg, entry: NodeIndex) -> HashSet<NodeIndex> {
    let mut set = HashSet::new();
    let mut bfs = Bfs::new(cfg, entry);
    while let Some(nx) = bfs.next(cfg) {
        set.insert(nx);
    }
    set
}

/// Find the Exit node (StmtKind::Exit).
pub fn find_exit_node(cfg: &Cfg) -> Option<NodeIndex> {
    cfg.node_indices()
        .find(|&idx| cfg[idx].kind == StmtKind::Exit)
}

/// Find all nodes that are sinks (have DataLabel::Sink).
pub fn find_sink_nodes(cfg: &Cfg) -> Vec<NodeIndex> {
    cfg.node_indices()
        .filter(|&idx| {
            cfg[idx]
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(_)))
        })
        .collect()
}

/// Check if `dominator` dominates `target` in the given dominator tree.
pub fn dominates(doms: &Dominators<NodeIndex>, dominator: NodeIndex, target: NodeIndex) -> bool {
    if dominator == target {
        return true;
    }
    // Walk up the dominator tree from target
    let mut current = target;
    while let Some(idom) = doms.immediate_dominator(current) {
        if idom == current {
            // Reached root
            break;
        }
        if idom == dominator {
            return true;
        }
        current = idom;
    }
    false
}

/// Compute shortest distance (in hops) from `from` to `to`.
pub fn shortest_distance(cfg: &Cfg, from: NodeIndex, to: NodeIndex) -> Option<usize> {
    use std::collections::VecDeque;

    if from == to {
        return Some(0);
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((from, 0usize));
    visited.insert(from);

    while let Some((node, dist)) = queue.pop_front() {
        for succ in cfg.neighbors(node) {
            if succ == to {
                return Some(dist + 1);
            }
            if visited.insert(succ) {
                queue.push_back((succ, dist + 1));
            }
        }
    }

    None
}
