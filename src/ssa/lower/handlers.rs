use super::blocks::compute_entry_reachable;
use crate::cfg::Cfg;
use crate::ssa::ir::SsaValue;
use petgraph::algo::dominators::simple_fast;
use petgraph::graph::{Graph, NodeIndex};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Reaching definitions for catch handlers.
///
/// Exception edges are stripped before renaming, so a handler is an orphan
/// block that the dominator walk never enters.  Its variable stacks are
/// seeded from here instead.  While the main walk (and the walks of the
/// handlers themselves) pass each node that can raise into a handler, the
/// values on top of the variable stacks are recorded for that handler.  When
/// the handler is renamed, a variable that was live at its exception sources
/// resolves to those values: one value directly, several through an `Assign`
/// that merges them (a phi without predecessors).
pub(super) struct HandlerSeeds {
    /// Exception-raising CFG node -> SSA blocks of the handlers it can enter.
    sources: FxHashMap<NodeIndex, SmallVec<[usize; 2]>>,
    /// Variable names the handler domains read, sorted.  Only these are
    /// recorded, which keeps the work proportional to what a handler can see.
    names: Vec<String>,
    /// Per handler block: variable -> values on top of its stack at each
    /// exception source, in value order.
    pub(super) live: Vec<BTreeMap<String, BTreeSet<SsaValue>>>,
    /// Per handler block: the blocks holding its exception sources.
    source_blocks: Vec<Vec<usize>>,
}

impl HandlerSeeds {
    pub(super) fn new(
        cfg: &Cfg,
        blocks_nodes: &[Vec<NodeIndex>],
        block_of_node: &FxHashMap<NodeIndex, usize>,
        block_succs: &[Vec<usize>],
        exception_edges: &[(NodeIndex, NodeIndex)],
    ) -> Self {
        let num_blocks = blocks_nodes.len();
        let mut sources: FxHashMap<NodeIndex, SmallVec<[usize; 2]>> = FxHashMap::default();
        let mut source_blocks: Vec<Vec<usize>> = Vec::new();
        for &(src, handler) in exception_edges {
            let (Some(&src_blk), Some(&handler_blk)) =
                (block_of_node.get(&src), block_of_node.get(&handler))
            else {
                continue;
            };
            let hs = sources.entry(src).or_default();
            if !hs.contains(&handler_blk) {
                hs.push(handler_blk);
            }
            if source_blocks.is_empty() {
                source_blocks = vec![Vec::new(); num_blocks];
            }
            if !source_blocks[handler_blk].contains(&src_blk) {
                source_blocks[handler_blk].push(src_blk);
            }
        }
        if sources.is_empty() {
            return HandlerSeeds {
                sources,
                names: Vec::new(),
                live: Vec::new(),
                source_blocks,
            };
        }

        // Names read anywhere a handler can see: blocks that only an
        // exception edge reaches, and everything they lead to.
        let entry_reachable = compute_entry_reachable(num_blocks, block_succs);
        let mut names: BTreeSet<String> = BTreeSet::new();
        for (blk, nodes) in blocks_nodes.iter().enumerate() {
            if entry_reachable[blk] {
                continue;
            }
            for &node in nodes {
                collect_read_names(&cfg[node], &mut names);
            }
        }
        HandlerSeeds {
            sources,
            names: names.into_iter().collect(),
            live: vec![BTreeMap::new(); num_blocks],
            source_blocks,
        }
    }

    /// Record the values live before `node` raises, for every handler it can
    /// enter.  Called before the node's own definitions are pushed: when it
    /// raises, those never happen.
    pub(super) fn record(
        &mut self,
        node: NodeIndex,
        var_stacks: &FxHashMap<String, Vec<SsaValue>>,
    ) {
        let Some(handlers) = self.sources.get(&node) else {
            return;
        };
        for name in &self.names {
            let Some(&top) = var_stacks.get(name).and_then(|s| s.last()) else {
                continue;
            };
            for &h in handlers {
                self.live[h].entry(name.clone()).or_default().insert(top);
            }
        }
    }

    /// Order in which to rename the orphan handler `entries`: a handler whose
    /// exception sources sit inside another handler comes after it, so the
    /// outer handler's definitions are recorded before they are read.  Ties
    /// and cycles fall back to block order.
    pub(super) fn handler_order(
        &self,
        entries: &[usize],
        block_succs: &[Vec<usize>],
        entry_reachable: &[bool],
    ) -> Vec<usize> {
        if self.source_blocks.is_empty() || entries.len() < 2 {
            return entries.to_vec();
        }
        // Blocks each entry leads to without leaving the orphan domain.
        let domain_of = |entry: usize| -> FxHashSet<usize> {
            let mut seen: FxHashSet<usize> = FxHashSet::default();
            let mut stack = vec![entry];
            seen.insert(entry);
            while let Some(b) = stack.pop() {
                for &s in &block_succs[b] {
                    if !entry_reachable[s] && seen.insert(s) {
                        stack.push(s);
                    }
                }
            }
            seen
        };
        let domains: Vec<FxHashSet<usize>> = entries.iter().map(|&e| domain_of(e)).collect();
        // deps[i]: entries (by index) whose domain holds a source of entries[i].
        let deps: Vec<Vec<usize>> = entries
            .iter()
            .enumerate()
            .map(|(i, &e)| {
                (0..entries.len())
                    .filter(|&j| {
                        j != i
                            && self.source_blocks[e]
                                .iter()
                                .any(|sb| domains[j].contains(sb))
                    })
                    .collect()
            })
            .collect();
        let mut done = vec![false; entries.len()];
        let mut order = Vec::with_capacity(entries.len());
        while order.len() < entries.len() {
            let next = (0..entries.len())
                .find(|&i| !done[i] && deps[i].iter().all(|&d| done[d]))
                .or_else(|| (0..entries.len()).find(|&i| !done[i]))
                .expect("an entry is left");
            done[next] = true;
            order.push(entries[next]);
        }
        order
    }
}

/// Variable names a CFG node reads, plus the root of each dotted path.
fn collect_read_names(info: &crate::cfg::NodeInfo, names: &mut BTreeSet<String>) {
    let mut add = |n: &str| {
        names.insert(n.to_string());
        if let Some((root, _)) = n.split_once('.') {
            names.insert(root.to_string());
        }
    };
    for u in &info.taint.uses {
        add(u);
    }
    for group in &info.call.arg_uses {
        for u in group {
            add(u);
        }
    }
    if let Some(r) = &info.call.receiver {
        add(r);
    }
    for v in &info.condition_vars {
        add(v);
    }
    if let Some(callee) = &info.call.callee {
        if let Some((root, _)) = callee.split_once('.') {
            names.insert(root.to_string());
        }
    }
}

/// Build a dominator-tree children list restricted to the orphan domain.
///
/// The main `simple_fast` walk is rooted at block 0 and never reaches orphan
/// blocks (catch entries + their internal subtree), so they have no entry in
/// the global dominator tree and their internal successors are never renamed.
/// Here we construct a fresh block graph containing a virtual super-root that
/// reaches every orphan *entry* (an orphan-domain block with no predecessors),
/// plus the orphan-domain blocks and the edges among them.  Edges that leave
/// the orphan domain (e.g. a catch arm flowing into the entry-reachable
/// post-`try` join) are dropped: those target blocks were already processed by
/// the main walk and act as boundaries.  Running `simple_fast` over this graph
/// yields a dominator tree whose `children[entry]` lists the catch's internal
/// dominator-tree successors, letting `process_block` recurse through the whole
/// handler body.
///
/// Returned vector is indexed by real block id (length `num_blocks`); entries
/// for entry-reachable blocks stay empty.
pub(super) fn build_orphan_dom_tree_children(
    num_blocks: usize,
    block_succs: &[Vec<usize>],
    block_preds: &[Vec<usize>],
    entry_reachable: &[bool],
) -> Vec<Vec<usize>> {
    let mut children: Vec<Vec<usize>> = vec![vec![]; num_blocks];

    // Collect orphan-domain blocks (unreachable from entry).
    let orphan_blocks: Vec<usize> = (0..num_blocks).filter(|&b| !entry_reachable[b]).collect();
    if orphan_blocks.is_empty() {
        return children;
    }

    // Build a graph: virtual root node + one node per orphan-domain block.
    // Node weight stores the real block id; the virtual root uses a sentinel
    // (u32::MAX) that maps to no real block.
    let mut g: Graph<u32, ()> = Graph::new();
    let root = g.add_node(u32::MAX);
    let mut node_of_block: HashMap<usize, NodeIndex> = HashMap::new();
    for &b in &orphan_blocks {
        node_of_block.insert(b, g.add_node(b as u32));
    }

    for &b in &orphan_blocks {
        let bn = node_of_block[&b];
        // Orphan entries (no real predecessors) hang off the virtual root.
        if block_preds[b].is_empty() {
            g.add_edge(root, bn, ());
        }
        // Intra-orphan-domain edges.  Targets that escape the orphan domain
        // are boundaries (already processed) and are not added.
        for &s in &block_succs[b] {
            if let Some(&sn) = node_of_block.get(&s) {
                g.add_edge(bn, sn, ());
            }
        }
    }

    let doms = simple_fast(&g, root);
    for &b in &orphan_blocks {
        let bn = node_of_block[&b];
        if let Some(idom) = doms.immediate_dominator(bn) {
            // Skip blocks whose immediate dominator is the virtual root: these
            // are the orphan entries, processed directly by the caller's loop.
            let idom_w = g[idom];
            if idom_w != u32::MAX {
                children[idom_w as usize].push(b);
            }
        }
    }

    children
}
