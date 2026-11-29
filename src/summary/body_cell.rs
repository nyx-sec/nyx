//! Cross-file callee bodies as [`super::GlobalSummaries`] stores them.
//!
//! A body loaded from the index stays MessagePack-encoded until something
//! reads it.  Its fingerprints, parameter count and block count are stored
//! beside the encoding, so the pass-2 reuse check, key reconciliation and
//! leaf lookup never decode it, and a rescan that reuses every unit decodes
//! and frees no body at all.

#[cfg(feature = "dynamic")]
use std::sync::OnceLock;

#[cfg(not(feature = "dynamic"))]
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Serialize, Serializer};

use super::deps::{self, Fp};
#[cfg(not(feature = "dynamic"))]
use crate::cfg::{Cfg, EdgeKind, NodeInfo};

use crate::taint::ssa_transfer::CalleeSsaBody;

/// A callee body in its persisted form: the MessagePack encoding plus the
/// facts readers need without decoding it.
#[derive(Clone, Debug)]
pub struct EncodedBody {
    pub bytes: Vec<u8>,
    pub param_count: usize,
    pub block_count: usize,
    /// [`deps::fp_value`] of the body.
    pub fp: Fp,
    /// [`deps::fp_value_rebased`] of the body over [`deps::POSITION_FIELDS`].
    pub shape_fp: Fp,
}

impl EncodedBody {
    /// Encode `body` and compute the facts stored beside it.
    pub fn encode(body: &CalleeSsaBody) -> Result<Self, rmp_serde::encode::Error> {
        Ok(Self {
            bytes: rmp_serde::to_vec_named(body)?,
            param_count: body.param_count,
            block_count: body.ssa.blocks.len(),
            fp: deps::fp_value(body),
            shape_fp: deps::fp_value_rebased(body, deps::POSITION_FIELDS),
        })
    }

    /// Decode the body and rebuild its proxy CFG.
    pub fn decode(&self) -> Result<CalleeSsaBody, rmp_serde::decode::Error> {
        decode_body(&self.bytes)
    }
}

fn decode_body(bytes: &[u8]) -> Result<CalleeSsaBody, rmp_serde::decode::Error> {
    let mut body: CalleeSsaBody = rmp_serde::from_slice(bytes)?;
    // Rehydrate a proxy Cfg from node_meta so the cross-file inline path
    // can index `cfg[inst.cfg_node]` uniformly.
    crate::taint::ssa_transfer::rebuild_body_graph(&mut body);
    Ok(body)
}

#[cfg(not(feature = "dynamic"))]
/// A fresh CFG can share its node weights with the body's immutable snapshots
/// until a caller needs the live graph. Every unmatched weight is retained.
type CompactGraph = petgraph::Graph<Option<Box<NodeInfo>>, EdgeKind>;

#[cfg(not(feature = "dynamic"))]
struct CompactBody {
    pending: Mutex<Option<(Box<CalleeSsaBody>, CompactGraph)>>,
    ready: OnceLock<Box<CalleeSsaBody>>,
    graph_capacity: (usize, usize),
}

#[cfg(not(feature = "dynamic"))]
impl CompactBody {
    fn new(body: Box<CalleeSsaBody>, graph: Cfg) -> Self {
        let graph_capacity = graph.capacity();
        let graph = graph.map_owned(
            |idx, weight| {
                let snapshot = body.node_meta.get(&(idx.index() as u32));
                if snapshot.is_some_and(|meta| meta.info == weight) {
                    None
                } else {
                    Some(Box::new(weight))
                }
            },
            |_, edge| edge,
        );
        Self {
            pending: Mutex::new(Some((body, graph))),
            ready: OnceLock::new(),
            graph_capacity,
        }
    }

    fn get(&self) -> &CalleeSsaBody {
        self.ready.get_or_init(|| {
            let (mut body, graph) = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("only the initializer takes a fresh body");
            let mut graph = graph.map_owned(
                |idx, weight| match weight {
                    Some(weight) => *weight,
                    None => body.node_meta[&(idx.index() as u32)].info.clone(),
                },
                |_, edge| edge,
            );
            graph.reserve_exact_nodes(self.graph_capacity.0 - graph.node_count());
            graph.reserve_exact_edges(self.graph_capacity.1 - graph.edge_count());
            body.body_graph = Some(graph);
            body
        })
    }
}

#[cfg(not(feature = "dynamic"))]
impl Serialize for CompactBody {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(body) = self.ready.get() {
            return body.serialize(serializer);
        }
        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((body, _)) = pending.as_ref() {
            // CalleeSsaBody deliberately omits its live CFG from serialization.
            return body.serialize(serializer);
        }
        drop(pending);
        // A reader is restoring the graph. Wait for it to publish the body.
        self.get().serialize(serializer)
    }
}

#[cfg(not(feature = "dynamic"))]
/// A proven scanner-owned body whose complete original graph is still live.
/// Keep its originally seeded empty map so the public helper reproduces the
/// same bucket layout and serialization order as eager capture on that body.
struct DeferredSnapshots {
    pending: Mutex<Option<Box<CalleeSsaBody>>>,
    ready: OnceLock<Box<CalleeSsaBody>>,
}

#[cfg(not(feature = "dynamic"))]
impl DeferredSnapshots {
    fn get(&self) -> &CalleeSsaBody {
        self.ready.get_or_init(|| {
            let mut body = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .expect("only the initializer takes the pending body");
            let graph = body.body_graph.take().expect("proved live graph");
            let captured = crate::taint::ssa_transfer::populate_node_meta(&mut body, &graph);
            assert!(captured, "all referenced nodes were validated at insertion");
            body.body_graph = Some(graph);
            body
        })
    }
}

#[cfg(not(feature = "dynamic"))]
#[derive(Clone)]
enum BodyData {
    Ready(Box<CalleeSsaBody>),
    Compact(Arc<CompactBody>),
    Deferred(Arc<DeferredSnapshots>),
    Encoded {
        bytes: Box<[u8]>,
        body: OnceLock<Option<Box<CalleeSsaBody>>>,
    },
}

#[cfg(feature = "dynamic")]
/// A body held in memory, or still encoded and decoded on first read.
#[derive(Clone)]
pub(super) struct BodyCell {
    param_count: usize,
    block_count: usize,
    /// The decoded body; `None` inside when the encoding does not decode.
    body: OnceLock<Option<CalleeSsaBody>>,
    encoded: Option<Box<[u8]>>,
}
#[cfg(not(feature = "dynamic"))]
#[derive(Clone)]
pub(super) struct BodyCell {
    param_count: usize,
    block_count: usize,
    data: BodyData,
}

impl BodyCell {
    #[cfg(not(feature = "dynamic"))]
    /// Keep externally supplied graphs, including the allocation layout of
    /// their individual node weights, exactly as the caller supplied them.
    pub(super) fn verbatim(body: CalleeSsaBody) -> Self {
        Self {
            param_count: body.param_count,
            block_count: body.ssa.blocks.len(),
            data: BodyData::Ready(Box::new(body)),
        }
    }

    pub(super) fn decoded(body: CalleeSsaBody) -> Self {
        #[cfg(feature = "dynamic")]
        let cell = Self {
            param_count: body.param_count,
            block_count: body.ssa.blocks.len(),
            body: OnceLock::new(),
            encoded: None,
        };

        #[cfg(feature = "dynamic")]
        let _ = cell.body.set(Some(body));

        #[cfg(feature = "dynamic")]
        {
            cell
        }

        #[cfg(not(feature = "dynamic"))]
        let param_count = body.param_count;

        #[cfg(not(feature = "dynamic"))]
        let block_count = body.ssa.blocks.len();

        #[cfg(not(feature = "dynamic"))]
        let mut body = Box::new(body);

        #[cfg(not(feature = "dynamic"))]
        let data = if !body.node_meta.is_empty()
            && let Some(graph) = body.body_graph.take()
        {
            BodyData::Compact(Arc::new(CompactBody::new(body, graph)))
        } else {
            BodyData::Ready(body)
        };

        #[cfg(not(feature = "dynamic"))]
        {
            Self {
                param_count,
                block_count,
                data,
            }
        }
    }

    #[cfg(not(feature = "dynamic"))]
    pub(super) fn unindexed(body: crate::taint::UnindexedCalleeBody) -> Self {
        match body {
            crate::taint::UnindexedCalleeBody::Captured(body) => Self::decoded(body),
            crate::taint::UnindexedCalleeBody::FromLiveGraph(body) => Self {
                param_count: body.param_count,
                block_count: body.ssa.blocks.len(),
                data: BodyData::Deferred(Arc::new(DeferredSnapshots {
                    pending: Mutex::new(Some(Box::new(body))),
                    ready: OnceLock::new(),
                })),
            },
        }
    }

    pub(super) fn encoded(body: EncodedBody) -> Self {
        #[cfg(feature = "dynamic")]
        {
            Self {
                param_count: body.param_count,
                block_count: body.block_count,
                body: OnceLock::new(),
                encoded: Some(body.bytes.into_boxed_slice()),
            }
        }

        #[cfg(not(feature = "dynamic"))]
        {
            Self {
                param_count: body.param_count,
                block_count: body.block_count,
                data: BodyData::Encoded {
                    bytes: body.bytes.into_boxed_slice(),
                    body: OnceLock::new(),
                },
            }
        }
    }

    pub(super) fn param_count(&self) -> usize {
        self.param_count
    }

    pub(super) fn block_count(&self) -> usize {
        self.block_count
    }

    #[cfg(feature = "dynamic")]
    #[cfg(test)]
    pub(super) fn is_decoded(&self) -> bool {
        self.body.get().is_some()
    }
    #[cfg(not(feature = "dynamic"))]
    pub(super) fn is_decoded(&self) -> bool {
        !matches!(&self.data, BodyData::Encoded {body, ..} if body.get().is_none())
    }

    #[cfg(feature = "dynamic")]
    /// The body, decoding it on first use.  `None` when the stored
    /// encoding does not decode (a damaged index row).
    pub(super) fn get(&self) -> Option<&CalleeSsaBody> {
        self.body
            .get_or_init(|| {
                let bytes = self.encoded.as_deref()?;
                decode_body(bytes)
                    .map_err(|e| tracing::warn!("failed to deserialize SSA body: {e}"))
                    .ok()
            })
            .as_ref()
    }
    #[cfg(not(feature = "dynamic"))]
    /// The body, restoring its complete fresh CFG or decoding a persisted
    /// body on first use. A damaged index row reads as absent.
    pub(super) fn get(&self) -> Option<&CalleeSsaBody> {
        match &self.data {
            BodyData::Ready(body) => Some(body),
            BodyData::Compact(compact) => Some(compact.get()),
            BodyData::Deferred(deferred) => Some(deferred.get()),
            BodyData::Encoded { bytes, body } => body
                .get_or_init(|| {
                    decode_body(bytes)
                        .map(Box::new)
                        .map_err(|e| tracing::warn!("failed to deserialize SSA body: {e}"))
                        .ok()
                })
                .as_deref(),
        }
    }
}

impl std::fmt::Debug for BodyCell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(feature = "dynamic")]
        {
            f.debug_struct("BodyCell")
                .field("param_count", &self.param_count)
                .field("block_count", &self.block_count)
                .field("decoded", &self.body.get().is_some())
                .finish()
        }

        #[cfg(not(feature = "dynamic"))]
        {
            f.debug_struct("BodyCell")
                .field("param_count", &self.param_count)
                .field("block_count", &self.block_count)
                .field("decoded", &self.is_decoded())
                .finish()
        }
    }
}

/// Serializes exactly as the body itself, so the fingerprint of an
/// in-memory cell equals [`EncodedBody::fp`] for the same body.
impl Serialize for BodyCell {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(not(feature = "dynamic"))]
        if let BodyData::Compact(compact) = &self.data {
            return compact.serialize(s);
        }

        match self.get() {
            Some(body) => body.serialize(s),
            None => s.serialize_none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(param_count: usize) -> CalleeSsaBody {
        crate::summary::tests::make_callee_body(3, param_count)
    }

    #[test]
    fn encoded_facts_match_the_body() {
        let b = body(2);
        let enc = EncodedBody::encode(&b).unwrap();
        assert_eq!(enc.param_count, 2);
        assert_eq!(enc.block_count, b.ssa.blocks.len());
        assert_eq!(enc.fp, deps::fp_value(&b));
        assert_eq!(
            enc.shape_fp,
            deps::fp_value_rebased(&b, deps::POSITION_FIELDS)
        );
    }

    #[test]
    fn decoded_body_has_the_stored_fingerprints() {
        let enc = EncodedBody::encode(&body(3)).unwrap();
        let back = enc.decode().unwrap();
        assert_eq!(deps::fp_value(&back), enc.fp);
        assert_eq!(
            deps::fp_value_rebased(&back, deps::POSITION_FIELDS),
            enc.shape_fp
        );
    }

    #[test]
    fn cell_serializes_as_its_body() {
        let b = body(1);
        let fp = deps::fp_value(&b);
        assert_eq!(deps::fp_value(&BodyCell::decoded(b.clone())), fp);
        let lazy = BodyCell::encoded(EncodedBody::encode(&b).unwrap());
        #[cfg(feature = "dynamic")]
        assert!(lazy.body.get().is_none(), "encoded cell starts undecoded");

        #[cfg(not(feature = "dynamic"))]
        assert!(!lazy.is_decoded(), "encoded cell starts undecoded");

        assert_eq!(deps::fp_value(&lazy), fp);
        assert_eq!(lazy.get().map(|b| b.param_count), Some(1));
    }

    #[cfg(not(feature = "dynamic"))]
    // Include a gap in node_meta, a disagreeing snapshot, and metadata outside
    // the graph. The CFG also has a self loop, parallel edges and a back edge.
    fn body_with_graph() -> CalleeSsaBody {
        use crate::taint::ssa_transfer::CrossFileNodeMeta;
        let mut body = body(2);
        let mut graph = Cfg::with_capacity(13, 17);
        let nodes = ["entry", "branch", "middle", "exit"].map(|name| {
            graph.add_node(NodeInfo {
                condition_vars: vec![name.into()],
                ..Default::default()
            })
        });
        graph.add_edge(nodes[0], nodes[1], EdgeKind::Seq);
        graph.add_edge(nodes[1], nodes[2], EdgeKind::True);
        graph.add_edge(nodes[1], nodes[2], EdgeKind::False);
        graph.add_edge(nodes[2], nodes[2], EdgeKind::Back);
        graph.add_edge(nodes[2], nodes[1], EdgeKind::Back);
        graph.add_edge(nodes[2], nodes[3], EdgeKind::Exception);
        let mut divergent = graph[nodes[2]].clone();
        divergent.implicit_return = true;
        for (index, info) in [
            (0, graph[nodes[0]].clone()),
            (2, divergent),
            (3, graph[nodes[3]].clone()),
            (99, NodeInfo::default()),
        ] {
            body.node_meta.insert(index, CrossFileNodeMeta { info });
        }
        body.body_graph = Some(graph);
        body
    }

    #[cfg(not(feature = "dynamic"))]
    fn assert_graph(actual: &Cfg, expected: &Cfg) {
        use petgraph::visit::EdgeRef;
        assert_eq!(actual.capacity(), expected.capacity());
        assert!(actual.node_weights().eq(expected.node_weights()));
        assert!(actual.edge_indices().eq(expected.edge_indices()));
        for id in expected.edge_indices() {
            assert_eq!(actual[id], expected[id]);
            assert_eq!(actual.edge_endpoints(id), expected.edge_endpoints(id));
        }
        for node in expected.node_indices() {
            for dir in [petgraph::Incoming, petgraph::Outgoing] {
                assert!(
                    actual
                        .edges_directed(node, dir)
                        .map(|e| e.id())
                        .eq(expected.edges_directed(node, dir).map(|e| e.id()))
                );
            }
        }
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn fresh_graph_shares_only_identical_snapshots_and_roundtrips_in_either_read_order() {
        for serialize_first in [true, false] {
            let body = body_with_graph();
            let json = serde_json::to_vec(&body).unwrap();
            let packed = rmp_serde::to_vec_named(&body).unwrap();
            let enc = EncodedBody::encode(&body).unwrap();
            let expected_meta = body.node_meta.clone();
            // Graph::clone need not retain spare capacity.
            let expected_graph = body_with_graph().body_graph.unwrap();
            let cell = BodyCell::decoded(body);
            let BodyData::Compact(compact) = &cell.data else {
                panic!("expected a compact graph")
            };
            {
                let pending = compact.pending.lock().unwrap();
                let graph = &pending.as_ref().unwrap().1;
                assert!(
                    graph
                        .node_weights()
                        .map(Option::is_some)
                        .eq([false, true, true, false])
                );
            }
            if serialize_first {
                assert_eq!(serde_json::to_vec(&cell).unwrap(), json);
                assert_eq!(rmp_serde::to_vec_named(&cell).unwrap(), packed);
                assert_eq!(deps::fp_value(&cell), enc.fp);
                assert_eq!(
                    deps::fp_value_rebased(&cell, deps::POSITION_FIELDS),
                    enc.shape_fp
                );
                assert!(compact.ready.get().is_none());
            }
            let restored = cell.get().unwrap();
            assert_eq!(restored.node_meta, expected_meta);
            assert_graph(restored.body_graph.as_ref().unwrap(), &expected_graph);
            assert_eq!(serde_json::to_vec(&cell).unwrap(), json);
            assert_eq!(rmp_serde::to_vec_named(&cell).unwrap(), packed);
            assert_eq!(deps::fp_value(&cell), enc.fp);
            assert_eq!(
                deps::fp_value_rebased(&cell, deps::POSITION_FIELDS),
                enc.shape_fp
            );
            assert!(compact.pending.lock().unwrap().is_none());
        }
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn public_insertion_keeps_equal_weights_with_distinct_allocation_layouts() {
        use crate::summary::GlobalSummaries;
        use crate::symbol::FuncKey;
        let mut body = body_with_graph();
        let graph = body.body_graph.as_mut().unwrap();
        let node = petgraph::graph::NodeIndex::new(0);
        graph[node].condition_vars.reserve(40);
        graph[node].condition_vars[0].reserve(50);
        let capacities = (
            graph[node].condition_vars.capacity(),
            graph[node].condition_vars[0].capacity(),
        );
        assert_eq!(graph[node], body.node_meta[&0].info);
        assert_ne!(
            capacities.0,
            body.node_meta[&0].info.condition_vars.capacity()
        );
        let key = FuncKey::default();
        let mut summaries = GlobalSummaries::default();
        summaries.insert_body(key.clone(), body);
        let graph = summaries
            .get_body(&key)
            .unwrap()
            .body_graph
            .as_ref()
            .unwrap();
        assert_eq!(
            (
                graph[node].condition_vars.capacity(),
                graph[node].condition_vars[0].capacity()
            ),
            capacities
        );
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn cloned_cells_publish_one_graph_during_concurrent_reads_and_serialization() {
        let body = body_with_graph();
        let expected = serde_json::to_vec(&body).unwrap();
        let expected_graph = body_with_graph().body_graph.unwrap();
        let cell = BodyCell::decoded(body);
        let clone = cell.clone();
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for (i, reader) in [&cell, &clone, &cell, &clone].into_iter().enumerate() {
                let (barrier, expected, expected_graph) = (&barrier, &expected, &expected_graph);
                scope.spawn(move || {
                    barrier.wait();
                    if i % 2 == 0 {
                        assert_eq!(&serde_json::to_vec(reader).unwrap(), expected);
                    } else {
                        assert_graph(
                            reader.get().unwrap().body_graph.as_ref().unwrap(),
                            expected_graph,
                        );
                    }
                });
            }
        });
        assert!(std::ptr::eq(cell.get().unwrap(), clone.get().unwrap()));
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn deferred_snapshots_keep_seeded_wire_order_across_first_reads() {
        use crate::taint::{UnindexedCalleeBody, ssa_transfer::populate_node_meta};
        for serialize_first in [false, true] {
            let mut body = body_with_graph();
            body.node_meta.clear();
            for (i, block) in body.ssa.blocks.iter_mut().enumerate() {
                block.body[0].cfg_node = petgraph::graph::NodeIndex::new(i);
            }
            let mut eager = body.clone();
            let original_graph = body.body_graph.as_ref().unwrap();
            assert!(populate_node_meta(&mut eager, original_graph));
            let json = serde_json::to_vec(&eager).unwrap();
            let named = rmp_serde::to_vec_named(&eager).unwrap();
            let cell = BodyCell::unindexed(UnindexedCalleeBody::FromLiveGraph(body));
            let other = cell.clone();
            let BodyData::Deferred(deferred) = &cell.data else {
                panic!("expected a deferred cell")
            };
            assert!(deferred.ready.get().is_none());
            if serialize_first {
                assert_eq!(rmp_serde::to_vec_named(&cell).unwrap(), named);
            }
            assert_eq!(other.get().unwrap().node_meta, eager.node_meta);
            assert!(std::ptr::eq(cell.get().unwrap(), other.get().unwrap()));
            assert_eq!(serde_json::to_vec(&cell).unwrap(), json);
            assert_eq!(rmp_serde::to_vec_named(&cell).unwrap(), named);
            assert_eq!(deps::fp_value(&cell), deps::fp_value(&eager));
            assert_eq!(
                deps::fp_value_rebased(&cell, deps::POSITION_FIELDS),
                deps::fp_value_rebased(&eager, deps::POSITION_FIELDS)
            );
        }
    }

    #[cfg(not(feature = "dynamic"))]
    #[test]
    fn concurrent_deferred_capture_publishes_one_map() {
        use crate::taint::{UnindexedCalleeBody, ssa_transfer::populate_node_meta};
        let mut body = body_with_graph();
        body.node_meta.clear();
        let mut eager = body.clone();
        assert!(populate_node_meta(
            &mut eager,
            body.body_graph.as_ref().unwrap()
        ));
        let json = serde_json::to_vec(&eager).unwrap();
        let cell = BodyCell::unindexed(UnindexedCalleeBody::FromLiveGraph(body));
        let other = cell.clone();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                assert_eq!(serde_json::to_vec(&cell).unwrap(), json);
            });
            scope.spawn(|| {
                barrier.wait();
                assert_eq!(other.get().unwrap().node_meta, eager.node_meta);
            });
        });
        assert!(std::ptr::eq(cell.get().unwrap(), other.get().unwrap()));
    }

    #[test]
    fn damaged_encoding_reads_as_absent() {
        let mut enc = EncodedBody::encode(&body(1)).unwrap();
        enc.bytes.truncate(3);
        let cell = BodyCell::encoded(enc);
        assert_eq!(cell.param_count(), 1);
        assert!(cell.get().is_none());
    }
}
