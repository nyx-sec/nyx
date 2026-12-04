//! Lifetime summaries of C / C++ functions (pass 1).
//!
//! For each plain function, a forward pass over its own CFG follows the
//! values of its parameters (`p`) and the pointers it loads from them (`*p`,
//! `p[i]`, `p->f`, `s.f`), keyed by parameter position, through copies and
//! casts.  A name that is assigned anything else stops holding the value, so
//! `fclose(f)` after `f = fopen(..)` is not a release of the parameter `f`.
//!
//! What it records per slot (see [`ParamLifetime`]): released on every path
//! to the exit or on some, read through, stored or returned, handed to a
//! call (kept as a forward for pass 2), or used in a way it cannot follow.
//! A path on which the slot was tested null counts as releasing it, so
//! `if (p) free(p);` releases `p` on every path.

use super::engine::{self, Transfer};
use super::lattice::Lattice;
use crate::cfg::{BodyCfg, BodyKind, CalleeNesting, Cfg, EdgeKind, NodeInfo, RhsShape, StmtKind};
use crate::cfg_analysis::rules;
pub use crate::summary::lifetime::LifetimeResolver;
use crate::summary::lifetime::{LifetimeForward, LocalLifetimes, ParamLifetime, Release};
use crate::symbol::Lang;
use petgraph::graph::NodeIndex;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Functions with more parameters than this are not summarised.
const MAX_PARAMS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Slot {
    param: u32,
    inner: bool,
}

/// Where a slot went: a release, or argument `arg` of the call at `node`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Site {
    Release,
    Call { node: u32, arg: u32 },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ProbeState {
    reached: bool,
    /// Names and the slots each may hold here.
    held: BTreeMap<String, BTreeSet<Slot>>,
    /// Handed to a site on every path so far.
    every: BTreeSet<(Slot, Site)>,
    /// Handed to a site on some path so far.
    some: BTreeSet<(Slot, Site)>,
    /// Tested null on every path so far.
    null: BTreeSet<Slot>,
    /// Parameters written through (`*p = v`): what a later `*p` loads is
    /// not the caller's pointer any more.
    clobbered: BTreeSet<u32>,
}

impl Lattice for ProbeState {
    fn bot() -> Self {
        Self::default()
    }

    fn join(&self, other: &Self) -> Self {
        if !self.reached {
            return other.clone();
        }
        if !other.reached {
            return self.clone();
        }
        let mut held = self.held.clone();
        for (name, slots) in &other.held {
            held.entry(name.clone()).or_default().extend(slots);
        }
        let covers = |side: &ProbeState, mark: &(Slot, Site)| {
            side.every.contains(mark) || side.null.contains(&mark.0)
        };
        let every = self
            .every
            .union(&other.every)
            .filter(|m| covers(self, m) && covers(other, m))
            .copied()
            .collect();
        ProbeState {
            reached: true,
            held,
            every,
            some: self.some.union(&other.some).copied().collect(),
            null: self.null.intersection(&other.null).copied().collect(),
            clobbered: self.clobbered.union(&other.clobbered).copied().collect(),
        }
    }

    fn leq(&self, other: &Self) -> bool {
        self.join(other) == *other
    }
}

#[derive(Clone, Debug)]
enum ProbeEvent {
    Deref(Slot),
    Escape(Slot),
    Unknown(Slot),
    Release(Slot),
    Call {
        slot: Slot,
        node: u32,
        callee: String,
        arity: u32,
        arg: u32,
        address: bool,
    },
    Exit {
        every: BTreeSet<(Slot, Site)>,
        some: BTreeSet<(Slot, Site)>,
        null: BTreeSet<Slot>,
    },
}

struct Probe {
    lang: Lang,
}

impl Probe {
    fn pairs(&self) -> impl Iterator<Item = &'static rules::ResourcePair> {
        // A mutex is not memory: unlocking one through a parameter says
        // nothing about the lifetime of what the caller passed.
        rules::resource_pairs(self.lang)
            .iter()
            .filter(|p| p.resource_name != "mutex")
    }

    fn is_release(&self, callee: &str) -> bool {
        self.pairs().any(|p| {
            p.release
                .iter()
                .any(|r| super::transfer::callee_matches_pub(callee, r))
        })
    }

    fn is_acquire(&self, callee: &str) -> bool {
        self.pairs().any(|p| {
            p.acquire
                .iter()
                .any(|a| super::transfer::acquire_callee_matches(self.lang, callee, a))
        })
    }
}

fn slots_of(state: &ProbeState, name: &str) -> Vec<Slot> {
    state
        .held
        .get(name)
        .map(|s| s.iter().copied().collect())
        .unwrap_or_default()
}

fn plain_local(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether argument `j` of the call is exactly `name` (through parentheses
/// and casts), as for `free(p)` or `delete p`.
fn whole_arg(info: &NodeInfo, j: usize, name: &str) -> bool {
    (j < 64 && info.call.arg_bare_names & (1u64 << j) != 0)
        || info.pointer_reads.as_deref().is_some_and(|r| {
            r.passed
                .iter()
                .any(|p| p.whole && p.arg == j && p.name == name)
        })
}

/// The root name of a store target and whether the store goes through it
/// (`*p`, `p->f`, `p[i]`) rather than into it (`s.f`).
fn store_root(def: &str) -> Option<(&str, bool)> {
    let starred = def.starts_with('*');
    let def = def.trim_start_matches('*');
    let end = def
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(def.len());
    let base = &def[..end];
    let rest = &def[end..];
    if base.is_empty() || (rest.is_empty() && !starred) {
        return None;
    }
    Some((
        base,
        starred || rest.starts_with("->") || rest.starts_with('['),
    ))
}

impl Transfer<ProbeState> for Probe {
    type Event = ProbeEvent;

    fn apply(
        &self,
        node: NodeIndex,
        info: &NodeInfo,
        edge: Option<EdgeKind>,
        mut state: ProbeState,
    ) -> (ProbeState, Vec<ProbeEvent>) {
        let mut events = Vec::new();
        if info.kind == StmtKind::Exit {
            events.push(ProbeEvent::Exit {
                every: state.every.clone(),
                some: state.some.clone(),
                null: state.null.clone(),
            });
            return (state, events);
        }
        if state.held.is_empty() {
            return (state, events);
        }

        let mut explained: BTreeSet<String> = info.call.unevaluated_names.iter().cloned().collect();
        let mut marks: Vec<(Slot, Site)> = Vec::new();
        let reads = info.pointer_reads.as_deref();

        // Reads and writes through a name.
        if let Some(r) = reads {
            for name in &r.deref {
                for s in slots_of(&state, name) {
                    events.push(ProbeEvent::Deref(s));
                }
                explained.insert(name.clone());
            }
        }

        let callee = info
            .call
            .callee
            .as_deref()
            .filter(|_| info.kind == StmtKind::Call);
        let mut call_defines_nothing_tracked = false;
        if callee == Some("__index_set__") {
            // `a[i] = v`: a write through `a`; `v` is kept in that memory.
            if let Some(base) = info.call.receiver.as_deref() {
                for s in slots_of(&state, base) {
                    events.push(ProbeEvent::Deref(s));
                    if !s.inner {
                        state.clobbered.insert(s.param);
                    }
                }
                explained.insert(base.to_string());
            }
            for (j, arg) in info.call.arg_uses.iter().enumerate() {
                for name in arg {
                    for s in slots_of(&state, name) {
                        events.push(if j == 0 {
                            ProbeEvent::Unknown(s)
                        } else {
                            ProbeEvent::Escape(s)
                        });
                    }
                    explained.insert(name.clone());
                }
            }
        } else if let Some(callee) = callee {
            let lower = callee.to_ascii_lowercase();
            let own = info.call.callee_nesting == CalleeNesting::Own;
            let release = own && self.is_release(&lower);
            let acquire = own && !release && self.is_acquire(&lower);
            // `delete p` has no argument list; its operand is the one
            // pointer it receives.
            let delete_operand: Vec<Vec<String>>;
            let arg_uses: &[Vec<String>] = if info.call.arg_uses.is_empty() && callee == "delete" {
                delete_operand = reads
                    .into_iter()
                    .flat_map(|r| r.passed.iter())
                    .filter(|p| p.callee == "delete" && p.whole && p.arg == 0)
                    .map(|p| vec![p.name.clone()])
                    .take(1)
                    .collect();
                &delete_operand
            } else {
                &info.call.arg_uses
            };
            let arity = arg_uses.len() as u32;
            for (j, arg) in arg_uses.iter().enumerate() {
                let projected = j < 64 && info.call.arg_projection_mask & (1u64 << j) != 0;
                for name in arg {
                    let slots = slots_of(&state, name);
                    if slots.is_empty() || info.call.unevaluated_names.contains(name) {
                        continue;
                    }
                    explained.insert(name.clone());
                    let single = arg.len() == 1;
                    let bare = whole_arg(info, j, name);
                    let address = single
                        && !bare
                        && !projected
                        && info.call.out_param_names.iter().any(|n| n == name);
                    let loaded = single
                        && !bare
                        && (projected || reads.is_some_and(|r| r.deref.contains(name)));
                    for s in slots {
                        if !own || acquire {
                            events.push(ProbeEvent::Unknown(s));
                        } else if release && bare && single {
                            events.push(ProbeEvent::Release(s));
                            marks.push((s, Site::Release));
                        } else if release && loaded && !s.inner {
                            // `free(p->buf)`, `free(*pp)`, `free(a[i])`.
                            let inner = Slot {
                                param: s.param,
                                inner: true,
                            };
                            if !state.clobbered.contains(&s.param) {
                                events.push(ProbeEvent::Release(inner));
                                marks.push((inner, Site::Release));
                            }
                        } else if !release && (bare && single || address) {
                            let site = Site::Call {
                                node: node.index() as u32,
                                arg: j as u32,
                            };
                            events.push(ProbeEvent::Call {
                                slot: s,
                                node: node.index() as u32,
                                callee: callee.to_string(),
                                arity,
                                arg: j as u32,
                                address,
                            });
                            marks.push((s, site));
                        } else if !release && loaded && !s.inner {
                            // `g(*pp)`: the callee gets the loaded pointer.
                            events.push(ProbeEvent::Unknown(Slot {
                                param: s.param,
                                inner: true,
                            }));
                        } else {
                            events.push(ProbeEvent::Unknown(s));
                        }
                    }
                }
            }
            // `g(&d)` may store a new pointer into `d`.
            for name in &info.call.out_param_names {
                state.held.remove(name);
            }
            call_defines_nothing_tracked = true;
        }

        // Assignments.
        if let Some(def) = info.taint.defines.as_deref() {
            let rhs: Vec<&String> = info
                .taint
                .uses
                .iter()
                .filter(|u| state.held.contains_key(u.as_str()))
                .collect();
            let plain = plain_local(def) && !info.escaping_store;
            if call_defines_nothing_tracked {
                // A call result holds no slot: what the callee does with its
                // arguments is in the forwards above.
                state.held.remove(def);
            } else if plain {
                let mut next: BTreeSet<Slot> = BTreeSet::new();
                for name in &rhs {
                    if name.as_str() == def && info.rmw_assign {
                        // `p++`, `p += n`: still the same block.
                        next.extend(slots_of(&state, name));
                        explained.insert((*name).clone());
                        continue;
                    }
                    let slots = slots_of(&state, name);
                    match info.rhs_shape {
                        RhsShape::Whole | RhsShape::CastView => next.extend(slots),
                        RhsShape::Projection => {
                            for s in slots {
                                events.push(ProbeEvent::Deref(s));
                                if !s.inner && !state.clobbered.contains(&s.param) {
                                    next.insert(Slot {
                                        param: s.param,
                                        inner: true,
                                    });
                                }
                            }
                        }
                        RhsShape::SubObject | RhsShape::Aggregate => {
                            for s in slots {
                                events.push(ProbeEvent::Unknown(s));
                            }
                        }
                    }
                    explained.insert((*name).clone());
                }
                if next.is_empty() {
                    state.held.remove(def);
                } else {
                    state.held.insert(def.to_string(), next);
                }
            } else {
                // A store into a field, a global, a container or through a
                // pointer keeps the value past the call.
                let target = store_root(def);
                for name in &rhs {
                    if Some(name.as_str()) == target.map(|t| t.0) {
                        continue;
                    }
                    for s in slots_of(&state, name) {
                        events.push(ProbeEvent::Escape(s));
                    }
                    explained.insert((*name).clone());
                }
                if let Some((base, through)) = target {
                    for s in slots_of(&state, base) {
                        if through {
                            events.push(ProbeEvent::Deref(s));
                        }
                        if !s.inner {
                            state.clobbered.insert(s.param);
                        }
                    }
                    explained.insert(base.to_string());
                }
            }
        }
        for extra in &info.taint.extra_defines {
            state.held.remove(extra);
        }

        // `return p;` hands the pointer back to the caller.
        if info.kind == StmtKind::Return {
            let returned = reads
                .and_then(|r| r.returned.clone())
                .into_iter()
                .chain(info.returned_idents.iter().cloned());
            for name in returned {
                for s in slots_of(&state, &name) {
                    events.push(ProbeEvent::Escape(s));
                }
                explained.insert(name);
            }
        }

        // `if (p)`, `if (!p)`, `p == NULL`: only the value is tested.
        if let Some(nc) = &info.null_check
            && state.held.contains_key(&nc.var)
        {
            explained.insert(nc.var.clone());
            if edge == Some(nc.null_edge()) {
                state.null.extend(slots_of(&state, &nc.var));
            }
        }

        // `&p` kept anywhere but a call argument lets anything write `p`.
        if let Some(r) = reads {
            for name in &r.addressed {
                if explained.contains(name) {
                    continue;
                }
                for s in slots_of(&state, name) {
                    events.push(ProbeEvent::Unknown(s));
                }
                explained.insert(name.clone());
            }
        }

        // Any other mention is something the summary cannot follow.
        let mentioned = info
            .taint
            .uses
            .iter()
            .chain(info.condition_vars.iter())
            .chain(info.call.arg_uses.iter().flatten());
        for name in mentioned {
            if explained.contains(name) {
                continue;
            }
            for s in slots_of(&state, name) {
                events.push(ProbeEvent::Unknown(s));
            }
        }

        for mark in marks {
            state.every.insert(mark);
            state.some.insert(mark);
        }
        (state, events)
    }
}

/// The lifetime summary of `body` when it is a plain C / C++ function whose
/// parameters can be read by position; `None` otherwise.
pub fn summarise_body(body: &BodyCfg, lang: Lang) -> Option<Vec<ParamLifetime>> {
    if !matches!(lang, Lang::C | Lang::Cpp) || body.meta.kind != BodyKind::NamedFunction {
        return None;
    }
    let key = body.meta.func_key.as_ref()?;
    let params = &body.meta.params;
    // A free function, also inside a C++ namespace; never a method, whose
    // calls name a receiver the argument positions do not count.
    if key.kind != crate::symbol::FuncKind::Function
        || params.len() != body.meta.param_count
        || params.len() > MAX_PARAMS
        || params.iter().any(|p| !plain_local(p))
    {
        return None;
    }
    let mut initial = ProbeState {
        reached: true,
        ..ProbeState::default()
    };
    for (k, p) in params.iter().enumerate() {
        initial.held.entry(p.clone()).or_default().insert(Slot {
            param: k as u32,
            inner: false,
        });
    }
    let probe = Probe { lang };
    let result = engine::run_forward(&body.graph, body.entry, &probe, initial);
    if !result.converged {
        return None;
    }

    let mut out: BTreeMap<Slot, ParamLifetime> = BTreeMap::new();
    fn entry(out: &mut BTreeMap<Slot, ParamLifetime>, s: Slot) -> &mut ParamLifetime {
        out.entry(s)
            .or_insert_with(|| ParamLifetime::new(s.param, s.inner))
    }
    // Sites reached on every path to an exit.
    let mut at_exit: Option<BTreeSet<(Slot, Site)>> = None;
    let mut calls: BTreeMap<(Slot, u32, u32), LifetimeForward> = BTreeMap::new();
    let mut released: BTreeSet<Slot> = BTreeSet::new();
    for event in &result.events {
        match event {
            ProbeEvent::Deref(s) => entry(&mut out, *s).deref = true,
            ProbeEvent::Escape(s) => entry(&mut out, *s).escape = true,
            ProbeEvent::Unknown(s) => entry(&mut out, *s).unknown = true,
            ProbeEvent::Release(s) => {
                released.insert(*s);
            }
            ProbeEvent::Call {
                slot,
                node,
                callee,
                arity,
                arg,
                address,
            } => {
                calls
                    .entry((*slot, *node, *arg))
                    .or_insert_with(|| LifetimeForward {
                        callee: callee.clone(),
                        arity: *arity,
                        arg: *arg,
                        address: *address,
                        every_path: false,
                    });
            }
            ProbeEvent::Exit { every, some, null } => {
                // A slot tested null on the way out owes nothing there.
                let covered: BTreeSet<(Slot, Site)> = some
                    .iter()
                    .filter(|m| every.contains(m) || null.contains(&m.0))
                    .copied()
                    .collect();
                at_exit = Some(match at_exit.take() {
                    None => covered,
                    Some(e) => e.intersection(&covered).copied().collect(),
                });
            }
        }
    }
    let every = at_exit.unwrap_or_default();
    for s in released {
        // A release on a path that never returns (`abort()` after it) is
        // still a possible one.
        let release = if every.contains(&(s, Site::Release)) {
            Release::Must
        } else {
            Release::May
        };
        let p = entry(&mut out, s);
        p.release = p.release.max(release);
    }
    for ((slot, node, arg), mut fwd) in calls {
        fwd.every_path = every.contains(&(slot, Site::Call { node, arg }));
        let p = entry(&mut out, slot);
        if !p.forwards.contains(&fwd) {
            p.forwards.push(fwd);
        }
    }
    Some(out.into_values().filter(|p| !p.is_empty()).collect())
}

/// Lifetime summaries of every function of a file, for the file's own calls
/// in pass 2.
pub fn summarise_file(bodies: &[BodyCfg], lang: Lang) -> Vec<LocalLifetimes> {
    if !matches!(lang, Lang::C | Lang::Cpp) {
        return Vec::new();
    }
    bodies
        .iter()
        .filter_map(|body| {
            let params = summarise_body(body, lang)?;
            Some(LocalLifetimes {
                name: body.meta.name.clone()?,
                container: body
                    .meta
                    .func_key
                    .as_ref()
                    .map(|k| k.container.clone())
                    .unwrap_or_default(),
                arity: body.meta.param_count,
                params,
            })
        })
        .collect()
}

/// The lifetime summaries a body's calls resolve against, and the body's
/// own container (a C++ namespace), which a bare call inside it names
/// first.
#[derive(Clone, Copy)]
pub struct CallerScope<'a> {
    pub resolver: &'a LifetimeResolver<'a>,
    pub container: &'a str,
}

/// What the state pass of one C / C++ body needs to apply the lifetime
/// summaries of the functions it calls.
pub struct CallLifetimes<'a> {
    pub resolver: &'a LifetimeResolver<'a>,
    pub container: &'a str,
    /// Names the body stores into the fields or elements of another name
    /// (`s.f = p`, `a[i] = p`), by that name.  A call handed `s` or `a`
    /// reaches them through what it loads from its parameter.
    pub stored: HashMap<String, Vec<String>>,
}

impl<'a> CallLifetimes<'a> {
    pub fn for_body(scope: CallerScope<'a>, cfg: &Cfg) -> Self {
        let mut stored: HashMap<String, Vec<String>> = HashMap::new();
        let mut note = |owner: &str, value: &str| {
            let list = stored.entry(owner.to_string()).or_default();
            if !list.iter().any(|v| v == value) {
                list.push(value.to_string());
            }
        };
        for info in cfg.node_weights() {
            if info.kind == StmtKind::Call && info.call.callee.as_deref() == Some("__index_set__") {
                if let (Some(owner), Some([value])) = (
                    info.call.receiver.as_deref(),
                    info.call.arg_uses.get(1).map(Vec::as_slice),
                ) && plain_local(owner)
                    && plain_local(value)
                {
                    note(owner, value);
                }
                continue;
            }
            if info.kind != StmtKind::Seq
                || !matches!(info.rhs_shape, RhsShape::Whole | RhsShape::CastView)
            {
                continue;
            }
            let Some((owner, field)) = info
                .taint
                .defines
                .as_deref()
                .and_then(|d| d.split_once('.'))
            else {
                continue;
            };
            let values: Vec<&String> = info.taint.uses.iter().filter(|u| *u != owner).collect();
            if let [value] = values.as_slice()
                && plain_local(owner)
                && plain_local(field)
                && plain_local(value)
            {
                note(owner, value);
            }
        }
        Self {
            resolver: scope.resolver,
            container: scope.container,
            stored,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summaries(src: &str) -> Vec<LocalLifetimes> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_c::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src.as_bytes(), None).unwrap();
        let file = crate::cfg::build_cfg(&tree, src.as_bytes(), "c", "t.c", None);
        summarise_file(&file.bodies, Lang::C)
    }

    fn param(all: &[LocalLifetimes], name: &str, slot: u32, inner: bool) -> ParamLifetime {
        let f = all
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no summary for {name}"));
        f.params
            .iter()
            .find(|p| p.param == slot && p.inner == inner)
            .cloned()
            .unwrap_or_else(|| ParamLifetime::new(slot, inner))
    }

    #[test]
    fn release_on_every_path_is_must_and_on_some_is_may() {
        let all = summaries(
            "void all(char *p) { free(p); }\n\
             void some(char *p, int f) { if (f) free(p); }\n\
             void early(char *p) { if (!p) return; free(p); }\n",
        );
        assert_eq!(param(&all, "all", 0, false).release, Release::Must);
        assert_eq!(param(&all, "some", 0, false).release, Release::May);
        // Skipping the release only when the pointer is null still owes it.
        assert_eq!(param(&all, "early", 0, false).release, Release::Must);
    }

    #[test]
    fn reads_stores_and_rebinds_are_told_apart() {
        let all = summaries(
            "char *keep;\n\
             void reads(char *p) { char c = p[0]; (void)c; }\n\
             void stores(char *p) { keep = p; }\n\
             void rebinds(char *p) { p = malloc(4); free(p); }\n\
             void ignores(char *p) { (void)0; }\n\
             void loads(char **pp) { char *s = *pp; free(s); }\n",
        );
        assert!(param(&all, "reads", 0, false).deref);
        assert!(param(&all, "stores", 0, false).escape);
        let r = param(&all, "rebinds", 0, false);
        assert_eq!(r.release, Release::None);
        assert!(r.is_empty(), "{r:?}");
        assert!(param(&all, "ignores", 0, false).is_empty());
        let outer = param(&all, "loads", 0, false);
        let inner = param(&all, "loads", 0, true);
        assert!(outer.deref && outer.release == Release::None);
        assert_eq!(inner.release, Release::Must);
    }

    #[test]
    fn calls_become_forwards_keyed_by_position() {
        let all = summaries(
            "void inner(char *a, char *b) { free(b); }\n\
             void outer(char *x, int n) { inner(0, x); if (n) inner(x, 0); }\n",
        );
        let x = param(&all, "outer", 0, false);
        assert_eq!(x.forwards.len(), 2, "{x:?}");
        let every: Vec<(u32, bool)> = x.forwards.iter().map(|f| (f.arg, f.every_path)).collect();
        assert!(
            every.contains(&(1, true)) && every.contains(&(0, false)),
            "{every:?}"
        );
    }
}
