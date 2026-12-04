//! What a C or C++ function does to the memory its pointer parameters hold.
//!
//! Pass 1 computes, for every plain function, a [`ParamLifetime`] per
//! parameter slot from the function's own body (see
//! `state::lifetime::summarise_body`).  A slot is the pointer passed in
//! (`p`) or a pointer the function loads from it (`*p`, `p[i]`, `p->f`,
//! `s.f`).  Calls the body makes with a slot are kept as [`LifetimeForward`]
//! entries and resolved in pass 2, across files, by [`LifetimeResolver`].
//!
//! The state pass applies the resolved [`SlotEffect`] where a caller hands a
//! pointer to the function: a release of an already released pointer is a
//! double close, a read of one is a use after close, and a callee that
//! provably neither reads, releases, keeps nor passes on the pointer is not
//! a use of it.

use crate::symbol::{FuncKey, Lang};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;

/// Whether a function releases a slot on every path to its exit, on some, or
/// on none.  Ordered so a join is the maximum.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum Release {
    #[default]
    None,
    /// Released on some paths only (`if (flag) free(p);`).
    May,
    /// Released on every path that reaches the exit with a non-null pointer.
    Must,
}

/// A call that hands a slot to another function, resolved in pass 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifetimeForward {
    /// Callee spelled like `CallMeta::callee`.
    pub callee: String,
    /// Argument count at the call.
    pub arity: u32,
    /// Zero-based argument position.
    pub arg: u32,
    /// The argument is the address of a local holding the slot (`g(&d)`
    /// after `d = *p`), so the callee's loads through it reach the slot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub address: bool,
    /// The call runs on every path that reaches the exit with the slot
    /// still unreleased and non-null.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub every_path: bool,
}

/// The effects of one function on one slot of one parameter.  Slots with no
/// effect at all are left out of the summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamLifetime {
    /// Zero-based parameter position.
    pub param: u32,
    /// `false`: the pointer passed in.  `true`: a pointer the function loads
    /// from it (`*p`, `p[i]`, `p->f`, `s.f`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inner: bool,
    #[serde(default)]
    pub release: Release,
    /// Reads or writes the memory the slot points to.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deref: bool,
    /// Stores the slot where it outlives the call (a global, a field, a
    /// container, an out-parameter) or returns it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub escape: bool,
    /// Uses the slot in a way the summary does not model (an unresolved
    /// call, an aliasing address, an expression it cannot read).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unknown: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<LifetimeForward>,
}

impl ParamLifetime {
    pub fn new(param: u32, inner: bool) -> Self {
        Self {
            param,
            inner,
            ..Self::default()
        }
    }

    pub fn is_empty(&self) -> bool {
        self.release == Release::None
            && !self.deref
            && !self.escape
            && !self.unknown
            && self.forwards.is_empty()
    }
}

/// Merge the summary of a second definition under the same key (alternative
/// bodies under `#if`) into `into`.  A slot keeps a must-release only when
/// both bodies release it on every path; every other effect of either body
/// is kept, and a body that was not summarised leaves the key unsummarised.
pub fn merge_into(into: &mut Option<Vec<ParamLifetime>>, other: &Option<Vec<ParamLifetime>>) {
    let (Some(a), Some(b)) = (into.as_mut(), other.as_ref()) else {
        *into = None;
        return;
    };
    if a == b {
        return;
    }
    let mut merged: Vec<ParamLifetime> = Vec::new();
    for p in a.iter().chain(b.iter()) {
        if merged
            .iter()
            .any(|m| m.param == p.param && m.inner == p.inner)
        {
            continue;
        }
        let find = |list: &Vec<ParamLifetime>| {
            list.iter()
                .find(|q| q.param == p.param && q.inner == p.inner)
                .cloned()
                .unwrap_or_else(|| ParamLifetime::new(p.param, p.inner))
        };
        let (x, y) = (find(a), find(b));
        let release = if x.release == Release::Must && y.release == Release::Must {
            Release::Must
        } else if x.release != Release::None || y.release != Release::None {
            Release::May
        } else {
            Release::None
        };
        let mut forwards = x.forwards.clone();
        for f in &y.forwards {
            match forwards.iter_mut().find(|g| {
                g.callee == f.callee
                    && g.arity == f.arity
                    && g.arg == f.arg
                    && g.address == f.address
            }) {
                Some(g) => g.every_path &= f.every_path,
                None => forwards.push(LifetimeForward {
                    every_path: false,
                    ..f.clone()
                }),
            }
        }
        for g in forwards.iter_mut() {
            if !y
                .forwards
                .iter()
                .any(|f| f.callee == g.callee && f.arg == g.arg)
            {
                g.every_path = false;
            }
        }
        merged.push(ParamLifetime {
            param: p.param,
            inner: p.inner,
            release,
            deref: x.deref || y.deref,
            escape: x.escape || y.escape,
            unknown: x.unknown || y.unknown,
            forwards,
        });
    }
    *a = merged;
}

/// What a call does to the pointer it hands over at one argument, with the
/// callee's own calls resolved.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotEffect {
    pub release: Release,
    pub deref: bool,
    pub escape: bool,
    pub unknown: bool,
}

impl SlotEffect {
    const UNKNOWN: SlotEffect = SlotEffect {
        release: Release::None,
        deref: false,
        escape: false,
        unknown: true,
    };

    /// Neither read, released, kept nor passed anywhere unseen.
    pub fn is_none(&self) -> bool {
        *self == SlotEffect::default()
    }

    fn join(&mut self, other: SlotEffect) -> bool {
        let before = *self;
        self.release = self.release.max(other.release);
        self.deref |= other.deref;
        self.escape |= other.escape;
        self.unknown |= other.unknown;
        *self != before
    }

    fn local(p: &ParamLifetime) -> SlotEffect {
        SlotEffect {
            release: p.release,
            deref: p.deref,
            escape: p.escape,
            unknown: p.unknown,
        }
    }
}

/// A function's lifetime summary as pass 2 looks it up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLifetimes {
    pub name: String,
    /// `FuncKey::container`: the C++ namespace, empty for a C function.
    pub container: String,
    pub arity: usize,
    pub params: Vec<ParamLifetime>,
}

/// Functions with more reachable summaries than this are not resolved.
const MAX_NODES: usize = 256;

/// Identity of a summarised function during resolution.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FnId {
    Local(usize),
    Global(FuncKey),
}

/// A call slot: the caller's container, callee name, arity, argument
/// position, and whether the pointer behind the argument (`*pp`) is meant
/// rather than the argument.
type CallSlot = (String, String, usize, usize, bool);

/// Resolves the effect of a C / C++ call on the pointer it hands over, from
/// the summaries of the file being analysed and, when present, of the whole
/// program.  A callee is looked up the way the taint pass does it: this
/// file's own definition first, then the program-wide resolver with the
/// caller's namespace and the call's arity.
pub struct LifetimeResolver<'a> {
    lang: Lang,
    namespace: &'a str,
    local: &'a [LocalLifetimes],
    global: Option<&'a crate::summary::GlobalSummaries>,
    cache: RefCell<HashMap<CallSlot, Option<SlotEffect>>>,
}

impl<'a> LifetimeResolver<'a> {
    pub fn new(
        lang: Lang,
        namespace: &'a str,
        local: &'a [LocalLifetimes],
        global: Option<&'a crate::summary::GlobalSummaries>,
    ) -> Self {
        Self {
            lang,
            namespace,
            local,
            global,
            cache: RefCell::new(HashMap::new()),
        }
    }

    /// The effect of `callee(..)` with `arity` arguments on the pointer it
    /// receives at `arg`; `inner` asks about a pointer the callee loads from
    /// that argument (`f(&p)` and `*q` inside).  `None` when the callee has
    /// no summary.
    pub fn effect(
        &self,
        container: &str,
        callee: &str,
        arity: usize,
        arg: usize,
        inner: bool,
    ) -> Option<SlotEffect> {
        if !matches!(self.lang, Lang::C | Lang::Cpp) {
            return None;
        }
        let key = (container.to_string(), callee.to_string(), arity, arg, inner);
        if let Some(hit) = self.cache.borrow().get(&key) {
            return *hit;
        }
        let start = self.lookup(None, container, callee, arity);
        let out = start.map(|id| self.solve(id, arg as u32, inner));
        self.cache.borrow_mut().insert(key, out);
        out
    }

    /// The summarised function a call names, seen from the file of `from`
    /// (`None` for the file being analysed).
    fn lookup(
        &self,
        from: Option<&FnId>,
        container: &str,
        callee: &str,
        arity: usize,
    ) -> Option<FnId> {
        let (namespace, container) = match from {
            Some(FnId::Global(key)) => (key.namespace.as_str(), key.container.as_str()),
            Some(FnId::Local(i)) => (self.namespace, self.local[*i].container.as_str()),
            None => (self.namespace, container),
        };
        let here = matches!(from, None | Some(FnId::Local(_)));
        if here {
            let named: Vec<usize> = self
                .local
                .iter()
                .enumerate()
                .filter(|(_, l)| l.name == callee && l.arity == arity)
                .map(|(i, _)| i)
                .collect();
            // One definition, or one in the caller's own namespace.
            let own: Vec<usize> = named
                .iter()
                .copied()
                .filter(|i| self.local[*i].container == container)
                .collect();
            match (named.as_slice(), own.as_slice()) {
                ([i], _) | (_, [i]) => return Some(FnId::Local(*i)),
                ([], _) => {}
                _ => return None,
            }
        }
        let global = self.global?;
        let key = global.resolve_callee_unique(&crate::summary::CalleeQuery {
            name: callee,
            caller_lang: self.lang,
            caller_namespace: namespace,
            caller_container: (!container.is_empty()).then_some(container),
            receiver_type: None,
            namespace_qualifier: None,
            receiver_var: None,
            arity: Some(arity),
            #[cfg(not(feature = "dynamic"))]
            caller_name: None,
            #[cfg(not(feature = "dynamic"))]
            receiver_class: None,
        })?;
        let summary = global.get(&key)?;
        if !matches!(Lang::from_slug(&summary.lang), Some(Lang::C | Lang::Cpp)) {
            return None;
        }
        summary.param_lifetimes.as_ref()?;
        Some(FnId::Global(key))
    }

    fn params(&self, id: &FnId) -> &[ParamLifetime] {
        match id {
            FnId::Local(i) => &self.local[*i].params,
            FnId::Global(key) => self
                .global
                .and_then(|g| g.get(key))
                .and_then(|s| s.param_lifetimes.as_deref())
                .unwrap_or(&[]),
        }
    }

    /// Least fixpoint of the effect equations over every (function, slot)
    /// reachable through forwards, so recursion and mutual recursion settle.
    fn solve(&self, start: FnId, arg: u32, inner: bool) -> SlotEffect {
        type Node = (FnId, u32, bool);
        let mut index: HashMap<Node, usize> = HashMap::new();
        let mut nodes: Vec<Node> = Vec::new();
        // Per node: its forwards as (target node or unresolved, mapping).
        let mut edges: Vec<Vec<(Option<usize>, bool)>> = Vec::new();
        let mut values: Vec<SlotEffect> = vec![SlotEffect::default()];
        let first = (start, arg, inner);
        index.insert(first.clone(), 0);
        nodes.push(first);
        edges.push(Vec::new());
        let mut i = 0;
        while i < nodes.len() {
            let (id, param, inner) = nodes[i].clone();
            let entry = self
                .params(&id)
                .iter()
                .find(|p| p.param == param && p.inner == inner)
                .cloned();
            if let Some(entry) = entry {
                values[i] = SlotEffect::local(&entry);
                for fwd in &entry.forwards {
                    // `g(p)` hands the slot over as `g`'s own argument;
                    // `g(&d)` hands it as what `g` loads from the argument.
                    let target = self
                        .lookup(Some(&id), "", &fwd.callee, fwd.arity as usize)
                        .map(|callee| (callee, fwd.arg, fwd.address));
                    let slot = match target {
                        Some(node) => {
                            if !index.contains_key(&node) {
                                if nodes.len() >= MAX_NODES {
                                    return SlotEffect::UNKNOWN;
                                }
                                index.insert(node.clone(), nodes.len());
                                nodes.push(node.clone());
                                edges.push(Vec::new());
                                values.push(SlotEffect::default());
                            }
                            Some(index[&node])
                        }
                        None => None,
                    };
                    edges[i].push((slot, fwd.every_path));
                }
            }
            i += 1;
        }
        let locals = values.clone();
        // Values only grow and each node has a finite height, so this ends;
        // the bound is a guard.
        for _ in 0..(nodes.len() * 4 + 4) {
            let mut changed = false;
            for n in 0..nodes.len() {
                let mut next = locals[n];
                for &(target, every_path) in &edges[n] {
                    let contribution = match target {
                        None => SlotEffect::UNKNOWN,
                        Some(t) => {
                            let mut c = values[t];
                            if c.release == Release::Must && !every_path {
                                c.release = Release::May;
                            }
                            c
                        }
                    };
                    next.join(contribution);
                }
                changed |= values[n].join(next);
            }
            if !changed {
                return values[0];
            }
        }
        SlotEffect::UNKNOWN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fwd(callee: &str, arg: u32, every_path: bool) -> LifetimeForward {
        LifetimeForward {
            callee: callee.into(),
            arity: 1,
            arg,
            address: false,
            every_path,
        }
    }

    fn func(name: &str, params: Vec<ParamLifetime>) -> LocalLifetimes {
        LocalLifetimes {
            name: name.into(),
            container: String::new(),
            arity: 1,
            params,
        }
    }

    #[test]
    fn forwards_compose_and_recursion_settles() {
        let mut sink = ParamLifetime::new(0, false);
        sink.release = Release::Must;
        let mut pass = ParamLifetime::new(0, false);
        pass.forwards.push(fwd("sink", 0, true));
        let mut maybe = ParamLifetime::new(0, false);
        maybe.forwards.push(fwd("sink", 0, false));
        // `spin` only calls itself: the least fixpoint is no effect.
        let mut spin = ParamLifetime::new(0, false);
        spin.forwards.push(fwd("spin", 0, true));
        let mut ext = ParamLifetime::new(0, false);
        ext.forwards.push(fwd("printf", 0, true));
        let local = vec![
            func("sink", vec![sink]),
            func("pass", vec![pass]),
            func("maybe", vec![maybe]),
            func("spin", vec![spin]),
            func("ext", vec![ext]),
            func("noop", vec![]),
        ];
        let r = LifetimeResolver::new(Lang::C, "f.c", &local, None);
        assert_eq!(
            r.effect("", "pass", 1, 0, false).unwrap().release,
            Release::Must
        );
        assert_eq!(
            r.effect("", "maybe", 1, 0, false).unwrap().release,
            Release::May
        );
        assert!(r.effect("", "spin", 1, 0, false).unwrap().is_none());
        assert!(r.effect("", "noop", 1, 0, false).unwrap().is_none());
        assert!(r.effect("", "ext", 1, 0, false).unwrap().unknown);
        assert!(r.effect("", "missing", 1, 0, false).is_none());
        assert!(r.effect("", "sink", 2, 0, false).is_none());
    }
}
