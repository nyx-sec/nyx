//! PHP resolved-host public-address check as an SSRF guard.
//!
//! ```php
//! $host = parse_url($url, PHP_URL_HOST);
//! $ip = gethostbyname($host);
//! if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
//!     exit;
//! }
//! $ch = curl_init($url);
//! curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
//! $body = curl_exec($ch);
//! ```
//!
//! On the edge where the filter returned the address, [`Cap::SSRF`] is
//! cleared from `$ip`, `$host` and `$url` when the scan proves each of:
//!
//! * the chain: the filtered variable, the `gethostbyname` operand and the
//!   `parse_url` operand each read the definition the SSA operand names (see
//!   [`names_value`]), and none of the builtins is shadowed by a project
//!   function;
//! * the forwarding: every use of the checked values, of phis that join them
//!   and of strings computed from them stays in the function, reaches no
//!   request sink and no project code, except the checked URL passed
//!   unchanged as the URL of a curl handle (see
//!   [`public_address_uses_are_forwarding`]);
//! * the request: each such curl handle is created by `curl_init` in the same
//!   function, never follows redirects, and between its creation and its
//!   `curl_exec` only plain `curl_setopt` calls on it run (see
//!   [`curl_handle_never_redirects`]).
//!
//! The check pins the address of the first connection only, so every other
//! fetch (`file_get_contents`, stream wrappers, HTTP client libraries, a curl
//! handle with `CURLOPT_FOLLOWLOCATION` on or set elsewhere) keeps the taint:
//! a public host answering with a redirect to an internal address defeats
//! the check.

use super::state::SsaTaintState;
use super::{
    SsaTaintTransfer, bare_name_arg, find_inst_for_value, node_describes_call,
    reaching_def_at_block_end, resolve_callee_typed,
};
use crate::cfg::{Cfg, NodeInfo, StmtKind};
use crate::labels::{Cap, DataLabel};
use crate::ssa::ir::*;
use crate::symbol::Lang;
use crate::taint::domain::VarTaint;
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};

/// Values a phi chain may join before [`names_value`] gives up.
const MAX_JOINED_DEFS: usize = 32;

/// The values a public-address check covers (address, host, URL).
type Covered = SmallVec<[SsaValue; 3]>;

/// Clear [`Cap::SSRF`] from the values a PHP public-address filter covers,
/// on the edge where `filter_var($ip, FILTER_VALIDATE_IP, <public only>)`
/// returned the address (see
/// [`crate::taint::path_state::PredicateKind::PublicAddressValidated`]).
///
/// `target` is the filtered variable, `cond` the branch condition node and
/// `block` the block it ends.  The fact carries back along the definitions
/// that produced the address:
/// * `$ip = gethostbyname($host)`: `$host` resolves to that address.  On
///   failure `gethostbyname` returns its input unchanged, and a host name is
///   no IP literal, so the filter rejects it.
/// * `$host = parse_url($url, PHP_URL_HOST)`: `$url` names that host.
pub(super) fn apply_public_address_narrowing(
    state: &mut SsaTaintState,
    target: &str,
    cond: NodeIndex,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    block: BlockId,
) {
    if !php_builtin_unshadowed(transfer, "filter_var", &cfg[cond], Some(3)) {
        return;
    }
    let Some(addr) = reaching_def_at_block_end(target, ssa, block) else {
        return;
    };
    if !names_value(target, addr, cond, ssa, cfg, transfer) {
        return;
    }
    let Some(checked) = memoised_proof(transfer, ssa, addr, || {
        resolved_address_covers(addr, ssa, cfg, transfer)
    }) else {
        return;
    };
    for val in checked {
        if let Some(taint) = state.get(val).cloned() {
            let caps = taint.caps & !Cap::SSRF;
            if caps.is_empty() {
                state.remove(val);
            } else {
                state.set(val, VarTaint { caps, ..taint });
            }
        }
    }
}

/// The values the public-address check on `addr` covers (the address, and
/// the host and URL it was resolved from) when every use of them is proven
/// to forward the checked URL to a request that does not follow redirects;
/// `None` otherwise.  Depends only on the body, not on the guard.
fn resolved_address_covers(
    addr: SsaValue,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> Option<Covered> {
    let mut checked: Covered = smallvec::smallvec![addr];
    let mut cur = addr;
    if let Some(host) = php_builtin_first_operand(cur, "gethostbyname", 1, None, ssa, cfg, transfer)
    {
        checked.push(host);
        cur = host;
    }
    if let Some(url) = php_builtin_first_operand(
        cur,
        "parse_url",
        2,
        Some("PHP_URL_HOST"),
        ssa,
        cfg,
        transfer,
    ) {
        checked.push(url);
    }
    public_address_uses_are_forwarding(&checked, ssa, cfg, transfer).then_some(checked)
}

/// Answers of [`resolved_address_covers`] during one taint run, keyed by the
/// SSA body and the address value.  A body with many guards on the same
/// address (a check repeated before every fetch) runs the whole-body proof
/// once instead of once per guard and worklist visit.
struct ProofMemoFrame {
    /// Address of the [`SsaTaintTransfer`] the frame belongs to.
    owner: usize,
    proofs: Vec<(usize, SsaValue, Option<Covered>)>,
    /// [`writes_all_kept`] per body and variable name.
    kept: Vec<(usize, String, bool)>,
}

thread_local! {
    /// One frame per taint run in progress on this thread (an inline analysis
    /// nests a run with its own transfer).
    static PROOF_MEMO: RefCell<Vec<ProofMemoFrame>> = const { RefCell::new(Vec::new()) };
}

/// Keeps the answers of [`resolved_address_covers`] for one taint run.  The
/// run borrows its SSA body and CFG for its whole length, so an answer stays
/// valid until the scope ends.
pub(super) struct ProofMemoScope {
    pushed: bool,
}

impl ProofMemoScope {
    pub(super) fn enter(transfer: &SsaTaintTransfer) -> Self {
        if transfer.lang != Lang::Php {
            return ProofMemoScope { pushed: false };
        }
        PROOF_MEMO.with(|m| {
            m.borrow_mut().push(ProofMemoFrame {
                owner: std::ptr::from_ref(transfer) as usize,
                proofs: Vec::new(),
                kept: Vec::new(),
            });
        });
        ProofMemoScope { pushed: true }
    }
}

impl Drop for ProofMemoScope {
    fn drop(&mut self) {
        if self.pushed {
            PROOF_MEMO.with(|m| {
                m.borrow_mut().pop();
            });
        }
    }
}

/// `compute()` for `addr` in `ssa`, answered from the innermost memo frame
/// when it belongs to `transfer`.
fn memoised_proof(
    transfer: &SsaTaintTransfer,
    ssa: &SsaBody,
    addr: SsaValue,
    compute: impl FnOnce() -> Option<Covered>,
) -> Option<Covered> {
    let owner = std::ptr::from_ref(transfer) as usize;
    let body = std::ptr::from_ref(ssa) as usize;
    let hit = PROOF_MEMO.with(|m| {
        let frames = m.borrow();
        let frame = frames.last().filter(|f| f.owner == owner)?;
        frame
            .proofs
            .iter()
            .find(|(b, v, _)| *b == body && *v == addr)
            .map(|(_, _, r)| r.clone())
    });
    if let Some(result) = hit {
        return result;
    }
    let result = compute();
    PROOF_MEMO.with(|m| {
        if let Some(frame) = m.borrow_mut().last_mut().filter(|f| f.owner == owner) {
            frame.proofs.push((body, addr, result.clone()));
        }
    });
    result
}

/// Whether no project function answers to the PHP builtin `name` called at
/// `info`.  An unqualified call in a namespace reaches a project function of
/// that name first, so a recognised builtin must not resolve to one.
fn php_builtin_unshadowed(
    transfer: &SsaTaintTransfer,
    name: &str,
    info: &NodeInfo,
    arity: Option<usize>,
) -> bool {
    let caller = info.ast.enclosing_func.as_deref().unwrap_or("");
    resolve_callee_typed(
        transfer,
        name,
        caller,
        info.call.call_ordinal,
        arity,
        None,
        info.call.receiver_decl_class.as_deref(),
    )
    .is_none()
}

/// The first operand of `value`'s definition when that is a plain call to the
/// PHP builtin `name` with `arity` arguments, the first passed as a bare
/// variable that holds the operand's own definition (see [`names_value`])
/// and, when `second_const` is given, the second the named constant.
fn php_builtin_first_operand(
    value: SsaValue,
    name: &str,
    arity: usize,
    second_const: Option<&str>,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> Option<SsaValue> {
    let inst = find_inst_for_value(value, ssa)?;
    let SsaOp::Call {
        callee,
        args,
        receiver: None,
        ..
    } = &inst.op
    else {
        return None;
    };
    if !callee.trim_start_matches('\\').eq_ignore_ascii_case(name) || args.len() != arity {
        return None;
    }
    let info = &cfg[inst.cfg_node];
    if let Some(want) = second_const
        && php_const_arg(info, callee, 1) != Some(want)
    {
        return None;
    }
    if !php_builtin_unshadowed(transfer, name, info, Some(arity)) {
        return None;
    }
    let operand = bare_name_arg(info, callee, args, 0)?;
    let spelled = plain_variable_arg(info, 0)?;
    names_value(spelled, operand, inst.cfg_node, ssa, cfg, transfer).then_some(operand)
}

/// The variable passed as positional argument `i` of the call at `info` when
/// the argument is a single plain variable (no member path).
fn plain_variable_arg(info: &NodeInfo, i: usize) -> Option<&str> {
    if i >= 64 || info.call.arg_bare_names & (1u64 << i) == 0 {
        return None;
    }
    match info.call.arg_uses.get(i).map(Vec::as_slice) {
        Some([name]) if !name.contains('.') => Some(name.as_str()),
        _ => None,
    }
}

/// Whether the variable `name`, read at CFG node `at`, holds `value`: on
/// every CFG path back from `at`, the first node that writes `name` is a node
/// where `value`, or a value a phi chain joins into it, is defined.
///
/// SSA copy propagation folds `$u = $url . '@10.0.0.1'` into a use of `$url`,
/// so the SSA operand of a read alone does not show which string the
/// variable holds.  The CFG keeps every assignment.  A call to `extract`,
/// `parse_str` or `mb_parse_str` may overwrite any variable and counts as a
/// write that does not match.
fn names_value(
    name: &str,
    value: SsaValue,
    at: NodeIndex,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> bool {
    if ssa.def_of(value).var_name.as_deref() == Some(name)
        && memoised_writes_all_kept(name, ssa, cfg, transfer)
    {
        return true;
    }
    let mut defs: SmallVec<[NodeIndex; 4]> = SmallVec::new();
    let mut seen_vals: SmallVec<[SsaValue; 4]> = SmallVec::new();
    let mut stack: SmallVec<[SsaValue; 4]> = smallvec::smallvec![value];
    while let Some(v) = stack.pop() {
        if seen_vals.contains(&v) {
            continue;
        }
        if seen_vals.len() >= MAX_JOINED_DEFS {
            return false;
        }
        seen_vals.push(v);
        let Some(inst) = find_inst_for_value(v, ssa) else {
            return false;
        };
        match &inst.op {
            SsaOp::Phi(ops) => stack.extend(ops.iter().map(|(_, o)| *o)),
            SsaOp::Undef => return false,
            _ => defs.push(ssa.def_of(v).cfg_node),
        }
    }
    let writes = |info: &NodeInfo| writes_name(info, name) || overwrites_any(info);
    let mut seen: HashSet<NodeIndex> = HashSet::new();
    let mut queue: VecDeque<NodeIndex> = cfg.neighbors_directed(at, Direction::Incoming).collect();
    while let Some(n) = queue.pop_front() {
        if !seen.insert(n) {
            continue;
        }
        let info = &cfg[n];
        if writes(info) {
            if !defs.contains(&n) {
                return false;
            }
            continue;
        }
        if info.kind == StmtKind::Entry {
            // A parameter is defined on entry.
            if !defs.contains(&n) {
                return false;
            }
            continue;
        }
        let before = queue.len();
        queue.extend(cfg.neighbors_directed(n, Direction::Incoming));
        if queue.len() == before && !defs.contains(&n) {
            // A node no path enters (dead code): `name` is never written.
            return false;
        }
    }
    true
}

/// Whether the CFG node `info` assigns the variable `name`.
fn writes_name(info: &NodeInfo, name: &str) -> bool {
    info.taint.defines.as_deref() == Some(name)
        || info.taint.extra_defines.iter().any(|d| d == name)
}

/// Whether the CFG node `info` calls a builtin that may overwrite any local
/// variable: `extract`, `parse_str` or `mb_parse_str`.
fn overwrites_any(info: &NodeInfo) -> bool {
    info.call.callee.as_deref().is_some_and(|c| {
        let leaf = c.trim_start_matches('\\');
        ["extract", "parse_str", "mb_parse_str"]
            .iter()
            .any(|f| leaf.eq_ignore_ascii_case(f))
    })
}

/// Whether every assignment of `name` in the CFG survived into the SSA body
/// as a definition of `name`, and no call may overwrite any variable.  Then
/// SSA renaming alone decides which definition a read of `name` sees: no
/// copy of `name` was folded into its source and no write was dropped.
fn writes_all_kept(name: &str, ssa: &SsaBody, cfg: &Cfg) -> bool {
    let kept: HashSet<NodeIndex> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter().chain(b.body.iter()))
        .filter(|inst| inst.var_name.as_deref() == Some(name))
        .map(|inst| inst.cfg_node)
        .collect();
    cfg.node_indices().all(|n| {
        let info = &cfg[n];
        !overwrites_any(info) && (!writes_name(info, name) || kept.contains(&n))
    })
}

/// [`writes_all_kept`], answered from the innermost memo frame when it
/// belongs to `transfer`.
fn memoised_writes_all_kept(
    name: &str,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> bool {
    let owner = std::ptr::from_ref(transfer) as usize;
    let body = std::ptr::from_ref(ssa) as usize;
    let hit = PROOF_MEMO.with(|m| {
        let frames = m.borrow();
        let frame = frames.last().filter(|f| f.owner == owner)?;
        frame
            .kept
            .iter()
            .find(|(b, n, _)| *b == body && n == name)
            .map(|(_, _, r)| *r)
    });
    if let Some(result) = hit {
        return result;
    }
    let result = writes_all_kept(name, ssa, cfg);
    PROOF_MEMO.with(|m| {
        if let Some(frame) = m.borrow_mut().last_mut().filter(|f| f.owner == owner) {
            frame.kept.push((body, name.to_string(), result));
        }
    });
    result
}

/// How one call uses a value the public-address check covers.
enum UrlUse {
    /// Fetches it, hands it to project code, or names another target.
    Escapes,
    /// Sets the checked URL on this curl handle unchanged.
    Requests(SsaValue),
    /// Computes a new value from it that stays in the function.
    Derives,
}

/// Whether every use of the values a public-address check covers, other than
/// the links of the chain itself, forwards them unchanged to a request that
/// stays on the checked host.
///
/// Two sets grow to a fixpoint.  `forwarded` holds the checked values and the
/// phis that join them with each other or with values the check does not
/// cover (a default URL keeps its own taint).  `derived` holds every value
/// computed from either set by any other operation, and phis that join a
/// derived value.  The proof fails when
/// * a value of either set is returned;
/// * either is stored into a request superglobal or `$GLOBALS`, or assigned
///   to a property path;
/// * either reaches a call labelled as an SSRF sink, or a call that resolves
///   to a project function (a fetch wrapper, a setter that stores it);
/// * a derived value is the URL of `curl_init` or `curl_setopt($h,
///   CURLOPT_URL, ..)`, or a forwarded value is any other argument of them;
/// * a curl handle that receives a forwarded URL may follow redirects (see
///   [`curl_handle_never_redirects`]).
///
/// A call on a receiver with a value of either set as argument may store it
/// in the receiver, so the receiver joins `derived`.
fn public_address_uses_are_forwarding(
    checked: &[SsaValue],
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> bool {
    let mut forwarded: HashSet<SsaValue> = checked.iter().copied().collect();
    let mut derived: HashSet<SsaValue> = HashSet::new();
    let mut handles: SmallVec<[SsaValue; 2]> = SmallVec::new();
    loop {
        let mut grew = false;
        for b in &ssa.blocks {
            if let Terminator::Return(Some(v)) = &b.terminator
                && (forwarded.contains(v) || derived.contains(v))
            {
                return false;
            }
            for inst in b.phis.iter().chain(b.body.iter()) {
                if checked.contains(&inst.value) || derived.contains(&inst.value) {
                    continue;
                }
                let uses = inst.uses_iter();
                let from_fwd = uses.iter().any(|v| forwarded.contains(v));
                let from_der = uses.iter().any(|v| derived.contains(v));
                if !from_fwd && !from_der {
                    continue;
                }
                if matches!(inst.op, SsaOp::Phi(_)) {
                    if from_der {
                        forwarded.remove(&inst.value);
                        derived.insert(inst.value);
                        grew = true;
                    } else if forwarded.insert(inst.value) {
                        grew = true;
                    }
                    continue;
                }
                let info = &cfg[inst.cfg_node];
                if info.kind == StmtKind::Return {
                    return false;
                }
                let SsaOp::Call {
                    callee,
                    args,
                    receiver,
                    ..
                } = &inst.op
                else {
                    if inst.var_name.as_deref().is_some_and(names_shared_storage) {
                        return false;
                    }
                    derived.insert(inst.value);
                    grew = true;
                    continue;
                };
                match url_call_use(
                    inst, callee, args, *receiver, &forwarded, &derived, ssa, cfg, transfer,
                ) {
                    UrlUse::Escapes => return false,
                    UrlUse::Requests(h) => {
                        if !handles.contains(&h) {
                            handles.push(h);
                        }
                    }
                    UrlUse::Derives => {
                        derived.insert(inst.value);
                        if let Some(r) = receiver
                            && derived.insert(*r)
                        {
                            if ssa
                                .def_of(*r)
                                .var_name
                                .as_deref()
                                .is_some_and(names_shared_storage)
                            {
                                return false;
                            }
                        }
                        grew = true;
                    }
                }
            }
        }
        if !grew {
            break;
        }
    }
    handles
        .iter()
        .all(|&h| curl_handle_never_redirects(h, ssa, cfg, transfer))
}

/// Whether the SSA variable `name` is storage another request or function
/// reads: a property path or a superglobal.
fn names_shared_storage(name: &str) -> bool {
    let bare = name.trim_start_matches('$');
    name.contains('.')
        || name.contains("::")
        || matches!(
            bare,
            "GLOBALS" | "_SESSION" | "_COOKIE" | "_SERVER" | "_ENV" | "_GET" | "_POST" | "_REQUEST"
        )
}

/// Classify a call that uses a value of `forwarded` or `derived` (see
/// [`public_address_uses_are_forwarding`]).
#[allow(clippy::too_many_arguments)]
fn url_call_use(
    inst: &SsaInst,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: Option<SsaValue>,
    forwarded: &HashSet<SsaValue>,
    derived: &HashSet<SsaValue>,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> UrlUse {
    let covered = |v: &SsaValue| forwarded.contains(v) || derived.contains(v);
    if receiver.as_ref().is_some_and(covered) {
        return UrlUse::Escapes;
    }
    let info = &cfg[inst.cfg_node];
    let leaf = callee.trim_start_matches('\\');
    let url_arg = if receiver.is_some() {
        None
    } else if leaf.eq_ignore_ascii_case("curl_init") {
        Some(0)
    } else if leaf.eq_ignore_ascii_case("curl_setopt")
        && php_const_arg(info, callee, 1) == Some("CURLOPT_URL")
    {
        Some(2)
    } else {
        None
    };
    if let Some(url_arg) = url_arg {
        if !php_builtin_unshadowed(transfer, leaf, info, Some(args.len())) {
            return UrlUse::Escapes;
        }
        for (i, group) in args.iter().enumerate() {
            if !group.iter().any(covered) {
                continue;
            }
            let Some(v) = bare_name_arg(info, callee, args, i) else {
                return UrlUse::Escapes;
            };
            let Some(spelled) = plain_variable_arg(info, i) else {
                return UrlUse::Escapes;
            };
            if i != url_arg
                || !forwarded.contains(&v)
                || !names_value(spelled, v, inst.cfg_node, ssa, cfg, transfer)
            {
                return UrlUse::Escapes;
            }
        }
        let handle = if url_arg == 0 {
            Some(inst.value)
        } else {
            bare_name_arg(info, callee, args, 0)
        };
        return match handle {
            Some(h) => UrlUse::Requests(h),
            None => UrlUse::Escapes,
        };
    }
    let requests = info
        .taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(Cap::SSRF)));
    if requests {
        return UrlUse::Escapes;
    }
    let caller = info.ast.enclosing_func.as_deref().unwrap_or("");
    if resolve_callee_typed(
        transfer,
        callee,
        caller,
        info.call.call_ordinal,
        Some(args.len()),
        receiver,
        info.call.receiver_decl_class.as_deref(),
    )
    .is_some()
    {
        return UrlUse::Escapes;
    }
    UrlUse::Derives
}

/// The named constant or boolean or integer literal passed as positional
/// argument `i` of the PHP call `callee` described by `info`.
fn php_const_arg<'a>(info: &'a NodeInfo, callee: &str, i: usize) -> Option<&'a str> {
    if !node_describes_call(info, callee) {
        return None;
    }
    info.call.arg_const_names.get(i).and_then(|c| c.as_deref())
}

/// Whether every positional argument of the call at `info` is a named
/// constant, a boolean, integer or plain string literal, or a single plain
/// variable.  Evaluating such an argument runs no code.
fn php_args_plain(info: &NodeInfo, callee: &str, args: &[SmallVec<[SsaValue; 2]>]) -> bool {
    if !node_describes_call(info, callee) {
        return false;
    }
    let n = args.len().max(info.call.arg_uses.len());
    (0..n).all(|i| {
        info.call
            .arg_const_names
            .get(i)
            .is_some_and(Option::is_some)
            || info
                .call
                .arg_string_literals
                .get(i)
                .is_some_and(Option::is_some)
            || plain_variable_arg(info, i).is_some()
    })
}

/// Whether the curl handle `handle` provably never follows an HTTP redirect.
///
/// libcurl follows a redirect only when `CURLOPT_FOLLOWLOCATION` is set to a
/// true value; the default is off.  Options set where this function cannot
/// see them (in a factory, a constructor, a helper reaching the handle
/// through `global`, an included file, a closure) may turn it on, so:
/// * every value the handle joins through phis is created by `curl_init` in
///   this function, with plain arguments (see [`php_args_plain`]);
/// * every use of the handle, or of a phi that joins it, passes it as the
///   first argument of `curl_setopt($h, CURLOPT_..., $v)` with a named option
///   constant (for `CURLOPT_FOLLOWLOCATION` the literal `false` or `0`),
///   `curl_exec`, `curl_close`, `curl_reset`, `curl_error`, `curl_errno` or
///   `curl_getinfo($h, CURLINFO_...)` for a field other than the URLs and
///   private data, all with plain arguments;
/// * on every CFG path from a `curl_init` to a `curl_exec` of the handle,
///   every statement is one of those calls.
///
/// `curl_setopt_array`, an option chosen at run time, a copy of the handle,
/// a multi handle, returning the handle or passing it to any other function
/// fails the proof.
fn curl_handle_never_redirects(
    handle: SsaValue,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> bool {
    // Definitions: walk back through phis to the creating calls.
    let mut members: SmallVec<[SsaValue; 4]> = SmallVec::new();
    let mut allowed_nodes: HashSet<NodeIndex> = HashSet::new();
    let mut creations: SmallVec<[NodeIndex; 2]> = SmallVec::new();
    let mut stack: SmallVec<[SsaValue; 4]> = smallvec::smallvec![handle];
    while let Some(v) = stack.pop() {
        if members.contains(&v) {
            continue;
        }
        if members.len() >= MAX_JOINED_DEFS {
            return false;
        }
        members.push(v);
        let Some(inst) = find_inst_for_value(v, ssa) else {
            return false;
        };
        match &inst.op {
            SsaOp::Phi(ops) => stack.extend(ops.iter().map(|(_, o)| *o)),
            SsaOp::Call {
                callee,
                args,
                receiver: None,
                ..
            } if callee
                .trim_start_matches('\\')
                .eq_ignore_ascii_case("curl_init") =>
            {
                let info = &cfg[inst.cfg_node];
                if !php_args_plain(info, callee, args)
                    || !php_builtin_unshadowed(transfer, "curl_init", info, Some(args.len()))
                {
                    return false;
                }
                allowed_nodes.insert(inst.cfg_node);
                creations.push(inst.cfg_node);
            }
            _ => return false,
        }
    }

    // Uses: phis that join a member are members too; every other use must be
    // one of the allowed curl calls.
    let mut executions: SmallVec<[NodeIndex; 2]> = SmallVec::new();
    loop {
        let mut grew = false;
        for b in &ssa.blocks {
            if matches!(&b.terminator, Terminator::Return(Some(v)) if members.contains(v)) {
                return false;
            }
            for inst in b.phis.iter().chain(b.body.iter()) {
                if members.contains(&inst.value)
                    || !inst.uses_iter().iter().any(|v| members.contains(v))
                {
                    continue;
                }
                match &inst.op {
                    SsaOp::Phi(_) => {
                        members.push(inst.value);
                        grew = true;
                    }
                    SsaOp::Call {
                        callee,
                        args,
                        receiver: None,
                        ..
                    } => {
                        let info = &cfg[inst.cfg_node];
                        match curl_handle_call(callee, args, info, &members, transfer) {
                            HandleCall::Configures => {}
                            HandleCall::Executes => executions.push(inst.cfg_node),
                            HandleCall::Other => return false,
                        }
                        allowed_nodes.insert(inst.cfg_node);
                    }
                    _ => return false,
                }
            }
        }
        if !grew {
            break;
        }
    }

    // Region: nothing else runs between creating the handle and running it.
    let forward = cfg_reachable(cfg, &creations, Direction::Outgoing);
    let backward = cfg_reachable(cfg, &executions, Direction::Incoming);
    forward
        .iter()
        .filter(|n| backward.contains(n))
        .all(|n| allowed_nodes.contains(n))
}

/// CFG nodes reachable from `starts` along at least one edge in `dir`.
fn cfg_reachable(cfg: &Cfg, starts: &[NodeIndex], dir: Direction) -> HashSet<NodeIndex> {
    let mut seen: HashSet<NodeIndex> = HashSet::new();
    let mut queue: VecDeque<NodeIndex> = starts
        .iter()
        .flat_map(|&s| cfg.neighbors_directed(s, dir))
        .collect();
    while let Some(n) = queue.pop_front() {
        if seen.insert(n) {
            queue.extend(cfg.neighbors_directed(n, dir));
        }
    }
    seen
}

/// What a call that uses a curl handle does with it (see
/// [`curl_handle_never_redirects`]).
enum HandleCall {
    /// Sets an option that leaves redirects off, or reads state.
    Configures,
    /// `curl_exec`: performs the request.
    Executes,
    /// Anything else.
    Other,
}

/// Classify the curl call `callee(args)` at `info`, which uses one of
/// `handles`.
fn curl_handle_call(
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    info: &NodeInfo,
    handles: &[SsaValue],
    transfer: &SsaTaintTransfer,
) -> HandleCall {
    let holds = |group: &SmallVec<[SsaValue; 2]>| group.iter().any(|v| handles.contains(v));
    let Some(first) = args.first() else {
        return HandleCall::Other;
    };
    if first.len() != 1
        || !holds(first)
        || args[1..].iter().any(holds)
        || !php_args_plain(info, callee, args)
    {
        return HandleCall::Other;
    }
    let leaf = callee.trim_start_matches('\\');
    let call = if leaf.eq_ignore_ascii_case("curl_setopt") {
        if args.len() != 3 {
            return HandleCall::Other;
        }
        match php_const_arg(info, callee, 1) {
            Some("CURLOPT_FOLLOWLOCATION")
                if matches!(php_const_arg(info, callee, 2), Some("false" | "0")) =>
            {
                HandleCall::Configures
            }
            Some("CURLOPT_FOLLOWLOCATION") => HandleCall::Other,
            Some(option) if option.starts_with("CURLOPT_") => HandleCall::Configures,
            _ => HandleCall::Other,
        }
    } else if leaf.eq_ignore_ascii_case("curl_getinfo") {
        // The URL fields name the target after the transfer; `CURLINFO_PRIVATE`
        // returns whatever was stored with `CURLOPT_PRIVATE`.
        match php_const_arg(info, callee, 1) {
            Some("CURLINFO_EFFECTIVE_URL" | "CURLINFO_REDIRECT_URL" | "CURLINFO_PRIVATE") => {
                HandleCall::Other
            }
            Some(field) if args.len() == 2 && field.starts_with("CURLINFO_") => {
                HandleCall::Configures
            }
            _ => HandleCall::Other,
        }
    } else if leaf.eq_ignore_ascii_case("curl_exec") {
        HandleCall::Executes
    } else if ["curl_close", "curl_reset", "curl_error", "curl_errno"]
        .iter()
        .any(|name| leaf.eq_ignore_ascii_case(name))
    {
        HandleCall::Configures
    } else {
        HandleCall::Other
    };
    if matches!(call, HandleCall::Other)
        || !php_builtin_unshadowed(transfer, leaf, info, Some(args.len()))
    {
        return HandleCall::Other;
    }
    call
}
