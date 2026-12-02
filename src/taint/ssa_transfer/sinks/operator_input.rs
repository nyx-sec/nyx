use crate::taint::ssa_transfer::flow::containers::lookup_pts;
use crate::taint::ssa_transfer::sinks::operands::collect_tainted_sink_values;
use crate::taint::ssa_transfer::*;

/// No attacker-capable taint reached this sink.  Record whether
/// operator-config taint (`Cap::OPERATOR_CONFIG`, an environment read the
/// CFG builder proved names operator config) does, in the payload positions
/// [`collect_tainted_sink_values`] checks, and whether the payload is then
/// proven to hold nothing but constants and such reads
/// ([`state::OperatorSinkFact`]).  Only the body's own analysis records a
/// fact: an inlined callee evaluated under one call site's arguments says
/// nothing about other calls.
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn note_operator_only_sink(
    inst: &SsaInst,
    info: &NodeInfo,
    state: &SsaTaintState,
    sink_caps: Cap,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    param_to_sink: &[(usize, Cap)],
    positions_override: Option<&[usize]>,
    destination_override: Option<&[String]>,
) {
    if transfer.context_depth > 0
        || transfer.param_seed.is_some()
        || sink_caps.intersects(Cap::OPERATOR_CONFIG)
        || !inst_use_values(inst).iter().any(|v| {
            state
                .get(*v)
                .is_some_and(|t| t.caps.intersects(Cap::OPERATOR_CONFIG))
        })
    {
        return;
    }
    let operator_params: SmallVec<[(usize, Cap); 4]> = param_to_sink
        .iter()
        .map(|&(idx, _)| (idx, Cap::OPERATOR_CONFIG))
        .collect();
    let reached = collect_tainted_sink_values(
        inst,
        info,
        state,
        Cap::OPERATOR_CONFIG,
        ssa,
        cfg,
        transfer,
        &operator_params,
        positions_override,
        destination_override,
    );
    if !reached
        .iter()
        .any(|(_, caps, _)| caps.difference(Cap::OPERATOR_CONFIG).is_empty())
    {
        return;
    }
    let payload = sink_payload_values(
        inst,
        info,
        ssa,
        param_to_sink,
        positions_override,
        destination_override,
    );
    // A sink that is a function of this file passing its parameter on to
    // the real sink (`def system(cmd): subprocess.call(cmd)`): the
    // structural rule leaves this body's own formals in its payload to the
    // callers (a literal beside a formal raises nothing there), so an
    // operator read beside them does not either.  A direct sink keeps
    // failing the proof on a formal.
    let formals_ok = info.call.callee.as_deref().is_some_and(|c| {
        let own = ["self.", "this.", "$this->"]
            .iter()
            .find_map(|p| c.strip_prefix(p))
            .unwrap_or(c);
        transfer.local_summaries.keys().any(|k| k.name == own)
    });
    let is_formal = |name: &str| {
        formals_ok
            && transfer.local_summaries.iter().any(|(k, s)| {
                info.ast.enclosing_func.as_deref() == Some(k.name.as_str())
                    && s.param_names.iter().any(|p| p == name)
            })
    };
    // Lowering drops an argument identifier it has no SSA definition for (a
    // global, a module-level binding, a formal some lowerings do not
    // materialise).  Such a name is an input the proof cannot see, so it
    // fails the proof, unless it is a formal the proof accepts anyway.
    let idents_resolved = sink_payload_idents(
        info,
        param_to_sink,
        positions_override,
        destination_override,
    )
    .into_iter()
    .all(|name| {
        is_formal(name)
            || payload
                .iter()
                .any(|v| ssa.def_of(*v).var_name.as_deref() == Some(name))
    });
    let operator_only = !payload.is_empty()
        && idents_resolved
        && payload_is_operator_config(&payload, ssa, cfg, state, transfer, formals_ok);
    let roots: SmallVec<[SsaValue; 4]> = reached.iter().map(|(v, _, _)| *v).collect();
    let unsanitized = !payload_args_sanitized(info, sink_caps, positions_override, transfer)
        && operator_reaches_unsanitized(&roots, ssa, cfg, state, sink_caps);
    state::record_operator_sink_fact(
        info.ast.span,
        OperatorSinkFact {
            caps: sink_caps,
            operator_only,
            unsanitized,
        },
    );
}

/// True when every payload argument of the sink is wrapped in a call
/// labelled as a sanitizer covering `sink_caps` (`system(escapeshellarg($x))`).
/// The engine strips those caps at the sink, so a value read there through
/// the wrappers produced no finding before environment reads stopped being
/// attacker sources.
fn payload_args_sanitized(
    info: &NodeInfo,
    sink_caps: Cap,
    positions_override: Option<&[usize]>,
    transfer: &SsaTaintTransfer,
) -> bool {
    let sanitizes = |i: usize| {
        info.arg_callees
            .get(i)
            .and_then(|c| c.as_deref())
            .is_some_and(|callee| {
                crate::labels::classify_all(transfer.lang.as_str(), callee, transfer.extra_labels)
                    .iter()
                    .any(|l| matches!(l, DataLabel::Sanitizer(c) if sink_caps.difference(*c).is_empty()))
            })
    };
    match positions_override.or(info.call.sink_payload_args.as_deref()) {
        Some(positions) => !positions.is_empty() && positions.iter().all(|&p| sanitizes(p)),
        None => !info.arg_callees.is_empty() && (0..info.arg_callees.len()).all(sanitizes),
    }
}

/// True unless every def chain from the operator-config values `roots`
/// back to an environment read passes a sanitizer call covering
/// `sink_caps` that takes the value as a positional argument
/// (`safe = Shellwords.escape(tool)`).  Before environment reads stopped
/// being attacker sources, such a chain produced a taint finding at the
/// sink, which kept the AST pattern on its line.  A chain the walk cannot
/// follow, or one past the budget, counts as unsanitized.
fn operator_reaches_unsanitized(
    roots: &[SsaValue],
    ssa: &SsaBody,
    cfg: &Cfg,
    state: &SsaTaintState,
    sink_caps: Cap,
) -> bool {
    const BUDGET: usize = 64;
    let operator = |v: SsaValue| {
        state
            .get(v)
            .is_some_and(|t| t.caps.intersects(Cap::OPERATOR_CONFIG))
    };
    let mut seen: SmallVec<[SsaValue; 16]> = SmallVec::new();
    let mut stack: SmallVec<[SsaValue; 16]> = SmallVec::from_slice(roots);
    while let Some(v) = stack.pop() {
        if seen.contains(&v) {
            continue;
        }
        if seen.len() >= BUDGET {
            return true;
        }
        seen.push(v);
        let Some(def) = find_inst_for_value(v, ssa) else {
            return true;
        };
        let tainted: SmallVec<[SsaValue; 4]> = def
            .uses_iter()
            .into_iter()
            .filter(|u| operator(*u))
            .collect();
        if tainted.is_empty() {
            // The operator-config value starts here.
            return true;
        }
        if sanitizer_call_takes(def, &cfg[def.cfg_node], &tainted, sink_caps) {
            continue;
        }
        stack.extend(tainted);
    }
    false
}

/// True when `def` is a call labelled as a sanitizer covering `sink_caps`
/// and each of `tainted` reaches it only as a positional argument, so the
/// sanitizer's result is what the value becomes.  An operand that is the
/// receiver, or that the statement uses outside the call's arguments
/// (`escape(a) + b`), is not sanitized by it.
fn sanitizer_call_takes(
    def: &SsaInst,
    node: &NodeInfo,
    tainted: &[SsaValue],
    sink_caps: Cap,
) -> bool {
    let covers = node
        .taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sanitizer(c) if sink_caps.difference(*c).is_empty()));
    let SsaOp::Call { args, receiver, .. } = &def.op else {
        return false;
    };
    let arity = node.call.arg_uses.len().min(args.len());
    covers
        && tainted.iter().all(|t| {
            *receiver != Some(*t)
                && args[..arity].iter().any(|g| g.contains(t))
                && !args[arity..].iter().any(|g| g.contains(t))
        })
}

/// The SSA values a sink reads as payload, chosen the way
/// [`collect_tainted_sink_values`] chooses them: the gated payload positions
/// when the sink has them, else the summary's sink parameters, else every
/// value the instruction uses (receiver included).
fn sink_payload_values(
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    param_to_sink: &[(usize, Cap)],
    positions_override: Option<&[usize]>,
    destination_override: Option<&[String]>,
) -> SmallVec<[SsaValue; 8]> {
    let mut out: SmallVec<[SsaValue; 8]> = SmallVec::new();
    let positions = positions_override.or(info.call.sink_payload_args.as_deref());
    if let (Some(positions), SsaOp::Call { args, .. }) = (positions, &inst.op) {
        let names = destination_override.or(info.call.destination_uses.as_deref());
        for &pos in positions {
            for &v in args.get(pos).into_iter().flatten() {
                let keep = names.is_none_or(|names| {
                    ssa.def_of(v)
                        .var_name
                        .as_deref()
                        .is_some_and(|vn| names.iter().any(|n| n == vn))
                });
                if keep {
                    out.push(v);
                }
            }
        }
        return out;
    }
    if let (false, SsaOp::Call { args, .. }) = (param_to_sink.is_empty(), &inst.op) {
        for &(idx, _) in param_to_sink {
            out.extend(args.get(idx).into_iter().flatten().copied());
        }
        return out;
    }
    out.extend(inst_use_values(inst));
    out
}

/// The CFG identifiers of the payload [`sink_payload_values`] reads, before
/// lowering resolved them to SSA values: the identifiers of the payload
/// argument positions (narrowed to the destination names when the sink
/// gives them, as [`sink_payload_values`] narrows the values), or of every
/// positional argument when the sink names no positions.
fn sink_payload_idents<'i>(
    info: &'i NodeInfo,
    param_to_sink: &[(usize, Cap)],
    positions_override: Option<&[usize]>,
    destination_override: Option<&[String]>,
) -> SmallVec<[&'i str; 8]> {
    let arg_uses = &info.call.arg_uses;
    let group = |i: usize| arg_uses.get(i).into_iter().flatten().map(String::as_str);
    if let Some(positions) = positions_override.or(info.call.sink_payload_args.as_deref()) {
        let names = destination_override.or(info.call.destination_uses.as_deref());
        return positions
            .iter()
            .flat_map(|&p| group(p))
            .filter(|u| names.is_none_or(|names| names.iter().any(|n| n.as_str() == *u)))
            .collect();
    }
    if !param_to_sink.is_empty() {
        return param_to_sink.iter().flat_map(|&(i, _)| group(i)).collect();
    }
    (0..arg_uses.len()).flat_map(group).collect()
}

/// True when every value `roots` derive from is a constant or a proven
/// operator-config read: a value defined at a CFG node whose only Source
/// label is exactly `Cap::OPERATOR_CONFIG` (the CFG builder keeps that label
/// only on an environment read naming a literal operator variable, see
/// `cfg::env_reads`).  Copies, phis, concatenations and field reads are
/// followed.  Anything else fails: a formal or free variable, a receiver, a
/// catch binding, the result of any other call, a value with attacker caps,
/// a container with points-to facts, or a trace past the budget.  A formal
/// passes only when `formals_ok` (the sink is a wrapper of this file), and
/// the output of a command run with constant arguments passes
/// ([`is_constant_tool_query`]).
fn payload_is_operator_config(
    roots: &[SsaValue],
    ssa: &SsaBody,
    cfg: &Cfg,
    state: &SsaTaintState,
    transfer: &SsaTaintTransfer,
    formals_ok: bool,
) -> bool {
    const BUDGET: usize = 64;
    let mut seen: SmallVec<[SsaValue; 16]> = SmallVec::new();
    let mut stack: SmallVec<[SsaValue; 16]> = SmallVec::from_slice(roots);
    while let Some(v) = stack.pop() {
        if seen.contains(&v) {
            continue;
        }
        if seen.len() >= BUDGET {
            return false;
        }
        seen.push(v);
        if state
            .get(v)
            .is_some_and(|t| !t.caps.difference(Cap::OPERATOR_CONFIG).is_empty())
        {
            return false;
        }
        let Some(def) = find_inst_for_value(v, ssa) else {
            return false;
        };
        let node = &cfg[def.cfg_node];
        let operator_read = node_is_operator_read(node);
        // The statement's callee is the environment read itself
        // (`os.Getenv`, `process.env.HOME`, `os.environ.get`), not some
        // other call around it.
        let read_path = node
            .call
            .callee
            .as_deref()
            .filter(|c| operator_read && callee_is_operator_read(c, transfer));
        // A value with points-to facts other than the environment read's own
        // result is a container whose elements this walk does not see.
        if read_path.is_none()
            && !matches!(def.op, SsaOp::Source)
            && lookup_pts(transfer, v).is_some_and(|p| !p.is_empty())
        {
            return false;
        }
        match (&def.op, read_path) {
            (SsaOp::Const(_) | SsaOp::Undef, _) => {}
            (SsaOp::Source, _) if operator_read => {}
            // The output of a command run with constant arguments
            // (`read_pipe(["git", "var", "GIT_EDITOR"]).strip()`) beside an
            // operator read: the program asking its own tool for the
            // operator's configured value.
            (SsaOp::Call { .. }, None) if is_constant_tool_query(def, node, ssa, transfer) => {}
            (SsaOp::Param { .. } | SsaOp::SelfParam, _) if formals_ok => {}
            // The environment read: its operands other than the read's own
            // path segments (`os`, `Getenv`) are still inputs of the value.
            (
                SsaOp::Call { .. } | SsaOp::Assign(_) | SsaOp::FieldProj { .. } | SsaOp::Phi(_),
                Some(path),
            ) => {
                stack.extend(
                    def.uses_iter()
                        .into_iter()
                        .filter(|u| !names_read_path(*u, path, ssa)),
                );
            }
            (SsaOp::Assign(_) | SsaOp::FieldProj { .. } | SsaOp::Phi(_), _) => {
                stack.extend(def.uses_iter());
            }
            _ => return false,
        }
    }
    true
}

/// True when `def` is a call whose arguments are all literals (its only
/// operands are the free names of its own call chain), whose node carries
/// no Source label, and one of the calls in its chain runs a command: a
/// shell sink by label, or a function of this file that passes a parameter
/// to one, directly or through up to two more such functions.
fn is_constant_tool_query(
    def: &SsaInst,
    node: &NodeInfo,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
) -> bool {
    let Some(callee) = node.call.callee.as_deref() else {
        return false;
    };
    // The chain's names outside its argument lists (`read_pipe` and `strip`
    // of `read_pipe([..]).strip`): an operand may only be one of these free
    // names, never a variable inside the arguments.
    let mut outside_args = String::new();
    let mut depth = 0usize;
    for ch in callee.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => outside_args.push(ch),
            _ => {}
        }
    }
    let path_names: SmallVec<[&str; 4]> = outside_args
        .split(['.', ':'])
        .filter(|t| !t.is_empty())
        .collect();
    let operands_are_path = def.uses_iter().into_iter().all(|u| {
        ssa.synthetic_externals.contains(&u)
            && ssa
                .def_of(u)
                .var_name
                .as_deref()
                .is_some_and(|n| n == callee || path_names.contains(&n))
    });
    if !operands_are_path
        || !node.call.arg_uses.iter().all(|g| g.is_empty())
        || node
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Source(_)))
    {
        return false;
    }
    node.call
        .callee
        .as_deref()
        .into_iter()
        .chain(
            node.call
                .nested_calls
                .iter()
                .flat_map(|t| t.calls.iter().map(|c| c.callee.as_str())),
        )
        .any(|c| callee_runs_command(c, transfer, 3))
}

/// True when the call `callee` is a shell or process-spawn sink by label, or
/// names a function of this file whose summary passes a parameter to a shell
/// sink or calls such a function (`depth` bounds the chain).
fn callee_runs_command(callee: &str, transfer: &SsaTaintTransfer, depth: u8) -> bool {
    let lang = transfer.lang.as_str();
    let is_shell = |l: &DataLabel| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE));
    // A process spawn in argv form (`subprocess.Popen(c)` without
    // `shell=True`) runs a command too: the gate is taken as active.
    let shell_sink = crate::labels::classify_all(lang, callee, transfer.extra_labels)
        .iter()
        .any(is_shell)
        || crate::labels::classify_gated_sink(lang, callee, |_| None, |_| None, |_| true)
            .iter()
            .any(|g| is_shell(&g.label));
    if shell_sink {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let leaf = crate::callgraph::callee_leaf_name(callee);
    transfer.local_summaries.iter().any(|(k, s)| {
        k.name == leaf
            && ((s.sink_caps.contains(Cap::SHELL_ESCAPE) && !s.tainted_sink_params.is_empty())
                || s.callees.iter().any(|c| {
                    crate::callgraph::callee_leaf_name(&c.name) != leaf
                        && callee_runs_command(&c.name, transfer, depth - 1)
                }))
    })
}

/// True when the callee path `callee`, or a dotted prefix of it
/// (`process.env` of `process.env.HOME`), classifies as an operator-config
/// environment read.
fn callee_is_operator_read(callee: &str, transfer: &SsaTaintTransfer) -> bool {
    let mut candidate = callee;
    loop {
        if matches!(
            crate::labels::classify(transfer.lang.as_str(), candidate, transfer.extra_labels),
            Some(DataLabel::Source(caps)) if caps == Cap::OPERATOR_CONFIG
        ) {
            return true;
        }
        match candidate.rsplit_once('.') {
            Some((prefix, _)) => candidate = prefix,
            None => return false,
        }
    }
}

/// True when the CFG node carries a Source label and every one of them is
/// exactly operator config.
fn node_is_operator_read(node: &NodeInfo) -> bool {
    let mut any = false;
    for l in &node.taint.labels {
        if let DataLabel::Source(c) = l {
            if *c != Cap::OPERATOR_CONFIG {
                return false;
            }
            any = true;
        }
    }
    any
}

/// True when `u` names the environment object an environment read with
/// path `path` goes through, not data passed to it: a free name (a value
/// lowering synthesised for an identifier with no definition in the body)
/// that spells a segment of the path (`os` or `Getenv` in `os.Getenv`), or a
/// dotted member chain the path extends (`process.env` of
/// `process.env.HOME`), which no plain variable can spell.
fn names_read_path(u: SsaValue, path: &str, ssa: &SsaBody) -> bool {
    let Some(n) = ssa.def_of(u).var_name.as_deref().filter(|n| !n.is_empty()) else {
        return false;
    };
    let extends = |n: &str| {
        path.strip_prefix(n)
            .is_some_and(|rest| rest.starts_with('.'))
    };
    if n.contains('.') {
        return path == n || extends(n);
    }
    ssa.synthetic_externals.contains(&u)
        && (path == n
            || extends(n)
            || path
                .split(['.', ':'])
                .filter(|seg| !seg.is_empty())
                .any(|seg| seg == n))
}
