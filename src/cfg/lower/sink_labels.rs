use crate::cfg::*;

/// Mutable sink metadata of a node under construction in `push_node`.
pub(in crate::cfg) struct SinkSlots<'a> {
    pub(in crate::cfg) labels: &'a mut SmallVec<[DataLabel; 2]>,
    pub(in crate::cfg) payload_args: &'a mut Option<Vec<usize>>,
    pub(in crate::cfg) gate_filters: &'a mut Vec<GateFilter>,
    pub(in crate::cfg) destination_uses: &'a mut Option<Vec<String>>,
    pub(in crate::cfg) reaching_uses: &'a mut Option<Vec<String>>,
}

impl SinkSlots<'_> {
    /// Remove `cap` from every sink label and gate filter, dropping the ones
    /// left empty.
    pub(in crate::cfg) fn strip_sink_cap(&mut self, cap: Cap) {
        let mut stripped: SmallVec<[DataLabel; 2]> = SmallVec::new();
        for l in self.labels.drain(..) {
            match l {
                DataLabel::Sink(c) if c.intersects(cap) => {
                    let rest = c & !cap;
                    if !rest.is_empty() && !stripped.contains(&DataLabel::Sink(rest)) {
                        stripped.push(DataLabel::Sink(rest));
                    }
                }
                other => stripped.push(other),
            }
        }
        *self.labels = stripped;
        self.gate_filters.retain_mut(|f| {
            f.label_caps &= !cap;
            !f.label_caps.is_empty()
        });
        if !self.labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) {
            *self.payload_args = None;
            *self.destination_uses = None;
            self.gate_filters.clear();
        }
    }

    pub(in crate::cfg) fn sink_caps(&self) -> Cap {
        self.labels.iter().fold(Cap::empty(), |acc, l| match l {
            DataLabel::Sink(c) => acc | *c,
            _ => acc,
        })
    }
}

/// JS/TS tagged SQL templates.  A tag such as `prisma.$queryRaw` or the
/// drizzle / `Prisma.sql` `sql` tag sends each `${}` substitution as a bind
/// parameter, so neither the tagged call nor a SQL sink that receives it
/// (`db.execute(sql`...`)`) is an injection vector unless a substitution
/// splices raw text (`${Prisma.raw(col)}`, `${sql.raw(col)}`), see
/// [`js_sql_template_raw_splices`].
///
/// * The node's own call is a tagged SQL template: its SQL sink is limited
///   to the substitutions holding a raw splice, or dropped when there are
///   none.  A raw splice in an `sql` builder tag (which no flat rule labels)
///   makes it a sink; an `sql` builder without one returns a fragment that is
///   safe to hand to any executor, so its result is marked SQL-sanitised.
/// * A SQL sink whose payload arguments are all tagged SQL templates checks
///   only the identifiers inside their raw splices.
pub(in crate::cfg) fn apply_js_sql_template_params(
    call: Node,
    code: &[u8],
    slots: &mut SinkSlots<'_>,
) {
    if let Some((positions, _)) = js_sql_template_raw_splices(call, code) {
        let has_sql_sink = slots.sink_caps().contains(Cap::SQL_QUERY);
        let is_builder = call
            .child_by_field_name("function")
            .and_then(|f| text_of(f, code))
            .is_some_and(|t| {
                let leaf = t.rsplit('.').next().unwrap_or(&t).trim();
                leaf.eq_ignore_ascii_case("sql")
            });
        if positions.is_empty() {
            if has_sql_sink {
                slots.strip_sink_cap(Cap::SQL_QUERY);
            }
            if is_builder {
                slots.labels.push(DataLabel::Sanitizer(Cap::SQL_QUERY));
            }
            return;
        }
        if !has_sql_sink {
            slots.labels.push(DataLabel::Sink(Cap::SQL_QUERY));
        }
        if slots.sink_caps() == Cap::SQL_QUERY {
            let narrowed: Vec<usize> = match slots.payload_args.as_ref() {
                Some(existing) => positions
                    .into_iter()
                    .filter(|p| existing.contains(p))
                    .collect(),
                None => positions,
            };
            *slots.payload_args = Some(narrowed.clone());
            slots.gate_filters.clear();
            *slots.destination_uses = None;
            if narrowed.is_empty() {
                slots.strip_sink_cap(Cap::SQL_QUERY);
            }
        }
        return;
    }

    // A SQL sink fed by tagged templates: `db.execute(sql`...`)`.
    if !slots.sink_caps().contains(Cap::SQL_QUERY) {
        return;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    if args.fkind() != "arguments" {
        return;
    }
    let arg_nodes: Vec<Node> = {
        let mut cursor = args.walk();
        args.named_children(&mut cursor).collect()
    };
    let positions: Vec<usize> = match slots.payload_args.as_ref() {
        Some(p) => p.clone(),
        None => (0..arg_nodes.len()).collect(),
    };
    let mut raw_idents: Vec<String> = Vec::new();
    let mut saw_template = false;
    for pos in positions {
        let Some(arg) = arg_nodes.get(pos) else {
            continue;
        };
        if let Some((_, idents)) = js_sql_template_raw_splices(*arg, code) {
            saw_template = true;
            raw_idents.extend(idents);
            continue;
        }
        // Any other payload argument that reads a variable may carry SQL
        // text of its own; leave the sink alone.
        let mut idents = Vec::new();
        collect_idents(*arg, code, &mut idents);
        if !idents.is_empty() {
            return;
        }
    }
    if !saw_template {
        return;
    }
    if raw_idents.is_empty() {
        slots.strip_sink_cap(Cap::SQL_QUERY);
    } else if slots.sink_caps() == Cap::SQL_QUERY {
        *slots.reaching_uses = Some(match slots.reaching_uses.take() {
            Some(existing) => raw_idents
                .into_iter()
                .filter(|u| existing.contains(u))
                .collect(),
            None => raw_idents,
        });
    }
}

/// Extra payload positions for a JS/TS `child_process` argv-taking sink
/// (`spawn`, `execFile`, ...) whose inline options object enables `shell`
/// (see [`js_shell_option_argv_positions`]).  Empty unless the node carries a
/// `SHELL_ESCAPE` sink and the callee's last segment is one of
/// [`crate::labels::javascript::CHILD_PROCESS_SHELL_OPTION_METHODS`].
pub(in crate::cfg) fn js_shell_option_payload(
    lang: &str,
    callee: &str,
    labels: &[DataLabel],
    call_node: Node,
    code: &[u8],
) -> Vec<usize> {
    if !matches!(lang, "javascript" | "typescript" | "tsx") {
        return Vec::new();
    }
    if !labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE)))
    {
        return Vec::new();
    }
    let leaf = callee.rsplit('.').next().unwrap_or(callee);
    if !crate::labels::javascript::CHILD_PROCESS_SHELL_OPTION_METHODS.contains(&leaf) {
        return Vec::new();
    }
    js_shell_option_argv_positions(call_node, code)
}

/// Phase 05 — apply [`crate::labels::GatedLabelRule`] entries against
/// every call node in the file. The local-import view supplies the
/// gate evaluation context so a bare-name `readFile(...)` only fires
/// when the file actually imports `readFile` from `fs/promises` /
/// `node:fs/promises` (or is renamed via `import * as fsp` /
/// `import { readFile as rf }`). Strictly additive: only inserts new
/// labels, never removes existing ones.  A sink label this pass
/// contributes also carries its rule's payload positions
/// ([`crate::labels::GatedLabelRule::payload_args`]).
pub(in crate::cfg) fn apply_gated_label_rules(
    bodies: &mut [BodyCfg],
    lang: &str,
    _extra: Option<&[crate::labels::RuntimeLabelRule]>,
    local_imports: &std::collections::HashMap<String, String>,
    tree: &Tree,
    code: &[u8],
) {
    let ctx = crate::labels::ClassificationContext {
        local_imports: Some(local_imports),
    };
    let root = tree.root_node();
    for body in bodies.iter_mut() {
        let indices: Vec<NodeIndex> = body.graph.node_indices().collect();
        for idx in indices {
            // The nested-call record was built before the import view
            // existed, so its per-call label facts miss the import-gated
            // rules (`cp.exec(f(x))` with `cp = require('child_process')`).
            if let Some(tree) = body.graph[idx].call.nested_calls.as_deref_mut() {
                for call in tree.calls.iter_mut().filter(|c| !c.callee.is_empty()) {
                    for m in crate::labels::classify_gated_matches(lang, &call.callee, Some(&ctx)) {
                        if m.chain_head {
                            continue;
                        }
                        call.labelled = true;
                        match m.label {
                            crate::labels::DataLabel::Source(bits) => call.label_source |= bits,
                            crate::labels::DataLabel::Sanitizer(bits) => call.label_strip |= bits,
                            crate::labels::DataLabel::Sink(_) => call.label_sink = true,
                        }
                    }
                }
            }
            let Some(callee) = body.graph[idx].call.callee.clone() else {
                continue;
            };
            let matches = crate::labels::classify_gated_matches(lang, &callee, Some(&ctx));
            if !matches.is_empty() {
                let (start, end) = body.graph[idx]
                    .call
                    .callee_span
                    .unwrap_or(body.graph[idx].ast.span);
                let cn = root
                    .descendant_for_byte_range(start, end)
                    .and_then(|n| find_call_node(n, lang));
                // Which call does the gated sink name?  The node's own call
                // when its function text matches directly (read from the AST:
                // `callee` may hold a member Source that `push_node` hoisted
                // out of the arguments).  Otherwise the rule matched the head
                // of the receiver chain (`execSync(cmd).toString()`), whose
                // arguments are not this node's positional arguments: restrict
                // the sink to the identifiers inside the head call's payload
                // arguments, and drop it when that payload is a constant.
                let has_gated_sink = matches
                    .iter()
                    .any(|m| matches!(m.label, crate::labels::DataLabel::Sink(_)));
                let own_call_matches = cn
                    .and_then(|c| c.child_by_field_name("function"))
                    .and_then(|f| call_fn_callee_text(f, lang, code))
                    .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
                    .is_some_and(|t| {
                        crate::labels::classify_gated_matches(lang, &t, Some(&ctx))
                            .iter()
                            .any(|m| {
                                !m.chain_head
                                    && matches!(m.label, crate::labels::DataLabel::Sink(_))
                            })
                    });
                let head = cn.map(chain_head_call).filter(|h| Some(*h) != cn);
                let chain_reaching = match head {
                    Some(head) if has_gated_sink && !own_call_matches => {
                        let mut payload: Vec<usize> = Vec::new();
                        for m in &matches {
                            if matches!(m.label, crate::labels::DataLabel::Sink(_)) {
                                payload.extend(m.payload_args.iter().copied());
                            }
                        }
                        Some(inner_payload_idents(head, &payload, code))
                    }
                    _ => None,
                };
                let info = &mut body.graph[idx];
                let had_sink = info
                    .taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, crate::labels::DataLabel::Sink(_)));
                // Payload positions of the sinks this pass contributes.  A
                // label the node already carries keeps the payload set its
                // flat rule or `SinkGate` gave it.
                let mut payload: Vec<usize> = Vec::new();
                for m in matches {
                    let is_sink = matches!(m.label, crate::labels::DataLabel::Sink(_));
                    if info.taint.labels.contains(&m.label)
                        || (is_sink && chain_reaching.as_ref().is_some_and(|u| u.is_empty()))
                    {
                        continue;
                    }
                    info.taint.labels.push(m.label);
                    if is_sink {
                        payload.extend(m.payload_args.iter().copied());
                    }
                }
                payload.sort_unstable();
                payload.dedup();
                if let Some(uses) = chain_reaching {
                    if !uses.is_empty() && info.call.sink_reaching_uses.is_none() {
                        info.call.sink_reaching_uses = Some(uses);
                    }
                } else if !payload.is_empty() {
                    record_gated_sink_payload(info, payload, had_sink, &callee, cn, lang, code);
                }
                continue;
            }

            // The node's own callee is not an import-gated sink.  When the node
            // carries no `Sink` label of its own (a non-sink wrapper such as the
            // `JSON.parse` sanitizer or an unknown helper), re-walk its AST for a
            // nested import-gated sink that `push_node`'s CFG-time `classify`
            // could not resolve (the import view did not exist yet).  Surface it
            // the same way `find_inner_sink_call` does: rewrite the node's callee
            // to the inner sink and remember the outer callee.  vite CVE-2026-39365
            // (`JSON.parse(await fsp.readFile(tainted))`).
            if body.graph[idx]
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, crate::labels::DataLabel::Sink(_)))
            {
                continue;
            }
            let (start, end) = body.graph[idx].ast.span;
            let Some(node) = root.descendant_for_byte_range(start, end) else {
                continue;
            };
            if let Some((inner_text, inner, inner_span)) =
                helpers::find_inner_gated_sink_call(node, lang, code, &ctx)
            {
                // The "inner" call can be the node's own call: `push_node`
                // rewrote the callee of `spawn('ls', [req.query.dir])` to the
                // member Source in its arguments because the import-gated
                // `spawn` was not yet known to be a sink.  Restore the call's
                // identity (its `arg_uses` and argument literals belong to it)
                // and apply the rule's payload positions, as a CFG-time sink
                // label would have.
                let own_call = find_call_node(node, lang)
                    .filter(|cn| (cn.start_byte(), cn.end_byte()) == inner_span);
                // A genuinely nested sink (`upload(createReadStream(p), meta)`)
                // only receives its own payload arguments: restrict the scan
                // to the identifiers inside them, so a tainted sibling
                // argument of the wrapper (`meta`) is not its payload.  A
                // nested sink whose payload holds no identifier at all is a
                // constant and contributes nothing.
                // The same holds for the head of a chain matched through its
                // outer call (`execFileSync(bin).toString()`).
                let mut reaching: Option<Vec<String>> = None;
                if own_call.is_none() || inner.chain_head {
                    let mut uses = root
                        .descendant_for_byte_range(inner_span.0, inner_span.1)
                        .map(|c| {
                            if inner.chain_head {
                                chain_head_call(c)
                            } else {
                                c
                            }
                        })
                        .map(|c| inner_payload_idents(c, inner.payload_args, code))
                        .unwrap_or_default();
                    if uses.is_empty() {
                        continue;
                    }
                    // An inline member Source inside the nested call
                    // (`upload(createReadStream(req.query.p))`) is lowered as a
                    // synthetic `__nyx_src_*` binding of the wrapper argument
                    // that contains it; keep that binding reachable.
                    if let Some(pos) = find_call_node(node, lang)
                        .and_then(|outer| enclosing_arg_position(outer, inner_span))
                        && let Some(group) = body.graph[idx].call.arg_uses.get(pos)
                    {
                        uses.extend(group.iter().filter(|u| u.starts_with("__nyx_")).cloned());
                    }
                    reaching = Some(uses);
                }
                let nesting = if own_call.is_none() {
                    call_arg_nesting(node, inner_span)
                } else {
                    CalleeNesting::Own
                };
                let info = &mut body.graph[idx];
                info.taint.labels.push(inner.label);
                if nesting != CalleeNesting::Own {
                    info.call.callee_nesting = nesting;
                }
                if info.call.sink_reaching_uses.is_none() {
                    info.call.sink_reaching_uses = reaching;
                }
                if own_call.is_some() && !inner.chain_head {
                    if info.call.outer_callee.as_deref() == Some(inner_text.as_str()) {
                        info.call.outer_callee = None;
                        info.call.callee = Some(inner_text.clone());
                        info.call.callee_span = Some(inner_span);
                    }
                    if !inner.payload_args.is_empty() {
                        record_gated_sink_payload(
                            info,
                            inner.payload_args.to_vec(),
                            false,
                            &inner_text,
                            own_call,
                            lang,
                            code,
                        );
                    }
                } else if own_call.is_none() && info.call.outer_callee.is_none() {
                    info.call.outer_callee = Some(callee);
                    info.call.callee = Some(inner_text);
                    info.call.callee_span = Some(inner_span);
                }
            }
        }
    }
}

/// Innermost call of a method chain rooted at `call_node`
/// (`cp.execSync(cmd)` for `cp.execSync(cmd).toString().trim()`).
fn chain_head_call(call_node: Node) -> Node {
    let mut cur = call_node;
    while let Some(next) = cur
        .child_by_field_name("function")
        .filter(|f| f.fkind() == "member_expression")
        .and_then(|f| f.child_by_field_name("object"))
        .map(unwrap_parens)
        .filter(|o| o.fkind() == "call_expression")
    {
        cur = next;
    }
    cur
}

/// Classify how the node spanning `span` sits under `root`: directly in the
/// `arguments` of some call, through an aggregate literal inside such
/// arguments, or not in call arguments at all.
///
/// One top-down cursor descent from `root` to the smallest node spanning
/// `span` (the node `descendant_for_byte_range` returns).  The nearest
/// `arguments` edge above that node decides: an aggregate literal strictly
/// below it makes the nesting [`CalleeNesting::InAggregateArg`].  Walking up
/// with `parent()` instead costs a root-to-node descent per step.
pub(in crate::cfg) fn call_arg_nesting(root: Node, span: (usize, usize)) -> CalleeNesting {
    let args_field = root.language().field_id_for_name("arguments");
    let mut cursor = root.walk();
    // Depth (in edges below `root`) of the deepest `arguments` child entered,
    // and of the deepest aggregate literal on the path.
    let mut args_depth: Option<usize> = None;
    let mut aggregate_depth: Option<usize> = None;
    let mut depth = 0usize;
    while cursor.goto_first_child_for_byte(span.0).is_some() {
        let child = cursor.node();
        if child.start_byte() > span.0 || child.end_byte() < span.1 {
            break;
        }
        depth += 1;
        if args_field.is_some() && cursor.field_id() == args_field {
            args_depth = Some(depth);
        }
        if is_aggregate_literal_kind(child.fkind()) {
            aggregate_depth = Some(depth);
        }
    }
    match args_depth {
        None => CalleeNesting::Own,
        Some(a) if aggregate_depth.is_some_and(|g| g > a) => CalleeNesting::InAggregateArg,
        Some(_) => CalleeNesting::InArg,
    }
}

/// The original bottom-up [`call_arg_nesting`], kept as the test oracle.
#[cfg(test)]
pub(in crate::cfg) fn call_arg_nesting_reference(
    root: Node,
    span: (usize, usize),
) -> CalleeNesting {
    let Some(mut cur) = root.descendant_for_byte_range(span.0, span.1) else {
        return CalleeNesting::Own;
    };
    let mut via_aggregate = false;
    while cur.id() != root.id() {
        let Some(parent) = cur.parent() else {
            return CalleeNesting::Own;
        };
        if parent
            .child_by_field_name("arguments")
            .is_some_and(|a| a.id() == cur.id())
        {
            return if via_aggregate {
                CalleeNesting::InAggregateArg
            } else {
                CalleeNesting::InArg
            };
        }
        if is_aggregate_literal_kind(cur.fkind()) {
            via_aggregate = true;
        }
        cur = parent;
    }
    CalleeNesting::Own
}

#[cfg(test)]
pub(in crate::cfg) fn call_arg_nesting_for_test(root: Node, span: (usize, usize)) -> CalleeNesting {
    call_arg_nesting(root, span)
}

/// True when `call`, a descendant of the condition expression `root`, is
/// evaluated on every run of the condition: it is not the right operand of a
/// short-circuit operator and not a branch of a conditional expression.
pub(in crate::cfg) fn runs_unconditionally(root: Node, call: Node) -> bool {
    let mut cur = call;
    while cur.id() != root.id() {
        let Some(parent) = cur.parent() else {
            return true;
        };
        let mut cursor = parent.walk();
        let short_circuit = parent
            .children(&mut cursor)
            .any(|c| !c.is_named() && matches!(c.fkind(), "&&" | "||" | "and" | "or" | "??" | "?"));
        let left_first = parent
            .named_child(0)
            .is_some_and(|first| first.id() == cur.id());
        if short_circuit && !left_first {
            return false;
        }
        cur = parent;
    }
    true
}

/// Grammar kinds of object / array / map / struct literals.
fn is_aggregate_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        "object"
            | "array"
            | "pair"
            | "dictionary"
            | "list"
            | "tuple"
            | "set"
            | "hash"
            | "array_initializer"
            | "array_creation_expression"
            | "initializer_list"
            | "composite_literal"
            | "literal_value"
            | "struct_expression"
            | "array_expression"
            | "tuple_expression"
    )
}

/// Positional index of the argument of `call_node` whose span contains
/// `span`.
pub(in crate::cfg) fn enclosing_arg_position(
    call_node: Node,
    span: (usize, usize),
) -> Option<usize> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .position(|a| a.start_byte() <= span.0 && span.1 <= a.end_byte())
}

/// Identifiers (dotted paths first) inside the payload arguments of
/// `call_node`, or inside every argument when `payload_args` is empty.
pub(in crate::cfg) fn inner_payload_idents(
    call_node: Node,
    payload_args: &[usize],
    code: &[u8],
) -> Vec<String> {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    let mut cursor = args.walk();
    for (i, arg) in args.named_children(&mut cursor).enumerate() {
        if payload_args.is_empty() || payload_args.contains(&i) {
            collect_idents_with_paths(arg, code, &mut idents, &mut paths);
        }
    }
    paths.extend(idents);
    paths
}

/// Record the payload positions of a sink the gated post-pass attached to
/// `info`, widened for an enabled `child_process` `shell` option (mirrors the
/// `SinkGate` handling in `push_node`).  `had_sink` says whether the node
/// already carried a sink from a flat rule: restricting an unrestricted
/// (`None`) payload set is only sound when no earlier sink relies on every
/// argument being checked.
fn record_gated_sink_payload(
    info: &mut NodeInfo,
    mut payload: Vec<usize>,
    had_sink: bool,
    callee: &str,
    call_node: Option<Node>,
    lang: &str,
    code: &[u8],
) {
    if let Some(cn) = call_node {
        for p in js_shell_option_payload(lang, callee, &info.taint.labels, cn, code) {
            if !payload.contains(&p) {
                payload.push(p);
            }
        }
    }
    match &mut info.call.sink_payload_args {
        Some(existing) => {
            for p in payload {
                if !existing.contains(&p) {
                    existing.push(p);
                }
            }
        }
        None if !had_sink => {
            info.call.sink_payload_args = Some(payload);
        }
        None => {}
    }
}
