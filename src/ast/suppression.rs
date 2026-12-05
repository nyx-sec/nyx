//! Reconcile AST matches with the taint evidence for each CFG body.

use super::diagnostics::byte_offset_to_point;
use super::parsed_file::ParsedFile;
use crate::cfg::BodyId;
use crate::commands::scan::Diag;
use crate::labels::{Cap, DataLabel};
use std::collections::{HashMap, HashSet};

/// Map the second segment of a pattern ID (e.g. "cmdi" from "py.cmdi.os_system")
/// to the `Cap` that taint analysis models. Returns `None` for categories taint
/// cannot subsume (memory safety, crypto, etc.), so those patterns are never suppressed.
fn pattern_category_cap(pattern_id: &str) -> Option<Cap> {
    let category = pattern_id.split('.').nth(1)?;
    match category {
        "cmdi" => Some(Cap::SHELL_ESCAPE),
        "xss" => Some(Cap::HTML_ESCAPE),
        "sqli" => Some(Cap::SQL_QUERY),
        "code_exec" => Some(Cap::CODE_EXEC),
        "ssrf" => Some(Cap::SSRF),
        "path" => Some(Cap::FILE_IO),
        // deser/memory/crypto: taint cannot fully subsume these structural patterns
        _ => None,
    }
}

/// Suppression context built from CFG + taint results. Used to decide whether
/// an AST pattern finding can be safely suppressed because taint analysis
/// evaluated the data flow and found it safe.
///
/// Evidence is kept per CFG body ([`crate::cfg::BodyId`]), not per function
/// name: two `get` methods in different classes are different scopes, and a
/// flow the engine tracked in one says nothing about the other.  Evidence
/// that clears a flow (sanitizers, taint findings) also has to match the
/// pattern's capability: an `html.escape` or a SQL finding in the same
/// function does not show that the engine evaluated an `os.system` call.
pub(super) struct TaintSuppressionCtx {
    /// For each body, the lines containing Source-labeled nodes.
    source_lines_by_body: HashMap<BodyId, HashSet<usize>>,
    /// For each body, the union of the caps its Sanitizer-labeled nodes
    /// clear.  An explicit sanitizer for the pattern's cap is the structural
    /// signal that taint analysis evaluated (and cleared) the flow, so
    /// AST-pattern suppression is safe even when no taint findings fired in
    /// the body.
    sanitizer_caps_by_body: HashMap<BodyId, Cap>,
    /// For each line, the bodies with a Sink-labeled node on it.  More than
    /// one body when a closure sits on the same line as its parent's sink.
    sink_bodies_at_line: HashMap<usize, Vec<BodyId>>,
    /// Lines where taint emitted a flow finding. Without the dynamic
    /// feature, also covers operator-config taint reaching a sink.
    taint_finding_lines: HashSet<usize>,
    /// For each body, the union of the sink caps of its
    /// `taint-unsanitised-flow` findings.  Used by Condition 4 of
    /// [`Self::should_suppress`] to distinguish "taint proved safe" from
    /// "taint failed to track".
    taint_finding_caps_by_body: HashMap<BodyId, Cap>,
    /// Sink lines where the SSA engine emitted an `all_validated` event:
    /// every tainted input to that sink passed through a recognised
    /// validation/sanitisation predicate.  Drained from
    /// `take_all_validated_spans`; positive evidence that the engine
    /// reached this sink and proved safety, even when no
    /// `taint-unsanitised-flow` finding fired and no Sanitizer label is
    /// present.  Covers validation, dominator-based pruning, early-return
    /// guards, type-check predicates, and interprocedural sanitiser
    /// wrappers, all of which legitimately clear taint via SSA
    /// branch-narrowing rather than a labelled sanitiser node.
    engine_validated_lines: HashSet<usize>,
    /// Bodies where some Source's defining variable is later rebound to a
    /// literal RHS (carries `TaintMeta.const_text`) in the same scope, with
    /// no Source label on the rebinding node.  Positive evidence that the
    /// engine's SSA renaming structurally kills the source's taint before
    /// any sink can read it, covers `cmd = getenv(); cmd = "echo hello";
    /// system(cmd)` patterns where the rebind is what makes the code safe
    /// but the engine has no `Sanitizer` label or `taint-unsanitised-flow`
    /// finding to witness it.
    source_killed_bodies: HashSet<BodyId>,
    /// For each body, the union of the sanitizer caps of the same-file
    /// helpers it calls (helpers whose own body contains a labelled
    /// Sanitizer).  Positive evidence that the engine's interprocedural
    /// analysis cleared the flow through a user-defined wrapper (e.g.
    /// `def sanitize(s): return shlex.quote(s)`): the engine cleared the
    /// value via Phase 11 inline analysis but the sink's own body has no
    /// labelled Sanitizer.
    interproc_sanitizer_caps_by_body: HashMap<BodyId, Cap>,
    /// Union of resolved sink-cap bits for cap-specific taint findings at
    /// each line.  Used by [`Self::is_redundant_ast_pattern`] to drop an
    /// AST-pattern finding only when the flow engine already emitted a
    /// specific rule id for the same vulnerability class.  Legacy generic
    /// findings (`taint-unsanitised-flow`, `cfg-unguarded-sink`) are not
    /// canonical enough to subsume language-specific AST rule IDs such as
    /// `py.cmdi.subprocess_shell` or `c.cmdi.system`.
    specific_taint_finding_caps_by_line: HashMap<usize, u32>,
}

#[cfg(not(feature = "dynamic"))]
/// Spans of sinks the SSA engine proved read only constants and proven
/// operator-config reads (see `note_operator_only_sink`), with the sink caps
/// evaluated there.
pub(super) fn proven_operator_only_sinks() -> HashMap<(usize, usize), Cap> {
    crate::taint::ssa_transfer::operator_sink_facts()
        .into_iter()
        .filter(|(_, fact)| fact.operator_only)
        .map(|(span, fact)| (span, fact.caps))
        .collect()
}

impl TaintSuppressionCtx {
    pub(super) fn keeps(&self, parsed: &ParsedFile, diagnostic: &Diag) -> bool {
        !self.should_suppress(&diagnostic.id, diagnostic.line)
            && !self.is_redundant_ast_pattern(&diagnostic.id, diagnostic.line)
            && !go_payload_is_literal(parsed, diagnostic)
            && !c_strcpy_fits(parsed, diagnostic)
    }

    /// Build suppression context from ALL per-body CFG graphs, tree (for
    /// byte→line mapping), and existing taint findings.
    ///
    /// Scans every body's graph (not just top-level) so that Source/Sink
    /// nodes inside function bodies are visible for suppression decisions.
    /// Only diags located in this file count: a finding whose primary
    /// location was promoted to a sink in another file carries that file's
    /// line numbers.
    pub(super) fn build(parsed: &ParsedFile, taint_diags: &[Diag]) -> Self {
        let file_cfg = &parsed.file_cfg;
        let tree = &parsed.source.tree;
        let file_path: &str = &parsed.source.file_path_str;
        let lang = parsed.source.lang_slug;
        let extra = parsed.rules_ref().map(|r| r.extra_labels.as_slice());
        // Same-file functions answer for themselves through
        // `sanitizer_funcs`; only other callees are classified by label.
        let local_fn_names: HashSet<&str> = file_cfg
            .bodies
            .iter()
            .filter_map(|b| b.meta.name.as_deref())
            .collect();
        let mut source_lines_by_body: HashMap<BodyId, HashSet<usize>> = HashMap::new();
        let mut sanitizer_caps_by_body: HashMap<BodyId, Cap> = HashMap::new();
        let mut sink_bodies_at_line: HashMap<usize, Vec<BodyId>> = HashMap::new();
        #[cfg(not(feature = "dynamic"))]
        // Spans of the Sink-labeled nodes on each line, as the SSA engine
        // records them for operator-config sinks.
        let mut sink_spans_at_line: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();

        // Per-body (var_name, source_line) pairs for Source nodes whose
        // `defines` is set.  Used below to detect SSA source kills via
        // const reassignment (`cmd = getenv(); cmd = "echo hello"`).
        let mut source_var_defs_by_body: HashMap<BodyId, Vec<(String, usize)>> = HashMap::new();
        // Per-body (var_name, line) pairs for nodes that bind a variable to
        // a literal RHS (carry `TaintMeta.const_text`).  Used to match
        // against `source_var_defs_by_body` for kill detection.
        let mut const_def_var_by_body: HashMap<BodyId, Vec<(String, usize)>> = HashMap::new();
        // Sanitizer caps of each named function body.  These are
        // user-defined sanitiser wrappers callable from other functions in
        // the same file (e.g. `def sanitize(s): return shlex.quote(s)`).
        // Keyed by name because that is all a call site has to match on.
        let mut sanitizer_funcs: HashMap<String, Cap> = HashMap::new();
        // Per-body set of bare callee names invoked from the body.  Bare =
        // last `.`-separated segment, so `this.sanitize`, `obj.sanitize`,
        // and `sanitize` all collapse to the same key for matching against
        // `sanitizer_funcs`.
        let mut callees_by_body: HashMap<BodyId, HashSet<String>> = HashMap::new();

        for body in &file_cfg.bodies {
            let body_id = body.meta.id;
            for idx in body.graph.node_indices() {
                let info = &body.graph[idx];
                let mut has_source = false;
                let mut has_sink = false;
                let mut sanitizer_caps = Cap::empty();
                for label in &info.taint.labels {
                    match label {
                        DataLabel::Source(_) => has_source = true,
                        DataLabel::Sink(_) => has_sink = true,
                        DataLabel::Sanitizer(caps) => sanitizer_caps |= *caps,
                    }
                }
                // A library sanitizer applied inline to an argument
                // (`shell_exec('wc -l ' . escapeshellarg($f))`) has no node
                // of its own; the taint engine subtracts its caps at the
                // call, so it is the same evidence as a labelled node.
                for callee in info.arg_callees.iter().flatten() {
                    if local_fn_names.contains(crate::labels::bare_method_name(callee)) {
                        continue;
                    }
                    for label in crate::labels::classify_all(lang, callee, extra) {
                        if let DataLabel::Sanitizer(caps) = label {
                            sanitizer_caps |= caps;
                        }
                    }
                }
                // Skip synthetic source nodes emitted by `pre_emit_arg_source_nodes`
                // (`__nyx_src_*` / `__nyx_chainsrc_*`).  These are a CFG-level
                // synthesis that hoists a source-labeled member-expression into
                // its own Source node so taint can see a definition; absence of
                // a downstream taint finding through such a synth source does
                // NOT prove safety, it can also mean the engine couldn't
                // propagate the taint (e.g. `&req` with `var req struct{}`
                // where points-to doesn't track the address-of of a stack
                // variable).  Treating synth sources as "real" sources here
                // would silently silence AST-pattern findings on every Go
                // CRUD handler whose Decode destination is an `&req`-style
                // address-of-local.
                let is_synth_source = info.taint.defines.as_deref().is_some_and(|d| {
                    d.starts_with("__nyx_src_") || d.starts_with("__nyx_chainsrc_")
                });
                let byte = info.classification_span().0;
                let point = byte_offset_to_point(tree, byte);
                let line = point.row + 1;
                if has_source && !is_synth_source {
                    source_lines_by_body
                        .entry(body_id)
                        .or_default()
                        .insert(line);
                    if let Some(var) = info.taint.defines.as_deref() {
                        source_var_defs_by_body
                            .entry(body_id)
                            .or_default()
                            .push((var.to_string(), line));
                    }
                }
                if !sanitizer_caps.is_empty() {
                    *sanitizer_caps_by_body.entry(body_id).or_default() |= sanitizer_caps;
                    if let Some(func_name) = info.ast.enclosing_func.as_deref() {
                        *sanitizer_funcs.entry(func_name.to_string()).or_default() |=
                            sanitizer_caps;
                    }
                }
                if has_sink {
                    let bodies = sink_bodies_at_line.entry(line).or_default();
                    if !bodies.contains(&body_id) {
                        bodies.push(body_id);
                    }
                    #[cfg(not(feature = "dynamic"))]
                    let spans = sink_spans_at_line.entry(line).or_default();

                    #[cfg(not(feature = "dynamic"))]
                    if !spans.contains(&info.ast.span) {
                        spans.push(info.ast.span);
                    }
                }
                // Const-rebind detection: a node that defines a variable
                // from a literal RHS and carries no Source label is a
                // candidate kill site.  Skip nodes that are themselves
                // Sources (a literal-init source like `cmd := "ls"` is
                // not a kill).
                if !has_source
                    && let (Some(var), Some(_)) = (
                        info.taint.defines.as_deref(),
                        info.taint.const_text.as_ref(),
                    )
                {
                    const_def_var_by_body
                        .entry(body_id)
                        .or_default()
                        .push((var.to_string(), line));
                }
                // Per-body callee inventory for interprocedural sanitiser
                // detection.  `bare_method_name` collapses `this.sanitize` /
                // `obj.sanitize` / `sanitize` to the same key so
                // receiver-prefixed Java/Ruby/etc. calls match a bare-named
                // helper definition.  Also include `arg_callees` so
                // `println(... + sanitize(name) + ...)` recognises the
                // inline sanitiser call buried inside the sink's argument
                // expression.
                let bare_inserts: Vec<&str> = info
                    .call
                    .callee
                    .as_deref()
                    .into_iter()
                    .chain(info.arg_callees.iter().filter_map(|c| c.as_deref()))
                    .collect();
                if !bare_inserts.is_empty() {
                    let entry = callees_by_body.entry(body_id).or_default();
                    for callee in bare_inserts {
                        let bare = crate::labels::bare_method_name(callee);
                        if !bare.is_empty() {
                            entry.insert(bare.to_string());
                        }
                    }
                }
            }
        }

        // Source-kill detection: a body is "source-killed" when at least one
        // of its Source-defined variables is re-bound to a literal at a
        // later line in the same scope.  Captures `safe_reassigned`-style
        // fixtures: the SSA engine renames the sink-read SSA value to a
        // clean constant before any sink can observe taint, but neither a
        // `Sanitizer` label nor a `taint-unsanitised-flow` finding fires to
        // witness the kill.
        let mut source_killed_bodies: HashSet<BodyId> = HashSet::new();
        for (body, src_defs) in &source_var_defs_by_body {
            let Some(kills) = const_def_var_by_body.get(body) else {
                continue;
            };
            for (src_var, src_line) in src_defs {
                if kills
                    .iter()
                    .any(|(kill_var, kill_line)| kill_var == src_var && kill_line > src_line)
                {
                    source_killed_bodies.insert(*body);
                    break;
                }
            }
        }

        // Interprocedural sanitiser callers: the caps a body can clear by
        // calling a helper whose own body contains a labelled Sanitizer.
        // This handles wrappers like `def sanitize(s): return
        // shlex.quote(s)`, the engine clears taint via inline analysis, but
        // the caller's scope has no labelled Sanitizer of its own to
        // satisfy Condition 4(b).
        let mut interproc_sanitizer_caps_by_body: HashMap<BodyId, Cap> = HashMap::new();
        if !sanitizer_funcs.is_empty() {
            for (body, callees) in &callees_by_body {
                let caps = callees
                    .iter()
                    .filter_map(|c| sanitizer_funcs.get(c))
                    .fold(Cap::empty(), |acc, c| acc | *c);
                if !caps.is_empty() {
                    interproc_sanitizer_caps_by_body.insert(*body, caps);
                }
            }
        }

        // Drain the SSA engine's all-validated sink spans.  The set was
        // populated by `ssa_events_to_findings` whenever the engine emitted
        // an `SsaTaintEvent { all_validated: true, .. }`, i.e. the engine
        // reached that sink and proved every tainted input passed
        // validation (predicate validation such as `if !allowed[x]`,
        // dominator early-return, type-check (`Atoi` / `typeof`), and
        // interprocedural sanitiser wrappers).  It speaks for that sink
        // only, so it is kept by line rather than spread over the body.
        let engine_validated_lines: HashSet<usize> =
            crate::taint::ssa_transfer::take_all_validated_spans()
                .into_iter()
                .map(|(start, _end)| byte_offset_to_point(tree, start).row + 1)
                .collect();

        let local_diags = || taint_diags.iter().filter(|d| d.path == file_path);

        #[cfg(feature = "dynamic")]
        let taint_finding_lines: HashSet<usize> = local_diags()
            .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
            .map(|d| d.line)
            .collect();

        #[cfg(not(feature = "dynamic"))]
        // Sinks operator-config taint (an environment read) reached, through
        // no sanitizer covering the sink's class, and no attacker taint did.
        // Before environment reads stopped being attacker sources, such a
        // sink carried a taint finding that kept the AST pattern on its line.
        // The engine's silence there now says nothing about the sink's other
        // inputs, so the line keeps its pattern (Condition 3).  It is not
        // counted as evidence for other lines.
        let operator_facts = crate::taint::ssa_transfer::operator_sink_facts();

        #[cfg(not(feature = "dynamic"))]
        let operator_lines: HashSet<usize> = sink_spans_at_line
            .iter()
            .filter(|(_, spans)| {
                spans.iter().any(|span| {
                    operator_facts
                        .get(span)
                        .is_some_and(|fact| fact.unsanitized)
                })
            })
            .map(|(line, _)| *line)
            .collect();

        #[cfg(not(feature = "dynamic"))]
        let taint_finding_lines: HashSet<usize> = local_diags()
            .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
            .map(|d| d.line)
            .chain(operator_lines.iter().copied())
            .collect();

        // Cap bits per line for cap-specific flow-backed findings only, so a
        // redundant AST pattern at the same line+cap can be dropped in favour
        // of the richer flow.  Do not count legacy generic findings here:
        // `taint-unsanitised-flow` and `cfg-unguarded-sink` carry evidence,
        // but their rule ids are deliberately catch-alls, while AST `cmdi`,
        // `sqli`, etc. IDs are the canonical namespace many tests, SARIF
        // consumers, and dynamic-verification spec derivation rely on.
        let mut specific_taint_finding_caps_by_line: HashMap<usize, u32> = HashMap::new();
        for d in local_diags() {
            if d.id.starts_with("taint-") && !d.id.starts_with("taint-unsanitised-flow") {
                if let Some(caps) = d.evidence.as_ref().map(|e| e.sink_caps) {
                    if caps != 0 {
                        *specific_taint_finding_caps_by_line
                            .entry(d.line)
                            .or_default() |= caps;
                    }
                }
            }
        }

        // Per-body sink caps of taint findings.  Maps each finding's line to
        // the bodies with a sink on it (the same span/body mapping the
        // Sink-side of taint analysis populated above).
        let mut taint_finding_caps_by_body: HashMap<BodyId, Cap> = HashMap::new();
        for d in local_diags().filter(|d| d.id.starts_with("taint-unsanitised-flow")) {
            let caps = Cap::from_bits_truncate(d.evidence.as_ref().map_or(0, |e| e.sink_caps));
            for body in sink_bodies_at_line.get(&d.line).into_iter().flatten() {
                *taint_finding_caps_by_body.entry(*body).or_default() |= caps;
            }
        }

        Self {
            source_lines_by_body,
            sanitizer_caps_by_body,
            sink_bodies_at_line,
            taint_finding_lines,
            taint_finding_caps_by_body,
            engine_validated_lines,
            source_killed_bodies,
            interproc_sanitizer_caps_by_body,
            specific_taint_finding_caps_by_line,
        }
    }

    /// Returns `true` when an AST pattern finding is a redundant restatement
    /// of a flow the taint engine already reported at the same line.
    ///
    /// The taint / structural flow finding carries source + path evidence the
    /// bare pattern lacks, so when both fire at the same line for the same
    /// cap the pattern is pure duplicate noise.  This is the
    /// taint-found-it-UNSAFE counterpart to [`Self::should_suppress`]'s
    /// taint-found-it-SAFE logic: there, no flow finding means the pattern
    /// may carry unique signal; here, a same-cap flow finding means it does
    /// not.  Cap-matched (not line-only) so a pattern whose cap differs from
    /// the co-located flow's cap - a genuinely distinct sink - is preserved.
    fn is_redundant_ast_pattern(&self, pattern_id: &str, line: usize) -> bool {
        let Some(cap) = pattern_category_cap(pattern_id) else {
            return false;
        };
        self.specific_taint_finding_caps_by_line
            .get(&line)
            .is_some_and(|caps| caps & cap.bits() != 0)
    }

    /// Returns `true` if this AST pattern finding should be suppressed.
    fn should_suppress(&self, pattern_id: &str, line: usize) -> bool {
        // Condition 1: pattern category maps to a Cap taint models
        let Some(cap) = pattern_category_cap(pattern_id) else {
            return false;
        };
        // No CFG sink at this line: taint had no opportunity to evaluate.
        let Some(bodies) = self.sink_bodies_at_line.get(&line) else {
            return false;
        };
        // Condition 3: no taint finding at this line (taint found it safe)
        if self.taint_finding_lines.contains(&line) {
            return false;
        }
        // When several bodies have a sink on the line we cannot tell which
        // one the pattern matched, so every one of them has to qualify.
        !bodies.is_empty()
            && bodies
                .iter()
                .all(|body| self.body_proves_safe(*body, cap, line))
    }

    /// Conditions 2 and 4 of [`Self::should_suppress`] for one body.
    fn body_proves_safe(&self, body: BodyId, cap: Cap, line: usize) -> bool {
        // Condition 2: at least one Source exists in the same body at an
        // EARLIER line (upstream in control flow). This prevents suppression
        // when the only Source is co-located (dual-label) or downstream from
        // the sink, since taint couldn't have evaluated a flow that doesn't
        // exist.
        let has_upstream_source = self
            .source_lines_by_body
            .get(&body)
            .is_some_and(|lines| lines.iter().any(|&sl| sl < line));
        if !has_upstream_source {
            return false;
        }
        // Condition 4: distinguish "taint proved safe" from "taint failed
        // to track".  Suppress only when there's a structural signal that
        // taint analysis actually evaluated a flow of the pattern's cap:
        //   (a) the body fired a taint-unsanitised-flow finding at a sink
        //       of the same cap (the engine ran and reached a sink of this
        //       class),
        //       OR
        //   (b) the body contains an explicit Sanitizer for the cap (the
        //       canonical mechanism by which a flow is cleared, e.g.
        //       `escapeshellarg` between $_GET and `system`),
        //       OR
        //   (c) the SSA engine emitted an `all_validated` event for the
        //       sink on this line (it reached the sink and proved every
        //       tainted input was validated: predicate validation,
        //       dominator early-return, type-check predicates, and
        //       interprocedural sanitiser wrappers that don't carry an
        //       explicit Sanitizer label),
        //       OR
        //   (d) the body rebinds a Source's defining variable to a literal
        //       RHS at a later line (the engine's SSA renaming structurally
        //       kills taint before any sink reads it, covers `cmd =
        //       getenv(); cmd = "echo"; system(cmd)`),
        //       OR
        //   (e) the body calls a same-file helper whose body contains a
        //       labelled Sanitizer for the cap (interprocedural sanitiser
        //       wrapper, covers `def sanitize(s): return shlex.quote(s)`
        //       where the engine clears taint via inline analysis but the
        //       caller's scope has no Sanitizer label of its own).
        //
        // When none hold, we can't distinguish silent engine failure
        // from real safety, e.g. Go points-to limitation on `&local`
        // Decode destinations leaves the chain writeback fired but the
        // field-cell propagation dead, suppressing legitimate
        // AST-pattern findings on every Go CRUD handler whose Decode
        // destination is a stack-local address-of.
        let has = |m: &HashMap<BodyId, Cap>| m.get(&body).is_some_and(|c| c.intersects(cap));
        has(&self.taint_finding_caps_by_body)
            || has(&self.sanitizer_caps_by_body)
            || self.engine_validated_lines.contains(&line)
            || self.source_killed_bodies.contains(&body)
            || has(&self.interproc_sanitizer_caps_by_body)
    }
}

/// Whether a Go `go.cmdi.exec_command` or `go.sqli.query_concat` match is on
/// a call whose payload can only be a string spelled by literals in the
/// code: every argument of `exec.Command`, or the SQL text of the query.
/// Each identifier read there must hold such a string on every SSA
/// definition that reaches the call, as `cmd := param; cmd = "uptime"` or
/// `if 100 > 50 { cmd = "date" }` leave it (see
/// `cfg_analysis::go_values::literal_strings_at`).  The match names its call
/// by the position of its `exec` or method name.
fn go_payload_is_literal(parsed: &ParsedFile, diagnostic: &Diag) -> bool {
    if parsed.source.lang_slug != "go" {
        return false;
    }
    let sql = match diagnostic.id.as_str() {
        "go.cmdi.exec_command" => false,
        "go.sqli.query_concat" => true,
        _ => return false,
    };
    let tree = &parsed.source.tree;
    let code = parsed.source.bytes;
    let (Some(row), Some(column)) = (
        diagnostic.line.checked_sub(1),
        diagnostic.col.checked_sub(1),
    ) else {
        return false;
    };
    let point = tree_sitter::Point { row, column };
    let Some(anchor) = tree.root_node().descendant_for_point_range(point, point) else {
        return false;
    };
    let Some(call) = std::iter::successors(Some(anchor), |n| n.parent())
        .find(|n| n.kind() == "call_expression")
        .filter(|c| {
            c.child_by_field_name("function").is_some_and(|f| {
                f.start_byte() <= anchor.start_byte() && anchor.end_byte() <= f.end_byte()
            })
        })
    else {
        return false;
    };
    let exprs: Vec<tree_sitter::Node> = if sql {
        crate::labels::go_sql_text_argument(call)
            .into_iter()
            .collect()
    } else {
        call.child_by_field_name("arguments")
            .map(|list| {
                let mut cursor = list.walk();
                list.named_children(&mut cursor)
                    .filter(|n| n.kind() != "comment")
                    .collect()
            })
            .unwrap_or_default()
    };
    // The innermost CFG node around the call reads its arguments.
    let (start, end) = (call.start_byte(), call.end_byte());
    let mut innermost: Option<(usize, &crate::cfg::BodyCfg, petgraph::graph::NodeIndex)> = None;
    for body in &parsed.file_cfg.bodies {
        for node in body.graph.node_indices() {
            let (s, e) = body.graph[node].ast.span;
            if s <= start && end <= e && innermost.is_none_or(|(width, _, _)| e - s < width) {
                innermost = Some((e - s, body, node));
            }
        }
    }
    let Some((_, body, node)) = innermost else {
        return false;
    };
    let Some(ssa) = crate::cfg_analysis::go_values::lower_unpropagated(body) else {
        return false;
    };
    crate::cfg_analysis::go_values::literal_strings_at(
        &body.graph,
        &ssa,
        node,
        tree.root_node(),
        code,
        &exprs,
    )
}

/// Whether a `strcpy` or `strcat` match is on a call proven to fit: the
/// source string has a proven length on every path, and that length with
/// the terminator (and for `strcat` the destination's own proven length)
/// fits the smallest object the destination can point to (see
/// `cfg_analysis::buffers::string_copy_fits`).
fn c_strcpy_fits(parsed: &ParsedFile, diagnostic: &Diag) -> bool {
    let (lang, append) = match (parsed.source.lang_slug, diagnostic.id.as_str()) {
        ("c", "c.memory.strcpy") => (crate::symbol::Lang::C, false),
        ("c", "c.memory.strcat") => (crate::symbol::Lang::C, true),
        ("cpp", "cpp.memory.strcpy") => (crate::symbol::Lang::Cpp, false),
        ("cpp", "cpp.memory.strcat") => (crate::symbol::Lang::Cpp, true),
        _ => return false,
    };
    let tree = &parsed.source.tree;
    let (Some(row), Some(column)) = (
        diagnostic.line.checked_sub(1),
        diagnostic.col.checked_sub(1),
    ) else {
        return false;
    };
    let point = tree_sitter::Point { row, column };
    let Some(anchor) = tree.root_node().descendant_for_point_range(point, point) else {
        return false;
    };
    let Some(call) = std::iter::successors(Some(anchor), |n| n.parent())
        .find(|n| n.kind() == "call_expression")
        .filter(|c| {
            c.child_by_field_name("function").is_some_and(|f| {
                f.start_byte() <= anchor.start_byte() && anchor.end_byte() <= f.end_byte()
            })
        })
    else {
        return false;
    };
    let (start, end) = (call.start_byte(), call.end_byte());
    let body = parsed
        .file_cfg
        .bodies
        .iter()
        .filter(|b| b.meta.span.0 <= start && end <= b.meta.span.1)
        .min_by_key(|b| b.meta.span.1 - b.meta.span.0);
    body.is_some_and(|body| {
        crate::cfg_analysis::buffers::string_copy_fits(
            body,
            tree.root_node(),
            parsed.source.bytes,
            lang,
            call,
            append,
        )
    })
}
