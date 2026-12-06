//! Diagnostic attribution, evidence, and per-file finalization.

use super::paths::is_nonprod_path;
use super::source::ParsedSource;
use crate::commands::scan::Diag;
use crate::evidence::{Evidence, FlowStep, SpanEvidence};
use crate::labels::severity_for_source_kind;
use crate::patterns::{FindingCategory, Severity};
use crate::symbol::Lang;
use crate::utils::Config;
use crate::utils::snippet::line_snippet as extract_line_snippet;
use std::cell::OnceCell;
use std::path::Path;

/// Synthesize an informational diagnostic surfacing a parse-timeout event
/// for `path`.  The diag carries an [`crate::engine_notes::EngineNote::ParseTimeout`]
/// in its evidence so downstream tooling can distinguish "found nothing"
/// from "parse was aborted before we could look".
pub(super) fn parse_timeout_diag(path: &Path, timeout_ms: u64) -> Diag {
    let mut evidence = Evidence::default();
    evidence.notes.push(format!(
        "tree-sitter parse exceeded timeout budget ({timeout_ms} ms); file skipped"
    ));
    evidence
        .engine_notes
        .push(crate::engine_notes::EngineNote::ParseTimeout {
            timeout_ms: timeout_ms.min(u32::MAX as u64) as u32,
        });
    Diag {
        path: path.to_string_lossy().into_owned(),
        line: 0,
        col: 0,
        severity: Severity::Low,
        id: "engine.parse_timeout".into(),
        category: FindingCategory::Quality,
        path_validated: false,
        guard_kind: None,
        message: Some(format!(
            "tree-sitter parse exceeded timeout budget ({timeout_ms} ms); file skipped"
        )),
        labels: vec![],
        confidence: None,
        evidence: Some(evidence),
        rank_score: None,
        rank_reason: None,
        exposure: None,
        suppressed: false,
        suppression: None,
        triage_state: "open".to_string(),
        triage_note: String::new(),
        rollup: None,
        finding_id: String::new(),
        alternative_finding_ids: Vec::new(),
        stable_hash: 0,
    }
}

pub(super) fn byte_offset_to_point(tree: &tree_sitter::Tree, byte: usize) -> tree_sitter::Point {
    tree.root_node()
        .descendant_for_byte_range(byte, byte)
        .map(|n| n.start_position())
        .unwrap_or_else(|| tree_sitter::Point { row: 0, column: 0 })
}

/// Resolve a `file_rel` (relative to `scan_root` per
/// [`normalize_namespace`] convention) back to the absolute path the
/// diagnostic pipeline expects.
///
/// * Empty `file_rel`, single-file scans normalize every namespace to
///   `""`; treat that as "the file under analysis" and return
///   `fallback.to_string_lossy()`.
/// * `scan_root` absent, we have no workspace root to resolve against;
///   return `file_rel` verbatim (it may already be absolute).
/// * Otherwise, join `scan_root` with `file_rel`.
pub(super) fn resolve_file_rel(
    file_rel: &str,
    scan_root: Option<&Path>,
    fallback: &Path,
) -> String {
    if file_rel.is_empty() {
        return fallback.to_string_lossy().into_owned();
    }
    match scan_root {
        Some(root) => root.join(file_rel).to_string_lossy().into_owned(),
        None => file_rel.to_string(),
    }
}

/// A JavaScript request member can be classified on its declaration while the
/// trace starts at the enclosing function's entry. Locate that exact member.
fn request_member_source_byte(
    lang: Lang,
    finding: &crate::taint::Finding,
    cfg: &crate::cfg::Cfg,
    tree: &tree_sitter::Tree,
    src: &[u8],
) -> Option<usize> {
    if cfg!(feature = "dynamic") || !matches!(lang, Lang::JavaScript | Lang::TypeScript) {
        return None;
    }
    let [first, read, ..] = finding.flow_steps.as_slice() else {
        return None;
    };
    let entry = cfg.node_weight(first.cfg_node)?;
    let origin = cfg.node_weight(finding.source)?;
    let callee = origin.call.callee.as_deref()?;
    if entry.kind != crate::cfg::StmtKind::Entry
        || !matches!(first.op_kind, crate::evidence::FlowStepKind::Source)
        || first.var_name.as_deref() != Some(callee)
        || read.cfg_node != finding.source
        || !matches!(read.op_kind, crate::evidence::FlowStepKind::Call)
        || finding.source == finding.sink
        || entry.ast.enclosing_func.as_ref()? != origin.ast.enclosing_func.as_ref()?
        || !origin
            .taint
            .labels
            .iter()
            .any(|label| matches!(label, crate::labels::DataLabel::Source(_)))
    {
        return None;
    }
    // Hoisting can retain an entire declaration as the classification span.
    // Only its evaluated value can supply the member named by the finding.
    let (start, end) = origin.classification_span();
    let mut expr = tree
        .root_node()
        .named_descendant_for_byte_range(start, end)?;
    loop {
        expr = match expr.kind() {
            "member_expression" if expr.utf8_text(src).ok()? == callee => {
                return Some(expr.start_byte());
            }
            "lexical_declaration" | "variable_declaration" | "parenthesized_expression"
                if expr.named_child_count() == 1 =>
            {
                expr.named_child(0)?
            }
            "variable_declarator" => expr.child_by_field_name("value")?,
            "subscript_expression" => expr.child_by_field_name("object")?,
            _ => return None,
        };
    }
}

/// Build a [`Diag`] from a taint [`Finding`], the CFG that produced it,
/// the parsed tree (for byte→line/col conversion) and the file path.
///
/// Returns `None` when source-sensitivity gating fully suppresses the
/// finding (the canonical case is a multi-gate `DATA_EXFIL` event whose
/// contributing source is plain user input — see the
/// `effective_caps` strip below).
pub(super) fn build_taint_diag(
    finding: &crate::taint::Finding,
    cfg_graph: &crate::cfg::Cfg,
    tree: &tree_sitter::Tree,
    path: &Path,
    src: &[u8],
    scan_root: Option<&Path>,
    lang: Lang,
) -> Option<Diag> {
    let call_site_byte = cfg_graph[finding.sink].classification_span().0;
    let call_site_point = byte_offset_to_point(tree, call_site_byte);
    // `finding.source` should be a NodeIndex valid in this body's CFG, but
    // cross-body / cross-file inline analysis has historically leaked
    // callee-NodeIndex origins (see `extract_inline_return_taint`).  Guard
    // the lookup so a stray out-of-bounds index degrades the diagnostic
    // rather than panicking the worker thread.
    let source_info = cfg_graph.node_weight(finding.source);
    // The reconstructed flow path is the authoritative view of where the
    // taint started *in this body*. When present, prefer its first step's
    // CFG span over `finding.source_span`, which can be stale across
    // multi-hop cross-body remaps (e.g. JS two-level solve where a
    // callee-interior source gets its span rewritten to the enclosing
    // body's entry node). Fall back to `source_span`, then to the source
    // NodeIndex, then finally to the sink byte.
    let source_byte = finding
        .flow_steps
        .first()
        .and_then(|s| {
            cfg_graph
                .node_weight(s.cfg_node)
                .map(|i| i.classification_span().0)
        })
        .or(finding.source_span)
        .or_else(|| source_info.map(|i| i.classification_span().0))
        .unwrap_or(call_site_byte);
    // A render reads state through a synthetic entry parameter. Its persisted origin
    // points back to the value written by the effect in this same file.
    let state_origin = if cfg!(feature = "dynamic") {
        None
    } else {
        finding
            .flow_steps
            .get(1)
            .and_then(|step| cfg_graph.node_weight(step.cfg_node))
            .filter(|read| read.cross_body_operand == crate::cfg::CrossBodyOperand::StateRead)
            .and(finding.source_span)
    };
    let state_source_name = state_origin.and_then(|byte| {
        let leaf = tree
            .root_node()
            .named_descendant_for_byte_range(byte, byte)?;
        let member = std::iter::successors(Some(leaf), |n| n.parent())
            .take_while(|n| n.start_byte() == byte)
            .filter(|n| n.kind() == "member_expression")
            .last();
        let expr = member.or_else(|| match leaf.kind() {
            "identifier" | "subscript_expression" => Some(leaf),
            "lexical_declaration" | "variable_declaration" => {
                leaf.named_child(0)?.child_by_field_name("value")
            }
            _ => None,
        })?;
        expr.utf8_text(src).ok()
    });
    let member_source_byte = request_member_source_byte(lang, finding, cfg_graph, tree, src);
    let source_point = byte_offset_to_point(
        tree,
        state_origin.or(member_source_byte).unwrap_or(source_byte),
    );

    // Prefer the source CFG node's callee string when it's a call expression
    // (e.g. `os.getenv("X")`). For property-access sources like
    // `navigator.userAgent` there is no callee, fall back to the first flow
    // step's `variable` (the SSA var name, e.g. "userAgent"), then to the
    // source node's `taint.defines` / first `taint.uses` entry, before
    // finally giving up and rendering "(unknown)".
    //
    // A source call nested in the sink call's own arguments (`exec(getCmd())`)
    // has its origin on the sink node, no flow steps, and the nested call's
    // span; name it by its own callee text rather than the sink's.
    let inline_source_callee = (finding.source == finding.sink && finding.flow_steps.is_empty())
        .then_some(finding.source_span)
        .flatten()
        .and_then(|start| src.get(start..))
        .map(|rest| {
            let end = rest
                .iter()
                .take(120)
                .position(|&b| b == b'(' || b == b'\n')
                .unwrap_or(rest.len().min(120));
            String::from_utf8_lossy(&rest[..end]).trim().to_string()
        })
        .filter(|t| !t.is_empty());
    let source_callee = state_source_name
        .or_else(|| state_origin.and_then(|_| finding.flow_steps.get(1)?.var_name.as_deref()))
        .or(inline_source_callee.as_deref())
        .or_else(|| source_info.and_then(|i| i.call.callee.as_deref()))
        .map(sanitize_desc)
        .or_else(|| {
            finding
                .flow_steps
                .first()
                .and_then(|s| s.var_name.as_deref())
                .map(sanitize_desc)
        })
        .or_else(|| {
            source_info
                .and_then(|i| i.taint.defines.as_deref())
                .map(sanitize_desc)
        })
        .or_else(|| {
            source_info
                .and_then(|i| i.taint.uses.first().map(String::as_str))
                .map(sanitize_desc)
        })
        .unwrap_or_else(|| "(unknown)".into());
    // Sink-callee attribution: when the sink node is an *argument* of a call
    // (e.g. PHP `header("location: " . $_GET['x'])` — the `$_GET[...]` subscript
    // carries `callee = "$_GET"` but `outer_callee = "header"`), the enclosing
    // call is the real sink and should be displayed, not the source token.
    // `outer_callee` is only populated for nested/argument positions, so for a
    // plain call node it is None and we fall back to the node's own callee.
    let call_site_callee = cfg_graph[finding.sink]
        .call
        .outer_callee
        .as_deref()
        .or(cfg_graph[finding.sink].call.callee.as_deref())
        .map(sanitize_desc)
        .unwrap_or_else(|| "(unknown)".into());
    let kind_label = source_kind_label(finding.source_kind);

    let file_path_owned = path.to_string_lossy().into_owned();

    // Primary-location attribution: when the sink was resolved via a
    // callee summary that carried a [`SinkSite`], `finding.primary_location`
    // names the dangerous instruction inside the callee body.  Use those
    // coordinates as the diag's primary (file, line, col); otherwise fall
    // back to the caller's call-site position.
    let (primary_path, primary_line, primary_col, primary_snippet_hint) =
        if let Some(loc) = finding.primary_location.as_ref() {
            let abs = resolve_file_rel(&loc.file_rel, scan_root, path);
            if abs != file_path_owned {
                tracing::debug!(
                    caller_file = %file_path_owned,
                    primary_file = %abs,
                    primary_line = loc.line,
                    "taint finding attributed to a cross-file primary sink location",
                );
            }
            let snippet = if loc.snippet.is_empty() {
                None
            } else {
                Some(loc.snippet.clone())
            };
            (abs, loc.line as usize, loc.col as usize, snippet)
        } else {
            (
                file_path_owned.clone(),
                call_site_point.row + 1,
                call_site_point.column + 1,
                None,
            )
        };

    let short_source = crate::fmt::shorten_callee(&source_callee);
    let short_call_site = crate::fmt::shorten_callee(&call_site_callee);
    let sink_display = primary_snippet_hint
        .as_deref()
        .map(crate::fmt::shorten_callee)
        .unwrap_or_else(|| short_call_site.clone());
    let sink_label_display = if finding.primary_location.is_some() {
        format!("{call_site_callee} \u{2192} {sink_display}")
    } else {
        call_site_callee.clone()
    };

    let mut labels = vec![
        (
            "Source".into(),
            format!(
                "{source_callee} ({}:{})",
                source_point.row + 1,
                source_point.column + 1
            ),
        ),
        ("Sink".into(), sink_label_display),
    ];
    if let Some(guard) = finding.guard_kind {
        labels.push(("Path guard".into(), format!("{guard:?}")));
    }

    let mut evidence_notes = Vec::new();
    if finding.path_validated {
        evidence_notes.push("path_validated".into());
    }
    evidence_notes.push(format!("source_kind:{:?}", finding.source_kind));
    evidence_notes.push(format!("hop_count:{}", finding.hop_count));
    evidence_notes.push(format!("cap_specificity:{}", finding.cap_specificity));
    if finding.uses_summary {
        evidence_notes.push("uses_summary".into());
    }

    // Convert raw flow steps to display FlowSteps.  When the finding has a
    // primary_location distinct from the call site, the last raw step is
    // really the Call, reclassify it and append a synthetic Sink step
    // pointing at the callee-internal dangerous instruction so analysts
    // see both the call site and the final sink in the trace.
    // The entry seed and its immediately following member read describe one
    // source. Display the read once and retain the remaining operations.
    let raw_steps = if member_source_byte.is_some() {
        &finding.flow_steps[1..]
    } else {
        &finding.flow_steps
    };
    let mut flow_steps: Vec<FlowStep> = raw_steps
        .iter()
        .enumerate()
        .map(|(i, raw)| {
            let member_read = member_source_byte.filter(|_| i == 0);
            let state_write = state_origin.filter(|_| i == 0);
            let step_byte = state_write
                .or(member_read)
                .unwrap_or_else(|| cfg_graph[raw.cfg_node].classification_span().0);
            let point = byte_offset_to_point(tree, step_byte);
            let snippet = extract_line_snippet(src, step_byte);
            let info = &cfg_graph[raw.cfg_node];
            let callee = info.call.callee.clone();
            // A staged JS source is classified at the writer while its CFG
            // node belongs to the reader. Attribute the displayed step to the writer.
            let writer = matches!(lang, Lang::JavaScript | Lang::TypeScript)
                && info
                    .call
                    .callee_span
                    .is_some_and(|(start, end)| start < info.ast.span.0 || end > info.ast.span.1);
            let (function, kind) = if writer || state_write.is_some() {
                let origin = tree
                    .root_node()
                    .named_descendant_for_byte_range(step_byte, step_byte);
                let function = std::iter::successors(origin, |node| node.parent())
                    .find(|node| {
                        matches!(
                            node.kind(),
                            "function_declaration" | "function_expression" | "arrow_function"
                        )
                    })
                    .and_then(|node| {
                        node.child_by_field_name("name").or_else(|| {
                            let parent = node.parent()?;
                            (parent.kind() == "variable_declarator")
                                .then(|| parent.child_by_field_name("name"))
                                .flatten()
                        })
                    })
                    .and_then(|node| node.utf8_text(src).ok())
                    .map(str::to_owned);
                (function, crate::evidence::FlowStepKind::Source)
            } else if member_read.is_some() {
                (
                    info.ast.enclosing_func.clone(),
                    crate::evidence::FlowStepKind::Source,
                )
            } else {
                (info.ast.enclosing_func.clone(), raw.op_kind.clone())
            };
            FlowStep {
                step: (i + 1) as u32,
                kind,
                file: file_path_owned.clone(),
                line: (point.row + 1) as u32,
                col: (point.column + 1) as u32,
                snippet,
                variable: if state_write.is_some() {
                    state_source_name.map(str::to_owned)
                } else {
                    raw.var_name.clone()
                },
                callee,
                function,
                is_cross_file: false,
            }
        })
        .collect();

    if let Some(loc) = finding.primary_location.as_ref() {
        if let Some(last) = flow_steps.last_mut()
            && matches!(last.kind, crate::evidence::FlowStepKind::Sink)
        {
            last.kind = crate::evidence::FlowStepKind::Call;
        }
        let is_cross_file = primary_path != file_path_owned;
        let synthetic_snippet = if loc.snippet.is_empty() {
            None
        } else {
            Some(loc.snippet.clone())
        };
        let next_step = (flow_steps.len() + 1) as u32;
        flow_steps.push(FlowStep {
            step: next_step,
            kind: crate::evidence::FlowStepKind::Sink,
            file: primary_path.clone(),
            line: loc.line,
            col: loc.col,
            snippet: synthetic_snippet,
            variable: None,
            callee: None,
            function: None,
            is_cross_file,
        });
    }

    let sink_evidence_snippet = primary_snippet_hint.or(Some(short_call_site));

    // Resolved sink capability bits, used by deduplication to distinguish
    // sinks with different cap types on the same source line (e.g.
    // `sink_sql(x); sink_shell(x);`).
    //
    // Prefer the per-finding `effective_sink_caps` (set by the SSA dispatch
    // when receiver-type qualification, gated rules, or other late-binding
    // resolvers contribute caps that the CFG node's static labels do not
    // carry).  Fall back to the union of `Sink(cap)` labels on the CFG
    // node when the SSA dispatch did not narrow.
    let sink_caps_bits: u32 = if !finding.effective_sink_caps.is_empty() {
        finding.effective_sink_caps.bits()
    } else {
        cfg_graph[finding.sink]
            .taint
            .labels
            .iter()
            .filter_map(|l| match l {
                crate::labels::DataLabel::Sink(c) => Some(c.bits()),
                _ => None,
            })
            .fold(0u32, |acc, b| acc | b)
    };

    #[cfg(not(feature = "dynamic"))]
    if finding.symbolic.is_some()
        && let Some(note) = crate::symex::witness::transform_mismatch_note(
            finding,
            cfg_graph,
            lang,
            crate::labels::Cap::from_bits_truncate(sink_caps_bits),
        )
    {
        evidence_notes.push(note);
    }

    // Cap-specific rule-id routing.
    //
    // 1. `UNAUTHORIZED_ID`: namespace alongside the standalone `auth_analysis`
    //    subsystem's output so cross-tool aggregation lines up.
    // 2. `DATA_EXFIL`: route to `taint-data-exfiltration` so SARIF surfaces a
    //    distinct rule id from SSRF, the two share callees (e.g. `fetch`)
    //    but represent different vulnerability classes.
    //
    // Prefer the per-finding `effective_sink_caps` (set by the multi-gate
    // SSA dispatch) when populated; fall back to the union of all sink-label
    // caps on the CFG node so legacy paths that build findings without
    // setting `effective_sink_caps` still pick the right rule id.
    let mut effective_caps = if finding.effective_sink_caps.is_empty() {
        crate::labels::Cap::from_bits_truncate(sink_caps_bits)
    } else {
        finding.effective_sink_caps
    };

    // Source-sensitivity gate for `DATA_EXFIL`.  Plain attacker input echoed
    // back into an outbound request body / headers / json is not data
    // exfiltration, the user already controls the value, surfacing it as a
    // leak is noise (the canonical false-positive class for API gateways
    // and telemetry forwarders that proxy `req.body`).  A `DATA_EXFIL`
    // finding requires the contributing source to be at least `Sensitive`
    // (cookies, headers, env, db rows, file reads).  Plain user-input
    // sources have the cap stripped so the finding either drops entirely
    // or downgrades to whatever non-`DATA_EXFIL` cap also applies (e.g.
    // SSRF on the URL position of the same `fetch` call).
    if effective_caps.contains(crate::labels::Cap::DATA_EXFIL)
        && finding.source_kind.sensitivity() < crate::labels::Sensitivity::Sensitive
    {
        effective_caps.remove(crate::labels::Cap::DATA_EXFIL);
        // The multi-gate dispatch produces one finding per (source, sink-cap)
        // pair, a body-flow finding's `effective_sink_caps` is exactly the
        // cap that fired (e.g. `DATA_EXFIL`).  When that single cap is the
        // sensitivity-stripped one, the finding has no surviving rationale
        // and we drop it entirely rather than reroute it to the generic
        // `taint-unsanitised-flow` bucket (which would just re-emit the same
        // false positive under a different rule id).  Findings with a
        // multi-cap `effective_sink_caps` keep their non-DATA_EXFIL caps and
        // are routed normally below.
        if finding.effective_sink_caps == crate::labels::Cap::DATA_EXFIL {
            return None;
        }
    }

    // DATA_EXFIL routing.
    //
    // Multi-gate dispatch (JS / Go) emits one event per cap, so by this
    // point each finding's `effective_sink_caps` carries exactly one bit
    // and the simple `DATA_EXFIL && !SSRF` test routes correctly.  Flat-
    // rule paths (Java HTTP clients where type-qualified resolution
    // attaches both `SSRF` and `DATA_EXFIL` Sink labels to the same call,
    // e.g. `client.send(req)` covering both URL and body channels of the
    // request value) produce a single dual-cap event.  Disambiguate using
    // the flow path: when a body-bind verb (`.body(`, `.json(`, `.form(`,
    // `.multipart(`, `BodyPublishers`, `setEntity`, `bodyValue`, etc.)
    // appears anywhere in the SSA flow steps or the sink chain text, the
    // taint reached an outbound payload field, route to DATA_EXFIL.  When
    // no body-bind verb is on the path (Sensitive-tier source flowing
    // straight into the URL position via `.get`/`.post`/`.send`), this is
    // a real SSRF and routes to taint-unsanitised-flow regardless of
    // source sensitivity.  Source sensitivity is still required for the
    // DATA_EXFIL route, plain user input echoed into a request body is
    // not exfiltration.
    let flow_has_body_bind = {
        let body_bind_substrings = [
            ".body(",
            ".json(",
            ".form(",
            ".multipart(",
            ".bodyvalue(",
            ".setentity(",
            "bodypublishers",
            "body_string",
            "body_json",
            "body_bytes",
            "send_string",
            "send_json",
            "send_form",
            // Spring RestTemplate one-shot verbs that take a body argument
            // inline (no separate `BodyPublishers` / `setEntity` step in the
            // chain).  Method-name suffixes are unique enough that bare
            // substring matching is safe.
            "postforobject",
            "postforentity",
            "patchforobject",
        ];
        let chain_lower = call_site_callee.to_ascii_lowercase();
        let in_sink = body_bind_substrings.iter().any(|m| chain_lower.contains(m));
        let in_steps = finding.flow_steps.iter().any(|step| {
            cfg_graph[step.cfg_node]
                .call
                .callee
                .as_deref()
                .map(|c| {
                    let lc = c.to_ascii_lowercase();
                    body_bind_substrings.iter().any(|m| lc.contains(m))
                })
                .unwrap_or(false)
        });
        in_sink || in_steps
    };
    // Java HTTP-client builder pattern hides the body-bind step inside a
    // builder chain whose intermediate calls collapse to `HttpRequest.build`
    // in the flow.  When the source is unambiguously credential-bearing
    // (cookies, session attributes, caught exceptions carrying stack
    // frames) and the sink fires DATA_EXFIL, treat that as exfil even
    // when no body-bind verb is visible in the flow.  Env vars stay
    // ambiguous (they often carry URL config) so they still require an
    // explicit body-bind hit on the path.
    let source_is_credential_bearing = matches!(
        finding.source_kind,
        crate::labels::SourceKind::Cookie | crate::labels::SourceKind::CaughtException
    );
    let is_data_exfil_rule = effective_caps.contains(crate::labels::Cap::DATA_EXFIL)
        && !effective_caps.contains(crate::labels::Cap::UNAUTHORIZED_ID)
        && (!effective_caps.contains(crate::labels::Cap::SSRF)
            || (finding.source_kind.sensitivity() >= crate::labels::Sensitivity::Sensitive
                && (flow_has_body_bind || source_is_credential_bearing)));

    // Cap-specific rule routing.  Auth-as-taint and data-exfil keep their
    // pre-existing branches so the routing rules they encode (auth-finding
    // namespace alignment; body-bind / source-sensitivity gate) stay
    // exactly as before.  New cap classes (LDAP / XPath / Header / Open
    // redirect / SSTI / XXE / Prototype pollution) route through
    // `cap_rule_meta()` so the canonical rule ids in the registry are the
    // single source of truth.  Legacy generic taint findings continue to
    // emit `taint-unsanitised-flow`.
    let diag_id = if effective_caps.contains(crate::labels::Cap::UNAUTHORIZED_ID) {
        "rs.auth.missing_ownership_check.taint".to_string()
    } else if is_data_exfil_rule {
        format!(
            "taint-data-exfiltration (source {}:{})",
            source_point.row + 1,
            source_point.column + 1
        )
    } else if let Some(meta) = [
        crate::labels::Cap::LDAP_INJECTION,
        crate::labels::Cap::XPATH_INJECTION,
        crate::labels::Cap::HEADER_INJECTION,
        crate::labels::Cap::OPEN_REDIRECT,
        crate::labels::Cap::SSTI,
        crate::labels::Cap::XXE,
        crate::labels::Cap::PROTOTYPE_POLLUTION,
        crate::labels::Cap::TRUST_BOUNDARY,
        crate::labels::Cap::NOSQL_QUERY,
        crate::labels::Cap::LOG_INJECTION,
    ]
    .iter()
    .find(|c| effective_caps.contains(**c))
    .and_then(|c| crate::labels::cap_rule_meta(*c))
    {
        format!(
            "{} (source {}:{})",
            meta.rule_id,
            source_point.row + 1,
            source_point.column + 1
        )
    } else {
        format!(
            "taint-unsanitised-flow (source {}:{})",
            source_point.row + 1,
            source_point.column + 1
        )
    };

    // For `DATA_EXFIL` rules, look up which destination object-literal field
    // (`body` / `headers` / `json`) the tainted value reached.  Each
    // [`crate::cfg::GateFilter`] carries `destination_uses` (var names) in
    // parallel with `destination_fields` (the field each var was bound to),
    // so we walk the gate filter whose `label_caps` includes `DATA_EXFIL`
    // and match the tainted var name from the last flow step.  Falls back
    // to the first non-empty destination field on the matching filter when
    // the var-name match fails (e.g. the SSA sink event is reported on a
    // copy-propagated value whose name no longer matches the original
    // destination ident).  `None` when the sink wasn't a destination-aware
    // gate (no object literal, or non-fetch sink).
    let data_exfil_field: Option<String> = if is_data_exfil_rule {
        let last_var = finding
            .flow_steps
            .last()
            .and_then(|s| s.var_name.as_deref());
        let filters = &cfg_graph[finding.sink].call.gate_filters;
        filters
            .iter()
            .find(|f| f.label_caps.contains(crate::labels::Cap::DATA_EXFIL))
            .and_then(|f| {
                if let (Some(uses), Some(var)) = (f.destination_uses.as_ref(), last_var)
                    && let Some(idx) = uses.iter().position(|u| u == var)
                {
                    return f.destination_fields.get(idx).cloned();
                }
                f.destination_fields.first().cloned()
            })
    } else {
        None
    };

    // DATA_EXFIL severity calibration (Phase: detector ranking).
    //
    // Generic taint severity comes from `severity_for_source_kind`, which
    // maps Cookie/Header/Env to High because those sources are spicy
    // *as taint roots*.  For `DATA_EXFIL` we are scoring the leak class,
    // not the source itself: not every Sensitive-tier source is a Secret.
    // Cookies and env carry credential / session material whose leakage
    // is an immediate disclosure (Secret-tier); request headers, file
    // reads, db rows, and caught exceptions are Sensitive but not
    // automatically secret, so they downgrade to Medium.  Plain user
    // input is already stripped above by the source-sensitivity gate, so
    // the `_` arm here is reached only by Sensitive sources that are not
    // explicit secrets.
    let severity = if is_data_exfil_rule {
        match finding.source_kind {
            crate::labels::SourceKind::Cookie | crate::labels::SourceKind::EnvironmentConfig => {
                crate::patterns::Severity::High
            }
            _ => crate::patterns::Severity::Medium,
        }
    } else if let Some(meta) = [
        crate::labels::Cap::LDAP_INJECTION,
        crate::labels::Cap::XPATH_INJECTION,
        crate::labels::Cap::HEADER_INJECTION,
        crate::labels::Cap::OPEN_REDIRECT,
        crate::labels::Cap::SSTI,
        crate::labels::Cap::XXE,
        crate::labels::Cap::PROTOTYPE_POLLUTION,
        crate::labels::Cap::TRUST_BOUNDARY,
        crate::labels::Cap::NOSQL_QUERY,
        crate::labels::Cap::LOG_INJECTION,
    ]
    .iter()
    .find(|c| effective_caps.contains(**c))
    .and_then(|c| crate::labels::cap_rule_meta(*c))
    {
        // New cap classes draw severity from the rule registry so a single
        // edit to `CAP_RULE_REGISTRY` cascades through SARIF, the dashboard,
        // and the integration suite without per-language source-kind nudges.
        meta.severity
    } else if lang == Lang::Go
        && effective_caps == crate::labels::Cap::DESERIALIZE
        && match cfg_graph[finding.sink].call.go_decode_target {
            Some(target) => target == crate::cfg::GoDecodeTarget::Untyped,
            None => {
                !cfg_graph[finding.sink]
                    .taint
                    .labels
                    .contains(&crate::labels::DataLabel::Sink(
                        crate::labels::Cap::DESERIALIZE,
                    ))
            }
        }
    {
        // A Go decode into `interface{}` or a map of them cannot instantiate
        // a type the input picks (see `GoDecodeTarget::Untyped`).  A flow
        // into a helper that decodes is held to the same level, since the
        // helper's summary does not say which kind of target it decodes.
        crate::patterns::Severity::Low
    } else {
        severity_for_source_kind(finding.source_kind)
    };

    // DATA_EXFIL: surface the destination field in the message so analysts
    // see at a glance whether the leak reached the request body, headers,
    // or json payload.  Generic taint findings stay on the existing
    // "unsanitised … flows from … → …" template.
    let message = if is_data_exfil_rule {
        let suffix = data_exfil_field
            .as_deref()
            .map(|f| format!(" ({f} field)"))
            .unwrap_or_default();
        format!("sensitive data flows from {short_source} \u{2192} {sink_display}{suffix}")
    } else {
        format!("unsanitised {kind_label} flows from {short_source} \u{2192} {sink_display}")
    };

    let mut diag = Diag {
        path: primary_path.clone(),
        line: primary_line,
        col: primary_col,
        severity,
        id: diag_id,
        category: FindingCategory::Security,
        path_validated: finding.path_validated,
        guard_kind: finding.guard_kind.map(|k| format!("{k:?}")),
        message: Some(message),
        labels,
        confidence: None,
        evidence: Some(Evidence {
            source: Some(SpanEvidence {
                path: file_path_owned,
                line: (source_point.row + 1) as u32,
                col: (source_point.column + 1) as u32,
                kind: "source".into(),
                snippet: Some(short_source),
            }),
            sink: Some(SpanEvidence {
                path: primary_path.clone(),
                line: primary_line as u32,
                col: primary_col as u32,
                kind: "sink".into(),
                snippet: sink_evidence_snippet,
            }),
            guards: finding
                .guard_kind
                .map(|g| {
                    vec![SpanEvidence {
                        path: primary_path.clone(),
                        line: primary_line as u32,
                        col: 0,
                        kind: "guard".into(),
                        snippet: Some(format!("{g:?}")),
                    }]
                })
                .unwrap_or_default(),
            sanitizers: vec![],
            state: None,
            notes: evidence_notes,
            source_kind: Some(finding.source_kind),
            hop_count: Some(finding.hop_count),
            uses_summary: finding.uses_summary,
            cap_specificity: Some(finding.cap_specificity),
            flow_steps,
            symbolic: finding.symbolic.clone(),
            sink_caps: sink_caps_bits,
            engine_notes: finding.engine_notes.clone(),
            data_exfil_field,
            ..Default::default()
        }),
        rank_score: None,
        rank_reason: None,
        exposure: None,
        suppressed: false,
        suppression: None,
        triage_state: "open".to_string(),
        triage_note: String::new(),
        rollup: None,
        finding_id: finding.finding_id.clone(),
        alternative_finding_ids: finding.alternative_finding_ids.to_vec(),
        stable_hash: 0,
    };

    // Post-fill explanation and confidence limiters
    let explanation = crate::evidence::generate_explanation(&diag);
    let limiters = crate::evidence::compute_confidence_limiters(&diag);
    if let Some(ref mut ev) = diag.evidence {
        ev.explanation = explanation;
        ev.confidence_limiters = limiters;
    }

    Some(diag)
}

/// Normalize a callee description for display.
fn sanitize_desc(s: &str) -> String {
    crate::fmt::normalize_snippet(s)
}

/// Human-readable label for a `SourceKind`.
fn source_kind_label(sk: crate::labels::SourceKind) -> &'static str {
    use crate::labels::SourceKind;
    match sk {
        SourceKind::UserInput => "user input",
        SourceKind::Cookie => "cookie value",
        SourceKind::Header => "request header",
        SourceKind::EnvironmentConfig => "environment config",
        SourceKind::FileSystem => "file system data",
        SourceKind::Database => "database result",
        SourceKind::CaughtException => "caught exception",
        SourceKind::Unknown => "tainted data",
    }
}

/// Downgrade severity by one tier: High→Medium, Medium→Low, Low→Low.
fn downgrade_severity(s: Severity) -> Severity {
    match s {
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low => Severity::Low,
    }
}

impl ParsedSource<'_> {
    /// Sort, dedup, and optionally downgrade severity for non-production paths.
    ///
    /// Dedup key matches the `issues` table PRIMARY KEY `(file_id, rule_id,
    /// line, col)`, severity is NOT part of the key.  Two diags that agree
    /// on (line, col, id) but differ in severity (e.g. a pattern-rule finding
    /// plus a taint-pipeline finding on the same call) would otherwise survive
    /// dedup here and crash the indexer with a UNIQUE constraint violation.
    /// Sorting severity ascending (Severity::High < Medium < Low) means
    /// `dedup_by` keeps the first occurrence, preserving the highest severity.
    pub(super) fn finalize_diags(&self, out: &mut Vec<Diag>, cfg: &Config) {
        out.sort_by(|a, b| {
            (a.line, a.col, &a.id, a.severity).cmp(&(b.line, b.col, &b.id, b.severity))
        });
        out.dedup_by(|a, b| a.line == b.line && a.col == b.col && a.id == b.id);

        // Record the actual parser input once per traced file, including
        // unindexed scans and files edited between indexing and analysis.
        let digest = OnceCell::new();
        let file = self.path.to_string_lossy();
        for ev in out.iter_mut().filter_map(|d| d.evidence.as_mut()) {
            if ev.flow_steps.iter().any(|step| step.file == file) {
                let hash = digest.get_or_init(|| blake3::hash(self.bytes).to_hex().to_string());
                ev.trace_file_hashes.insert(file.to_string(), hash.clone());
            }
        }

        // Classified on the file under analysis, not on each diag's own
        // path: a flow that starts in a test file keeps this file's
        // downgrade even when its primary location was promoted to the
        // callee's sink in a production file.
        if !cfg.scanner.include_nonprod && is_nonprod_path(self.rel_path) {
            for d in out.iter_mut() {
                d.severity = downgrade_severity(d.severity);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_downgrade_works() {
        assert_eq!(downgrade_severity(Severity::High), Severity::Medium);
        assert_eq!(downgrade_severity(Severity::Medium), Severity::Low);
        assert_eq!(downgrade_severity(Severity::Low), Severity::Low);
    }
}
