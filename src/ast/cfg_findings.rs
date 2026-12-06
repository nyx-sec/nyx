//! Finding collection from taint, control-flow, and state analyses.

use super::diagnostics::{build_taint_diag, byte_offset_to_point, resolve_file_rel};
use super::parsed_file::ParsedFile;
use super::paths::rust_cargo_build_or_test_only_file;
use super::paths::{is_test_file, is_test_support_path};
use super::queries::{
    is_python_deser_inside_unittest_assertion, is_ruby_deser_inside_test_assertion,
};
use super::suppression::proven_operator_only_sinks;
use crate::cfg_analysis;
use crate::commands::scan::Diag;
use crate::evidence::{Evidence, SpanEvidence, StateEvidence};
use crate::labels::{Cap, DataLabel};
use crate::patterns::FindingCategory;
use crate::state;
use crate::summary::GlobalSummaries;
use crate::symbol::Lang;
use crate::utils::Config;
use std::path::Path;

/// Reliability rules that stay silent inside a C / C++ preprocessor group.
fn is_preproc_silenced_rule(id: &str) -> bool {
    matches!(
        id,
        "state-resource-leak"
            | "state-resource-leak-possible"
            | "state-double-close"
            | "state-use-after-close"
            | "cfg-resource-leak"
            | "cfg-error-fallthrough"
            | "cfg-buffer-overflow"
            | "cfg-buffer-underwrite"
    ) || id.starts_with("cfg-unreachable-")
}

/// Rules whose findings stay meaningful in a function that a preprocessor
/// group wraps whole: the group does not change the function's own CFG.
/// Leak and structural rules keep the stricter group silencing. A buffer
/// capacity proof joins every arm, so it stays silent in a partial group
/// where one arm may not be compiled.
fn is_preproc_whole_function_rule(id: &str) -> bool {
    matches!(
        id,
        "state-double-close"
            | "state-use-after-close"
            | "cfg-buffer-overflow"
            | "cfg-buffer-underwrite"
    )
}

/// One preprocessor conditional group (`#if`, `#ifdef`, `#elif`, `#else`).
struct PreprocGroup {
    /// Byte range of the whole node (an `#if` node runs to its `#endif`).
    bytes: (usize, usize),
    /// 1-based inclusive line range of the node.
    lines: (usize, usize),
    /// Byte range of the group's own arm, without the `#elif` / `#else`
    /// alternative nested inside it.
    arm: (usize, usize),
    /// Byte range no build compiles: the arm of `#if 0`, or the `#elif` /
    /// `#else` alternatives of `#if 1`.
    dead: Option<(usize, usize)>,
}

/// Whether a `#if` / `#elif` condition is an integer literal, and if so
/// whether it is nonzero.  `None` for anything else (`#if X`, `#if 0 && Y`).
fn preproc_constant_condition(cond: tree_sitter::Node, code: &[u8]) -> Option<bool> {
    let mut n = cond;
    while n.kind() == "parenthesized_expression" && n.named_child_count() == 1 {
        n = n.named_child(0)?;
    }
    if n.kind() != "number_literal" {
        return None;
    }
    let text = std::str::from_utf8(code.get(n.start_byte()..n.end_byte())?).ok()?;
    let text = text.trim_end_matches(['u', 'U', 'l', 'L']);
    let digits = ["0x", "0X", "0b", "0B"]
        .iter()
        .find_map(|p| text.strip_prefix(p))
        .unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(digits.bytes().any(|b| b != b'0'))
}

fn preproc_groups(tree: &tree_sitter::Tree, code: &[u8]) -> Vec<PreprocGroup> {
    let mut out = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(n) = stack.pop() {
        if matches!(
            n.kind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
        ) {
            let alternative = n.child_by_field_name("alternative");
            let arm_end = alternative.map_or(n.end_byte(), |alt| alt.start_byte());
            let arm = (n.start_byte(), arm_end);
            let dead = match n.kind() {
                "preproc_if" | "preproc_elif" => n
                    .child_by_field_name("condition")
                    .and_then(|c| preproc_constant_condition(c, code))
                    .and_then(|taken| match (taken, alternative) {
                        (false, _) => Some(arm),
                        (true, Some(alt)) => Some((alt.start_byte(), alt.end_byte())),
                        (true, None) => None,
                    }),
                _ => None,
            };
            out.push(PreprocGroup {
                bytes: (n.start_byte(), n.end_byte()),
                lines: (n.start_position().row + 1, n.end_position().row + 1),
                arm,
                dead,
            });
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            stack.push(ch);
        }
    }
    out
}

/// 1-based inclusive line ranges of function bodies, split into those whose
/// CFG no preprocessor group can distort and the rest.  A body is clean when
/// every group either contains it whole or lies outside it, it parses
/// without errors (a group that splits a function head leaves an error), no
/// other arm defines a function of the same name (a caller or summary could
/// pick either definition), and it is not in an arm no build compiles
/// (`#if 0`).
fn preproc_whole_function_lines(
    tree: &tree_sitter::Tree,
    bodies: &[crate::cfg::BodyCfg],
    groups: &[PreprocGroup],
) -> (Vec<(usize, usize)>, Vec<(usize, usize)>) {
    let contains =
        |outer: (usize, usize), inner: (usize, usize)| outer.0 <= inner.0 && inner.1 <= outer.1;
    let innermost_arm = |span: (usize, usize)| {
        groups
            .iter()
            .map(|g| g.arm)
            .filter(|&arm| contains(arm, span))
            .min_by_key(|arm| arm.1 - arm.0)
    };
    let funcs: Vec<_> = bodies
        .iter()
        .filter(|b| b.meta.kind != crate::cfg::BodyKind::TopLevel)
        .map(|b| {
            let span = b.meta.span;
            let ident = b
                .meta
                .func_key
                .as_ref()
                .map(|k| (k.container.as_str(), k.name.as_str()));
            (b, span, ident, innermost_arm(span))
        })
        .collect();
    // The arms holding each named function's definitions.
    let mut arms_by_name: std::collections::HashMap<_, std::collections::HashSet<_>> =
        std::collections::HashMap::new();
    for &(b, _, ident, arm) in &funcs {
        if b.meta.kind == crate::cfg::BodyKind::NamedFunction {
            arms_by_name.entry(ident).or_default().insert(arm);
        }
    }
    let mut clean = Vec::new();
    let mut unclean = Vec::new();
    for &(b, span, ident, _) in &funcs {
        let split_by_group = groups.iter().any(|g| {
            let overlaps = g.bytes.0 < span.1 && span.0 < g.bytes.1;
            overlaps && !contains(g.bytes, span)
        });
        let alternative_def = b.meta.kind == crate::cfg::BodyKind::NamedFunction
            && arms_by_name.get(&ident).is_some_and(|arms| arms.len() > 1);
        let dead = groups
            .iter()
            .filter_map(|g| g.dead)
            .any(|d| contains(d, span));
        let Some(node) = tree.root_node().descendant_for_byte_range(span.0, span.1) else {
            continue;
        };
        let lines = (node.start_position().row + 1, node.end_position().row + 1);
        if split_by_group || alternative_def || dead || node.has_error() {
            unclean.push(lines);
        } else {
            clean.push(lines);
        }
    }
    (clean, unclean)
}

impl ParsedFile<'_> {
    /// Run taint analysis, CFG structural analyses, and state-model analysis.
    ///
    /// Lowers SSA for the standalone path. Callers that already have a
    /// pre-lowered result should use [`Self::run_cfg_analyses_with_lowered`].
    pub(super) fn run_cfg_analyses(
        &self,
        cfg: &Config,
        global_summaries: Option<&GlobalSummaries>,
        scan_root: Option<&Path>,
    ) -> Vec<Diag> {
        // Reset before lowering: probes during lowering may publish
        // path-safe-suppressed sink spans that state analysis consumes,
        // and the SSA engine may publish all-validated sink spans that
        // AST-pattern suppression consumes.  See the equivalent resets
        // in `analyse_file_fused`.
        crate::taint::ssa_transfer::reset_path_safe_suppressed_spans();
        crate::taint::ssa_transfer::reset_all_validated_spans();
        let (ssa_summaries, callee_bodies) =
            self.lower_ssa_for_fused(global_summaries, scan_root, cfg.module_graph.as_deref());
        self.run_cfg_analyses_with_lowered(
            cfg,
            global_summaries,
            scan_root,
            &ssa_summaries,
            &callee_bodies,
        )
    }

    /// Like [`run_cfg_analyses`] but takes pre-lowered SSA summaries +
    /// callee bodies and threads them into [`taint::analyse_file_with_lowered`].
    /// Used by [`analyse_file_fused`] to share the lowering with the SSA
    /// artifact extractor.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_cfg_analyses_with_lowered(
        &self,
        cfg: &Config,
        global_summaries: Option<&GlobalSummaries>,
        scan_root: Option<&Path>,
        ssa_summaries: &std::collections::HashMap<
            crate::symbol::FuncKey,
            crate::summary::ssa_summary::SsaFuncSummary,
        >,
        callee_bodies: &std::collections::HashMap<
            crate::symbol::FuncKey,
            crate::taint::ssa_transfer::CalleeSsaBody,
        >,
    ) -> Vec<Diag> {
        let mut out = Vec::new();
        let caller_lang = Lang::from_slug(self.source.lang_slug).unwrap_or(Lang::Rust);

        // ── Taint analysis ──────────────────────────────────────────────
        tracing::debug!("Running taint analysis on: {}", self.source.path.display());
        tracing::debug!("Func summaries: {:?}", self.local_summaries());
        let scan_root_str = scan_root.map(|p| p.to_string_lossy());
        let namespace = crate::symbol::namespace_with_package(
            &self.source.file_path_str,
            scan_root_str.as_deref(),
            cfg.module_graph.as_deref(),
        );
        let extra = if self.lang_rules.extra_labels.is_empty() {
            None
        } else {
            Some(self.lang_rules.extra_labels.as_slice())
        };
        // Phase-09 cross-package import lookup. Built per-file from the
        // resolver's verdict; consumed by `resolve_callee_full` step 0.7
        // when a flat-name lookup would otherwise miss.
        let cross_package_imports = crate::taint::build_cross_package_func_keys(
            &self.file_cfg.resolved_imports,
            scan_root_str.as_deref(),
            cfg.module_graph.as_deref(),
            caller_lang,
        );
        let cross_package_imports_ref = if cross_package_imports.is_empty() {
            None
        } else {
            Some(&cross_package_imports)
        };
        #[cfg(not(feature = "dynamic"))]
        let refined = super::rust_format_input::with_sources(
            self,
            cfg,
            global_summaries,
            &namespace,
            scan_root,
        );
        #[cfg(not(feature = "dynamic"))]
        let taint_cfg = refined.as_ref();
        #[cfg(feature = "dynamic")]
        let taint_cfg = self.file_cfg.as_ref();
        let taint_results = crate::taint::analyse_file_with_lowered(
            taint_cfg,
            self.local_summaries(),
            global_summaries,
            caller_lang,
            &namespace,
            &[],
            extra,
            ssa_summaries,
            callee_bodies,
            cross_package_imports_ref,
        );
        if caller_lang == Lang::Rust {
            let inherited_format = std::cell::LazyCell::new(|| {
                super::rust_format_scope::inherits_format(self.source.path, scan_root)
            });
            let consumed = std::cell::LazyCell::new(|| {
                let mut sites = std::collections::HashSet::new();
                for finding in &taint_results {
                    for cap in [Cap::SQL_QUERY, Cap::HTML_ESCAPE, Cap::OPEN_REDIRECT] {
                        if finding.effective_sink_caps.contains(cap) {
                            let source = finding.source_span.unwrap_or_else(|| {
                                self.file_cfg.body(finding.body_id).graph[finding.source]
                                    .classification_span()
                                    .0
                            });
                            sites.insert((finding.body_id, source, cap.bits()));
                        }
                    }
                }
                sites
            });
            let mut emit = |source_byte, sink_byte, sink_kind, id: &str, message: &str| {
                let location = |offset, kind: &str| {
                    let point = byte_offset_to_point(&self.source.tree, offset);
                    SpanEvidence {
                        path: self.source.file_path_str.to_string(),
                        line: (point.row + 1) as u32,
                        col: (point.column + 1) as u32,
                        kind: kind.to_owned(),
                        snippet: None,
                    }
                };
                let construction = location(sink_byte, sink_kind);
                out.push(Diag {
                    path: construction.path.clone(),
                    line: construction.line as usize,
                    col: construction.col as usize,
                    id: id.to_owned(),
                    severity: crate::patterns::Severity::Medium,
                    category: FindingCategory::Security,
                    message: Some(message.to_owned()),
                    confidence: Some(crate::evidence::Confidence::Medium),
                    evidence: Some(Evidence {
                        source: Some(location(source_byte, "source")),
                        sink: Some(construction),
                        ..Default::default()
                    }),
                    path_validated: false,
                    guard_kind: None,
                    labels: Vec::new(),
                    rank_score: None,
                    rank_reason: None,
                    exposure: None,
                    suppressed: false,
                    suppression: None,
                    triage_state: "open".into(),
                    triage_note: String::new(),
                    rollup: None,
                    finding_id: String::new(),
                    alternative_finding_ids: Vec::new(),
                    stable_hash: 0,
                });
            };
            #[cfg(not(feature = "dynamic"))]
            if let Some(globals) = global_summaries {
                for candidate in &self.file_cfg.rust_credential_comparisons {
                    if candidate.confirmed(globals, &namespace, self.source.path, scan_root)
                        && (!candidate.uses_format || !*inherited_format)
                    {
                        let (id, message) = candidate.diagnostic();
                        emit(
                            candidate.source,
                            candidate.comparison,
                            "comparison",
                            id,
                            message,
                        );
                    }
                }
            }
            for (body, candidate) in self
                .file_cfg
                .bodies
                .iter()
                .filter_map(|b| Some((b, b.meta.returned_request_text.as_deref()?)))
            {
                // The candidate body has a single request read and one use of
                // that value. Prefer a modeled sink of the same kind when it consumes that input.
                if consumed.contains(&(
                    body.meta.id,
                    candidate.source,
                    candidate.kind.capability().bits(),
                )) || !candidate.confirmed(global_summaries, &namespace)
                    || (candidate.kind != crate::cfg::rust_returned_text::TemplateKind::Sql
                        && *inherited_format)
                {
                    continue;
                }
                emit(
                    candidate.source,
                    candidate.construction,
                    "construction",
                    candidate.kind.id(),
                    candidate.kind.message(),
                );
            }
        }
        // Drain the path-safe-suppressed sink-span set published by the
        // SSA taint engine.  Used below by the state-analysis pass to
        // suppress `state-unauthed-access` on sinks the taint engine has
        // already proved cannot reach a privileged location.
        let path_safe_suppressed_spans =
            crate::taint::ssa_transfer::take_path_safe_suppressed_spans();

        // Environment values read by a Cargo build script or by a file
        // compiled only for tests come from the developer or CI running
        // cargo, not from a deployment.  Only the operator policy draws
        // that line; under the attacker policy every read is a source.
        let env_set_by_cargo_run = caller_lang == Lang::Rust
            && !cfg.scanner.include_nonprod
            && !taint_results.is_empty()
            && crate::utils::analysis_options::env_reads_are_operator_input()
            && rust_cargo_build_or_test_only_file(
                self.source.tree.root_node(),
                self.source.bytes,
                self.source.path,
            );

        #[cfg(feature = "dynamic")]
        for finding in &taint_results {
            let body_cfg = &self.file_cfg.body(finding.body_id).graph;

            // Suppress internal redirect taint findings: res.redirect(`/path/...`)
            // with an origin-locking prefix is server-relative, not an open
            // redirect.
            let sink_info = &body_cfg[finding.sink];
            let sink_is_url = sink_info.taint.labels.iter().any(
                |l| matches!(l, DataLabel::Sink(c) if c.intersects(Cap::SSRF | Cap::OPEN_REDIRECT)),
            );
            if sink_is_url
                && crate::cfg_analysis::guards::redirect_target_origin_locked(
                    sink_info,
                    self.source.bytes,
                )
            {
                continue;
            }

            // A flow analysed in a test file whose sink sits in another,
            // non-test file: the test supplies mock inputs (`req.query = {..}`),
            // which no attacker controls, and the production flow into that
            // sink is reported from the production file's own sources.
            if !cfg.scanner.include_nonprod
                && let Some(loc) = finding.primary_location.as_ref()
                && (is_test_file(self.source.rel_path)
                    || is_test_support_path(self.source.rel_path))
                && !is_test_file(Path::new(&loc.file_rel))
                && !is_test_support_path(Path::new(&loc.file_rel))
                && resolve_file_rel(&loc.file_rel, scan_root, self.source.path)
                    != self.source.path.to_string_lossy()
            {
                continue;
            }

            if env_set_by_cargo_run
                && finding.source_kind == crate::labels::SourceKind::EnvironmentConfig
            {
                continue;
            }

            if let Some(diag) = build_taint_diag(
                finding,
                body_cfg,
                &self.source.tree,
                self.source.path,
                self.source.bytes,
                scan_root,
                caller_lang,
            ) {
                out.push(diag);
            }
        }

        #[cfg(not(feature = "dynamic"))]
        for finding in &taint_results {
            let body_cfg = &taint_cfg.body(finding.body_id).graph;

            // Suppress internal redirect taint findings: res.redirect(`/path/...`)
            // with an origin-locking prefix is server-relative, not an open
            // redirect.
            let sink_info = &body_cfg[finding.sink];
            let sink_is_url = sink_info.taint.labels.iter().any(
                |l| matches!(l, DataLabel::Sink(c) if c.intersects(Cap::SSRF | Cap::OPEN_REDIRECT)),
            );
            if sink_is_url
                && crate::cfg_analysis::guards::redirect_target_origin_locked(
                    sink_info,
                    self.source.bytes,
                )
            {
                continue;
            }

            // A flow analysed in a test file whose sink sits in another,
            // non-test file: the test supplies mock inputs (`req.query = {..}`),
            // which no attacker controls, and the production flow into that
            // sink is reported from the production file's own sources.
            if !cfg.scanner.include_nonprod
                && let Some(loc) = finding.primary_location.as_ref()
                && (is_test_file(self.source.rel_path)
                    || is_test_support_path(self.source.rel_path))
                && !is_test_file(Path::new(&loc.file_rel))
                && !is_test_support_path(Path::new(&loc.file_rel))
                && resolve_file_rel(&loc.file_rel, scan_root, self.source.path)
                    != self.source.path.to_string_lossy()
            {
                continue;
            }

            if env_set_by_cargo_run
                && finding.source_kind == crate::labels::SourceKind::EnvironmentConfig
            {
                continue;
            }

            if let Some(diag) = build_taint_diag(
                finding,
                body_cfg,
                &self.source.tree,
                self.source.path,
                self.source.bytes,
                scan_root,
                caller_lang,
            ) {
                out.push(diag);
            }
        }

        // ── CFG structural analyses (per body) ─────────────────────────
        let taint_active = global_summaries.is_some() || !taint_results.is_empty();
        // Pre-compute, per body, the set of variable names whose
        // release / close calls live in a NESTED closure body inside
        // that body (e.g. `socket.on("close", () => ws.close())`).
        // Both the structural ResourceMisuse pass and the state-model
        // leak pass consult it to suppress findings whose cleanup is
        // registered as a callback the per-body CFG can't follow.
        // Only descendants count — sibling methods on the same class
        // don't share resource ownership.
        let closure_released_per_body =
            state::collect_closure_released_var_names(&self.file_cfg.bodies, caller_lang);
        let empty_set: std::collections::HashSet<String> = std::collections::HashSet::new();
        let module_constants = cfg_analysis::module_constant_names(&self.file_cfg.bodies);
        let module_constant_collections =
            cfg_analysis::module_constant_collection_names(&self.file_cfg.bodies);
        let java_raw_lexing = std::cell::OnceCell::new();
        // Sinks the taint engine proved read nothing but constants and
        // proven operator-config reads: an operator-set value is no more an
        // input than a literal, so the structural rule has nothing to report
        // there.  A sink that also reads a formal, a call result or any other
        // value the proof cannot account for is left to the rule.  Empty
        // under the attacker policy, which records no such proof.
        let operator_only_sinks = proven_operator_only_sinks();
        let noreturn_functions = cfg_analysis::error_handling::noreturn_function_names(
            &self.file_cfg.bodies,
            caller_lang,
            &self.source.tree,
            self.source.bytes,
        );
        let buffer_file = cfg_analysis::buffers::BufferFile::new(
            self.source.tree.root_node(),
            self.source.bytes,
            caller_lang,
        );
        #[cfg(feature = "dynamic")]
        for body in &self.file_cfg.bodies {
            let body_taint: Vec<_> = taint_results
                .iter()
                .filter(|f| f.body_id == body.meta.id)
                .cloned()
                .collect();
            let body_const_facts = self.body_const_facts(body);
            // Parameters a closure or nested function can read from the
            // functions around it (the top-level body has none).
            let mut captured_params: Vec<String> = Vec::new();
            let mut parent = body.meta.parent_body_id;
            while let Some(pid) = parent {
                let outer = self.file_cfg.body(pid);
                if outer.meta.kind == crate::cfg::BodyKind::TopLevel {
                    break;
                }
                captured_params.extend(outer.meta.params.iter().cloned());
                parent = outer.meta.parent_body_id;
            }
            let cfg_ctx = cfg_analysis::AnalysisContext {
                cfg: &body.graph,
                entry: body.entry,
                lang: caller_lang,
                source_bytes: self.source.bytes,
                func_summaries: self.local_summaries(),
                global_summaries,
                ssa_summaries: Some(ssa_summaries),
                taint_findings: &body_taint,
                analysis_rules: self.rules_ref(),
                taint_active,
                body_const_facts,
                type_facts: body_const_facts.map(|f| &f.type_facts),
                auth_decorators: &body.meta.auth_decorators,
                closure_released_var_names: Some(
                    closure_released_per_body
                        .get(&body.meta.id)
                        .unwrap_or(&empty_set),
                ),
                class_constant_scalars: Some(&self.file_cfg.class_constant_scalars),
                body_params: &body.meta.params,
                captured_params: &captured_params,
                module_constants: Some(&module_constants),
                module_constant_collections: Some(&module_constant_collections),
                noreturn_functions: Some(&noreturn_functions),
            };
            // Bounded writes past a proven capacity need the syntax tree,
            // which the analysis context does not carry in every build.
            let buffer_findings = cfg_analysis::buffers::findings_in_file(body, &buffer_file);
            for cf in cfg_analysis::run_all(&cfg_ctx)
                .into_iter()
                .chain(buffer_findings)
            {
                if cfg_analysis::java_sql::suppresses_finding(
                    &cfg_ctx,
                    &self.source.tree,
                    &cf,
                    &java_raw_lexing,
                ) || cfg_analysis::go_spawn::suppresses_finding(&cfg_ctx, &self.source.tree, &cf)
                    || cfg_analysis::rust_values::suppresses_finding(&cfg_ctx, &cf)
                {
                    continue;
                }
                if cf.rule_id == "cfg-unguarded-sink" && operator_only_sinks.contains_key(&cf.span)
                {
                    continue;
                }
                // Layer C4 mirror at the CFG-emission point: Python
                // `pickle.loads` / `yaml.load` / `shelve.open` calls
                // wrapped inside a `unittest.TestCase` literal-bound
                // assertion fire `cfg-unguarded-sink` because the
                // structural rule has no taint context.  Apply the
                // same recogniser used by the AST-pattern layer so
                // both sides agree on what counts as test-bound deser.
                if cf.rule_id == "cfg-unguarded-sink"
                    && self.source.lang_slug == "python"
                    && let Some(node) = self
                        .source
                        .tree
                        .root_node()
                        .descendant_for_byte_range(cf.span.0, cf.span.1)
                    && is_python_deser_inside_unittest_assertion(node, self.source.bytes)
                {
                    continue;
                }
                // Layer C5 mirror: Ruby `Marshal.load` / `YAML.load` /
                // `Psych.load` inside Minitest / RSpec assertions also
                // fire `cfg-unguarded-sink` from the structural rule
                // (which has no taint context).  Apply the same
                // recogniser used by the AST-pattern layer so both
                // sides agree on what counts as test-bound deser.
                if cf.rule_id == "cfg-unguarded-sink"
                    && self.source.lang_slug == "ruby"
                    && let Some(node) = self
                        .source
                        .tree
                        .root_node()
                        .descendant_for_byte_range(cf.span.0, cf.span.1)
                    && is_ruby_deser_inside_test_assertion(node, self.source.bytes)
                {
                    continue;
                }
                let point = byte_offset_to_point(&self.source.tree, cf.span.0);
                let cfg_confidence = Some(match cf.confidence {
                    cfg_analysis::Confidence::High => crate::evidence::Confidence::High,
                    cfg_analysis::Confidence::Medium => crate::evidence::Confidence::Medium,
                    cfg_analysis::Confidence::Low => crate::evidence::Confidence::Low,
                });
                // Carry the sink node's resolved Sink caps onto the structural
                // finding's evidence so downstream cap-classification (and the
                // eval `cap_of`) buckets `cfg-unguarded-sink` under its real cap
                // (sqli/cmdi/ssrf/…) instead of the catch-all `other`. Without
                // this every taint-less structural sink finding fell through to
                // `other`, hiding real recall (e.g. dvpwa `cur.execute` SQLi)
                // and inflating the `other` bucket. Non-sink structural findings
                // (resource-leak, auth-gap) carry no Sink label, so this is 0.
                let cf_sink_caps: u32 = cf
                    .evidence
                    .first()
                    .map(|&n| {
                        cfg_ctx.cfg[n].taint.labels.iter().fold(0u32, |acc, l| {
                            if let crate::labels::DataLabel::Sink(c) = l {
                                acc | c.bits()
                            } else {
                                acc
                            }
                        })
                    })
                    .unwrap_or(0);
                let cf_category = FindingCategory::for_structural_rule(&cf.rule_id);
                out.push(Diag {
                    path: self.source.path.to_string_lossy().into_owned(),
                    line: point.row + 1,
                    col: point.column + 1,
                    severity: cf.severity,
                    id: cf.rule_id,
                    category: cf_category,
                    path_validated: false,
                    guard_kind: None,
                    message: Some(cf.message),
                    labels: vec![],
                    confidence: cfg_confidence,
                    evidence: Some(Evidence {
                        source: None,
                        sink: Some(SpanEvidence {
                            path: self.source.path.to_string_lossy().into_owned(),
                            line: (point.row + 1) as u32,
                            col: (point.column + 1) as u32,
                            kind: "sink".into(),
                            snippet: None,
                        }),
                        sink_caps: cf_sink_caps,
                        guards: vec![],
                        sanitizers: vec![],
                        state: None,
                        notes: vec![],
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
                    finding_id: String::new(),
                    alternative_finding_ids: Vec::new(),
                    stable_hash: 0,
                });
            }
        }

        #[cfg(not(feature = "dynamic"))]
        let input_bodies = cfg_analysis::input_reachable_bodies(
            &self.file_cfg.bodies,
            &self.file_cfg.entry_kinds,
            &self.source.tree,
            self.source.bytes,
        );

        #[cfg(not(feature = "dynamic"))]
        let param_facts = cfg_analysis::FileFacts::default();

        #[cfg(not(feature = "dynamic"))]
        for body in &self.file_cfg.bodies {
            let body_taint: Vec<_> = taint_results
                .iter()
                .filter(|f| f.body_id == body.meta.id)
                .cloned()
                .collect();
            let body_const_facts = self.body_const_facts(body);
            // Parameters a closure or nested function can read from the
            // functions around it (the top-level body has none).
            let mut captured_params: Vec<String> = Vec::new();
            let mut parent = body.meta.parent_body_id;
            while let Some(pid) = parent {
                let outer = self.file_cfg.body(pid);
                if outer.meta.kind == crate::cfg::BodyKind::TopLevel {
                    break;
                }
                captured_params.extend(outer.meta.params.iter().cloned());
                parent = outer.meta.parent_body_id;
            }
            let enclosing_names = cfg_analysis::enclosing_names(&self.file_cfg.bodies, body);
            let cfg_ctx = cfg_analysis::AnalysisContext {
                cfg: &body.graph,
                entry: body.entry,
                lang: caller_lang,
                source_bytes: self.source.bytes,
                func_summaries: self.local_summaries(),
                global_summaries,
                ssa_summaries: Some(ssa_summaries),
                taint_findings: &body_taint,
                analysis_rules: self.rules_ref(),
                taint_active,
                body_const_facts,
                type_facts: body_const_facts.map(|f| &f.type_facts),
                auth_decorators: &body.meta.auth_decorators,
                closure_released_var_names: Some(
                    closure_released_per_body
                        .get(&body.meta.id)
                        .unwrap_or(&empty_set),
                ),
                class_constant_scalars: Some(&self.file_cfg.class_constant_scalars),
                body_params: &body.meta.params,
                captured_params: &captured_params,
                module_constants: Some(&module_constants),
                module_constant_collections: Some(&module_constant_collections),
                noreturn_functions: Some(&noreturn_functions),
                tree: Some(&self.source.tree),
                body_takes_input: input_bodies.contains(&body.meta.id),
                enclosing_names: &enclosing_names,
                param_facts: Some(&param_facts),
            };
            // Bounded writes past a proven capacity need the syntax tree,
            // which the analysis context does not carry in every build.
            let buffer_findings = cfg_analysis::buffers::findings_in_file(body, &buffer_file);
            for cf in cfg_analysis::run_all(&cfg_ctx)
                .into_iter()
                .chain(buffer_findings)
            {
                if cfg_analysis::java_sql::suppresses_finding(
                    &cfg_ctx,
                    &self.source.tree,
                    &cf,
                    &java_raw_lexing,
                ) || cfg_analysis::go_spawn::suppresses_finding(&cfg_ctx, &self.source.tree, &cf)
                    || cfg_analysis::rust_values::suppresses_finding(&cfg_ctx, &cf)
                {
                    continue;
                }
                if cf.rule_id == "cfg-unguarded-sink" && operator_only_sinks.contains_key(&cf.span)
                {
                    continue;
                }
                // Layer C4 mirror at the CFG-emission point: Python
                // `pickle.loads` / `yaml.load` / `shelve.open` calls
                // wrapped inside a `unittest.TestCase` literal-bound
                // assertion fire `cfg-unguarded-sink` because the
                // structural rule has no taint context.  Apply the
                // same recogniser used by the AST-pattern layer so
                // both sides agree on what counts as test-bound deser.
                if cf.rule_id == "cfg-unguarded-sink"
                    && self.source.lang_slug == "python"
                    && let Some(node) = self
                        .source
                        .tree
                        .root_node()
                        .descendant_for_byte_range(cf.span.0, cf.span.1)
                    && is_python_deser_inside_unittest_assertion(node, self.source.bytes)
                {
                    continue;
                }
                // Layer C5 mirror: Ruby `Marshal.load` / `YAML.load` /
                // `Psych.load` inside Minitest / RSpec assertions also
                // fire `cfg-unguarded-sink` from the structural rule
                // (which has no taint context).  Apply the same
                // recogniser used by the AST-pattern layer so both
                // sides agree on what counts as test-bound deser.
                if cf.rule_id == "cfg-unguarded-sink"
                    && self.source.lang_slug == "ruby"
                    && let Some(node) = self
                        .source
                        .tree
                        .root_node()
                        .descendant_for_byte_range(cf.span.0, cf.span.1)
                    && is_ruby_deser_inside_test_assertion(node, self.source.bytes)
                {
                    continue;
                }
                let point = byte_offset_to_point(&self.source.tree, cf.span.0);
                let cfg_confidence = Some(match cf.confidence {
                    cfg_analysis::Confidence::High => crate::evidence::Confidence::High,
                    cfg_analysis::Confidence::Medium => crate::evidence::Confidence::Medium,
                    cfg_analysis::Confidence::Low => crate::evidence::Confidence::Low,
                });
                // Carry the sink node's resolved Sink caps onto the structural
                // finding's evidence so downstream cap-classification (and the
                // eval `cap_of`) buckets `cfg-unguarded-sink` under its real cap
                // (sqli/cmdi/ssrf/…) instead of the catch-all `other`. Without
                // this every taint-less structural sink finding fell through to
                // `other`, hiding real recall (e.g. dvpwa `cur.execute` SQLi)
                // and inflating the `other` bucket. Non-sink structural findings
                // (resource-leak, auth-gap) carry no Sink label, so this is 0.
                let cf_sink_caps: u32 = cf
                    .evidence
                    .first()
                    .map(|&n| {
                        cfg_ctx.cfg[n].taint.labels.iter().fold(0u32, |acc, l| {
                            if let crate::labels::DataLabel::Sink(c) = l {
                                acc | c.bits()
                            } else {
                                acc
                            }
                        })
                    })
                    .unwrap_or(0);
                let cf_category = if cf.quality {
                    FindingCategory::Quality
                } else {
                    FindingCategory::for_structural_rule(&cf.rule_id)
                };
                out.push(Diag {
                    path: self.source.path.to_string_lossy().into_owned(),
                    line: point.row + 1,
                    col: point.column + 1,
                    severity: cf.severity,
                    id: cf.rule_id,
                    category: cf_category,
                    path_validated: false,
                    guard_kind: None,
                    message: Some(cf.message),
                    labels: vec![],
                    confidence: cfg_confidence,
                    evidence: Some(Evidence {
                        source: None,
                        sink: Some(SpanEvidence {
                            path: self.source.path.to_string_lossy().into_owned(),
                            line: (point.row + 1) as u32,
                            col: (point.column + 1) as u32,
                            kind: "sink".into(),
                            snippet: None,
                        }),
                        sink_caps: cf_sink_caps,
                        guards: vec![],
                        sanitizers: vec![],
                        state: None,
                        notes: vec![],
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
                    finding_id: String::new(),
                    alternative_finding_ids: Vec::new(),
                    stable_hash: 0,
                });
            }
        }
        // end for body in bodies (CFG structural analyses)

        // ── State-model dataflow analysis (per body) ─────────────────────
        if cfg.scanner.enable_state_analysis {
            let resource_method_summaries =
                state::build_resource_method_summaries(&self.file_cfg.bodies, caller_lang);
            let local_lifetimes = state::lifetime::summarise_file(
                &self.file_cfg.bodies,
                caller_lang,
                self.source.tree.root_node(),
            );
            let lifetimes = state::lifetime::LifetimeResolver::new(
                caller_lang,
                &namespace,
                &local_lifetimes,
                global_summaries,
            );
            let mut all_state_findings = Vec::new();
            for body in &self.file_cfg.bodies {
                // When `NYX_POINTER_ANALYSIS=1` is set, derive a
                // `var_name → PtrProxyHint` map from the body's
                // points-to facts so the proxy-acquire transfer can
                // suppress SymbolId attribution on field-aliased
                // receivers (e.g. `m := c.mu; m.Lock()`).
                let body_pointer_hints = self.body_const_facts(body).and_then(|f| {
                    f.pointer_facts
                        .as_ref()
                        .map(|pf| pf.name_proxy_hints(&f.ssa))
                });
                let state_findings = state::run_state_analysis(
                    &body.graph,
                    body.entry,
                    caller_lang,
                    self.source.bytes,
                    self.local_summaries(),
                    global_summaries,
                    cfg.scanner.enable_auth_analysis,
                    &resource_method_summaries,
                    &body.meta.auth_decorators,
                    &path_safe_suppressed_spans,
                    body_pointer_hints.as_ref(),
                    Some(
                        closure_released_per_body
                            .get(&body.meta.id)
                            .unwrap_or(&empty_set),
                    ),
                    Some(state::lifetime::CallerScope {
                        resolver: &lifetimes,
                        container: body
                            .meta
                            .func_key
                            .as_ref()
                            .map_or("", |k| k.container.as_str()),
                    }),
                );

                for sf in &state_findings {
                    let point = byte_offset_to_point(&self.source.tree, sf.span.0);
                    out.push(Diag {
                        path: self.source.path.to_string_lossy().into_owned(),
                        line: point.row + 1,
                        col: point.column + 1,
                        severity: sf.severity,
                        id: sf.rule_id.clone(),
                        category: FindingCategory::for_structural_rule(&sf.rule_id),
                        path_validated: false,
                        guard_kind: None,
                        message: Some(sf.message.clone()),
                        labels: vec![],
                        // A double close through a callee that releases on
                        // some paths only.
                        confidence: (sf.from_state == "possibly_closed")
                            .then_some(crate::evidence::Confidence::Medium),
                        evidence: Some(Evidence {
                            source: None,
                            sink: Some(SpanEvidence {
                                path: self.source.path.to_string_lossy().into_owned(),
                                line: (point.row + 1) as u32,
                                col: (point.column + 1) as u32,
                                kind: "sink".into(),
                                snippet: None,
                            }),
                            guards: vec![],
                            sanitizers: vec![],
                            state: Some(StateEvidence {
                                machine: sf.machine.into(),
                                subject: sf.subject.clone(),
                                from_state: sf.from_state.into(),
                                to_state: sf.to_state.into(),
                            }),
                            notes: vec![],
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
                        finding_id: String::new(),
                        alternative_finding_ids: Vec::new(),
                        stable_hash: 0,
                    });
                }

                all_state_findings.extend(state_findings);
            } // end for body in bodies (state analysis)

            // Suppress cfg-resource-leak / cfg-auth-gap when state analysis
            // already covers the same line (state analysis is more precise).
            let state_lines: std::collections::HashSet<usize> = all_state_findings
                .iter()
                .map(|sf| byte_offset_to_point(&self.source.tree, sf.span.0).row + 1)
                .collect();
            if !all_state_findings.is_empty() {
                out.retain(|d| {
                    !((d.id == "cfg-resource-leak" || d.id == "cfg-auth-gap")
                        && state_lines.contains(&d.line))
                });
            }
        }

        // C / C++ preprocessor groups are lowered as branch-and-merge so
        // taint can follow their contents, but the lowering cannot tell which
        // arm is compiled.  Resource-lifecycle and structural reliability
        // rules need a faithful path structure (a `#if` that wraps only an
        // `if` head, a free in one arm, a whole file wrapped in a guard), so
        // they stay silent inside a group, as they were before groups were
        // lowered.
        if matches!(self.source.lang_slug, "c" | "cpp") {
            let groups = preproc_groups(&self.source.tree, self.source.bytes);
            if !groups.is_empty() {
                // A group that wraps a whole function (a feature guard, an
                // include guard) leaves that function's paths intact, so
                // double-close and use-after-close stay reported there.
                let (clean, unclean) =
                    preproc_whole_function_lines(&self.source.tree, &self.file_cfg.bodies, &groups);
                let within = |ranges: &[(usize, usize)], line: usize| {
                    ranges.iter().any(|&(a, b)| line >= a && line <= b)
                };
                out.retain(|d| {
                    if !is_preproc_silenced_rule(&d.id)
                        || !groups.iter().any(|g| within(&[g.lines], d.line))
                    {
                        return true;
                    }
                    is_preproc_whole_function_rule(&d.id)
                        && within(&clean, d.line)
                        && !within(&unclean, d.line)
                });
            }
        }

        out
    }
}
